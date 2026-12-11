# SPDX-License-Identifier: AGPL-3.0-only
"""Monitoring instalacji (0.9): kontrole stanu, alarmy przy zmianie stanu i metryki Prometheus.

Kontrola ma stan „ok”, „uwaga” albo „błąd”. Wątek w tle panelu sprawdza wszystko co GTZ_MONITORING_CO sekund
(domyślnie 300) i przy zmianie stanu wysyła alarm: e-mail do administratorów z włączonymi powiadomieniami
oraz do webhooków, które subskrybują zdarzenie „monitoring” (w dowolnym projekcie). Alarm nie zawiera
szczegółów podatności ani danych celów.

Progi (zmienne środowiska panelu):
  GTZ_DYSK_UWAGA_GB=5, GTZ_DYSK_BLAD_GB=2   wolne miejsce na wolumenie danych i w katalogu Dockera
  GTZ_KOPIA_MAX_DNI=7                         wiek ostatniej kopii
  GTZ_METRYKI_TOKEN                           token do /metryki (bez niego punkt jest wyłączony)
"""
import datetime as dt
import json
import logging
import os
import threading
import time

from . import tryb
from .czas import teraz_iso, teraz_utc, z_iso
from .db import SCIEZKA, baza
from .wykonawca import BladWykonawcy, wywolaj

STANY = {"ok": 0, "uwaga": 1, "błąd": 2}
GB = 1024 ** 3
_TLO = {"ostatnio": None}
_BLOKADA = threading.Lock()


def _f(nazwa: str, domyslnie: float) -> float:
    try:
        return float(os.environ.get(nazwa, domyslnie))
    except ValueError:
        return domyslnie


def zaznacz_prace_w_tle():
    """Wołane przez wątek w tle panelu w każdym obiegu."""
    with _BLOKADA:
        _TLO["ostatnio"] = time.time()


def _k(klucz, nazwa, stan, opis, wartosc=None):
    return {"klucz": klucz, "nazwa": nazwa, "stan": stan, "opis": opis, "wartosc": wartosc}


def _gb(b) -> str:
    return ("%.1f GB" % (b / GB)).replace(".", ",")


def _dysk(klucz, nazwa, d):
    if not d:
        return _k(klucz, nazwa, "uwaga", "Brak danych o wolnym miejscu.")
    if d.get("blad"):
        return _k(klucz, nazwa, "uwaga", "Nie udało się odczytać wolnego miejsca (%s)." % d["blad"])
    wolne, razem = d["wolne"], d["razem"] or 1
    stan = "błąd" if wolne < _f("GTZ_DYSK_BLAD_GB", 2) * GB else "uwaga" if wolne < _f("GTZ_DYSK_UWAGA_GB", 5) * GB else "ok"
    opis = "Wolne %s z %s (%d%%)." % (_gb(wolne), _gb(razem), round(100 * wolne / razem))
    if stan != "ok":
        opis += " Nowa wersja obrazu ZAP potrzebuje ok. 3,5 GB; usuń stare raporty, kopie lub obrazy."
    return _k(klucz, nazwa, stan, opis, wolne)


def kontrole(wersja_panelu: str) -> list[dict]:
    wynik = []
    # wykonawca i Docker
    try:
        z = wywolaj("zdrowie", timeout=30)
    except BladWykonawcy as e:
        z = None
        wynik.append(_k("wykonawca", "Wykonawca poleceń", "błąd", "%s Skan, aktualizacja i kopie nie działają." % e, 0))
    if z:
        rozne = z.get("wersja_wykonawcy") != wersja_panelu
        wynik.append(_k("wykonawca", "Wykonawca poleceń", "uwaga" if rozne else "ok",
                        "Wersja %s%s, działa od %s." % (z.get("wersja_wykonawcy"), " (panel: %s)" % wersja_panelu if rozne else "",
                                                       _czas_trwania(z.get("dziala_s", 0))), 1))
        d = z.get("docker") or {}
        sil = d.get("silnik") or "Docker"
        wynik.append(_k("docker", "Silnik kontenerów", "ok" if d.get("ok") else "błąd",
                        "%s %s." % (sil, d.get("wersja")) if d.get("ok") else "%s nie odpowiada: %s" % (sil, d.get("blad") or "?"),
                        1 if d.get("ok") else 0))
        wynik.append(_dysk("dysk_dane", "Miejsce na dane panelu", z.get("dysk_dane")))
        wynik.append(_dysk("dysk_docker", "Miejsce na obrazy kontenerów", z.get("dysk_docker")))
        ob = z.get("obrazy") or {}
        if not tryb.rejestr():  # 1.1: instalacja w trybie Rejestr nie ma obrazu ZAP
            wynik.append(_k("obraz_zap", "Obraz ZAP", "ok" if ob.get("biezacy") else "błąd",
                          "Bieżący %s%s." % (ob["biezacy"][7:19], ", poprzedni %s" % ob["poprzedni"][7:19] if ob.get("poprzedni") else
                                            ", bez wersji do powrotu") if ob.get("biezacy") else "Brak obrazu bieżącego: skan nie wystartuje.",
                          1 if ob.get("biezacy") else 0))
        p = z.get("pamiec") or {}
        if p.get("razem") and p.get("dostepna") is not None:
            proc = 100 * p["dostepna"] / p["razem"]
            wynik.append(_k("pamiec", "Pamięć serwera", "uwaga" if proc < 10 else "ok",
                            "Dostępne %s z %s (%d%%)." % (_gb(p["dostepna"]), _gb(p["razem"]), round(proc)), p["dostepna"]))
    with baza() as con:
        ost_kopia = con.execute("SELECT czas FROM kopie ORDER BY id DESC LIMIT 1").fetchone()
        ost_auto = con.execute("SELECT plik, zdalnie, zdalnie_wynik FROM kopie WHERE wykonal='harmonogram' "
                               "ORDER BY id DESC LIMIT 1").fetchone()
        ost_p = con.execute("SELECT id, ocena, koniec FROM przebiegi WHERE status='zakonczony' ORDER BY id DESC LIMIT 1").fetchone()
        tydzien = (teraz_utc() - dt.timedelta(days=7)).isoformat(timespec="seconds")
        nieudane = con.execute("SELECT COUNT(*) FROM przebiegi WHERE status='zakonczony' AND ocena='nieudany' AND start>=?",
                               (tydzien,)).fetchone()[0]
        doba = (teraz_utc() - dt.timedelta(days=1)).isoformat(timespec="seconds")
        bledy_pow = con.execute("SELECT COUNT(*) FROM dziennik WHERE czas>=? AND wynik='błąd' AND (akcja LIKE 'powiadomienie%' "
                                "OR akcja LIKE 'przypomnienie%' OR akcja LIKE 'zgłoszenie Jira%')", (doba,)).fetchone()[0]
        haki = con.execute("SELECT COUNT(*) FROM webhooki WHERE aktywny=1 AND wynik LIKE 'błąd%'").fetchone()[0]
    # kopie
    max_dni = _f("GTZ_KOPIA_MAX_DNI", 7)
    if not ost_kopia:
        wynik.append(_k("kopia", "Kopia zapasowa", "uwaga", "Nie ma jeszcze żadnej kopii.", None))
    else:
        wiek = (teraz_utc() - z_iso(ost_kopia["czas"])).total_seconds()
        wynik.append(_k("kopia", "Kopia zapasowa", "uwaga" if wiek > max_dni * 86400 else "ok",
                        "Ostatnia %s temu%s." % (_czas_trwania(wiek), " (próg %g dni)" % max_dni if wiek > max_dni * 86400 else ""), wiek))
    # 0.13: kopia poza serwerem
    from . import kopie_zdalne
    if kopie_zdalne.rodzaj():
        if ost_auto and ost_auto["zdalnie"]:
            wynik.append(_k("kopia_zdalna", "Kopia poza serwerem", "ok", "%s: %s." % (kopie_zdalne.opis(), ost_auto["plik"]), 1))
        elif ost_auto and ost_auto["zdalnie_wynik"]:
            wynik.append(_k("kopia_zdalna", "Kopia poza serwerem", "uwaga", "Ostatnia kopia automatyczna %s nie została wysłana: %s"
                            % (ost_auto["plik"], ost_auto["zdalnie_wynik"][:200]), 0))
        else:
            wynik.append(_k("kopia_zdalna", "Kopia poza serwerem", "ok", "%s; czeka na pierwszą kopię automatyczną." % kopie_zdalne.opis(), 1))
    # przebiegi
    if ost_p and ost_p["ocena"] == "nieudany":
        wynik.append(_k("przebiegi", "Przebiegi skanu", "uwaga", "Ostatni przebieg (%d) nieudany; w 7 dniach nieudanych: %d."
                        % (ost_p["id"], nieudane), nieudane))
    else:
        wynik.append(_k("przebiegi", "Przebiegi skanu", "ok", "W 7 dniach nieudanych: %d%s." % (
            nieudane, "; ostatni (%d): %s" % (ost_p["id"], _ocena(ost_p["ocena"])) if ost_p else ""), nieudane))
    # wątek w tle (kolejka, harmonogram, przypomnienia, monitoring)
    if os.environ.get("GTZ_TLO", "1") == "1":
        co = _f("GTZ_TLO_CO", 30)
        with _BLOKADA:
            ost = _TLO["ostatnio"]
        if ost is None:
            wynik.append(_k("praca_w_tle", "Praca w tle (kolejka i harmonogram)", "uwaga", "Jeszcze bez pierwszego obiegu.", None))
        else:
            wiek = time.time() - ost
            wynik.append(_k("praca_w_tle", "Praca w tle (kolejka i harmonogram)", "błąd" if wiek > max(5 * co, 300) else "ok",
                            "Ostatni obieg %s temu." % _czas_trwania(wiek), wiek))
    # integracje
    stan_i = "uwaga" if bledy_pow or haki else "ok"
    wynik.append(_k("integracje", "Powiadomienia i integracje", stan_i,
                    "Błędy wysyłki w ostatniej dobie: %d; webhooki z błędem ostatniej wysyłki: %d." % (bledy_pow, haki),
                    bledy_pow + haki))
    # 1.3.0: eksport do SIEM – zaległość i błędy odbiornika są alarmem, nie cichym „ok”
    from . import siem
    ks = siem.konfig()
    if ks:
        st = siem.stan()
        if ks["blad"]:
            wynik.append(_k("siem", "Eksport do SIEM", "błąd", "Konfiguracja: %s." % ks["blad"], 0))
        elif st["blad"]:
            wynik.append(_k("siem", "Eksport do SIEM", "błąd", "Odbiornik nie przyjmuje zdarzeń (%s); zaległych %d, ponowienie automatyczne, "
                            "zdarzenia nie giną." % (st["blad"][:150], st["zaleglosc"]), st["zaleglosc"]))
        else:
            wynik.append(_k("siem", "Eksport do SIEM", "uwaga" if st["zaleglosc"] > 2 * siem.PACZKA else "ok",
                            "Wysłano %d zdarzeń, zaległych %d%s." % (st["wyslane"] or 0, st["zaleglosc"],
                                                                 ", ostatnio %s" % st["ostatnio_ok"][:16] if st["ostatnio_ok"] else ""),
                            st["zaleglosc"]))
    # 1.3.0: świeżość danych silników: reguły ZAP (aktualizacja obrazu) i ostatni raport Greenbone
    with baza() as con:
        ost_w = con.execute("SELECT czas FROM wersje WHERE zdarzenie LIKE 'aktualizacja%' ORDER BY id DESC LIMIT 1").fetchone()
        ost_gb = con.execute("SELECT MAX(zaimportowano) FROM raporty_zewnetrzne WHERE format='greenbone'").fetchone()[0]
    if not tryb.rejestr() and ost_w:
        dni = (teraz_utc() - dt.datetime.fromisoformat(ost_w["czas"])).days
        maks = int(_f("GTZ_ZAP_MAKS_DNI", 60))
        wynik.append(_k("swiezosc_zap", "Świeżość reguł ZAP", "uwaga" if dni > maks else "ok",
                        "Obraz ZAP aktualizowany %d dni temu%s." % (dni, "; reguły skanera mogą być nieaktualne, zaktualizuj obraz (Wersje ZAP)"
                                                                     if dni > maks else ""), dni))
    if ost_gb:
        dni = (teraz_utc() - dt.datetime.fromisoformat(ost_gb)).days
        maks = int(_f("GTZ_GREENBONE_MAKS_DNI", 35))
        wynik.append(_k("swiezosc_greenbone", "Świeżość wyników Greenbone", "uwaga" if dni > maks else "ok",
                        "Ostatni raport Greenbone zaimportowano %d dni temu%s." % (dni, "; brak nowszego skanu, stan podatności może być "
                                                                                     "nieaktualny" if dni > maks else ""), dni))
    from . import moduly
    wynik.extend(moduly.kontrole())  # 1.4.0: kontrole modułów (np. jednostki koordynatora bez danych)
    from . import sso
    k = sso.konfig()
    if k:
        try:
            sso.odkrycie(k)
            wynik.append(_k("sso", "Logowanie SSO", "ok", "Dostawca %s odpowiada." % k["nazwa"], 1))
        except sso.BladSSO as e:
            wynik.append(_k("sso", "Logowanie SSO", "błąd", "Dostawca %s nie odpowiada (%s). Logowanie hasłem działa dla kont z hasłem."
                            % (k["nazwa"], e.opis[:150]), 0))
    # baza
    try:
        rozmiar = os.path.getsize(SCIEZKA) + (os.path.getsize(SCIEZKA + "-wal") if os.path.exists(SCIEZKA + "-wal") else 0)
        with baza() as con:
            spojna = con.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        wynik.append(_k("baza", "Baza panelu", "ok" if spojna else "błąd",
                        "Rozmiar %s, kontrola spójności %s." % (_gb(rozmiar) if rozmiar > GB / 10 else "%d MB" % max(1, rozmiar // 2**20),
                                                               "poprawna" if spojna else "NIEPOPRAWNA"), rozmiar))
    except OSError as e:
        wynik.append(_k("baza", "Baza panelu", "błąd", str(e)[:200]))
    # 0.13: klucz sekretów
    from . import szyfr
    s = szyfr.stan()
    if s["blad"]:
        wynik.append(_k("sekrety", "Klucz sekretów", "błąd", "%s Sekrety (TOTP, webhooki, Jira) są nieczytelne." % s["blad"], 0))
    else:
        uwagi = []
        if s["prawa"] not in ("0o600", "0o400"):
            uwagi.append("plik ma prawa %s zamiast 0600" % s["prawa"][2:])
        if s["jawne"]:
            uwagi.append("sekrety zapisane jawnym tekstem: %d" % s["jawne"])
        wynik.append(_k("sekrety", "Klucz sekretów", "uwaga" if uwagi else "ok",
                        "Klucz %s, kluczy w pliku: %d%s." % (s["biezacy"], s["kluczy"], "; " + ", ".join(uwagi) if uwagi else
                                                             "; sekrety w bazie zaszyfrowane"), 0 if uwagi else 1))
    return wynik


def _ocena(o: str | None) -> str:
    return {"zakonczony": "zakończony", "zakonczony_ostrzezenia": "zakończony z ostrzeżeniami"}.get(o or "", (o or "-").replace("_", " "))


def _czas_trwania(s: float) -> str:
    s = int(max(0, s))
    if s < 120:
        return "%d s" % s
    if s < 7200:
        return "%d min" % (s // 60)
    if s < 172800:
        return "%d h" % (s // 3600)
    return "%d dni" % (s // 86400)


def ogolny(lista: list[dict]) -> str:
    return max((x["stan"] for x in lista), key=lambda s: STANY[s], default="ok")


def zapisz_i_alarmuj(lista: list[dict], wyslij=True) -> list[dict]:
    """Porównuje z poprzednim stanem, zapisuje i wysyła alarm dla zmian. Zwraca listę zmian."""
    teraz = teraz_iso()
    zmiany = []
    with baza() as con:
        poprzednie = {r["klucz"]: r for r in con.execute("SELECT * FROM monitoring")}
        for x in lista:
            p = poprzednie.get(x["klucz"])
            if p is None:
                con.execute("INSERT INTO monitoring (klucz, nazwa, stan, opis, od, sprawdzono) VALUES (?,?,?,?,?,?)",
                            (x["klucz"], x["nazwa"], x["stan"], x["opis"], teraz, teraz))
                if x["stan"] != "ok":
                    zmiany.append(dict(x, poprzedni=None))
            elif p["stan"] != x["stan"]:
                con.execute("UPDATE monitoring SET stan=?, opis=?, od=?, sprawdzono=?, nazwa=? WHERE klucz=?",
                            (x["stan"], x["opis"], teraz, teraz, x["nazwa"], x["klucz"]))
                zmiany.append(dict(x, poprzedni=p["stan"]))
            else:
                con.execute("UPDATE monitoring SET opis=?, sprawdzono=?, nazwa=? WHERE klucz=?",
                            (x["opis"], teraz, x["nazwa"], x["klucz"]))
        obecne = {x["klucz"] for x in lista}
        for kl in set(poprzednie) - obecne:
            con.execute("DELETE FROM monitoring WHERE klucz=?", (kl,))
    if zmiany and wyslij:
        _alarm(zmiany, lista)
    return zmiany


def _alarm(zmiany: list[dict], lista: list[dict]):
    from . import integracje, uslugi
    stan = ogolny(lista)
    zle = [z for z in zmiany if z["stan"] != "ok"]
    temat = "[GapTally ZAP] Monitoring: %s" % (
        "%s – %s" % (zle[0]["nazwa"], zle[0]["stan"]) if len(zle) == 1 and len(zmiany) == 1 else
        "wszystko w normie" if stan == "ok" else "%d zmian stanu, ogólnie: %s" % (len(zmiany), stan))
    linie = ["%s: %s%s. %s" % (z["nazwa"], z["stan"], " (było: %s)" % z["poprzedni"] if z["poprzedni"] else "", z["opis"]) for z in zmiany]
    tresc = "\n".join(linie)
    link = uslugi.PANEL_URL + "/stan"
    with baza() as con:
        projekty_hakow = [r[0] for r in con.execute(
            "SELECT DISTINCT projekt_id FROM webhooki WHERE aktywny=1 AND zdarzenia LIKE '%\"monitoring\"%'")]
    for pid in projekty_hakow:
        try:
            integracje.powiadom_webhooki(pid, "monitoring", temat, tresc, link)
        except Exception:  # noqa: BLE001 – błąd integracji nie może zatrzymać monitoringu
            logging.getLogger("panel").exception("monitoring: webhook projektu %s", pid)
    if uslugi.SMTP_HOST:
        with baza() as con:
            do = [r[0] for r in con.execute("SELECT email FROM uzytkownicy WHERE aktywny=1 AND powiadomienia=1 AND email IS NOT NULL "
                                            "AND rola='administrator'")]
        if do:
            try:
                uslugi.wyslij_email(do, temat, tresc + "\n\nStan instalacji: " + link)
                wynik, opis = "ok", {"odbiorcy": len(do), "temat": temat}
            except Exception as e:  # noqa: BLE001
                wynik, opis = "błąd", str(e)[:300]
            with baza() as con:
                con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                            (teraz_iso(), "system", "powiadomienie e-mail", temat, json.dumps(opis, ensure_ascii=False), wynik))
    with baza() as con:
        con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                    (teraz_iso(), "system", "monitoring: zmiana stanu", stan,
                     json.dumps([{"kontrola": z["klucz"], "stan": z["stan"], "bylo": z["poprzedni"]} for z in zmiany],
                                ensure_ascii=False), "ok" if stan == "ok" else "uwaga"))


_OSTATNIO = {"czas": 0.0}


def krok(wersja_panelu: str, teraz: float | None = None) -> list[dict] | None:
    """Obieg wątku w tle: kontrole co GTZ_MONITORING_CO sekund."""
    teraz = teraz or time.time()
    if teraz - _OSTATNIO["czas"] < _f("GTZ_MONITORING_CO", 300):
        return None
    _OSTATNIO["czas"] = teraz
    return zapisz_i_alarmuj(kontrole(wersja_panelu))


# ---------------------------------------------------------------- metryki Prometheus
def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")


def metryki(wersja_panelu: str) -> str:
    linie = []

    def m(nazwa, typ, opis, wartosci):
        linie.append("# HELP %s %s" % (nazwa, opis))
        linie.append("# TYPE %s %s" % (nazwa, typ))
        for etykiety, w in wartosci:
            et = ",".join('%s="%s"' % (k, _esc(v)) for k, v in etykiety.items())
            linie.append("%s%s %s" % (nazwa, "{%s}" % et if et else "", w))

    with baza() as con:
        stany = list(con.execute("SELECT klucz, stan, sprawdzono FROM monitoring ORDER BY klucz"))
        przebiegi = list(con.execute("SELECT COALESCE(ocena,'trwa') o, COUNT(*) n FROM przebiegi GROUP BY o"))
        rejestr = list(con.execute("SELECT ryzyko, COUNT(*) n FROM rejestr WHERE status NOT IN ('naprawiona','zamknięta','zaakceptowana') "
                                   "GROUP BY ryzyko"))
        do_oceny = con.execute("SELECT COUNT(*) FROM rejestr WHERE walidacja='do oceny'").fetchone()[0]
        kopia = con.execute("SELECT czas FROM kopie ORDER BY id DESC LIMIT 1").fetchone()
        trwa = con.execute("SELECT COUNT(*) FROM przebiegi WHERE status='trwa'").fetchone()[0]
    m("gtz_info", "gauge", "Wersja panelu", [({"wersja": wersja_panelu}, 1)])
    m("gtz_kontrola_stan", "gauge", "Stan kontroli monitoringu: 0 ok, 1 uwaga, 2 blad",
      [({"kontrola": r["klucz"]}, STANY.get(r["stan"], 2)) for r in stany])
    m("gtz_skan_trwa", "gauge", "Czy trwa przebieg skanu", [({}, 1 if trwa else 0)])
    m("gtz_przebiegi_razem", "counter", "Przebiegi wedlug oceny", [({"ocena": r["o"]}, r["n"]) for r in przebiegi])
    m("gtz_rejestr_otwarte", "gauge", "Otwarte pozycje rejestru wedlug ryzyka", [({"ryzyko": r["ryzyko"] or "-"}, r["n"]) for r in rejestr])
    m("gtz_rejestr_do_oceny", "gauge", "Pozycje rejestru do oceny", [({}, do_oceny)])
    if kopia:
        m("gtz_kopia_wiek_sekundy", "gauge", "Wiek ostatniej kopii", [({}, int((teraz_utc() - z_iso(kopia["czas"])).total_seconds()))])
    try:
        z = wywolaj("zdrowie", timeout=10)
        m("gtz_wykonawca_dostepny", "gauge", "Czy wykonawca odpowiada", [({}, 1)])
        dyski = [({"wolumen": n}, z[k]["wolne"]) for n, k in (("dane", "dysk_dane"), ("docker", "dysk_docker"))
                 if z.get(k) and "wolne" in z[k]]
        m("gtz_dysk_wolne_bajty", "gauge", "Wolne miejsce", dyski)
    except BladWykonawcy:
        m("gtz_wykonawca_dostepny", "gauge", "Czy wykonawca odpowiada", [({}, 0)])
    return "\n".join(linie) + "\n"
