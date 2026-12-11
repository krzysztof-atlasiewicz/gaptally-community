# SPDX-License-Identifier: AGPL-3.0-only
"""Logika skanów bez tras: cele i zakresy, start przebiegu, kolejka, harmonogram, praca w tle."""
import datetime as dt
import json
import os
import time
from fastapi import Request
from .. import kopie_zdalne, moduly, monitoring, plany, projekty, siem, uslugi
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import teraz_iso, teraz_utc
from ..db import baza
from ..wykonawca import BladWykonawcy, stan_bezpieczny, wywolaj
from .wspolne import LOG, WERSJA, stan_i_synchronizacja


def cele(projekt: int | None = None) -> list:
    """Nazwane cele: najnowsza wersja zakresu każdego celu (aktywny = ten, którego plany leżą na dysku).
    `projekt` zawęża listę do celów jednego projektu (nazwy celów są unikalne w całym panelu)."""
    with baza() as con:
        wiersze = con.execute("SELECT * FROM zakresy WHERE id IN (SELECT MAX(id) FROM zakresy GROUP BY nazwa) "
                              "ORDER BY nazwa").fetchall()
    return [c for c in wiersze if projekt is None or (c["projekt_id"] or projekty.DOMYSLNY) == projekt]


def aktywny_zakres():
    with baza() as con:
        return con.execute("SELECT * FROM zakresy ORDER BY id DESC LIMIT 1").fetchone()


def _przelacz_cel(nazwa: str, kto: str, request: Request | None = None, profil: str | None = None):
    """Zapisuje plany wybranego celu (i profilu) jako bieżące (nowa wersja zakresu = kopia ostatniej wersji tego celu)."""
    with baza() as con:
        z = con.execute("SELECT * FROM zakresy WHERE nazwa=? ORDER BY id DESC LIMIT 1", (nazwa,)).fetchone()
    if z is None:
        raise ValueError("Nie ma celu %s." % nazwa)
    profil = plany.profil_lub_domyslny(profil)
    if profil not in plany.profile_celu(z):
        raise ValueError("Profil %s wymaga adresu definicji OpenAPI w zakresie celu %s." % (plany.PROFILE[profil]["nazwa"], nazwa))
    akt = aktywny_zakres()
    if akt and akt["id"] == z["id"] and plany.profil_lub_domyslny(z["profil"]) == profil:
        return z
    d = plany.waliduj(z["url"], z["prefiks"], "\n".join(json.loads(z["wylaczenia"])))
    d["logowanie"] = json.loads(z["logowanie"]) if z["logowanie"] else None
    d["api_url"] = z["api_url"]
    d["wlasny"] = json.loads(z["wlasny"]) if z["wlasny"] else None
    sumy = plany.zapisz(d, profil)
    with baza() as con:
        cur = con.execute("INSERT INTO zakresy (url, prefiks, wylaczenia, sha_pasywny, sha_aktywny, zapisal, zapisano, logowanie, nazwa, "
                          "profil, api_url, projekt_id, wlasny, naglowek) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (z["url"], z["prefiks"], z["wylaczenia"], sumy["pasywny"], sumy["aktywny"],
                           kto, teraz_iso(), z["logowanie"], nazwa, profil, z["api_url"], z["projekt_id"] or projekty.DOMYSLNY,
                           z["wlasny"], z["naglowek"] or 0))
        nowy = con.execute("SELECT * FROM zakresy WHERE id=?", (cur.lastrowid,)).fetchone()
    zapisz_dziennik(request, "cel przełączony", "plany AF (wersja %d)" % nowy["id"],
                    {"cel": nazwa, "profil": profil, "z_wersji": z["id"], "sha256": sumy}, uzytkownik=kto if request is None else None)
    return nowy


def uruchom(kto: str, plan: str, aid: int, rodzaj: str = "zwykly", obraz: str = "biezacy", cel: str | None = None,
            request: Request | None = None, profil: str | None = None) -> int:
    """Wspólna ścieżka startu (ręczny, kontrolny, z kolejki): wybór celu, kontrola zakresu i autoryzacji,
    wpis przebiegu, polecenie dla wykonawcy."""
    dz = {} if request is not None else {"uzytkownik": kto}
    st = stan_i_synchronizacja()
    if st.get("blad"):
        raise ValueError(st["blad"])
    if st.get("skan") and st["skan"].get("status") == "trwa":
        raise ValueError("Trwa inny przebieg (%s)." % st["skan"]["przebieg"])
    akt = aktywny_zakres()
    if cel or akt:
        _przelacz_cel(cel or akt["nazwa"], kto, request, profil)
    z = aktywny_zakres()
    with baza() as con:
        a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (aid,)).fetchone()
    if z is None:
        raise ValueError("Najpierw zapisz zakres planów.")
    pl = plany.odczytaj()
    if not pl["zgodne"] or pl["pliki"]["pasywny"]["sha"] != z["sha_pasywny"] or pl["pliki"]["aktywny"]["sha"] != z["sha_aktywny"]:
        raise ValueError("Pliki planów na dysku różnią się od zakresu zapisanego w panelu. Zapisz zakres ponownie.")
    if a is None:
        raise ValueError("Wybierz autoryzację.")
    projekt = z["projekt_id"] or projekty.DOMYSLNY
    if (a["projekt_id"] or projekty.DOMYSLNY) != projekt:
        zapisz_dziennik(request, "start skanu odrzucony", "autoryzacja %d" % aid,
                        {"plan": plan, "powod": "autoryzacja z innego projektu niż cel"}, "odmowa", **dz)
        raise ValueError("Start zablokowany: autoryzacja należy do innego projektu niż cel.")
    profil = plany.profil_lub_domyslny(z["profil"])
    zgoda, powod, stop_o = uslugi.ocena_autoryzacji(a, plan, z["prefiks"], profil=profil)
    if not zgoda:
        zapisz_dziennik(request, "start skanu odrzucony", "autoryzacja %d" % aid, {"plan": plan, "powod": powod}, "odmowa", **dz)
        raise ValueError("Start zablokowany: " + powod + ".")
    with baza() as con:
        cur = con.execute("INSERT INTO przebiegi (plan, rodzaj, obraz, autoryzacja_id, zakres_id, cel, uruchomil, start, stop_o, "
                          "profil, zadania, projekt_id, reguly_off) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (plan, rodzaj, obraz, aid, z["id"], z["url"], kto, teraz_iso(), stop_o.isoformat(),
                           profil, json.dumps(plany.zadania(pl["pliki"][plan]["tekst"])), projekt,
                           json.dumps(plany.reguly_wylaczone(pl["pliki"][plan]["tekst"]))))
        pid = cur.lastrowid
    try:
        w = wywolaj("skan_start", timeout=150, plan=plan, przebieg=pid, obraz=obraz, stop_o=stop_o.isoformat(),
                    **({"naglowek": True} if z["naglowek"] else {}))
    except BladWykonawcy as e:
        with baza() as con:
            con.execute("UPDATE przebiegi SET status='zakonczony', ocena='nieuruchomiony', ocena_opis=?, koniec=? WHERE id=?",
                        ("Odmowa wykonawcy: %s" % e, teraz_iso(), pid))
        zapisz_dziennik(request, "start skanu", "przebieg %d" % pid, {"plan": plan, "blad": str(e)}, "odmowa", **dz)
        raise ValueError("Wykonawca odmówił: %s" % e)
    with baza() as con:
        st2 = wywolaj("stan")
        con.execute("UPDATE przebiegi SET obraz_id=?, stop_o=? WHERE id=?",
                    ((st2.get("skan") or {}).get("obraz_id"), w.get("stop_o"), pid))
    uslugi.synchronizuj(st2)
    zapisz_dziennik(request, "start skanu", "przebieg %d" % pid,
                    {"plan": plan, "profil": profil, "rodzaj": rodzaj, "obraz": obraz, "autoryzacja": aid, "cel": z["url"],
                     "stop_o": w.get("stop_o")}, **dz)
    return pid


def kolejka_krok() -> int | None:
    """Uruchamia najstarszą należną pozycję kolejki, jeśli skaner jest wolny. Zwraca numer przebiegu albo None."""
    st = stan_i_synchronizacja()
    if st.get("blad") or (st.get("skan") and st["skan"].get("status") == "trwa"):
        return None
    with baza() as con:
        k = con.execute("SELECT * FROM kolejka WHERE status='oczekuje' AND start_po <= ? ORDER BY start_po, id LIMIT 1",
                        (teraz_iso(),)).fetchone()
        if k is None or not con.execute("UPDATE kolejka SET status='uruchamianie', zmieniono=? WHERE id=? AND status='oczekuje'",
                                        (teraz_iso(), k["id"])).rowcount:
            return None
    try:
        pid = uruchom(k["utworzyl"] + " (kolejka)", k["plan"], k["autoryzacja_id"], cel=k["cel"], profil=k["profil"])
    except Exception as e:  # noqa: BLE001 – każdy błąd kończy pozycję, kolejka idzie dalej
        with baza() as con:
            con.execute("UPDATE kolejka SET status='odrzucony', powod=?, zmieniono=? WHERE id=?", (str(e)[:500], teraz_iso(), k["id"]))
        zapisz_dziennik(None, "start z kolejki odrzucony", "kolejka %d" % k["id"], str(e)[:500], "odmowa", uzytkownik="system")
        return None
    with baza() as con:
        con.execute("UPDATE kolejka SET status='uruchomiony', przebieg_id=?, zmieniono=? WHERE id=?", (pid, teraz_iso(), k["id"]))
    return pid


def harmonogram_krok(teraz: dt.datetime | None = None) -> list[int]:
    """Dla każdego włączonego harmonogramu, którego dzisiejsza godzina minęła, a dzień nie był obsłużony:
    dobiera autoryzację ważną o tej godzinie i dodaje start do kolejki (albo zapisuje, dlaczego pominięto).
    Zwraca numery nowych pozycji kolejki."""
    teraz = teraz or teraz_utc()
    lok = teraz.astimezone(uslugi.STREFA)
    dzis = lok.strftime("%Y-%m-%d")
    nowe = []
    with baza() as con:
        lista = con.execute("SELECT * FROM harmonogram WHERE aktywny=1 AND (ostatnio IS NULL OR ostatnio < ?)", (dzis,)).fetchall()
    for h in lista:
        if str(lok.isoweekday()) not in h["dni"].split(",") or lok.strftime("%H:%M") < h["godzina"]:
            continue
        gg, mm = map(int, h["godzina"].split(":"))
        t0 = lok.replace(hour=gg, minute=mm, second=0, microsecond=0).astimezone(dt.timezone.utc)
        start = max(t0, teraz).replace(microsecond=0)
        z = next((c for c in cele(h["projekt_id"] or projekty.DOMYSLNY) if c["nazwa"] == h["cel"]), None)
        kandydaci = []
        if z:
            with baza() as con:
                aut = con.execute("SELECT * FROM autoryzacje WHERE uniewazniona IS NULL AND do > ? AND projekt_id=?",
                                  (start.isoformat(), h["projekt_id"] or projekty.DOMYSLNY)).fetchall()
            kandydaci = sorted((a for a in aut if uslugi.ocena_autoryzacji(a, h["plan"], z["prefiks"], teraz=start,
                                                                            profil=h["profil"])[0]),
                               key=lambda a: a["do"], reverse=True)
        if not z:
            wynik, kid = "pominięty %s: cel %s nie istnieje" % (dzis, h["cel"]), None
        elif plany.profil_lub_domyslny(h["profil"]) not in plany.profile_celu(z):
            wynik, kid = "pominięty %s: cel %s nie ma już adresu definicji OpenAPI (profil API)" % (dzis, h["cel"]), None
        elif not kandydaci:
            wynik, kid = "pominięty %s: brak autoryzacji pozwalającej na start %s o %s" % (dzis, h["plan"], h["godzina"]), None
        else:
            with baza() as con:
                kid = con.execute("INSERT INTO kolejka (plan, cel, autoryzacja_id, start_po, utworzyl, utworzono, zmieniono, profil, "
                                  "projekt_id) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (h["plan"], h["cel"], kandydaci[0]["id"], start.isoformat(), "harmonogram %d" % h["id"],
                                   teraz_iso(), teraz_iso(), plany.profil_lub_domyslny(h["profil"]),
                                   h["projekt_id"] or projekty.DOMYSLNY)).lastrowid
            wynik = "%s: dodano do kolejki (pozycja %d, autoryzacja %d)" % (dzis, kid, kandydaci[0]["id"])
            nowe.append(kid)
        with baza() as con:
            con.execute("UPDATE harmonogram SET ostatnio=?, wynik=? WHERE id=?", (dzis, wynik, h["id"]))
        zapisz_dziennik(None, "harmonogram: start" if kid else "harmonogram: pominięty", "harmonogram %d" % h["id"], wynik,
                        "ok" if kid else "odmowa", uzytkownik="system")
        if not kid:
            uslugi.powiadom_tekst("[GapTally ZAP] Harmonogram %d pominięty" % h["id"],
                                  "Cykliczny skan %s celu %s zaplanowany na %s nie został uruchomiony.\nPowód: %s\n\n%s/harmonogram"
                                  % (h["plan"], h["cel"], h["godzina"], wynik, uslugi.PANEL_URL), projekt=h["projekt_id"],
                                  zdarzenie="harmonogram", link="%s/harmonogram#harm-%d" % (uslugi.PANEL_URL, h["id"]))
    return nowe


def _kopie_krok():
    """0.13: kopia automatyczna o GTZ_KOPIA_GODZINA, wysyłka poza serwer i retencja (nie w trakcie skanu)."""
    st = stan_bezpieczny()
    w = kopie_zdalne.krok(trwa_skan=bool(st.get("skan") and st["skan"].get("status") == "trwa"))
    if w:
        _dziennik_kopii(w)
    return w


def _dziennik_kopii(w: dict) -> None:
    with baza() as con:
        if w.get("kopia"):
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly) VALUES (?,?,?,?,?)",
                        (teraz_iso(), "harmonogram", "kopia utworzona", w["kopia"], json.dumps(w, ensure_ascii=False)))
        if w.get("zdalnie") or w.get("zdalnie_blad"):
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                        (teraz_iso(), "harmonogram", "kopia wysłana poza serwer", w.get("kopia") or "",
                         w.get("zdalnie") or w.get("zdalnie_blad"), "ok" if w.get("zdalnie") else "błąd"))


def _praca_w_tle():
    """Wątek panelu: kolejka startów i przypomnienia o wygasających autoryzacjach (co GTZ_TLO_CO sekund)."""
    co = int(os.environ.get("GTZ_TLO_CO", "30"))
    while True:
        time.sleep(co)
        monitoring.zaznacz_prace_w_tle()
        for zadanie in (harmonogram_krok, kolejka_krok, *moduly.kroki_w_tle(), uslugi.przypomnienia, uslugi.przypomnienia_terminow, uslugi.akceptacje_krok, siem.krok,
                        lambda: monitoring.krok(WERSJA), _kopie_krok):
            try:
                zadanie()
            except Exception:  # noqa: BLE001
                LOG.exception("praca w tle: %s", zadanie.__name__)
