# SPDX-License-Identifier: AGPL-3.0-only
"""Logika: autoryzacje i okna czasowe, przebiegi, ocena zakończenia, raporty, kopie."""
import datetime as dt
import hashlib
import json
import logging
import os
import re
import sqlite3
import tarfile
import tempfile
import threading
import smtplib
import ssl
from email.message import EmailMessage

from . import cve, formaty_raportow
from .czas import STREFA, teraz_iso, teraz_utc, z_iso
from .db import DANE, SCIEZKA, baza
from .plany import ZAPAS_MINUT, maks_minut

RAPORTY = os.path.join(DANE, "raporty")
PRZEBIEGI = os.path.join(DANE, "przebiegi")
KOPIE = os.path.join(DANE, "kopie")
ZALACZNIKI = os.path.join(DANE, "zalaczniki")
KATALOGI_KOPII = ("konfig", "raporty", "przebiegi", "zalaczniki", "zgloszenia")
MAKS_PDF = 10 * 1024 * 1024
RE_RAPORT = re.compile(r"^\d{4}-\d{2}-\d{2}-\d{6}-(pasywny|aktywny|zewnetrzny)\.(html|json)$")
MAKS_RAPORT_ZEWN = 50 * 1024 * 1024        # 1.1: raport ZAP spoza panelu (JSON albo XML)
MAKS_WYSTAPIEN = 50000
MAKS_DOWOD = 10 * 1024 * 1024
TYPY_DOWODU = {"pdf": b"%PDF-", "png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff"}
STATUSY_ZAMKNIETE = ("naprawiona", "zaakceptowana", "zamknięta")
# 1.0.0-rc14: zamknięcie naprawą wymaga dowodu (opis albo plik, kto zatwierdził, zakres, data);
# odroczenie i akceptacja ryzyka (oraz fałszywy alarm) wymagają uzasadnienia
STATUSY_Z_DOWODEM = ("naprawiona", "zamknięta")
STATUSY_Z_UZASADNIENIEM = ("odroczona", "zaakceptowana")
NIE_WYKRYTO = "nie wykryto ponownie"
# 1.2.0: retest z niepełnego skanu (przerwany, niedostępny host, błąd logowania, zmiana zakresu) nie zamyka pozycji
NIEZWERYFIKOWANE = "niezweryfikowane"
RE_KOPIA = re.compile(r"^gaptally-zap-\d{4}-\d{2}-\d{2}-\d{6}\.tar\.gz$")
ZADANIA = {
    "pasywny": ["passiveScan-config", "spider", "spiderAjax", "passiveScan-wait", "report", "report"],
    "aktywny": ["passiveScan-config", "spider", "spiderAjax", "passiveScan-wait", "activeScan",
                "passiveScan-wait", "report", "report"],
}


# ------------------------------------------------------------------ autoryzacje
def ocena_autoryzacji(a, plan: str, prefiks: str, teraz: dt.datetime | None = None, profil: str | None = None) -> tuple[bool, str, dt.datetime | None]:
    """Czy autoryzacja `a` pozwala TERAZ uruchomić `plan` na zakresie `prefiks`.

    Zwraca (zgoda, uzasadnienie, godzina_obowiazkowego_zatrzymania).
    """
    teraz = teraz or teraz_utc()
    if a["uniewazniona"]:
        return False, "autoryzacja unieważniona", None
    if plan == "aktywny" and a["tryb"] != "aktywny":
        return False, "autoryzacja nie obejmuje skanu aktywnego", None
    if not prefiks.startswith(a["cel"]):
        return False, "zakres planu (%s) wykracza poza cel autoryzacji (%s)" % (prefiks, a["cel"]), None
    od, do = z_iso(a["od"]), z_iso(a["do"])
    if teraz < od:
        return False, "okno jeszcze się nie zaczęło (od %s)" % od.astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), None
    if teraz >= do:
        return False, "okno już się skończyło", None
    maks = maks_minut(plan, profil)
    najpozniej = do - dt.timedelta(minutes=maks + ZAPAS_MINUT)
    if teraz > najpozniej:
        return False, ("za późno na start: najpóźniejszy start %s (koniec okna minus %d min planu i %d min zapasu)"
                       % (najpozniej.astimezone(STREFA).strftime("%H:%M"), maks, ZAPAS_MINUT)), None
    return True, "w oknie, najpóźniejszy start %s" % najpozniej.astimezone(STREFA).strftime("%H:%M"), do


def pasujace_autoryzacje(plan: str, prefiks: str, profil: str | None = None, projekt: int | None = None):
    with baza() as con:
        wiersze = con.execute("SELECT * FROM autoryzacje WHERE uniewazniona IS NULL AND do > ? ORDER BY do",
                              (teraz_iso(),)).fetchall()
    if projekt is not None:
        wiersze = [a for a in wiersze if (a["projekt_id"] or 1) == projekt]
    return [(a, *ocena_autoryzacji(a, plan, prefiks, profil=profil)) for a in wiersze]


# ------------------------------------------------------------------ przebiegi
def zadania_przebiegu(p) -> list | None:
    """Zadania planu zapisane przy starcie przebiegu (0.5); starsze przebiegi: lista domyślna planu."""
    try:
        return json.loads(p["zadania"]) if p and p["zadania"] else None
    except (ValueError, IndexError, KeyError):
        return None


def postep(plan: str, log: str, oczekiwane: list | None = None) -> dict:
    """Postęp z wyjścia ZAP: które zadania planu ruszyły i się zakończyły."""
    rozpoczete = re.findall(r"Job (\S+) started", log)
    zakonczone = re.findall(r"Job (\S+) finished", log)
    oczekiwane = oczekiwane or ZADANIA[plan]
    proc = int(100 * min(len(zakonczone), len(oczekiwane)) / len(oczekiwane))
    biezace = rozpoczete[len(zakonczone)] if len(rozpoczete) > len(zakonczone) else None
    return {"rozpoczete": rozpoczete, "zakonczone": zakonczone, "oczekiwane": oczekiwane,
            "procent": proc, "biezace": biezace, "kompletne": len(zakonczone) >= len(oczekiwane)}


def czytaj_log(przebieg_id: int, ogon: int | None = None) -> str:
    sciezka = os.path.join(PRZEBIEGI, "%d.log" % przebieg_id)
    if not os.path.exists(sciezka):
        return ""
    with open(sciezka, encoding="utf-8", errors="replace") as f:
        t = f.read()
    return t[-ogon:] if ogon else t


def ocen_zakonczenie(plan: str, kod: int, log: str, pliki: list[str], oczekiwane: list | None = None) -> tuple[str, str]:
    """Ocena techniczna przebiegu wg README v1.1 rozdz. 6 (kod wyjścia + raporty + zadania)."""
    html = [p for p in pliki if p.endswith("-%s.html" % plan)]
    js = [p for p in pliki if p.endswith("-%s.json" % plan)]
    pst = postep(plan, log, oczekiwane)
    if kod in (130, 137, 143):
        return "przerwany", "Przebieg zatrzymany (kod %d). Niepełny – nie traktować jako wykonanego skanu." % kod
    if kod == 125:
        return "nieuruchomiony", "Silnik kontenerów (Docker albo Podman) nie uruchomił kontenera skanera (kod 125)."
    if kod == 1:
        powod = "błąd planu lub celu"
        for wzor, opis in ((r"failed to access URL", "cel nieosiągalny"),
                           (r"AccessDeniedException", "brak zapisu raportu"),
                           (r"Unrecognised parameter", "nierozpoznany parametr planu")):
            if re.search(wzor, log):
                powod = opis
        return "nieudany", "Kod 1: %s." % powod
    if kod not in (0, 2):
        return "nieudany", "Nieoczekiwany kod wyjścia %s." % kod
    if kod == 2 and re.search(r"Unrecognised parameter", log):
        return "nieudany", "Kod 2 z ostrzeżeniem planu (Unrecognised parameter) – część konfiguracji nie została zastosowana."
    if not html or not js:
        return "nieudany", "Brak nowych raportów HTML i JSON z tego przebiegu."
    if not pst["kompletne"]:
        return "nieudany", "Nie zakończyły się wszystkie zadania planu (%d z %d)." % (len(pst["zakonczone"]), len(pst["oczekiwane"]))
    # 0.11: czwarte kryterium (jak README kompletu, rozdz. 6): kod 0 nie wykrywa przeglądarki, która nie wystartowała
    ajax, klasyczny = re.search(r"Job spiderAjax found (\d+) URLs", log), re.search(r"Job spider found (\d+) URLs", log)
    if ajax and int(ajax.group(1)) == 0:
        if klasyczny and int(klasyczny.group(1)) > 0:
            return "nieudany", ("Crawler AJAX znalazł 0 adresów, a klasyczny %s: przeglądarka w kontenerze ZAP najpewniej nie "
                                "wystartowała (uprawnienia kontenera albo pamięć). Kod wyjścia tego nie pokazuje, a skan aktywny "
                                "pominąłby reguły wymagające przeglądarki (np. XSS typu DOM)." % klasyczny.group(1))
        return "zakonczony_ostrzezenia", ("Crawler AJAX znalazł 0 adresów. Sprawdzić, czy strona startowa celu zawiera odnośniki "
                                          "i czy w logu nie ma błędów przeglądarki. Raporty: %s." % ", ".join(html + js))
    if kod == 2:
        return "zakonczony_ostrzezenia", "Kod 2: ostrzeżenia planu – przeczytać sekcję warnings w logu. Raporty: %s." % ", ".join(html + js)
    return "zakonczony", "Kod 0, wszystkie zadania zakończone, raporty: %s." % ", ".join(html + js)


def synchronizuj(stan_wykonawcy: dict):
    """Przenosi wynik zakończonego przebiegu ze stanu wykonawcy do bazy panelu."""
    s = (stan_wykonawcy or {}).get("skan")
    if not s or s.get("status") != "zakonczony":
        return
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (s["przebieg"],)).fetchone()
        if p is None or p["status"] == "zakonczony":
            return
        log = czytaj_log(p["id"])
        pliki = [n for n in s.get("nowe_pliki", []) if RE_RAPORT.match(n)]
        ocena, opis = ocen_zakonczenie(p["plan"], s["kod"], log, pliki, zadania_przebiegu(p))
        zm = con.execute(
            "UPDATE przebiegi SET status='zakonczony', koniec=?, kod=?, ocena=?, ocena_opis=?, pliki=?, zatrzymanie=? "
            "WHERE id=? AND status != 'zakonczony'",
            (s.get("koniec") or teraz_iso(), s["kod"], ocena, opis, json.dumps(pliki), s.get("zatrzymanie"), p["id"]),
        )
        if zm.rowcount == 0:  # inne żądanie już przeniosło wynik
            return
        con.execute(
            "INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly) VALUES (?,?,?,?,?)",
            (teraz_iso(), "system", "przebieg zakończony", "przebieg %d" % p["id"],
             json.dumps({"kod": s["kod"], "ocena": ocena, "pliki": pliki}, ensure_ascii=False)),
        )
    powiadom_w_tle(p["id"])


# ------------------------------------------------------------------ raporty
def lista_raportow(projekt: int | None = None):
    """Raporty z katalogu, z numerem przebiegu i projektem (raport bez przebiegu: projekt nr 1).
    `projekt` zawęża listę do jednego projektu."""
    if not os.path.isdir(RAPORTY):
        return []
    pliki = sorted((n for n in os.listdir(RAPORTY) if RE_RAPORT.match(n)), reverse=True)
    grupy = {}
    for n in pliki:
        rdzen, ext = n.rsplit(".", 1)
        g = grupy.setdefault(rdzen, {"rdzen": rdzen, "plan": rdzen.rsplit("-", 1)[1], "pliki": {}})
        g["pliki"][ext] = os.path.getsize(os.path.join(RAPORTY, n))
    with baza() as con:
        for p in con.execute("SELECT id, pliki, projekt_id FROM przebiegi WHERE pliki IS NOT NULL"):
            for n in json.loads(p["pliki"]):
                rdzen = n.rsplit(".", 1)[0]
                if rdzen in grupy:
                    grupy[rdzen]["przebieg"] = p["id"]
                    grupy[rdzen]["projekt"] = p["projekt_id"] or 1
        # 1.1: raporty zaimportowane spoza panelu (ZAP Desktop, potok CI, inny audytor)
        for z in con.execute("SELECT rdzen, projekt_id, nazwa_pliku, format FROM raporty_zewnetrzne"):
            if z["rdzen"] in grupy:
                grupy[z["rdzen"]].update(projekt=z["projekt_id"], zewnetrzny=True, nazwa_pliku=z["nazwa_pliku"], format=z["format"])
    for g in grupy.values():
        g.setdefault("projekt", 1)
    return [g for g in grupy.values() if projekt is None or g["projekt"] == projekt]


RYZYKA = {"3": "Wysokie", "2": "Średnie", "1": "Niskie", "0": "Informacyjne"}
PEWNOSC = {"4": "Potwierdzona przez użytkownika", "3": "Wysoka", "2": "Średnia", "1": "Niska", "0": "Fałszywy alarm"}


def _bez_html(t: str | None) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t or "")).strip()


def wczytaj_raport(rdzen: str) -> dict:
    if not RE_RAPORT.match(rdzen + ".json"):
        raise FileNotFoundError(rdzen)
    with open(os.path.join(RAPORTY, rdzen + ".json"), encoding="utf-8") as f:
        dok = json.load(f)
    alerty = []
    for site in dok.get("site", []):
        for a in site.get("alerts", []):
            alerty.append({
                "cel": site.get("@name"), "nazwa": a.get("alert") or a.get("name"),
                "plugin_id": a.get("pluginid"), "ryzyko_kod": a.get("riskcode", "0"),
                "ryzyko": RYZYKA.get(a.get("riskcode", "0"), "?"),
                "pewnosc": PEWNOSC.get(a.get("confidence", "0"), "?"),
                "cwe": a.get("cweid"), "opis": _bez_html(a.get("desc")),
                "rozwiazanie": _bez_html(a.get("solution")), "liczba": int(a.get("count") or len(a.get("instances", []))),
                "instancje": [{"url": i.get("uri"), "metoda": i.get("method"), "parametr": i.get("param", ""),
                               "dowod": (i.get("evidence") or "")[:500]} for i in a.get("instances", [])],
                # 1.0.0-rc9: identyfikatory CVE z opisu, informacji dodatkowych i odnośników alertu (np. podatne biblioteki JS)
                "cve": ",".join(cve.wyciagnij(a.get("desc"), a.get("otherinfo"), a.get("reference"), a.get("alert") or a.get("name"),
                                                *[i.get("otherinfo") for i in a.get("instances", [])])) or None,
            })
    alerty.sort(key=lambda a: (-int(a["ryzyko_kod"]), a["nazwa"] or ""))
    # rc16: raport innego skanera (SARIF, Nuclei, Burp) niesie nazwę narzędzia; raport ZAP – tylko wersję
    return {"rdzen": rdzen, "wersja_zap": dok.get("@version"), "wygenerowano": dok.get("@generated"), "alerty": alerty,
            "narzedzie": dok.get("@narzedzie") or ("ZAP %s" % (dok.get("@version") or "")).strip(),
            "narzedzie_nazwa": dok.get("@narzedzie_nazwa") or "ZAP",
            # 1.2.0: kompletność skanu z raportu (Greenbone): powód niepełności, hosty objęte skanem, hosty z błędem
            "niepelny": dok.get("@niepelny"), "hosty": dok.get("@hosty"), "hosty_bledy": dok.get("@hosty_bledy") or {}}


def kompletnosc(rdzen: str, rap: dict | None = None) -> dict:
    """1.2.0: czy raport może potwierdzić brak podatności. Niepełny: przebieg panelu bez oceny „zakonczony”
    (przerwany, nieudany, cel nieosiągalny) albo raport zewnętrzny ze stanem skanu innym niż zakończony."""
    rap = rap or wczytaj_raport(rdzen)
    powod = rap.get("niepelny")
    g = next((x for x in lista_raportow() if x["rdzen"] == rdzen), None)
    prefiks, wylaczenia, reguly_off = None, [], set()
    if g and g.get("przebieg"):
        with baza() as con:
            p = con.execute("SELECT * FROM przebiegi WHERE id=?", (g["przebieg"],)).fetchone()
            z = con.execute("SELECT prefiks, wylaczenia FROM zakresy WHERE id=?", (p["zakres_id"],)).fetchone() if p and p["zakres_id"] else None
        if not powod and p and p["ocena"] and p["ocena"] != "zakonczony":
            powod = "przebieg %d: %s" % (g["przebieg"], p["ocena_opis"] or p["ocena"])
        # 1.3.0: zakres i wyłączone reguły przebiegu B (zmiana zakresu albo wyłączony test => brak potwierdzenia)
        if z:
            prefiks = z["prefiks"]
            wylaczenia = [w for w in (z["wylaczenia"] or "").splitlines() if w.strip()]
        if p and p["reguly_off"]:
            reguly_off = {str(x) for x in json.loads(p["reguly_off"])}
    return {"pelny": not powod, "powod": powod, "hosty": set(rap["hosty"]) if rap.get("hosty") else None,
            "bledy": rap.get("hosty_bledy") or {}, "prefiks": prefiks, "wylaczenia": wylaczenia, "reguly_off": reguly_off}


def obserwuj(con, rid: int, raport: str, wynik: str, przyczyna: str | None = None, kto: str = "system", czas: str | None = None) -> bool:
    """1.3.0: obserwacja pozycji (historia). Ten sam raport z tym samym wynikiem zapisuje się raz (idempotentny import)."""
    return con.execute("INSERT OR IGNORE INTO obserwacje (rejestr_id, czas, raport, wynik, przyczyna, kto) VALUES (?,?,?,?,?,?)",
                       (rid, czas or teraz_iso(), raport[:200], wynik, (przyczyna or None) and przyczyna[:500], kto)).rowcount == 1


def czas_raportu(rdzen: str) -> str | None:
    """Czas raportu z nazwy (RRRR-MM-DD-GGMMSS-plan, UTC) w ISO; None dla innych źródeł."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})-(\d{2})(\d{2})(\d{2})-", rdzen or "")
    return "%sT%s:%s:%s+00:00" % m.groups() if m else None


ZAMKNIETE_DO_OTWARCIA = ("naprawiona", "zamknięta", NIE_WYKRYTO, NIEZWERYFIKOWANE)


def wykryto_ponownie(con, istniejaca, raport: str, czas: str | None, kto: str) -> bool:
    """1.3.0: wykrycie istniejącej pozycji w nowym raporcie. Zapisuje obserwację; pozycja zamknięta (albo nie wykryta,
    niezweryfikowana) wcześniej niż raport wraca do „otwarta” z wpisem w historii. Zwraca True, gdy otwarto ponownie."""
    nowa = obserwuj(con, istniejaca["id"], raport, "wykryto", kto=kto, czas=czas)
    if not nowa or istniejaca["status"] not in ZAMKNIETE_DO_OTWARCIA or istniejaca["walidacja"] == "fałszywy alarm":
        return False
    granica = istniejaca["zamknieto"] or istniejaca["zmieniono"] or ""
    if czas and granica and _utc(czas) < _utc(granica):
        return False  # starszy raport niż decyzja: nie cofa zamknięcia
    dzis = teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    con.execute("UPDATE rejestr SET status='otwarta', zamknieto=NULL, przyczyna=NULL, uwagi=TRIM(COALESCE(uwagi,'') || ?), "
                "zmieniono=?, zmienil=? WHERE id=?",
                ("\n%s: wykryta ponownie w raporcie %s po statusie „%s”; pozycja otwarta ponownie." % (dzis, raport, istniejaca["status"]),
                 teraz_iso(), kto, istniejaca["id"]))
    obserwuj(con, istniejaca["id"], raport, "ponownie otwarto", "poprzedni status: %s" % istniejaca["status"], kto)
    return True


def _utc(iso: str) -> str:
    try:
        d = dt.datetime.fromisoformat(iso)
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc).isoformat()
    except ValueError:
        return iso


def importuj_do_rejestru(rdzen: str, przebieg_id: int | None, minimalne_ryzyko: int, kto: str,
                         projekt: int | None = None) -> tuple[int, int]:
    rap = wczytaj_raport(rdzen)
    nowe = pominiete = 0
    czas_r = czas_raportu(rdzen)
    with baza() as con:
        if projekt is None:
            pr = con.execute("SELECT projekt_id FROM przebiegi WHERE id=?", (przebieg_id,)).fetchone() if przebieg_id else None
            projekt = (pr["projekt_id"] if pr else None) or 1
        for a in rap["alerty"]:
            if int(a["ryzyko_kod"]) < minimalne_ryzyko:
                continue
            for i in a["instancje"] or [{"url": a["cel"], "metoda": "", "parametr": "", "dowod": ""}]:
                try:
                    con.execute(
                        """INSERT INTO rejestr (wykryto, przebieg_id, raport, cel, nazwa, plugin_id, ryzyko, pewnosc,
                           url, metoda, parametr, dowod, cwe, opis, rozwiazanie, zmieniono, zmienil, projekt_id, cve)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (teraz_iso(), przebieg_id, rdzen, a["cel"], a["nazwa"], a["plugin_id"], a["ryzyko"], a["pewnosc"],
                         i["url"], i["metoda"], i["parametr"], i["dowod"], a["cwe"], a["opis"][:4000],
                         a["rozwiazanie"][:4000], teraz_iso(), kto, projekt, a.get("cve")),
                    )
                    nowe += 1
                    rid = con.execute("SELECT last_insert_rowid()").fetchone()[0]
                    obserwuj(con, rid, rdzen, "wykryto", kto=kto, czas=czas_r)
                except sqlite3.IntegrityError:
                    pominiete += 1
                    ist = con.execute("SELECT * FROM rejestr WHERE plugin_id IS ? AND url IS ? AND metoda IS ? AND parametr IS ?",
                                      (a["plugin_id"], i["url"], i["metoda"], i["parametr"])).fetchone()
                    if ist is not None:
                        wykryto_ponownie(con, ist, rdzen, czas_r, kto)
    return nowe, pominiete


# ------------------------------------------------------------------ 1.1: raport ZAP zrobiony poza panelem
BladRaportu = formaty_raportow.BladRaportu


def _tekst_xml(el, nazwa: str, maks: int = 20000) -> str:
    x = el.find(nazwa)
    return ((x.text or "") if x is not None else "")[:maks]


def _xml_na_json(dane: bytes) -> dict:
    """Raport „traditional-xml” ZAP (OWASPZAPReport) w kształcie raportu JSON ZAP. Bez DTD, encji i sieci."""
    from lxml import etree
    # rc22: tylko UTF-8 (albo ASCII); w UTF-16 poniższe sprawdzenia bajtów nie zadziałałyby
    if b"\x00" in dane[:4096] or dane[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise BladRaportu("Raport XML musi być zapisany w UTF-8.")
    if re.search(rb"<!ENTITY", dane, re.I):
        raise BladRaportu("Raport XML nie może zawierać deklaracji encji.")
    # rc16: Burp dołącza do eksportu wewnętrzną DTD (same ELEMENT/ATTLIST); DOCTYPE z SYSTEM/PUBLIC (zewnętrzna DTD) odrzucamy
    if re.search(rb"<!DOCTYPE[^>\[]*\b(SYSTEM|PUBLIC)\b", dane, re.I):
        raise BladRaportu("Raport XML nie może odwoływać się do zewnętrznej DTD.")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False, remove_comments=True)
    try:
        # parser bez DTD, encji i sieci, a DOCTYPE/ENTITY odrzucone wyżej, więc XXE i „billion laughs” nie przejdą
        korzen = etree.fromstring(dane, parser)  # nosec B320
    except etree.XMLSyntaxError as e:
        raise BladRaportu("To nie jest poprawny plik XML (%s)." % str(e)[:120])
    if korzen.tag == "issues":                                  # rc16: eksport Burp Suite
        return formaty_raportow.z_burp(korzen)
    if korzen.tag in ("report", "get_reports_response"):       # 1.2.0: Greenbone / OpenVAS
        return formaty_raportow.z_greenbone_xml(korzen)
    if korzen.tag == "nmaprun":                                 # 1.5.0: Nmap -oX
        return formaty_raportow.z_nmap_xml(korzen)
    if korzen.tag != "OWASPZAPReport":
        raise BladRaportu("Plik XML nie jest raportem ZAP (OWASPZAPReport), Greenbone (report), Nmap (nmaprun) ani eksportem Burp Suite (issues).")
    dok = {"@version": korzen.get("version", ""), "@generated": korzen.get("generated", ""), "site": []}
    for site in korzen.findall("site"):
        alerty = []
        for a in site.findall("alerts/alertitem"):
            inst = []
            for i in a.findall("instances/instance"):
                inst.append({k: _tekst_xml(i, k, 4000) for k in ("uri", "method", "param", "attack", "evidence", "otherinfo")})
            if not inst and a.find("uri") is not None:          # starsze raporty: jedno wystąpienie bez <instances>
                inst.append({k: _tekst_xml(a, k, 4000) for k in ("uri", "method", "param", "attack", "evidence", "otherinfo")})
            alerty.append({"pluginid": _tekst_xml(a, "pluginid", 20), "alertRef": _tekst_xml(a, "alertRef", 40),
                           "alert": _tekst_xml(a, "alert", 300) or _tekst_xml(a, "name", 300), "name": _tekst_xml(a, "name", 300),
                           "riskcode": _tekst_xml(a, "riskcode", 2) or "0", "confidence": _tekst_xml(a, "confidence", 2) or "0",
                           "desc": _tekst_xml(a, "desc"), "solution": _tekst_xml(a, "solution"),
                           "otherinfo": _tekst_xml(a, "otherinfo"), "reference": _tekst_xml(a, "reference"),
                           "cweid": _tekst_xml(a, "cweid", 10), "wascid": _tekst_xml(a, "wascid", 10),
                           "count": str(len(inst)), "instances": inst})
        dok["site"].append({"@name": site.get("name", ""), "@host": site.get("host", ""), "@port": site.get("port", ""),
                            "@ssl": site.get("ssl", ""), "alerts": alerty})
    return dok


def _sprawdz_json_zap(dok) -> dict:
    """Minimalna kontrola kształtu raportu JSON ZAP i przycięcie pól do bezpiecznych typów i długości."""
    if not isinstance(dok, dict) or not isinstance(dok.get("site"), list):
        raise BladRaportu("Plik JSON nie jest raportem ZAP (brak listy „site”). Użyj raportu „traditional-json” albo „traditional-xml”.")
    def t(v, maks=20000):
        return v[:maks] if isinstance(v, str) else ("" if v is None else str(v)[:maks])
    wynik = {"@version": t(dok.get("@version"), 40), "@generated": t(dok.get("@generated"), 60), "site": []}
    for site in dok["site"]:
        if not isinstance(site, dict):
            raise BladRaportu("Niepoprawny element listy „site”.")
        alerty = []
        for a in site.get("alerts") or []:
            if not isinstance(a, dict):
                raise BladRaportu("Niepoprawny alert w raporcie.")
            inst = [{k: t(i.get(k), 4000) for k in ("uri", "method", "param", "attack", "evidence", "otherinfo")}
                    for i in (a.get("instances") or []) if isinstance(i, dict)]
            alerty.append({"pluginid": t(a.get("pluginid"), 20), "alertRef": t(a.get("alertRef"), 40),
                           "alert": t(a.get("alert") or a.get("name"), 300), "name": t(a.get("name"), 300),
                           "riskcode": t(a.get("riskcode"), 2) or "0", "confidence": t(a.get("confidence"), 2) or "0",
                           "desc": t(a.get("desc")), "solution": t(a.get("solution")), "otherinfo": t(a.get("otherinfo")),
                           "reference": t(a.get("reference")), "cweid": t(a.get("cweid"), 10), "wascid": t(a.get("wascid"), 10),
                           "count": str(len(inst)) if inst else t(a.get("count"), 10), "instances": inst})
        wynik["site"].append({"@name": t(site.get("@name"), 500), "@host": t(site.get("@host"), 300),
                              "@port": t(site.get("@port"), 10), "@ssl": t(site.get("@ssl"), 10), "alerts": alerty})
    return wynik


def _czas_wygenerowania(napis: str) -> dt.datetime | None:
    """„Wed, 10 Dec 2026 01:02:03” (ZAP) albo ISO 8601; None, gdy nie da się odczytać."""
    for wzor, f in ((r"\d{1,2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2}", "%d %b %Y %H:%M:%S"),
                    (r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "%Y-%m-%dT%H:%M:%S")):
        m = re.search(wzor, napis or "")
        if m:
            try:
                return dt.datetime.strptime(m.group(0).replace(" ", "T", 1) if "-" in m.group(0) else m.group(0), f)
            except ValueError:
                continue
    return None


def importuj_raport_zap(dane: bytes, nazwa_pliku: str, projekt: int, kto: str) -> dict:
    """Zapisuje raport ZAP z zewnątrz (JSON albo XML) jako raport projektu „…-zewnetrzny.json”.
    Nazwa pliku bierze czas wygenerowania raportu, żeby porównanie i retest szły w kolejności skanów."""
    if not dane:
        raise BladRaportu("Plik jest pusty.")
    if len(dane) > MAKS_RAPORT_ZEWN:
        raise BladRaportu("Raport jest większy niż 50 MB.")
    sha = hashlib.sha256(dane).hexdigest()
    poczatek = dane.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
    if poczatek in (b"{", b"["):
        try:
            tekst = dane.decode("utf-8-sig")
        except UnicodeDecodeError as e:
            raise BladRaportu("Plik nie jest zapisany w UTF-8 (%s)." % str(e)[:80])
        try:
            obj = json.loads(tekst)
        except json.JSONDecodeError as e:
            obj = formaty_raportow.wczytaj_jsonl(tekst)          # rc16: Nuclei -jsonl (wynik w każdej linii)
            if obj is None:
                raise BladRaportu("To nie jest poprawny plik JSON (%s)." % str(e)[:120])
        # rc16: rozpoznanie formatu po treści, nie po nazwie pliku
        if isinstance(obj, dict) and isinstance(obj.get("runs"), list):
            dok, fmt = formaty_raportow.z_sarif(obj), "sarif"
        elif formaty_raportow.czy_naabu(obj) or (isinstance(obj, list) and obj and formaty_raportow.czy_naabu(obj[0])):
            dok, fmt = formaty_raportow.z_naabu(obj if isinstance(obj, list) else [obj]), "naabu"
        elif formaty_raportow.czy_trivy(obj):
            dok, fmt = formaty_raportow.z_trivy(obj), "trivy"
        elif formaty_raportow.czy_testssl(obj):
            dok, fmt = formaty_raportow.z_testssl(obj), "testssl"
        elif formaty_raportow.czy_nuclei(obj) or (isinstance(obj, list) and obj and formaty_raportow.czy_nuclei(obj[0])):
            dok, fmt = formaty_raportow.z_nuclei(obj if isinstance(obj, list) else [obj]), "nuclei"
        else:
            dok, fmt = _sprawdz_json_zap(obj), "json"
    elif poczatek == b"<":
        dok = _xml_na_json(dane)
        fmt = {"Burp Suite": "burp", "Greenbone": "greenbone", "Nmap": "nmap"}.get(dok.get("@narzedzie_nazwa"), "xml")
    else:
        try:
            tekst = dane.decode("utf-8-sig")
        except UnicodeDecodeError:
            tekst = ""
        if not formaty_raportow.czy_greenbone_csv(tekst):
            raise BladRaportu("Obsługiwane są raporty ZAP (JSON, XML), SARIF 2.1.0, Nuclei (JSON, JSONL), Burp Suite (XML), "
                              "Greenbone/OpenVAS (XML, CSV), Nmap (XML), testssl.sh (JSON), naabu (JSONL) i Trivy (JSON).")
        dok, fmt = formaty_raportow.z_greenbone_csv(tekst), "greenbone"
    wystapien = sum(max(1, len(a["instances"])) for s in dok["site"] for a in s["alerts"])
    if wystapien > MAKS_WYSTAPIEN:
        raise BladRaportu("Raport ma %d wystąpień alertów; limit to %d." % (wystapien, MAKS_WYSTAPIEN))
    with baza() as con:
        if con.execute("SELECT 1 FROM raporty_zewnetrzne WHERE projekt_id=? AND sha256=?", (projekt, sha)).fetchone():
            raise BladRaportu("Ten raport jest już zaimportowany w bieżącym projekcie.")
    czas = _czas_wygenerowania(dok["@generated"]) or teraz_utc().astimezone(STREFA).replace(tzinfo=None)
    os.makedirs(RAPORTY, exist_ok=True)
    while True:
        rdzen = czas.strftime("%Y-%m-%d-%H%M%S") + "-zewnetrzny"
        if not os.path.exists(os.path.join(RAPORTY, rdzen + ".json")):
            break
        czas += dt.timedelta(seconds=1)
    sciezka = os.path.join(RAPORTY, rdzen + ".json")
    with open(sciezka + ".tmp", "w", encoding="utf-8") as f:
        json.dump(dok, f, ensure_ascii=False)
    os.replace(sciezka + ".tmp", sciezka)
    alerty = sum(len(s["alerts"]) for s in dok["site"])
    nazwa = re.sub(r"[^A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ._ -]", "_", os.path.basename(nazwa_pliku or ""))[:120] or "raport"
    with baza() as con:
        con.execute("INSERT INTO raporty_zewnetrzne (rdzen, projekt_id, nazwa_pliku, format, sha256, alerty, zaimportowal, zaimportowano) "
                    "VALUES (?,?,?,?,?,?,?,?)", (rdzen, projekt, nazwa, fmt, sha, alerty, kto, teraz_iso()))
    return {"rdzen": rdzen, "format": fmt, "sha256": sha, "alerty": alerty, "wystapienia": wystapien, "nazwa_pliku": nazwa,
            "narzedzie": dok.get("@narzedzie") or ("ZAP %s" % dok.get("@version", "")).strip()}


# ------------------------------------------------------------------ 1.1: dowód naprawy
def zapisz_dowod(dane: bytes, nazwa_pliku: str) -> tuple[str, str]:
    """Plik dowodu naprawy (PDF, PNG, JPG albo tekst) pod nazwą = SHA-256; zwraca (sha256, bezpieczna nazwa)."""
    if not dane:
        raise ValueError("Plik dowodu jest pusty.")
    if len(dane) > MAKS_DOWOD:
        raise ValueError("Plik dowodu jest większy niż 10 MB.")
    roz = next((r for r, m in TYPY_DOWODU.items() if dane.startswith(m)), None)
    if roz is None:
        try:
            dane.decode("utf-8")
            roz = "txt"
        except UnicodeDecodeError:
            raise ValueError("Dowód może być plikiem PDF, PNG, JPG albo tekstowym.")
    h = hashlib.sha256(dane).hexdigest()
    os.makedirs(ZALACZNIKI, exist_ok=True)
    sciezka = os.path.join(ZALACZNIKI, "%s.%s" % (h, roz))
    if not os.path.exists(sciezka):
        with open(sciezka + ".tmp", "wb") as f:
            f.write(dane)
        os.chmod(sciezka + ".tmp", 0o640)
        os.replace(sciezka + ".tmp", sciezka)
    nazwa = re.sub(r"[^A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ._ -]", "_", os.path.basename(nazwa_pliku or ""))[:120] or "dowod." + roz
    return "%s.%s" % (h, roz), nazwa


def sciezka_dowodu(plik: str | None) -> str | None:
    if not plik or not re.match(r"^[0-9a-f]{64}\.(pdf|png|jpg|txt)$", plik):
        return None
    p = os.path.join(ZALACZNIKI, plik)
    return p if os.path.exists(p) else None


# ------------------------------------------------------------------ kopie
def utworz_kopie(kto: str) -> dict:
    os.makedirs(KOPIE, exist_ok=True)
    znacznik = teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d-%H%M%S")
    nazwa = "gaptally-zap-%s.tar.gz" % znacznik
    with tempfile.TemporaryDirectory() as tmp:
        kopia_db = os.path.join(tmp, "panel.db")
        zrodlo = sqlite3.connect(SCIEZKA)
        cel = sqlite3.connect(kopia_db)
        with cel:
            zrodlo.backup(cel)
        zrodlo.close()
        cel.close()
        sciezka = os.path.join(KOPIE, nazwa)
        with tarfile.open(sciezka + ".tmp", "w:gz") as tar:
            tar.add(kopia_db, arcname="panel.db")
            for kat in KATALOGI_KOPII:
                pelna = os.path.join(DANE, kat)
                if os.path.isdir(pelna):
                    tar.add(pelna, arcname=kat, filter=lambda ti: None if ti.name.endswith(".tmp") else ti)
        os.replace(sciezka + ".tmp", sciezka)
    h = hashlib.sha256()
    with open(sciezka, "rb") as f:
        for blok in iter(lambda: f.read(1 << 20), b""):
            h.update(blok)
    with open(sciezka + ".sha256", "w") as f:
        f.write("%s  %s\n" % (h.hexdigest(), nazwa))
    rozmiar = os.path.getsize(sciezka)
    with baza() as con:
        con.execute("INSERT INTO kopie (czas, plik, sha256, rozmiar, wykonal) VALUES (?,?,?,?,?)",
                    (teraz_iso(), nazwa, h.hexdigest(), rozmiar, kto))
    return {"plik": nazwa, "sha256": h.hexdigest(), "rozmiar": rozmiar}


def zarejestruj_kopie(nazwa: str, kto: str) -> dict:
    """1.0.0-rc14: kopia przyniesiona na nośniku (maszyna bez sieci, nowy serwer po awarii) – plik i jego .sha256
    w katalogu kopii; po sprawdzeniu sumy trafia na listę kopii, skąd odtwarza się ją jak każdą inną."""
    if not RE_KOPIA.match(nazwa):
        raise ValueError("Niepoprawna nazwa kopii (oczekiwano gaptally-zap-RRRR-MM-DD-GGMMSS.tar.gz).")
    sciezka = os.path.join(KOPIE, nazwa)
    if not (os.path.isfile(sciezka) and os.path.isfile(sciezka + ".sha256")):
        raise ValueError("W katalogu kopii brakuje pliku %s albo %s.sha256." % (nazwa, nazwa))
    if not sprawdz_kopie(nazwa):
        raise ValueError("Suma SHA-256 kopii jest niezgodna z plikiem .sha256. Kopia odrzucona.")
    with open(sciezka + ".sha256") as f:
        suma = f.read().split()[0]
    with baza() as con:
        if con.execute("SELECT COUNT(*) FROM kopie WHERE plik=?", (nazwa,)).fetchone()[0]:
            raise ValueError("Kopia %s jest już na liście kopii." % nazwa)
        con.execute("INSERT INTO kopie (czas, plik, sha256, rozmiar, wykonal) VALUES (?,?,?,?,?)",
                    (teraz_iso(), nazwa, suma, os.path.getsize(sciezka), kto + " (wczytana z nośnika)"))
    return {"plik": nazwa, "sha256": suma, "rozmiar": os.path.getsize(sciezka)}


def sprawdz_kopie(nazwa: str) -> bool:
    if not RE_KOPIA.match(nazwa):
        return False
    sciezka = os.path.join(KOPIE, nazwa)
    with open(sciezka + ".sha256") as f:
        oczekiwana = f.read().split()[0]
    h = hashlib.sha256()
    with open(sciezka, "rb") as f:
        for blok in iter(lambda: f.read(1 << 20), b""):
            h.update(blok)
    return h.hexdigest() == oczekiwana


def _bezpieczny_czlon(ti: tarfile.TarInfo) -> bool:
    """Tylko zwykłe pliki i katalogi z oczekiwanych miejsc kopii: bez dowiązań, ścieżek bezwzględnych i '..'."""
    n = ti.name
    if n.startswith("/") or "\\" in n or any(c == ".." for c in n.split("/")):
        return False
    if not (ti.isfile() or ti.isdir()):
        return False
    gora = n.split("/", 1)[0]
    return n == "panel.db" or gora in KATALOGI_KOPII


def odtworz_kopie(nazwa: str, kto: str) -> dict:
    """Odtworzenie danych panelu z kopii: baza (przez API kopii SQLite, na działającej bazie), plany, raporty,
    logi przebiegów i załączniki. Przed odtworzeniem powstaje kopia bezpieczeństwa stanu bieżącego.
    Dziennik zdarzeń nie traci wpisów: zdarzenia późniejsze niż kopia są dopisywane do odtworzonego dziennika,
    a lista kopii pozostaje bieżąca."""
    if not RE_KOPIA.match(nazwa) or not os.path.exists(os.path.join(KOPIE, nazwa)):
        raise ValueError("Nie ma takiej kopii.")
    if not sprawdz_kopie(nazwa):
        raise ValueError("Suma SHA-256 kopii jest niezgodna – kopia uszkodzona albo zmieniona. Odtworzenie przerwane.")
    with tempfile.TemporaryDirectory(dir=DANE, prefix=".odtw-") as tmp:
        with tarfile.open(os.path.join(KOPIE, nazwa), "r:gz") as tar:
            czlony = tar.getmembers()
            zle = [c.name for c in czlony if not _bezpieczny_czlon(c)]
            if zle:
                raise ValueError("Kopia zawiera nieoczekiwane elementy (%s). Odtworzenie przerwane." % ", ".join(zle[:3]))
            tar.extractall(tmp, members=czlony, filter="data")
        db_kopii = os.path.join(tmp, "panel.db")
        if not os.path.exists(db_kopii):
            raise ValueError("W kopii nie ma bazy panelu.")
        spr = sqlite3.connect(db_kopii)
        try:
            if spr.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Baza w kopii nie przechodzi kontroli spójności.")
            tabele = {r[0] for r in spr.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"uzytkownicy", "dziennik", "autoryzacje", "przebiegi"} <= tabele:
                raise ValueError("Baza w kopii nie jest bazą panelu.")
            if not spr.execute("SELECT COUNT(*) FROM uzytkownicy WHERE rola='administrator' AND aktywny=1").fetchone()[0]:
                raise ValueError("W kopii nie ma aktywnego administratora – po odtworzeniu nikt nie mógłby zarządzać panelem.")
            from .db import WERSJA_SCHEMATU
            if spr.execute("PRAGMA user_version").fetchone()[0] > WERSJA_SCHEMATU:
                raise ValueError("Kopia pochodzi z nowszej wersji panelu (nowszy schemat bazy). Odtwórz ją w tej wersji "
                                 "panelu, z której pochodzi, albo zaktualizuj panel.")
            max_dz = spr.execute("SELECT COALESCE(MAX(id), 0) FROM dziennik").fetchone()[0]
        finally:
            spr.close()
        bezp = utworz_kopie(kto + " (przed odtworzeniem)")
        with baza() as con:
            pozniejsze = [dict(r) for r in con.execute("SELECT * FROM dziennik WHERE id > ? ORDER BY id", (max_dz,))]
            kopie_teraz = [dict(r) for r in con.execute("SELECT * FROM kopie ORDER BY id")]
        zrodlo, cel = sqlite3.connect(db_kopii), sqlite3.connect(SCIEZKA, timeout=30)
        try:
            with cel:
                zrodlo.backup(cel)
        finally:
            zrodlo.close()
            cel.close()
        from .db import inicjuj  # migracje, gdy kopia pochodzi ze starszej wersji
        inicjuj()
        with baza() as con:
            for r in pozniejsze:
                con.execute("INSERT INTO dziennik (czas, uzytkownik, ip, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?,?)",
                            (r["czas"], r["uzytkownik"], r["ip"], r["akcja"], r["obiekt"], r["szczegoly"], r["wynik"]))
            con.execute("DELETE FROM kopie")
            for r in kopie_teraz:
                con.execute("INSERT INTO kopie (id, czas, plik, sha256, rozmiar, wykonal, zdalnie, zdalnie_wynik) "
                            "VALUES (?,?,?,?,?,?,?,?)", (r["id"], r["czas"], r["plik"], r["sha256"], r["rozmiar"], r["wykonal"],
                                                         r.get("zdalnie"), r.get("zdalnie_wynik")))
        katalogi = []
        for kat in KATALOGI_KOPII:
            nowy, stary = os.path.join(tmp, kat), os.path.join(DANE, kat)
            if kat == "zalaczniki":
                # załączniki są adresowane sumą SHA-256: dokładamy brakujące, nic nie kasujemy
                if os.path.isdir(nowy):
                    os.makedirs(stary, exist_ok=True)
                    for n in os.listdir(nowy):
                        if not os.path.exists(os.path.join(stary, n)):
                            os.replace(os.path.join(nowy, n), os.path.join(stary, n))
                continue
            if not os.path.isdir(nowy):
                os.makedirs(nowy)
            if os.path.isdir(stary):
                os.replace(stary, os.path.join(tmp, kat + ".poprzedni"))
            os.replace(nowy, stary)
            katalogi.append(kat)
    return {"kopia": nazwa, "kopia_bezpieczenstwa": bezp["plik"], "dopisane_zdarzenia_dziennika": len(pozniejsze),
            "katalogi": katalogi}


# ------------------------------------------------------------------ załączniki zgód (PDF)
def zapisz_zalacznik(dane: bytes) -> tuple[str, int]:
    """Plik PDF zgody zapisany pod nazwą = SHA-256 treści (niezmienny; ten sam plik raz)."""
    if len(dane) > MAKS_PDF:
        raise ValueError("Plik zgody jest większy niż 10 MB.")
    if not dane.startswith(b"%PDF-"):
        raise ValueError("Załącznik zgody musi być plikiem PDF.")
    h = hashlib.sha256(dane).hexdigest()
    os.makedirs(ZALACZNIKI, exist_ok=True)
    sciezka = os.path.join(ZALACZNIKI, h + ".pdf")
    if not os.path.exists(sciezka):
        with open(sciezka + ".tmp", "wb") as f:
            f.write(dane)
        os.chmod(sciezka + ".tmp", 0o640)
        os.replace(sciezka + ".tmp", sciezka)
    return h, len(dane)


def sciezka_zalacznika(sha: str) -> str | None:
    if not sha or not re.match(r"^[0-9a-f]{64}$", sha):
        return None
    p = os.path.join(ZALACZNIKI, sha + ".pdf")
    return p if os.path.exists(p) else None


# ------------------------------------------------------------------ porównanie przebiegów i retest
def _klucze(rap: dict) -> dict:
    """(reguła, URL, metoda, parametr) -> opis wystąpienia, jak w kluczu unikalności rejestru."""
    wynik = {}
    for a in rap["alerty"]:
        for i in a["instancje"] or [{"url": a["cel"], "metoda": "", "parametr": "", "dowod": ""}]:
            wynik[(a["plugin_id"], i["url"], i["metoda"], i["parametr"])] = {
                "nazwa": a["nazwa"], "ryzyko": a["ryzyko"], "ryzyko_kod": int(a["ryzyko_kod"]), "plugin_id": a["plugin_id"],
                "url": i["url"], "metoda": i["metoda"], "parametr": i["parametr"]}
    return wynik


def porownaj(rdzen_a: str, rdzen_b: str) -> dict:
    """Raport A (wcześniejszy) wobec B (późniejszy): nowe, nieobecne w B (kandydaci na naprawione), bez zmian.
    Do każdego wystąpienia dołącza pozycję rejestru, jeśli istnieje."""
    a, b = wczytaj_raport(rdzen_a), wczytaj_raport(rdzen_b)
    ka, kb = _klucze(a), _klucze(b)
    projekt = next((g["projekt"] for g in lista_raportow() if g["rdzen"] == rdzen_a), 1)
    with baza() as con:
        rej = {(r["plugin_id"], r["url"], r["metoda"] or "", r["parametr"] or ""): dict(r) for r in con.execute(
            "SELECT id, plugin_id, url, metoda, parametr, status, walidacja, cel, zamknieto, zmieniono FROM rejestr WHERE projekt_id=?",
            (projekt,))}
    def grupa(klucze, zrodlo):
        lista = []
        for k in klucze:
            w = dict(zrodlo[k])
            w["rejestr"] = rej.get((k[0], k[1], k[2] or "", k[3] or ""))
            lista.append(w)
        lista.sort(key=lambda w: (-w["ryzyko_kod"], w["nazwa"] or "", w["url"] or ""))
        return lista
    plan_a, plan_b = rdzen_a.rsplit("-", 1)[1], rdzen_b.rsplit("-", 1)[1]
    # retest ma sens tylko, gdy B jest późniejszy i co najmniej tak samo szeroki (aktywny obejmuje pasywny)
    # rc16: i tylko w obrębie jednego narzędzia – brak alertu Semgrepa w raporcie Nuclei niczego nie dowodzi
    retest_mozliwy = rdzen_b > rdzen_a and (plan_b == "aktywny" or plan_a == plan_b) and a["narzedzie_nazwa"] == b["narzedzie_nazwa"]
    return {"a": a, "b": b, "plan_a": plan_a, "plan_b": plan_b, "retest_mozliwy": retest_mozliwy, "kompletnosc_b": kompletnosc(rdzen_b, b),
            "kompletnosc_a": kompletnosc(rdzen_a, a),
            "nowe": grupa(kb.keys() - ka.keys(), kb), "zniknely": grupa(ka.keys() - kb.keys(), ka),
            "bez_zmian": grupa(ka.keys() & kb.keys(), kb)}


def bramka_raportu(rdzen: str, projekt: int, prog: int) -> dict:
    """rc17: bramka CI dla raportu wysłanego przez API. Liczy wystąpienia od progu ryzyka w górę, pomijając to, co
    zespół już ocenił w rejestrze: fałszywy alarm, zaakceptowane ryzyko i odroczenie z terminem w przyszłości."""
    rap = wczytaj_raport(rdzen)
    dzis = teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    with baza() as con:
        rej = {(r["plugin_id"], r["url"], r["metoda"] or "", r["parametr"] or ""): dict(r) for r in con.execute(
            "SELECT id, plugin_id, url, metoda, parametr, status, walidacja, termin FROM rejestr WHERE projekt_id=?", (projekt,))}
    liczby = {v: 0 for v in RYZYKA.values()}
    blokuja, pominiete = [], []
    for k, w in _klucze(rap).items():
        liczby[w["ryzyko"]] = liczby.get(w["ryzyko"], 0) + 1
        if w["ryzyko_kod"] < prog:
            continue
        r = rej.get((k[0], k[1], k[2] or "", k[3] or ""))
        opis = {"nazwa": w["nazwa"], "ryzyko": w["ryzyko"], "regula": w["plugin_id"], "url": w["url"],
                "parametr": w["parametr"], "rejestr": r["id"] if r else None}
        if r and (r["walidacja"] == "fałszywy alarm" or r["status"] == "zaakceptowana"
                  or (r["status"] == "odroczona" and (r["termin"] or "") >= dzis)):
            opis["powod"] = "fałszywy alarm" if r["walidacja"] == "fałszywy alarm" else r["status"]
            pominiete.append(opis)
        else:
            blokuja.append(opis)
    kod = {v: int(k) for k, v in RYZYKA.items()}
    blokuja.sort(key=lambda x: (-kod.get(x["ryzyko"], 0), x["nazwa"] or ""))
    return {"narzedzie": rap["narzedzie"], "liczby": liczby, "ponad_progiem": len(blokuja), "przechodzi": not blokuja,
            "blokuja": blokuja[:200], "pominiete_z_rejestru": pominiete[:200]}


def _powod_niezweryfikowania(r: dict, komp: dict, recznie: str) -> str | None:
    if recznie:
        return "skan B oznaczony jako niepełny: %s" % recznie
    if not komp["pelny"]:
        return komp["powod"]
    url = r.get("url") or ""
    if komp.get("prefiks") and url and "://" in url and not url.startswith(komp["prefiks"]):
        return "adres poza zakresem skanu B (%s): zmiana zakresu" % komp["prefiks"]
    for w in komp.get("wylaczenia") or []:
        try:
            if url and re.match(w, url):
                return "adres wyłączony z zakresu skanu B (%s)" % w[:80]
        except re.error:
            continue
    if str(r.get("plugin_id") or "") in (komp.get("reguly_off") or set()):
        return "reguła %s była wyłączona w skanie B (test nie wykonany)" % r["plugin_id"]
    if komp["hosty"] is not None and r.get("cel") and r["cel"] not in komp["hosty"]:
        return "host %s poza raportem B (niedostępny albo zmiana zakresu)" % r["cel"]
    if r.get("cel") in komp["bledy"]:
        return "host %s: %s" % (r["cel"], komp["bledy"][r["cel"]])
    return None


def zapisz_retest(rdzen_a: str, rdzen_b: str, kto: str, niepelny: str = "") -> dict:
    """Wynik retestu w rejestrze: pozycje nieobecne w B -> 'nie wykryto ponownie' z datą retestu (rc14: bez
    samoczynnego zamknięcia – zamyka człowiek z dowodem), pozycje naprawione albo niewykryte, ale obecne w B -> 'otwarta'.
    1.2.0: gdy B nie może tego potwierdzić (niepełny skan, host poza raportem albo z błędem, `niepelny` od audytora),
    nieobecne pozycje dostają 'niezweryfikowane' i zostają otwarte."""
    p = porownaj(rdzen_a, rdzen_b)
    if not p["retest_mozliwy"]:
        raise ValueError("Retest wymaga późniejszego raportu B tego samego narzędzia, z planu aktywnego albo tego samego planu co A.")
    dzis = teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    niepelny = re.sub(r"\s+", " ", niepelny or "").strip()[:300]
    nie_wykryto, ponownie, niezweryfikowane = [], [], []
    with baza() as con:
        for w in p["zniknely"]:
            r = w["rejestr"]
            if not r or r["status"] in STATUSY_ZAMKNIETE + (NIE_WYKRYTO,) or r["walidacja"] == "fałszywy alarm":
                continue
            powod = _powod_niezweryfikowania(r, p["kompletnosc_b"], niepelny)
            if powod:
                con.execute("UPDATE rejestr SET status=?, retest=?, przyczyna=?, uwagi=TRIM(COALESCE(uwagi,'') || ?), zmieniono=?, "
                            "zmienil=? WHERE id=?", (NIEZWERYFIKOWANE, dzis, powod[:500], "\nRetest %s: nie potwierdzono w raporcie %s (%s); "
                                                      "pozycja zostaje otwarta." % (dzis, rdzen_b, powod), teraz_iso(), kto, r["id"]))
                obserwuj(con, r["id"], rdzen_b, "niezweryfikowane", powod, kto, czas_raportu(rdzen_b))
                niezweryfikowane.append(r["id"])
            else:
                # rc14: brak alertu w raporcie to przesłanka, nie dowód naprawy – status pośredni, zamknięcie z dowodem
                con.execute("UPDATE rejestr SET status=?, retest=?, przyczyna=NULL, uwagi=TRIM(COALESCE(uwagi,'') || ?), zmieniono=?, "
                            "zmienil=? WHERE id=?", (NIE_WYKRYTO, dzis, "\nRetest %s: alert nie wykryty w raporcie %s." % (dzis, rdzen_b),
                                                     teraz_iso(), kto, r["id"]))
                obserwuj(con, r["id"], rdzen_b, "nie wykryto", "pełny, porównywalny retest (raport %s, plan %s)" % (rdzen_b, p["plan_b"]),
                         kto, czas_raportu(rdzen_b))
                nie_wykryto.append(r["id"])
        for w in p["bez_zmian"] + p["nowe"]:
            r = w["rejestr"]
            if not r:
                continue
            obserwuj(con, r["id"], rdzen_b, "wykryto", kto=kto, czas=czas_raportu(rdzen_b))
            if r["status"] in ZAMKNIETE_DO_OTWARCIA and r["walidacja"] != "fałszywy alarm":
                con.execute("UPDATE rejestr SET status='otwarta', retest=?, przyczyna=NULL, uwagi=TRIM(COALESCE(uwagi,'') || ?), "
                            "zamknieto=NULL, zmieniono=?, zmienil=? WHERE id=?",
                            (dzis, "\nRetest %s: wykryta ponownie w raporcie %s." % (dzis, rdzen_b), teraz_iso(), kto, r["id"]))
                obserwuj(con, r["id"], rdzen_b, "ponownie otwarto", "poprzedni status: %s" % r["status"], kto)
                ponownie.append(r["id"])
    return {"nie_wykryto": nie_wykryto, "ponownie": ponownie, "niezweryfikowane": niezweryfikowane}


# ------------------------------------------------------------------ powiadomienia e-mail
def kategoria_niezweryfikowania(przyczyna: str | None) -> str | None:
    """Kategoria przyczyny bez adresów (do podsumowania dla konsoli i GRC)."""
    if not przyczyna:
        return None
    p = przyczyna.lower()
    for klucz, kat in (("oznaczony jako niepełny", "decyzja audytora"), ("wyłączona w skanie", "test wyłączony"),
                       ("poza zakresem", "zmiana zakresu"), ("wyłączony z zakresu", "zmiana zakresu"),
                       ("poza raportem", "host niedostępny"), ("login", "błąd logowania"), ("auth", "błąd logowania"),
                       ("host ", "błąd skanu hosta")):
        if klucz in p:
            return kat
    return "niepełny skan"


def historia(rid: int) -> list[dict]:
    with baza() as con:
        return [dict(r) for r in con.execute("SELECT * FROM obserwacje WHERE rejestr_id=? ORDER BY id", (rid,))]


def pokrycie_retestem(rid: int) -> dict | None:
    """Ostatni pełny retest bez wykrycia, jeśli nowszy niż ostatnie wykrycie (dowód pokrycia do zamknięcia)."""
    h = historia(rid)  # kolejność zapisu (czas raportu może pochodzić z innego zegara niż decyzje w panelu)
    ost_w = max((o["id"] for o in h if o["wynik"] in ("wykryto", "ponownie otwarto")), default=0)
    nie = [o for o in h if o["wynik"] == "nie wykryto" and o["id"] > ost_w]
    return nie[-1] if nie else None


def pelna_tresc() -> bool:
    """rc14: e-mail i webhooki niosą domyślnie tylko temat (liczby, numery) i link do panelu.
    GTZ_POWIADOMIENIA_PELNE=1 przywraca treść z opisem (cele, odpowiedzialni, wyniki porównania)."""
    return os.environ.get("GTZ_POWIADOMIENIA_PELNE", "0") == "1"


def tresc_wysylki(temat: str, tresc: str, link: str = "") -> str:
    if pelna_tresc():
        return tresc
    return "\n".join(["Zdarzenie w panelu GapTally: %s." % temat.split("] ", 1)[-1],
                      "Szczegóły tylko po zalogowaniu: %s" % (link or PANEL_URL)])


SMTP_HOST = os.environ.get("GTZ_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("GTZ_SMTP_PORT", "587"))
SMTP_TLS = os.environ.get("GTZ_SMTP_TLS", "starttls")      # starttls | ssl | brak (tylko sieć laboratoryjna)
SMTP_LOGIN = os.environ.get("GTZ_SMTP_LOGIN", "")
SMTP_HASLO = os.environ.get("GTZ_SMTP_HASLO", "")
SMTP_OD = os.environ.get("GTZ_SMTP_OD", "zap-panel@localhost")
PANEL_URL = os.environ.get("GTZ_PANEL_URL", "http://127.0.0.1:8095").rstrip("/")


def wyslij_email(do: list[str], temat: str, tresc: str):
    if not SMTP_HOST or not do:
        return
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = SMTP_OD, ", ".join(do), temat
    m.set_content(tresc)
    kontekst = ssl.create_default_context()
    if SMTP_TLS == "ssl":
        s = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15, context=kontekst)
    else:
        s = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15)
        if SMTP_TLS == "starttls":
            s.starttls(context=kontekst)
    with s:
        if SMTP_LOGIN:
            s.login(SMTP_LOGIN, SMTP_HASLO)
        s.send_message(m)


def odbiorcy(projekt: int | None = None) -> list[str]:
    """Osoby z włączonymi powiadomieniami; dla projektu: administratorzy i członkowie tego projektu."""
    with baza() as con:
        if projekt is None:
            return [r["email"] for r in con.execute(
                "SELECT email FROM uzytkownicy WHERE aktywny=1 AND powiadomienia=1 AND email IS NOT NULL")]
        return [r["email"] for r in con.execute(
            "SELECT email FROM uzytkownicy WHERE aktywny=1 AND powiadomienia=1 AND email IS NOT NULL AND "
            "(rola='administrator' OR id IN (SELECT uzytkownik_id FROM czlonkowie WHERE projekt_id=?))", (projekt,))]


def tresc_powiadomienia(pid: int) -> tuple[str, str] | None:
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
    if p is None or p["status"] != "zakonczony":
        return None
    linie = ["Przebieg %d (%s, %s) zakończył się." % (p["id"], p["plan"], p["rodzaj"]),
             "Ocena: %s (kod wyjścia %s)." % ((p["ocena"] or "").replace("_", " "), p["kod"]),
             p["ocena_opis"] or "", ""]
    wysokie_nowe = 0
    rdzen = next((n[:-5] for n in json.loads(p["pliki"] or "[]") if n.endswith(".json")), None)
    if rdzen:
        rap = wczytaj_raport(rdzen)
        licz = {}
        for a in rap["alerty"]:
            licz[a["ryzyko"]] = licz.get(a["ryzyko"], 0) + 1
        linie.append("Alerty (reguły): " + ", ".join("%s %d" % (k, licz.get(k, 0)) for k in RYZYKA.values()))
        poprzednie = [g["rdzen"] for g in lista_raportow(p["projekt_id"] or 1)
                      if "json" in g["pliki"] and g["rdzen"] < rdzen and g["plan"] == p["plan"]]
        if poprzednie:
            por = porownaj(poprzednie[0], rdzen)
            wysokie_nowe = sum(1 for w in por["nowe"] if w["ryzyko_kod"] == 3)
            linie.append("Wobec %s: %d nowych wystąpień (w tym wysokie: %d), %d nieobecnych."
                         % (poprzednie[0], len(por["nowe"]), wysokie_nowe, len(por["zniknely"])))
        linie += ["", "Alerty: %s/raporty/%s" % (PANEL_URL, rdzen)]
    linie += ["Przebieg: %s/przebiegi/%d" % (PANEL_URL, p["id"]), "",
              "Panel jest dostępny tylko przez tunel SSH. Wiadomość nie zawiera szczegółów podatności."]
    temat = "[GapTally ZAP] Przebieg %d: %s%s" % (p["id"], (p["ocena"] or "").replace("_", " "),
                                                 ", NOWE ALERTY WYSOKIE: %d" % wysokie_nowe if wysokie_nowe else "")
    return temat, "\n".join(linie)


def _projekt_przebiegu(pid: int) -> int:
    with baza() as con:
        r = con.execute("SELECT projekt_id FROM przebiegi WHERE id=?", (pid,)).fetchone()
    return (r["projekt_id"] if r else None) or 1


def powiadom_w_tle(pid: int):
    # 0.7: webhooki projektu (niezależnie od poczty)
    try:
        t = tresc_powiadomienia(pid)
        if t:
            from . import integracje
            integracje.powiadom_webhooki(_projekt_przebiegu(pid), "przebieg", t[0], t[1].split("\n\nPanel jest")[0],
                                         "%s/przebiegi/%d" % (PANEL_URL, pid))
    except Exception:  # noqa: BLE001 – błąd integracji nie może zatrzymać panelu
        logging.getLogger("panel").exception("webhooki przebiegu %s", pid)
    if not SMTP_HOST:
        return

    def _praca():
        try:
            t = tresc_powiadomienia(pid)
            do = odbiorcy(_projekt_przebiegu(pid))
            if t and do:
                wyslij_email(do, t[0], tresc_wysylki(t[0], t[1], "%s/przebiegi/%d" % (PANEL_URL, pid)))
                wynik, opis = "ok", {"odbiorcy": len(do), "temat": t[0]}
            else:
                return
        except Exception as e:  # noqa: BLE001 – błąd poczty nie może zatrzymać panelu
            wynik, opis = "błąd", str(e)[:300]
        with baza() as con:
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                        (teraz_iso(), "system", "powiadomienie e-mail", "przebieg %d" % pid,
                         json.dumps(opis, ensure_ascii=False), wynik))
    threading.Thread(target=_praca, daemon=True).start()


# ------------------------------------------------------------------ przypomnienia o wygasaniu autoryzacji
PRZYPOMNIENIE_H = int(os.environ.get("GTZ_PRZYPOMNIENIE_H", "24"))


def przypomnienia(teraz: dt.datetime | None = None) -> list[int]:
    """Jedno przypomnienie e-mail na autoryzację, która wygasa w ciągu PRZYPOMNIENIE_H godzin.
    Zwraca numery autoryzacji, o których wysłano wiadomość."""
    from . import integracje
    teraz = teraz or teraz_utc()
    granica = (teraz + dt.timedelta(hours=PRZYPOMNIENIE_H)).isoformat()
    with baza() as con:
        lista = con.execute("SELECT * FROM autoryzacje WHERE uniewazniona IS NULL AND przypomniano IS NULL "
                            "AND do > ? AND do <= ? ORDER BY do", (teraz.isoformat(), granica)).fetchall()
    if not lista:
        return []
    wyslane = []
    for a in lista:
        do = odbiorcy(a["projekt_id"] or 1) if SMTP_HOST else []
        with baza() as con:
            ma_hak = con.execute("SELECT COUNT(*) FROM webhooki WHERE projekt_id=? AND aktywny=1 AND zdarzenia LIKE '%autoryzacja%'",
                                 (a["projekt_id"] or 1,)).fetchone()[0]
        if not do and not ma_hak:
            continue
        koniec = z_iso(a["do"]).astimezone(STREFA).strftime("%Y-%m-%d %H:%M")
        tresc = "\n".join([
            "Autoryzacja #%d wygasa %s (czas polski)." % (a["id"], koniec),
            "Cel: %s, tryb: %s, dokument: %s, zatwierdził: %s." % (a["cel"], a["tryb"], a["dokument"], a["zatwierdzil"]),
            "",
            "Po końcu okna start skanu na jej podstawie będzie niemożliwy, a trwający przebieg zostanie zatrzymany.",
            "Jeśli testy mają trwać dalej, potrzebna jest nowa zgoda właściciela celu i nowa autoryzacja w panelu.",
            "",
            "Autoryzacje: %s/autoryzacje#aut-%d" % (PANEL_URL, a["id"]),
        ])
        temat = "[GapTally ZAP] Autoryzacja #%d wygasa %s" % (a["id"], koniec)
        wynik, opis = "ok", {"odbiorcy": len(do), "do": koniec, "webhooki": ma_hak}
        if ma_hak:
            integracje.powiadom_webhooki(a["projekt_id"] or 1, "autoryzacja", temat, tresc.rsplit("\n\n", 1)[0],
                                         "%s/autoryzacje#aut-%d" % (PANEL_URL, a["id"]))
        if do:
            try:
                wyslij_email(do, temat, tresc_wysylki(temat, tresc, "%s/autoryzacje#aut-%d" % (PANEL_URL, a["id"])))
            except Exception as e:  # noqa: BLE001
                wynik, opis = ("ok" if ma_hak else "błąd"), dict(opis, blad_poczty=str(e)[:300])
        with baza() as con:
            if wynik == "ok":
                con.execute("UPDATE autoryzacje SET przypomniano=? WHERE id=?", (teraz_iso(), a["id"]))
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                        (teraz_iso(), "system", "przypomnienie o wygasaniu", "autoryzacja %d" % a["id"],
                         json.dumps(opis, ensure_ascii=False), wynik))
        if wynik == "ok":
            wyslane.append(a["id"])
    return wyslane


# ------------------------------------------------------------------ 1.1: czas pracy i czas do zamknięcia
def zestawienie_czasu(projekt: int) -> dict:
    """Minuty pracy wpisane przy pozycjach, czas od wykrycia do zamknięcia i zamknięcia bez dowodu (bez fałszywych alarmów)."""
    with baza() as con:
        lista = [dict(r) for r in con.execute(
            "SELECT id, nazwa, ryzyko, status, odpowiedzialny, wykryto, zamknieto, czas_min, dowod_naprawy, dowod_plik "
            "FROM rejestr WHERE projekt_id=? AND walidacja != 'fałszywy alarm' ORDER BY id", (projekt,))]
    def dni(r):
        if not r["zamknieto"]:
            return None
        try:
            return max(0.0, (z_iso(r["zamknieto"]) - z_iso(r["wykryto"])).total_seconds() / 86400)
        except (TypeError, ValueError):
            return None
    for r in lista:
        r["dni"] = dni(r)
        r["bez_dowodu"] = r["status"] in STATUSY_ZAMKNIETE and not (r["dowod_naprawy"] or r["dowod_plik"])
    zamkniete = [r for r in lista if r["status"] in STATUSY_ZAMKNIETE]
    z_czasem = [r for r in zamkniete if r["czas_min"]]
    czasy = sorted(r["dni"] for r in zamkniete if r["dni"] is not None)
    osoby: dict[str, dict] = {}
    for r in lista:
        o = osoby.setdefault((r["odpowiedzialny"] or "").strip() or "(bez odpowiedzialnego)",
                             {"pozycje": 0, "zamkniete": 0, "minuty": 0})
        o["pozycje"] += 1
        o["zamkniete"] += r["status"] in STATUSY_ZAMKNIETE
        o["minuty"] += r["czas_min"] or 0
    return {
        "pozycje": len(lista), "zamkniete": len(zamkniete), "minuty": sum(r["czas_min"] or 0 for r in lista),
        "srednio_min": round(sum(r["czas_min"] for r in z_czasem) / len(z_czasem), 1) if z_czasem else None,
        "z_czasem": len(z_czasem),
        "mediana_dni": round(czasy[len(czasy) // 2] if len(czasy) % 2 else (czasy[len(czasy) // 2 - 1] + czasy[len(czasy) // 2]) / 2, 1)
        if czasy else None,
        "bez_dowodu": [r for r in lista if r["bez_dowodu"]], "po_terminie": len(po_terminie(projekt)),
        "osoby": sorted(osoby.items()), "lista": [r for r in lista if r["czas_min"] or r["zamknieto"]],
    }


# ------------------------------------------------------------------ 1.1: pozycje rejestru po terminie
GODZINA_TERMINOW = int(os.environ.get("GTZ_GODZINA_TERMINOW", "8"))


def po_terminie(projekt: int, dzis: str | None = None) -> list:
    """Otwarte pozycje (bez fałszywych alarmów) z terminem naprawy wcześniejszym niż dziś (czas polski)."""
    dzis = dzis or teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    with baza() as con:
        return con.execute("SELECT * FROM rejestr WHERE projekt_id=? AND termin IS NOT NULL AND termin < ? "
                           "AND status NOT IN ('naprawiona','zaakceptowana','zamknięta') AND walidacja != 'fałszywy alarm' "
                           "ORDER BY termin, id", (projekt, dzis)).fetchall()


def przypomnienia_terminow(teraz: dt.datetime | None = None) -> list[int]:
    """Raz dziennie (od GTZ_GODZINA_TERMINOW czasu polskiego) zestawienie pozycji po terminie dla każdego projektu:
    e-mail do osób z powiadomieniami i webhooki ze zdarzeniem „termin”. Bez szczegółów podatności. Zwraca projekty."""
    teraz = teraz or teraz_utc()
    lokalnie = teraz.astimezone(STREFA)
    if lokalnie.hour < GODZINA_TERMINOW:
        return []
    dzis = lokalnie.strftime("%Y-%m-%d")
    with baza() as con:
        projekty_ = [r[0] for r in con.execute("SELECT id FROM projekty")]
        wyslano = {r[0]: r[1] for r in con.execute("SELECT projekt_id, dzien FROM przypomnienia_terminow")}
    wynik = []
    for pid in projekty_:
        if wyslano.get(pid) == dzis:
            continue
        lista = po_terminie(pid, dzis)
        with baza() as con:
            con.execute("INSERT INTO przypomnienia_terminow (projekt_id, dzien, pozycje) VALUES (?,?,?) "
                        "ON CONFLICT(projekt_id) DO UPDATE SET dzien=excluded.dzien, pozycje=excluded.pozycje", (pid, dzis, len(lista)))
        if not lista:
            continue
        grupy: dict[str, list[int]] = {}
        for r in lista:
            grupy.setdefault((r["odpowiedzialny"] or "").strip() or "(bez odpowiedzialnego)", []).append(r["id"])
        wiersze = ["%s: %d (pozycje %s)" % (k, len(v), ", ".join(str(i) for i in v[:15]) + (" …" if len(v) > 15 else ""))
                   for k, v in sorted(grupy.items())]
        link = "%s/rejestr?po_terminie=1" % PANEL_URL
        temat = "[GapTally] %d pozycji rejestru po terminie naprawy" % len(lista)
        tresc = "\n".join(["Pozycje z minionym terminem naprawy, według odpowiedzialnych:", *wiersze, "",
                           "Rejestr: %s" % link])
        powiadom_tekst(temat, tresc, pid, "termin", link)
        with baza() as con:
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                        (teraz_iso(), "system", "przypomnienie o terminach", "projekt %d" % pid,
                         json.dumps({"pozycje": len(lista), "odpowiedzialni": len(grupy)}, ensure_ascii=False), "ok"))
        wynik.append(pid)
    return wynik


AKCEPTACJA_MAKS_DNI = 1095
AKCEPTACJA_PRZYPOMNIJ_DNI = 30


def akceptacje_do_przegladu(projekt: int, dzis: str | None = None) -> list:
    """Zaakceptowane ryzyka, którym akceptacja wygasa w ciągu AKCEPTACJA_PRZYPOMNIJ_DNI dni (albo nie ma daty)."""
    dzis = dzis or teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    granica = (dt.date.fromisoformat(dzis) + dt.timedelta(days=AKCEPTACJA_PRZYPOMNIJ_DNI)).isoformat()
    with baza() as con:
        return con.execute("SELECT * FROM rejestr WHERE projekt_id=? AND status='zaakceptowana' AND (akceptacja_do IS NULL OR akceptacja_do<=?) "
                           "ORDER BY akceptacja_do, id", (projekt, granica)).fetchall()


def akceptacje_krok(teraz: dt.datetime | None = None) -> list[int]:
    """Raz dziennie: akceptacja ryzyka po dacie ważności wygasa (pozycja wraca do „otwarta”, wpis w uwagach i dzienniku),
    a o akceptacjach wygasających w ciągu 30 dni idzie przypomnienie (e-mail, webhook „akceptacja”). Zwraca projekty."""
    teraz = teraz or teraz_utc()
    lokalnie = teraz.astimezone(STREFA)
    if lokalnie.hour < GODZINA_TERMINOW:
        return []
    dzis = lokalnie.strftime("%Y-%m-%d")
    with baza() as con:
        projekty_ = [r[0] for r in con.execute("SELECT id FROM projekty")]
        zrobione = {r[0]: r[1] for r in con.execute("SELECT projekt_id, dzien FROM przeglad_akceptacji")}
    wynik = []
    for pid in projekty_:
        if zrobione.get(pid) == dzis:
            continue
        with baza() as con:
            wygasle = con.execute("SELECT id, uwagi, akceptacja_do FROM rejestr WHERE projekt_id=? AND status='zaakceptowana' "
                                  "AND akceptacja_do IS NOT NULL AND akceptacja_do<?", (pid, dzis)).fetchall()
            for r in wygasle:
                wpis = "[%s] system: akceptacja ryzyka wygasła %s, pozycja wróciła do obsługi" % (dzis, r["akceptacja_do"])
                con.execute("UPDATE rejestr SET status='otwarta', zamknieto=NULL, uwagi=?, zmieniono=?, zmienil='system' WHERE id=?",
                            (((r["uwagi"] or "") + "\n" + wpis).strip()[-4000:], teraz_iso(), r["id"]))
        wygasajace = [r for r in akceptacje_do_przegladu(pid, dzis) if r["akceptacja_do"]]
        with baza() as con:
            con.execute("INSERT INTO przeglad_akceptacji (projekt_id, dzien, wygasle, wygasajace) VALUES (?,?,?,?) ON CONFLICT(projekt_id) "
                        "DO UPDATE SET dzien=excluded.dzien, wygasle=excluded.wygasle, wygasajace=excluded.wygasajace",
                        (pid, dzis, len(wygasle), len(wygasajace)))
            if wygasle:
                con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                            (teraz_iso(), "system", "akceptacja ryzyka wygasła", "projekt %d" % pid,
                             json.dumps({"pozycje": [r["id"] for r in wygasle]}, ensure_ascii=False), "ok"))
        if not wygasle and not wygasajace:
            continue
        link = "%s/rejestr?akceptacje=1" % PANEL_URL
        wiersze = []
        if wygasle:
            wiersze.append("Wygasły i wróciły do obsługi: %d (pozycje %s)" % (len(wygasle), ", ".join(str(r["id"]) for r in wygasle[:15])))
        if wygasajace:
            wiersze.append("Wygasają w ciągu %d dni: %d (najbliższa %s)" % (AKCEPTACJA_PRZYPOMNIJ_DNI, len(wygasajace), wygasajace[0]["akceptacja_do"]))
        powiadom_tekst("[GapTally] akceptacje ryzyka do przeglądu", "\n".join(["Akceptacje ryzyka w rejestrze:", *wiersze, "",
                                                                         "Rejestr: %s" % link]), pid, "akceptacja", link)
        wynik.append(pid)
    return wynik


def powiadom_tekst(temat: str, tresc: str, projekt: int | None = None, zdarzenie: str | None = None, link: str | None = None):
    """Krótka wiadomość systemowa do osób z włączonymi powiadomieniami (błąd poczty tylko w dzienniku).
    `zdarzenie` wysyła ją też do webhooków projektu, które je subskrybują."""
    if zdarzenie and projekt:
        try:
            from . import integracje
            integracje.powiadom_webhooki(projekt, zdarzenie, temat, tresc.rsplit("\n\n", 1)[0], link or PANEL_URL)
        except Exception:  # noqa: BLE001
            logging.getLogger("panel").exception("webhooki zdarzenia %s", zdarzenie)
    if not SMTP_HOST:
        return
    do = odbiorcy(projekt)
    if not do:
        return
    try:
        wyslij_email(do, temat, tresc_wysylki(temat, tresc, link or ""))
        wynik, opis = "ok", {"odbiorcy": len(do), "temat": temat}
    except Exception as e:  # noqa: BLE001
        wynik, opis = "błąd", str(e)[:300]
    with baza() as con:
        con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                    (teraz_iso(), "system", "powiadomienie e-mail", temat, json.dumps(opis, ensure_ascii=False), wynik))
