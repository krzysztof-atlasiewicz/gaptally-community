# SPDX-License-Identifier: AGPL-3.0-only
"""Kontrakt importu wyników modułów zewnętrznych (0.14), wersja „gaptally-import/1”.

Paczka to plik ZIP z manifestem i plikami danych. Panel nie uruchamia kodu modułów: przyjmuje tylko ich wyniki,
sprawdza sumy SHA-256 każdego pliku, przypisanie do projektu i adresy, a ustalenia dopisuje do rejestru projektu.
Opis formatu: docs/kontrakt-importu.md, schemat: docs/kontrakt-importu.schema.json.
"""
import datetime as dt
import hashlib
import io
import json
import os
import re
import sqlite3
import zipfile

from . import cve, projekty, uslugi
from .czas import teraz_iso
from .db import DANE, baza

KONTRAKT = "gaptally-import/1"
MODULY = ("harvester", "rwap", "inny")
RODZAJE = ("ustalenia", "spis", "dowod")
MAKS_PACZKA = 20 * 1024 ** 2          # ZIP
MAKS_ROZPAKOWANE = 100 * 1024 ** 2    # suma rozmiarów plików po rozpakowaniu
MAKS_PLIKOW = 500
MAKS_USTALEN = 5000
RYZYKA = {"wysokie": "Wysokie", "srednie": "Średnie", "niskie": "Niskie", "informacyjne": "Informacyjne"}
PEWNOSCI = {"wysoka": "Wysoka", "srednia": "Średnia", "niska": "Niska"}
DECYZJE = {"potwierdzone": "potwierdzona", "odrzucone": "fałszywy alarm"}
RE_SCIEZKA = re.compile(r"^(?:[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}/){0,3}[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")
RE_ID = re.compile(r"^[A-Za-z0-9._:/-]{1,100}$")
KATALOG = os.path.join(DANE, "importy")


class BladImportu(ValueError):
    pass


def _tekst(d: dict, pole: str, maks: int, wymagane=False, gdzie="") -> str:
    v = d.get(pole)
    if v is None or v == "":
        if wymagane:
            raise BladImportu("%sbrak pola „%s”." % (gdzie, pole))
        return ""
    if not isinstance(v, str):
        raise BladImportu("%spole „%s” musi być tekstem." % (gdzie, pole))
    if len(v) > maks:
        raise BladImportu("%spole „%s” jest dłuższe niż %d znaków." % (gdzie, pole, maks))
    return v


def _czas(v: str, gdzie: str) -> str:
    try:
        t = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise BladImportu("%sczas „%s” nie jest w formacie ISO 8601." % (gdzie, v))
    if t.tzinfo is None:
        raise BladImportu("%sczas „%s” musi mieć strefę czasową." % (gdzie, v))
    return t.isoformat()


def sprawdz_paczke(dane: bytes, projekt_id: int) -> dict:
    """Pełna kontrola paczki bez zapisu: zwraca manifest, ustalenia (znormalizowane) i sumę paczki.
    Rzuca BladImportu z opisem pierwszej niezgodności."""
    if len(dane) > MAKS_PACZKA:
        raise BladImportu("Paczka jest większa niż %d MB." % (MAKS_PACZKA // 1024 ** 2))
    try:
        zf = zipfile.ZipFile(io.BytesIO(dane))
    except zipfile.BadZipFile:
        raise BladImportu("Plik nie jest archiwum ZIP.")
    wpisy = [i for i in zf.infolist() if not i.is_dir()]
    if len(wpisy) > MAKS_PLIKOW + 1:
        raise BladImportu("Paczka ma więcej niż %d plików." % MAKS_PLIKOW)
    if sum(i.file_size for i in wpisy) > MAKS_ROZPAKOWANE:
        raise BladImportu("Pliki paczki po rozpakowaniu przekraczają %d MB." % (MAKS_ROZPAKOWANE // 1024 ** 2))
    nazwy = [i.filename for i in wpisy]
    if len(set(nazwy)) != len(nazwy):
        raise BladImportu("Paczka zawiera powtórzone nazwy plików.")
    if "manifest.json" not in nazwy:
        raise BladImportu("Brak pliku manifest.json w katalogu głównym paczki.")
    for n in nazwy:
        if n != "manifest.json" and not RE_SCIEZKA.match(n):
            raise BladImportu("Niedozwolona nazwa pliku w paczce: %s." % n[:120])
    try:
        m = json.loads(zf.read("manifest.json"))
    except (ValueError, UnicodeDecodeError):
        raise BladImportu("manifest.json nie jest poprawnym JSON.")
    if not isinstance(m, dict):
        raise BladImportu("manifest.json musi być obiektem.")
    if m.get("kontrakt") != KONTRAKT:
        raise BladImportu("Nieobsługiwana wersja kontraktu: %s (panel przyjmuje %s)." % (str(m.get("kontrakt"))[:40], KONTRAKT))
    g = "Manifest: "
    if m.get("modul") not in MODULY:
        raise BladImportu(g + "pole „modul” musi być jednym z: %s." % ", ".join(MODULY))
    wersja = _tekst(m, "wersja_modulu", 40, True, g)
    utworzono = _czas(_tekst(m, "utworzono", 40, True, g), g)
    # przypisanie do projektu: identyfikator i nazwa muszą się zgadzać z projektem, do którego importujemy
    p = m.get("projekt")
    if not isinstance(p, dict) or not isinstance(p.get("id"), int) or not isinstance(p.get("nazwa"), str):
        raise BladImportu(g + "pole „projekt” musi zawierać „id” (liczba) i „nazwa” (tekst).")
    wl = projekty.pobierz(projekt_id)
    if wl is None or wl["archiwum"]:
        raise BladImportu("Projekt jest zarchiwizowany albo nie istnieje.")
    if p["id"] != projekt_id or p["nazwa"] != wl["nazwa"]:
        raise BladImportu("Paczka jest przeznaczona dla innego projektu (%s, nr %d), a importujesz do projektu %s (nr %d)."
                          % (p["nazwa"][:100], p["id"], wl["nazwa"], projekt_id))
    pliki = m.get("pliki")
    if not isinstance(pliki, list) or not pliki:
        raise BladImportu(g + "pole „pliki” musi być niepustą listą.")
    opisane = {}
    for i, f in enumerate(pliki, 1):
        gp = "Manifest, plik %d: " % i
        if not isinstance(f, dict):
            raise BladImportu(gp + "wpis musi być obiektem.")
        sc = _tekst(f, "sciezka", 400, True, gp)
        if sc in opisane or sc == "manifest.json" or not RE_SCIEZKA.match(sc):
            raise BladImportu(gp + "niedozwolona albo powtórzona ścieżka %s." % sc)
        if f.get("rodzaj") not in RODZAJE:
            raise BladImportu(gp + "pole „rodzaj” musi być jednym z: %s." % ", ".join(RODZAJE))
        if not isinstance(f.get("sha256"), str) or not RE_SHA.match(f["sha256"]):
            raise BladImportu(gp + "pole „sha256” musi mieć 64 znaki szesnastkowe (małe litery).")
        if not isinstance(f.get("rozmiar"), int) or f["rozmiar"] < 0:
            raise BladImportu(gp + "pole „rozmiar” musi być liczbą bajtów.")
        opisane[sc] = f
    nadmiar = sorted(set(nazwy) - set(opisane) - {"manifest.json"})
    if nadmiar:
        raise BladImportu("Plik %s jest w paczce, ale nie ma go w manifeście." % nadmiar[0])
    tresci = {}
    for sc, f in opisane.items():
        if sc not in nazwy:
            raise BladImportu("Plik %s z manifestu nie istnieje w paczce." % sc)
        b = zf.read(sc)
        if len(b) != f["rozmiar"]:
            raise BladImportu("Plik %s ma %d bajtów, a manifest podaje %d." % (sc, len(b), f["rozmiar"]))
        if hashlib.sha256(b).hexdigest() != f["sha256"]:
            raise BladImportu("Suma SHA-256 pliku %s nie zgadza się z manifestem: plik został zmieniony po utworzeniu paczki." % sc)
        tresci[sc] = b
    ustalenia = []
    for sc, f in opisane.items():
        if f["rodzaj"] != "ustalenia":
            continue
        try:
            d = json.loads(tresci[sc])
        except (ValueError, UnicodeDecodeError):
            raise BladImportu("Plik %s nie jest poprawnym JSON." % sc)
        if not isinstance(d, dict) or not isinstance(d.get("ustalenia"), list):
            raise BladImportu("Plik %s musi być obiektem z listą „ustalenia”." % sc)
        for j, u in enumerate(d["ustalenia"], 1):
            ustalenia.append(_ustalenie(u, "%s, ustalenie %d: " % (sc, j), projekt_id, opisane))
            if len(ustalenia) > MAKS_USTALEN:
                raise BladImportu("Paczka ma więcej niż %d ustaleń." % MAKS_USTALEN)
    klucze = [(x["regula"], x["url"], x["metoda"], x["parametr"]) for x in ustalenia]
    if len(set(klucze)) != len(klucze):
        raise BladImportu("Paczka zawiera powtórzone ustalenia (ta sama reguła, adres, metoda i parametr).")
    return {"modul": m["modul"], "wersja_modulu": wersja, "utworzono": utworzono, "pliki": pliki,
            "ustalenia": ustalenia, "sha256": hashlib.sha256(dane).hexdigest(), "rozmiar": len(dane),
            "autoryzacja": _tekst(m, "autoryzacja", 200, False, g)}


def _ustalenie(u, g: str, projekt_id: int, opisane: dict) -> dict:
    if not isinstance(u, dict):
        raise BladImportu(g + "wpis musi być obiektem.")
    ident = _tekst(u, "id", 100, True, g)
    regula = _tekst(u, "regula", 100, True, g)
    for pole, v in (("id", ident), ("regula", regula)):
        if not RE_ID.match(v):
            raise BladImportu(g + "pole „%s” może zawierać tylko litery, cyfry i znaki . _ : / -." % pole)
    url = _tekst(u, "url", 2000, True, g)
    if not re.match(r"^https?://[^\s'\"<>\\]+$", url):
        raise BladImportu(g + "adres %s nie jest poprawnym adresem http(s)." % url[:200])
    try:
        projekty.sprawdz_adres(projekt_id, url, "Adres ustalenia")
    except ValueError as e:
        raise BladImportu(g + str(e))
    if u.get("ryzyko") not in RYZYKA:
        raise BladImportu(g + "pole „ryzyko” musi być jednym z: %s." % ", ".join(RYZYKA))
    pewnosc = u.get("pewnosc", "srednia")
    if pewnosc not in PEWNOSCI:
        raise BladImportu(g + "pole „pewnosc” musi być jednym z: %s." % ", ".join(PEWNOSCI))
    cwe = u.get("cwe")
    if cwe is not None and (not isinstance(cwe, int) or not 0 < cwe < 100000):
        raise BladImportu(g + "pole „cwe” musi być numerem CWE.")
    dowod_plik = _tekst(u, "dowod_plik", 400, False, g)
    if dowod_plik and (dowod_plik not in opisane or opisane[dowod_plik]["rodzaj"] != "dowod"):
        raise BladImportu(g + "plik dowodu %s nie jest opisany w manifeście jako „dowod”." % dowod_plik)
    walidacja = "do oceny"
    decyzja = u.get("decyzja")
    opis_decyzji = ""
    if decyzja is not None:
        if not isinstance(decyzja, dict) or decyzja.get("wynik") not in DECYZJE:
            raise BladImportu(g + "„decyzja” musi mieć „wynik”: potwierdzone albo odrzucone.")
        kto = _tekst(decyzja, "kto", 200, True, g + "decyzja: ")
        kiedy = _czas(_tekst(decyzja, "kiedy", 40, True, g + "decyzja: "), g + "decyzja: ")
        walidacja = DECYZJE[decyzja["wynik"]]
        opis_decyzji = "Decyzja w module: %s (%s, %s)." % (decyzja["wynik"], kto, kiedy)
    fakt, wniosek = _tekst(u, "fakt", 4000, False, g), _tekst(u, "wniosek", 4000, False, g)
    opis = _tekst(u, "opis", 4000, False, g)
    # rozdzielenie faktu (obserwacji) od wniosku zostaje widoczne w opisie pozycji rejestru
    czesci = [opis] + (["Fakt: " + fakt] if fakt else []) + (["Wniosek: " + wniosek] if wniosek else [])
    return {"id": ident, "regula": regula, "nazwa": _tekst(u, "tytul", 300, True, g), "url": url,
            "metoda": _tekst(u, "metoda", 10, False, g).upper(), "parametr": _tekst(u, "parametr", 200, False, g),
            "ryzyko": RYZYKA[u["ryzyko"]], "pewnosc": PEWNOSCI[pewnosc], "cwe": str(cwe) if cwe else None,
            "opis": "\n\n".join(c for c in czesci if c)[:4000], "rozwiazanie": _tekst(u, "rozwiazanie", 4000, False, g),
            "dowod": (_tekst(u, "dowod", 500, False, g) + (" [plik dowodu: %s]" % dowod_plik if dowod_plik else ""))[:600],
            "walidacja": walidacja, "uwagi": opis_decyzji}


def importuj(dane: bytes, projekt_id: int, kto: str, nazwa_pliku: str = "") -> dict:
    """Sprawdza paczkę, zapisuje ją (łańcuch dowodów) i dopisuje ustalenia do rejestru projektu.
    Tę samą paczkę (ta sama suma SHA-256) można zaimportować do projektu tylko raz."""
    p = sprawdz_paczke(dane, projekt_id)
    with baza() as con:
        if con.execute("SELECT 1 FROM importy WHERE projekt_id=? AND sha256=?", (projekt_id, p["sha256"])).fetchone():
            raise BladImportu("Ta paczka (SHA-256 %s…) została już zaimportowana do tego projektu." % p["sha256"][:16])
    os.makedirs(KATALOG, exist_ok=True)
    sciezka = os.path.join(KATALOG, p["sha256"] + ".zip")
    if not os.path.exists(sciezka):
        tmp = sciezka + ".tmp"
        with open(tmp, "wb") as f:
            f.write(dane)
        os.replace(tmp, sciezka)
    nowe = pominiete = 0
    zrodlo = "import:%s" % p["sha256"][:12]
    with baza() as con:
        cur = con.execute(
            "INSERT INTO importy (projekt_id, modul, wersja_modulu, kontrakt, sha256, rozmiar, nazwa_pliku, utworzono_w_module, "
            "zaimportowano, kto, ustalen, autoryzacja) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (projekt_id, p["modul"], p["wersja_modulu"], KONTRAKT, p["sha256"], p["rozmiar"],
             re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename(nazwa_pliku))[:120], p["utworzono"], teraz_iso(), kto,
             len(p["ustalenia"]), p["autoryzacja"] or None))
        iid = cur.lastrowid
        for x in p["ustalenia"]:
            try:
                con.execute(
                    """INSERT INTO rejestr (wykryto, raport, cel, nazwa, plugin_id, ryzyko, pewnosc, url, metoda, parametr, dowod,
                       cwe, opis, rozwiazanie, walidacja, uwagi, zmieniono, zmienil, projekt_id, import_id, cve)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (p["utworzono"], zrodlo, p["modul"], x["nazwa"], "%s:%s" % (p["modul"], x["regula"]), x["ryzyko"],
                     x["pewnosc"], x["url"], x["metoda"], x["parametr"], x["dowod"], x["cwe"], x["opis"], x["rozwiazanie"],
                     x["walidacja"], x["uwagi"] or None, teraz_iso(), kto, projekt_id, iid,
                     ",".join(cve.wyciagnij(x["nazwa"], x["opis"], x["dowod"], x["uwagi"])) or None))
                nowe += 1
                uslugi.obserwuj(con, con.execute("SELECT last_insert_rowid()").fetchone()[0], zrodlo, "wykryto", kto=kto, czas=p["utworzono"])
            except sqlite3.IntegrityError:
                pominiete += 1
                ist = con.execute("SELECT * FROM rejestr WHERE plugin_id=? AND url IS ? AND metoda IS ? AND parametr IS ?",
                                  ("%s:%s" % (p["modul"], x["regula"]), x["url"], x["metoda"], x["parametr"])).fetchone()
                if ist is not None:
                    uslugi.wykryto_ponownie(con, ist, zrodlo, p["utworzono"], kto)
        con.execute("UPDATE importy SET nowe=?, pominiete=? WHERE id=?", (nowe, pominiete, iid))
    return {"id": iid, "modul": p["modul"], "wersja_modulu": p["wersja_modulu"], "sha256": p["sha256"],
            "ustalen": len(p["ustalenia"]), "nowe": nowe, "pominiete": pominiete, "pliki": len(p["pliki"])}


def lista(projekt_id: int, limit: int = 20) -> list:
    with baza() as con:
        return con.execute("SELECT * FROM importy WHERE projekt_id=? ORDER BY id DESC LIMIT ?", (projekt_id, limit)).fetchall()


def zbuduj_paczke(manifest: dict, pliki: dict[str, bytes]) -> bytes:
    """Pomocnik dla modułów i testów: uzupełnia w manifeście sumy i rozmiary plików i pakuje ZIP."""
    m = dict(manifest)
    m["pliki"] = [{"sciezka": sc, "rodzaj": rodzaj, "sha256": hashlib.sha256(b).hexdigest(), "rozmiar": len(b)}
                  for sc, (rodzaj, b) in pliki.items()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(m, ensure_ascii=False, indent=1))
        for sc, (_, b) in pliki.items():
            zf.writestr(sc, b)
    return buf.getvalue()
