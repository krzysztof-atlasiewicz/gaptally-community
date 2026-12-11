# SPDX-License-Identifier: AGPL-3.0-only
"""Pełny eksport danych projektu (1.0.0-rc14): rejestr (XLSX, CSV, JSON), historia zmian z dziennika, pliki dowodów
i raporty ZAP projektu w jednym archiwum ZIP z manifestem sum SHA-256.

Eksport nie zależy od licencji ani od stanu skanera: klient zabiera swoje dane zawsze, także po zakończeniu umowy.
Poza panelem (bez logowania w przeglądarce): sudo gaptally eksport-danych [projekt] [katalog]
"""
import csv
import hashlib
import io
import json
import os
import re
import sys
import zipfile
from . import eksport, uslugi
from .eksport import bez_formul
from .czas import teraz_iso
from .db import baza, inicjuj
from .wersja import WERSJA

FORMAT = "gaptally-eksport/1"


def _historia(con, projekt: int) -> list:
    """Wpisy dziennika dotyczące pozycji projektu (zmiany, dowody, eksporty) i operacji na jego raportach."""
    ids = {"pozycja %d" % r[0] for r in con.execute("SELECT id FROM rejestr WHERE projekt_id=?", (projekt,))}
    ids |= {"szkolenie %d" % r[0] for r in con.execute("SELECT id FROM szkolenia WHERE projekt_id=?", (projekt,))}
    raporty = {g["rdzen"] for g in uslugi.lista_raportow(projekt)}
    wynik = []
    for d in con.execute("SELECT czas, uzytkownik, akcja, obiekt, szczegoly, wynik FROM dziennik ORDER BY id"):
        obiekt = d["obiekt"] or ""
        if obiekt in ids or any(r in obiekt for r in raporty) or obiekt == "projekt %d" % projekt:
            wynik.append(dict(d))
    return wynik


def zbuduj(projekt: int) -> tuple[bytes, dict]:
    """Zwraca (archiwum ZIP, podsumowanie)."""
    pliki: dict[str, bytes] = {}
    with baza() as con:
        p = con.execute("SELECT id, nazwa FROM projekty WHERE id=?", (projekt,)).fetchone()
        if p is None:
            raise ValueError("Nie ma projektu %d." % projekt)
        pozycje = [dict(r) for r in con.execute("SELECT * FROM rejestr WHERE projekt_id=? ORDER BY id", (projekt,))]
        historia = _historia(con, projekt)
        szk = [dict(r) for r in con.execute("SELECT * FROM szkolenia WHERE projekt_id=? ORDER BY data, id", (projekt,))]
    pliki["rejestr.xlsx"] = eksport.xlsx(projekt)
    pliki["rejestr.csv"] = eksport.csv_rejestr(projekt)
    pliki["rejestr.json"] = json.dumps(pozycje, ensure_ascii=False, indent=1).encode()
    bufor = io.StringIO()
    w = csv.writer(bufor, delimiter=";")
    w.writerow(["czas", "uzytkownik", "akcja", "obiekt", "szczegoly", "wynik"])
    for d in historia:
        w.writerow([bez_formul(d[k]) for k in ("czas", "uzytkownik", "akcja", "obiekt", "szczegoly", "wynik")])
    pliki["historia.csv"] = ("﻿" + bufor.getvalue()).encode()
    # rc20: rejestr szkoleń z plikami dowodów
    bufor = io.StringIO()
    w = csv.writer(bufor, delimiter=";")
    w.writerow(["id", "osoba", "grupa", "rodzaj", "temat", "data", "waznosc", "prowadzacy", "dowod", "dodal", "dodano"])
    for s in szk:
        w.writerow([s["id"]] + [bez_formul(s[k]) for k in ("osoba", "grupa", "rodzaj", "temat", "data", "waznosc", "prowadzacy",
                                                         "dowod_nazwa", "dodal", "dodano")])
        sc = uslugi.sciezka_dowodu(s.get("dowod_plik"))
        if sc:
            with open(sc, "rb") as f:
                pliki["szkolenia/%d-%s" % (s["id"], re.sub(r"[^\w.\-]+", "_", s["dowod_nazwa"] or os.path.basename(sc))[:80])] = f.read()
    pliki["szkolenia.csv"] = ("\ufeff" + bufor.getvalue()).encode()
    dowody = 0
    for r in pozycje:
        sciezka = uslugi.sciezka_dowodu(r.get("dowod_plik"))
        if sciezka:
            nazwa = re.sub(r"[^\w.\-]+", "_", r.get("dowod_nazwa") or os.path.basename(sciezka))[:80]
            with open(sciezka, "rb") as f:
                pliki["dowody/%d-%s" % (r["id"], nazwa)] = f.read()
            dowody += 1
    for g in uslugi.lista_raportow(projekt):
        for roz in g["pliki"]:
            s = os.path.join(uslugi.RAPORTY, "%s.%s" % (g["rdzen"], roz))
            if os.path.isfile(s):
                with open(s, "rb") as f:
                    pliki["raporty/%s.%s" % (g["rdzen"], roz)] = f.read()
    manifest = {"format": FORMAT, "wersja_panelu": WERSJA, "utworzono": teraz_iso(), "projekt": {"id": p["id"], "nazwa": p["nazwa"]},
                "pozycje": len(pozycje), "wpisy_historii": len(historia), "dowody": dowody, "szkolenia": len(szk),
                "pliki": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(pliki.items())}}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in sorted(pliki.items()):
            z.writestr(n, d)
        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1))
    return out.getvalue(), {k: manifest[k] for k in ("pozycje", "wpisy_historii", "dowody")} | {"pliki": len(pliki)}


def nazwa_pliku(projekt: int) -> str:
    return "gaptally-eksport-projekt-%d-%s.zip" % (projekt, teraz_iso()[:19].replace(":", "").replace("-", ""))


if __name__ == "__main__":  # python -m app.eksport_danych <projekt> <katalog>
    inicjuj()
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    katalog = sys.argv[2] if len(sys.argv) > 2 else os.path.join(uslugi.DANE, "kopie")
    dane, info = zbuduj(pid)
    sciezka = os.path.join(katalog, nazwa_pliku(pid))
    with open(sciezka, "wb") as f:
        f.write(dane)
    with baza() as con:
        con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                    (teraz_iso(), "system (konsola)", "pełny eksport danych", "projekt %d" % pid,
                     json.dumps(info, ensure_ascii=False), "ok"))
    print(sciezka)
