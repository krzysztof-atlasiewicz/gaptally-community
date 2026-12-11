# SPDX-License-Identifier: AGPL-3.0-only
"""Eksport rejestru podatności i przebiegów do XLSX."""
import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import cve, moduly
from .czas import lokalny
from .db import baza

KOLUMNY = [
    ("ID", "id", 6), ("Wykryto", "wykryto", 17), ("Przebieg", "przebieg_id", 9), ("Raport", "raport", 26),
    ("Cel", "cel", 28), ("Nazwa alertu", "nazwa", 36), ("ID reguły ZAP", "plugin_id", 11),
    ("Ryzyko (ZAP)", "ryzyko", 13), ("Pewność (ZAP)", "pewnosc", 13), ("URL", "url", 45),
    ("Metoda", "metoda", 8), ("Parametr", "parametr", 16), ("Dowód", "dowod", 30), ("CWE", "cwe", 7),
    ("CVE", "cve", 18), ("Priorytet CVE (Radar)", "priorytet_radar", 16),
    ("Status walidacji", "walidacja", 16), ("Status", "status", 14), ("Odpowiedzialny", "odpowiedzialny", 18),
    ("Termin", "termin", 12), ("Retest", "retest", 12), ("Uwagi", "uwagi", 30),
    ("Dowód naprawy", "dowod_naprawy", 36), ("Plik dowodu", "dowod_nazwa", 20), ("Czas pracy (min)", "czas_min", 10),
    ("Zamknięto", "zamknieto", 17), ("Zatwierdził", "dowod_zatwierdzil", 20), ("Zakres sprawdzenia", "dowod_zakres", 30),
    ("Data sprawdzenia", "dowod_data", 12), ("Uzasadnienie", "uzasadnienie", 36),
    ("Opis", "opis", 50), ("Rozwiązanie", "rozwiazanie", 50), ("Zmieniono", "zmieniono", 17), ("Zmienił", "zmienil", 12),
]
TEKSTOWE = {"cve", "url", "parametr", "dowod", "opis", "rozwiazanie", "uwagi", "nazwa", "cel", "raport"}
KOLOR_RYZYKA = {"Wysokie": "F4B6B6", "Średnie": "F9D8A8", "Niskie": "FFF2B3", "Informacyjne": "DCE8F5"}
NAGLOWEK = PatternFill("solid", fgColor="1F3A5F")


def _z_priorytetem(wiersze, projekt: int) -> list[dict]:
    """Pozycje jako słowniki z priorytetem z Radaru (najpilniejszy spośród CVE pozycji, gdy są dane)."""
    dane = moduly.cve_dane(projekt)
    wynik = []
    for r in wiersze:
        d = dict(r)
        p = moduly.cve_najwyzszy(cve.lista(d.get("cve")), dane)
        d["priorytet_radar"] = ("%s (%s)" % (p["etykieta"], p["cve"])) if p else None
        wynik.append(d)
    return wynik


def _arkusz(ws, naglowki, wiersze, szerokosci):
    ws.append(naglowki)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = NAGLOWEK
        c.alignment = Alignment(wrap_text=True, vertical="center")
    for w in wiersze:
        ws.append(w)
    for i, s in enumerate(szerokosci, 1):
        ws.column_dimensions[get_column_letter(i)].width = s
    ws.freeze_panes = "A2"
    if ws.max_row > 1:
        ws.auto_filter.ref = "A1:%s%d" % (get_column_letter(len(naglowki)), ws.max_row)


def xlsx(projekt: int = 1) -> bytes:
    with baza() as con:
        rej = _z_priorytetem(con.execute("SELECT * FROM rejestr WHERE projekt_id=? ORDER BY id", (projekt,)).fetchall(), projekt)
        prz = con.execute("SELECT * FROM przebiegi WHERE projekt_id=? ORDER BY id", (projekt,)).fetchall()
    wb = Workbook()
    ws = wb.active
    ws.title = "Rejestr"
    wiersze = []
    for r in rej:
        w = []
        for _, k, _ in KOLUMNY:
            v = r[k]
            if k in ("wykryto", "zmieniono", "zamknieto"):
                v = lokalny(v)
            if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
                v = "'" + v  # ochrona przed formułami z danych raportu
            w.append(v)
        wiersze.append(w)
    _arkusz(ws, [k[0] for k in KOLUMNY], wiersze, [k[2] for k in KOLUMNY])
    i_ryz = [k[1] for k in KOLUMNY].index("ryzyko") + 1
    for idx, (_, k, _) in enumerate(KOLUMNY, 1):
        if k in TEKSTOWE:
            for wiersz in ws.iter_rows(min_row=2, min_col=idx, max_col=idx):
                for c in wiersz:
                    c.number_format = "@"
    for wiersz in ws.iter_rows(min_row=2):
        kolor = KOLOR_RYZYKA.get(wiersz[i_ryz - 1].value)
        if kolor:
            wiersz[i_ryz - 1].fill = PatternFill("solid", fgColor=kolor)

    ws2 = wb.create_sheet("Przebiegi")
    _arkusz(ws2, ["ID", "Plan", "Rodzaj", "Cel", "Uruchomił", "Start", "Koniec", "Kod wyjścia", "Ocena", "Opis oceny",
                  "Zatrzymanie", "Autoryzacja", "Obraz (Id)"],
            [[p["id"], p["plan"], p["rodzaj"], p["cel"], p["uruchomil"], lokalny(p["start"]), lokalny(p["koniec"]),
              p["kod"], p["ocena"], p["ocena_opis"], p["zatrzymanie"], p["autoryzacja_id"], (p["obraz_id"] or "")[:19]]
             for p in prz],
            [6, 9, 10, 30, 12, 17, 17, 10, 20, 60, 22, 11, 22])

    ws3 = wb.create_sheet("Instrukcja")
    for linia in [
        "Rejestr podatności – eksport z GapTally ZAP Panel.",
        "Alert ZAP to wynik narzędzia: przed uznaniem za podatność wymaga oceny (kolumna 'Status walidacji').",
        "Brak alertu nie dowodzi braku podatności.",
        "Status walidacji: do oceny / potwierdzona / fałszywy alarm. Status: otwarta / w naprawie / niezweryfikowane / nie wykryto ponownie / naprawiona / odroczona / zaakceptowana / zamknięta.",
        "Daty i godziny: czas polski (Europe/Warsaw).",
    ]:
        ws3.append([linia])
    ws3.column_dimensions["A"].width = 120
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def bez_formul(v) -> str:
    """Komórka CSV: wartość zaczynająca się od = + - @ (albo tabulatora, CR) dostaje apostrof, żeby arkusz nie wykonał formuły."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def csv_rejestr(projekt: int = 1) -> bytes:
    """Rejestr jako CSV (UTF-8 z BOM, separator średnik – otwiera się poprawnie w polskim Excelu,
    importuje się do Jiry i innych narzędzi). Wartości zaczynające się od = + - @ dostają apostrof."""
    import csv
    with baza() as con:
        rej = _z_priorytetem(con.execute("SELECT * FROM rejestr WHERE projekt_id=? ORDER BY id", (projekt,)).fetchall(), projekt)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow([k[0] for k in KOLUMNY])
    for r in rej:
        wiersz = []
        for _, k, _ in KOLUMNY:
            v = r[k]
            if k in ("wykryto", "zmieniono", "zamknieto"):
                v = lokalny(v)
            v = "" if v is None else str(v)
            if v[:1] in ("=", "+", "-", "@", "\t", "\r"):
                v = "'" + v
            wiersz.append(v)
        w.writerow(wiersz)
    return ("﻿" + buf.getvalue()).encode("utf-8")
