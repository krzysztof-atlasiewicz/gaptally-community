# SPDX-License-Identifier: AGPL-3.0-only
"""Raport końcowy z audytu (1.0.0-rc3): jeden dokument za cały projekt, złożony z rejestru podatności, autoryzacji,
zakresów i przebiegów. PDF w szablonie raportu z przebiegu i DOCX do edycji przed wysłaniem klientowi.

Ustalenie = pozycje rejestru tej samej reguły (plugin_id, a dla importów nazwa) i tego samego ryzyka; wystąpienia to
poszczególne adresy. Fałszywe alarmy są tylko policzone. Pozycje „do oceny” trafiają do raportu jako niezweryfikowane,
chyba że autor raportu zostawi tylko potwierdzone. Bez sekretów: poświadczenia celów nie są w bazie panelu.
"""
import io
import json
from collections import Counter

from fpdf.enums import XPos, YPos

from . import cve, moduly, opisy_pl
from .czas import STREFA, lokalny, teraz_utc
from .db import baza
from .plany import PROFILE as _PROFILE
from .raport_pdf import INK, JASNY, KOLORY, LINIA, POZIOMY, SZARY, TLA, ZOLTY, Raport, _naglowek_tabeli, skroc, t

RYZYKA = ("Wysokie", "Średnie", "Niskie", "Informacyjne")
ZAMKNIETE = ("naprawiona", "zamknięta")
TYTUL = "Raport końcowy z audytu bezpieczeństwa aplikacji"


# ------------------------------------------------------------------ ustawienia raportu projektu
def ustawienia(projekt_id: int) -> dict:
    with baza() as con:
        r = con.execute("SELECT * FROM raport_koncowy WHERE projekt_id=?", (projekt_id,)).fetchone()
    if not r:
        return {"tytul": TYTUL, "wnioski": "", "do_oceny": 1, "zmienil": None, "zmieniono": None}
    return dict(r)


def zapisz_ustawienia(projekt_id: int, tytul: str, wnioski: str, do_oceny: bool, kto: str, kiedy: str):
    with baza() as con:
        con.execute("INSERT INTO raport_koncowy (projekt_id, tytul, wnioski, do_oceny, zmienil, zmieniono) VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(projekt_id) DO UPDATE SET tytul=excluded.tytul, wnioski=excluded.wnioski, "
                    "do_oceny=excluded.do_oceny, zmienil=excluded.zmienil, zmieniono=excluded.zmieniono",
                    (projekt_id, (tytul.strip() or TYTUL)[:200], wnioski.strip()[:20000], 1 if do_oceny else 0, kto, kiedy))


# ------------------------------------------------------------------ dane
def _stan_ustalenia(statusy: Counter) -> str:
    n = sum(statusy.values())
    zam = sum(statusy[s] for s in ZAMKNIETE)
    if zam == n:
        return "naprawione"
    if statusy["zaakceptowana"] + zam == n:
        return "ryzyko zaakceptowane" if not zam else "naprawione częściowo, reszta zaakceptowana"
    if zam:
        return "naprawione częściowo"
    if statusy["w naprawie"]:
        return "w naprawie"
    return "otwarte"


def _cve_ustalenia(poz: list, dane_radar: dict) -> str:
    """CVE wystąpień z priorytetem z Radaru Podatności, najpilniejsze najpierw (najwyżej 8)."""
    cves = sorted({c for p in poz for c in cve.lista(p.get("cve"))})
    if not cves:
        return ""
    cves.sort(key=lambda c: (moduly.cve_ranga(c, dane_radar), c))
    opisy = ["%s (%s%s)" % (c, dane_radar[c]["etykieta"], ": " + ", ".join(dane_radar[c]["podstawa"]) if dane_radar[c]["podstawa"] else "")
             if c in dane_radar else c for c in cves[:8]]
    return ", ".join(opisy) + (" i %d kolejnych" % (len(cves) - 8) if len(cves) > 8 else "")


def dane(projekt_id: int, do_oceny: bool | None = None) -> dict:
    ust = ustawienia(projekt_id)
    if do_oceny is None:
        do_oceny = bool(ust["do_oceny"])
    with baza() as con:
        pr = con.execute("SELECT * FROM projekty WHERE id=?", (projekt_id,)).fetchone()
        rej = [dict(r) for r in con.execute("SELECT * FROM rejestr WHERE projekt_id=? ORDER BY id", (projekt_id,))]
        autor = [dict(r) for r in con.execute("SELECT * FROM autoryzacje WHERE projekt_id=? ORDER BY od", (projekt_id,))]
        zakresy = [dict(r) for r in con.execute(
            "SELECT * FROM zakresy WHERE id IN (SELECT MAX(id) FROM zakresy WHERE projekt_id=? GROUP BY nazwa) ORDER BY nazwa",
            (projekt_id,))]
        przeb = [dict(r) for r in con.execute(
            "SELECT * FROM przebiegi WHERE projekt_id=? AND status='zakonczony' ORDER BY id", (projekt_id,))]
    uzyte = {p["autoryzacja_id"] for p in przeb if p.get("autoryzacja_id")}
    autor_uzyte = [a for a in autor if a["id"] in uzyte]
    dokumenty = sorted({a["dokument"] for a in autor_uzyte})
    falszywe = [r for r in rej if r["walidacja"] == "fałszywy alarm"]
    niezw = [r for r in rej if r["walidacja"] == "do oceny"]
    brane = [r for r in rej if r["walidacja"] == "potwierdzona" or (do_oceny and r["walidacja"] == "do oceny")]

    grupy: dict = {}
    for r in brane:
        ryz = r["ryzyko"] if r["ryzyko"] in RYZYKA else "Informacyjne"
        klucz = (r["plugin_id"] or "n:" + r["nazwa"], ryz)
        grupy.setdefault(klucz, []).append(r)
    ustalenia = []
    dane_radar = moduly.cve_dane(projekt_id)
    for (pid, ryz), poz in grupy.items():
        o = opisy_pl.OPISY.get(str(poz[0]["plugin_id"] or ""))
        nazwa, opis, rozw = o if o else (poz[0]["nazwa"], poz[0]["opis"], poz[0]["rozwiazanie"])
        statusy = Counter(p["status"] for p in poz)
        terminy = sorted(p["termin"] for p in poz if p["termin"])
        retesty = sorted(p["retest"] for p in poz if p["retest"])
        ustalenia.append({
            "nazwa": nazwa, "nazwa_zap": poz[0]["nazwa"] if o else None, "ryzyko": ryz, "plugin_id": poz[0]["plugin_id"],
            "cwe": next((p["cwe"] for p in poz if p["cwe"] and p["cwe"] not in ("-1", "0")), None),
            "opis": opis or "", "rozwiazanie": rozw or "", "wystapienia": poz,
            "otwarte": sum(1 for p in poz if p["status"] not in ZAMKNIETE and p["status"] != "zaakceptowana"),
            "naprawione": sum(statusy[s] for s in ZAMKNIETE), "zaakceptowane": statusy["zaakceptowana"],
            "stan": _stan_ustalenia(statusy), "niezweryfikowane": sum(1 for p in poz if p["walidacja"] == "do oceny"),
            "odpowiedzialni": sorted({p["odpowiedzialny"] for p in poz if p["odpowiedzialny"]}),
            "termin": terminy[0] if terminy else None, "retest": retesty[-1] if retesty else None,
            "cele": sorted({p["cel"] for p in poz if p["cel"]}),
            "cve": _cve_ustalenia(poz, dane_radar),
        })
    ustalenia.sort(key=lambda u: (RYZYKA.index(u["ryzyko"]), -len(u["wystapienia"]), u["nazwa"]))
    for i, u in enumerate(ustalenia, 1):
        u["nr"] = "U-%02d" % i

    licz = {k: {"ustalenia": 0, "wystapienia": 0, "otwarte": 0, "naprawione": 0} for k in RYZYKA}
    for u in ustalenia:
        lk = licz[u["ryzyko"]]
        lk["ustalenia"] += 1
        lk["wystapienia"] += len(u["wystapienia"])
        lk["otwarte"] += u["otwarte"]
        lk["naprawione"] += u["naprawione"]
    najwyzsze_otwarte = next((k for k in ("Wysokie", "Średnie", "Niskie") if licz[k]["otwarte"]), None)
    najwyzsze = next((k for k in ("Wysokie", "Średnie", "Niskie") if licz[k]["ustalenia"]), None)
    okres = (przeb[0]["start"], przeb[-1]["koniec"] or przeb[-1]["start"]) if przeb else None
    return {"projekt": dict(pr) if pr else {"nazwa": "—"}, "ust": ust, "do_oceny": do_oceny, "ustalenia": ustalenia,
            "licz": licz, "falszywe": len(falszywe), "niezweryfikowane": len(niezw), "wszystkie": len(rej),
            "autoryzacje": autor_uzyte, "autoryzacje_inne": len(autor) - len(autor_uzyte), "dokumenty": dokumenty,
            "zakresy": zakresy, "przebiegi": przeb, "okres": okres,
            "plany": Counter(p["plan"] for p in przeb), "najwyzsze": najwyzsze, "najwyzsze_otwarte": najwyzsze_otwarte}


def _podstawa(d: dict) -> str:
    if not d["autoryzacje"]:
        return "—"
    dok = d["dokumenty"]
    return "%d %s z przebiegami; dokumenty zgody: %s" % (
        len(d["autoryzacje"]), "autoryzacja" if len(d["autoryzacje"]) == 1 else "autoryzacji",
        ", ".join(dok[:5]) + (" i %d innych" % (len(dok) - 5) if len(dok) > 5 else ""))


def podsumowanie_tekst(d: dict) -> list[str]:
    """Akapity podsumowania dla kierownictwa, wspólne dla PDF i DOCX."""
    L = d["licz"]
    n_u = sum(v["ustalenia"] for v in L.values())
    n_w = sum(v["wystapienia"] for v in L.values())
    okres = ("w okresie %s – %s" % (lokalny(d["okres"][0])[:10], lokalny(d["okres"][1])[:10])) if d["okres"] else "bez zakończonych przebiegów"
    n_c = len(d["zakresy"])
    cele = ("cel %s" % d["zakresy"][0]["url"]) if n_c == 1 else ("%d cele (lista w części 2)" % n_c if n_c in (2, 3, 4) else
                                                                   "%d celów (lista w części 2)" % n_c)
    plany = ", ".join("%s: %d" % (k, v) for k, v in sorted(d["plany"].items())) or "brak"
    a = ["Audyt objął %s %s. Wykonano %d przebiegów skanera (%s). Zespół przeanalizował %d alertów narzędzia; %d uznano za "
         "fałszywe alarmy." % (cele, okres, len(d["przebiegi"]), plany, d["wszystkie"], d["falszywe"])]
    if n_u:
        a.append("Raport opisuje %d ustaleń w %d miejscach aplikacji: wysokie %d, średnie %d, niskie %d, informacyjne %d. "
                 "Otwarte pozostaje %d wystąpień, naprawiono %d." % (
                     n_u, n_w, L["Wysokie"]["ustalenia"], L["Średnie"]["ustalenia"], L["Niskie"]["ustalenia"],
                     L["Informacyjne"]["ustalenia"], sum(v["otwarte"] for v in L.values()), sum(v["naprawione"] for v in L.values())))
    else:
        a.append("Raport nie zawiera ustaleń: żaden alert nie został potwierdzony jako podatność.")
    pilne = [u["nazwa"] for u in d["ustalenia"] if u["ryzyko"] == "Wysokie" and u["otwarte"]]
    if pilne:
        a.append("Najpilniejsze do naprawy: " + "; ".join(pilne) + ". Rekomendujemy naprawę przed kolejnym wydaniem i ponowny test.")
    if d["do_oceny"] and d["niezweryfikowane"]:
        a.append("%d alertów nie zostało jeszcze ocenionych przez zespół; w raporcie są oznaczone jako niezweryfikowane." % d["niezweryfikowane"])
    return a


# ------------------------------------------------------------------ PDF
class RaportKoncowy(Raport):
    def header(self):
        if self.page_no() == 1:
            return
        self.set_font("Manrope", "B", 8)
        self.set_text_color(*SZARY)
        self.set_xy(18, 9)
        self.cell(0, 5, t("GapTally ZAP · Raport końcowy z audytu · " + self.cel), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_fill_color(*ZOLTY)
        self.rect(18, 15, 174, 0.8, style="F")
        self.set_y(20)


def _tabela(pdf, szer, wiersze, rozmiar=7.8):
    pdf.set_fill_color(255, 255, 255)
    with pdf.table(cell_fill_mode="NONE", col_widths=szer, text_align="LEFT", line_height=4.4, padding=1,
                   headings_style=_naglowek_tabeli(), first_row_as_headings=True, wrapmode="CHAR",
                   borders_layout="HORIZONTAL_LINES") as tab:
        pdf.set_font("Manrope", "", rozmiar)
        pdf.set_text_color(*INK)
        for w in wiersze:
            r = tab.row()
            for k in w:
                r.cell(t(k))
    pdf.ln(3)


def pdf(d: dict, kto: str) -> bytes:
    pr = d["projekt"]
    nazwa = pr["nazwa"] + (" (%s)" % pr["klient"] if pr.get("klient") else "")
    doc = RaportKoncowy(pr["nazwa"])
    doc.set_title(t(d["ust"]["tytul"] + " – " + pr["nazwa"]))
    doc.add_page()
    doc.set_fill_color(*ZOLTY)
    doc.rect(0, 0, 210, 92, style="F")
    doc.set_fill_color(*INK)
    doc.rect(18, 20, 14, 14, style="F")
    doc.set_font("Manrope", "B", 15)
    doc.set_text_color(*ZOLTY)
    doc.set_xy(18, 21.5)
    doc.cell(14, 11, "G", align="C")
    doc.set_text_color(*INK)
    doc.set_xy(36, 21)
    doc.set_font("Manrope", "B", 16)
    doc.cell(0, 7, "GapTally", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_x(36)
    doc.set_font("Manrope", "", 9)
    doc.cell(0, 5, t("ZAP Panel · testy bezpieczeństwa aplikacji www"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_xy(18, 48)
    doc.set_font("Manrope", "B", 22)
    doc.multi_cell(174, 10, t(d["ust"]["tytul"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
    doc.set_font("Manrope", "", 12)
    doc.multi_cell(174, 7, t(nazwa), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    poziom, opis_poziomu = POZIOMY[d["najwyzsze_otwarte"]]
    kol = KOLORY.get(d["najwyzsze_otwarte"], (17, 102, 58))
    doc.set_fill_color(*kol)
    doc.rect(18, 104, 174, 22, style="F")
    doc.set_xy(24, 107)
    doc.set_text_color(255, 255, 255)
    doc.set_font("Manrope", "B", 8)
    doc.cell(0, 4, t("POZIOM RYZYKA OTWARTYCH USTALEŃ"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_x(24)
    doc.set_font("Manrope", "B", 15)
    doc.cell(0, 8, t(poziom), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_x(24)
    doc.set_font("Manrope", "", 8.5)
    doc.cell(0, 4, t(opis_poziomu if d["najwyzsze_otwarte"] else "Brak otwartych ustaleń o ryzyku wyższym niż informacyjne."),
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_y(136)
    meta = [("Projekt", nazwa),
            ("Okres audytu", ("%s – %s (czas polski)" % (lokalny(d["okres"][0]), lokalny(d["okres"][1]))) if d["okres"] else "—"),
            ("Cele", "\n".join(z["url"] for z in d["zakresy"]) or "—"),
            ("Podstawa", _podstawa(d)),
            ("Narzędzie", "OWASP ZAP (Automation Framework), uruchamiany przez GapTally ZAP Panel"),
            ("Wygenerowano", "%s, %s" % (teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), kto))]
    doc.kv(meta, szer=36)

    # 1. podsumowanie
    doc.add_page()
    doc.h1("1. Podsumowanie dla kierownictwa")
    if d["ust"]["wnioski"]:
        doc.h2("Wnioski audytora")
        for ak in d["ust"]["wnioski"].split("\n\n"):
            doc.akapit(ak.strip(), 10)
        doc.h2("Wyniki w liczbach")
    for ak in podsumowanie_tekst(d):
        doc.akapit(ak, 10)
    L = d["licz"]
    _tabela(doc, (40, 30, 34, 34, 36), [("Ryzyko", "Ustalenia", "Wystąpienia", "Otwarte", "Naprawione")] +
            [(k, str(L[k]["ustalenia"]), str(L[k]["wystapienia"]), str(L[k]["otwarte"]), str(L[k]["naprawione"])) for k in RYZYKA])
    doc.akapit("Zastrzeżenie: test automatyczny wykrywa typowe klasy podatności, ale nie zastępuje ręcznego testu penetracyjnego "
               "(logika biznesowa, uprawnienia, łańcuchy ataków). Brak ustalenia nie dowodzi braku podatności.", 8.5, SZARY)

    # 2. zakres
    doc.h1("2. Zakres i podstawa audytu")
    doc.h2("Autoryzacje, w których wykonano przebiegi")
    if d["autoryzacje"]:
        _tabela(doc, (10, 40, 16, 56, 52), [("Nr", "Dokument zgody", "Tryb", "Okno", "Zatwierdził / plik zgody (SHA-256)")] +
                [(str(a["id"]), a["dokument"], a["tryb"], "%s – %s" % (lokalny(a["od"]), lokalny(a["do"])),
                  a["zatwierdzil"] + ("; " + a["zalacznik_sha"][:16] + "…" if a.get("zalacznik_sha") else "") +
                  ("; unieważniona" if a.get("uniewazniona") else "")) for a in d["autoryzacje"]])
    else:
        doc.akapit("Brak przebiegów wykonanych w ramach autoryzacji.", 9.5)
    if d["autoryzacje_inne"]:
        doc.akapit("Pozostałe autoryzacje projektu bez wykonanych przebiegów: %d (lista w panelu)." % d["autoryzacje_inne"], 8.5, SZARY)
    doc.h2("Cele i wyłączenia")
    for z in d["zakresy"]:
        wyl = json.loads(z["wylaczenia"] or "[]")
        doc.kv([("Cel", "%s: %s" % (z.get("nazwa") or "", z["url"])), ("Dozwolony zakres", z["prefiks"]),
                ("Wyłączenia", "\n".join(wyl) if wyl else "brak"),
                ("Logowanie", "tak (konto testowe, dane tylko na serwerze skanującym)" if z.get("logowanie") else "nie")], szer=36)
        doc.ln(1)
    doc.h2("Przebiegi skanera")
    if d["przebiegi"]:
        prof = {k: v["nazwa"] for k, v in _PROFILE.items()}
        _tabela(doc, (12, 20, 26, 54, 62), [("Nr", "Plan", "Profil", "Czas", "Ocena techniczna")] +
                [(str(p["id"]), p["plan"], prof.get(p.get("profil") or "standardowy", p.get("profil") or ""),
                  "%s – %s" % (lokalny(p["start"]), lokalny(p["koniec"])[11:] if p["koniec"] else "—"),
                  (p["ocena"] or "").replace("_", " ")) for p in d["przebiegi"][-40:]])
        if len(d["przebiegi"]) > 40:
            doc.akapit("Pokazano 40 ostatnich z %d przebiegów; pełna lista w panelu." % len(d["przebiegi"]), 8, SZARY)
    else:
        doc.akapit("Brak zakończonych przebiegów.", 9.5)

    # 3. ustalenia
    doc.h1("3. Ustalenia")
    if not d["ustalenia"]:
        doc.akapit("Brak ustaleń.", 10)
    for u in d["ustalenia"]:
        if doc.get_y() > 230:
            doc.add_page()
        y = doc.get_y()
        doc.set_fill_color(*TLA.get(u["ryzyko"], JASNY))
        doc.rect(18, y, 174, 9, style="F")
        doc.set_fill_color(*KOLORY.get(u["ryzyko"], SZARY))
        doc.rect(18, y, 1.5, 9, style="F")
        doc.set_xy(22, y + 2)
        w = doc.znacznik(u["ryzyko"])
        doc.set_xy(22 + w + 2, y + 1.8)
        doc.set_font("Manrope", "B", 10)
        doc.set_text_color(*INK)
        doc.cell(150 - w, 5.4, t("%s %s" % (u["nr"], skroc(u["nazwa"], 85))))
        doc.set_y(y + 11)
        doc.set_font("Manrope", "", 8)
        doc.set_text_color(*SZARY)
        doc.multi_cell(0, 4, t("Stan: %s · wystąpienia: %d (otwarte %d, naprawione %d) · CWE-%s%s%s" % (
            u["stan"], len(u["wystapienia"]), u["otwarte"], u["naprawione"], u["cwe"] or "?",
            " · niezweryfikowane: %d" % u["niezweryfikowane"] if u["niezweryfikowane"] else "",
            " · reguła ZAP %s" % u["plugin_id"] if u["plugin_id"] else "")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        doc.ln(1)
        doc.akapit(skroc(u["opis"], 900), 8.8, INK, 1)
        doc.set_font("Manrope", "B", 8.8)
        doc.set_text_color(*INK)
        doc.cell(0, 4.6, t("Zalecenie"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        doc.akapit(skroc(u["rozwiazanie"], 900) or "—", 8.8, INK, 1.5)
        obs = []
        if u["odpowiedzialni"]:
            obs.append("odpowiedzialni: " + ", ".join(u["odpowiedzialni"]))
        if u["termin"]:
            obs.append("termin naprawy: " + u["termin"])
        if u["retest"]:
            obs.append("ostatni retest: " + u["retest"])
        if obs:
            doc.akapit("; ".join(obs) + ".", 8.3, SZARY, 1)
        if u["cve"]:
            doc.akapit("CVE i priorytet według Radaru Podatności: %s." % skroc(u["cve"], 700), 8.3, SZARY, 1)
        _tabela(doc, (14, 98, 30, 32), [("Metoda", "Adres", "Parametr", "Stan")] +
                [(p["metoda"] or "", skroc(p["url"], 160), skroc(p["parametr"] or "", 40),
                  "#%d %s%s" % (p["id"], p["status"], ", do oceny" if p["walidacja"] == "do oceny" else ""))
                 for p in u["wystapienia"][:10]], 7.4)
        if len(u["wystapienia"]) > 10:
            doc.akapit("… oraz %d kolejnych wystąpień (pełna lista w rejestrze, eksport XLSX)." % (len(u["wystapienia"]) - 10), 7.5, SZARY, 1)
        doc.ln(2)

    # 4. stan poprawek
    doc.h1("4. Stan poprawek")
    if d["ustalenia"]:
        _tabela(doc, (14, 66, 22, 18, 18, 36), [("Nr", "Ustalenie", "Ryzyko", "Otwarte", "Napraw.", "Termin / retest")] +
                [(u["nr"], skroc(u["nazwa"], 70), u["ryzyko"], str(u["otwarte"]), str(u["naprawione"]),
                  "%s / %s" % (u["termin"] or "—", u["retest"] or "—")) for u in d["ustalenia"]])
    doc.akapit("Stan pochodzi z rejestru podatności panelu na dzień wygenerowania raportu. Naprawa potwierdzana jest ponownym "
               "przebiegiem skanera (retest) i porównaniem wyników.", 8.5, SZARY)
    doc.h1("Załącznik: poziomy ryzyka")
    for k, opis in (("Wysokie", "Możliwe przejęcie danych, kont lub sesji użytkowników; zwykle łatwe do wykorzystania."),
                    ("Średnie", "Słabość ułatwiająca atak lub obniżająca poziom ochrony; wykorzystanie wymaga dodatkowych warunków."),
                    ("Niskie", "Niedociągnięcie konfiguracji o ograniczonym wpływie; usuwane w ramach utrzymania."),
                    ("Informacyjne", "Obserwacja bez bezpośredniego wpływu na bezpieczeństwo; przydatna przy przeglądzie.")):
        y = doc.get_y()
        w = doc.znacznik(k, 18, y)
        doc.set_xy(18 + max(w, 26) + 3, y)
        doc.set_font("Manrope", "", 9)
        doc.set_text_color(*INK)
        doc.multi_cell(0, 5, t(opis), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        doc.ln(1.5)
    doc.set_draw_color(*LINIA)
    return bytes(doc.output())


# ------------------------------------------------------------------ DOCX
def docx(d: dict, kto: str) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.shared import Pt, RGBColor

    pr = d["projekt"]
    nazwa = pr["nazwa"] + (" (%s)" % pr["klient"] if pr.get("klient") else "")
    doc = Document()
    styl = doc.styles["Normal"]
    styl.font.name = "Calibri"
    styl.font.size = Pt(10.5)
    doc.core_properties.title = d["ust"]["tytul"] + " – " + pr["nazwa"]
    doc.core_properties.author = "GapTally ZAP Panel"

    def tabela(naglowek, wiersze):
        tab = doc.add_table(rows=1, cols=len(naglowek))
        tab.style = "Light Grid Accent 1"
        tab.alignment = WD_TABLE_ALIGNMENT.LEFT
        for i, h in enumerate(naglowek):
            tab.rows[0].cells[i].text = h
        for w in wiersze:
            komorki = tab.add_row().cells
            for i, v in enumerate(w):
                komorki[i].text = str(v)
        doc.add_paragraph()

    doc.add_heading(d["ust"]["tytul"], 0)
    doc.add_paragraph(nazwa)
    p = doc.add_paragraph()
    r = p.add_run("Poziom ryzyka otwartych ustaleń: " + POZIOMY[d["najwyzsze_otwarte"]][0])
    r.bold = True
    if d["najwyzsze_otwarte"]:
        r.font.color.rgb = RGBColor(*KOLORY[d["najwyzsze_otwarte"]])
    tabela(("Pole", "Wartość"), [
        ("Okres audytu", ("%s – %s" % (lokalny(d["okres"][0]), lokalny(d["okres"][1]))) if d["okres"] else "—"),
        ("Cele", ", ".join(z["url"] for z in d["zakresy"]) or "—"),
        ("Podstawa", _podstawa(d)),
        ("Narzędzie", "OWASP ZAP (Automation Framework), GapTally ZAP Panel"),
        ("Wygenerowano", "%s, %s" % (teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), kto))])

    doc.add_heading("1. Podsumowanie dla kierownictwa", 1)
    if d["ust"]["wnioski"]:
        doc.add_heading("Wnioski audytora", 2)
        for ak in d["ust"]["wnioski"].split("\n\n"):
            doc.add_paragraph(ak.strip())
        doc.add_heading("Wyniki w liczbach", 2)
    for ak in podsumowanie_tekst(d):
        doc.add_paragraph(ak)
    L = d["licz"]
    tabela(("Ryzyko", "Ustalenia", "Wystąpienia", "Otwarte", "Naprawione"),
           [(k, L[k]["ustalenia"], L[k]["wystapienia"], L[k]["otwarte"], L[k]["naprawione"]) for k in RYZYKA])
    doc.add_paragraph("Zastrzeżenie: test automatyczny wykrywa typowe klasy podatności, ale nie zastępuje ręcznego testu "
                      "penetracyjnego. Brak ustalenia nie dowodzi braku podatności.").runs[0].italic = True

    doc.add_heading("2. Zakres i podstawa audytu", 1)
    doc.add_heading("Autoryzacje, w których wykonano przebiegi", 2)
    tabela(("Nr", "Dokument zgody", "Tryb", "Okno", "Zatwierdził", "Plik zgody (SHA-256)"),
           [(a["id"], a["dokument"], a["tryb"], "%s – %s" % (lokalny(a["od"]), lokalny(a["do"])), a["zatwierdzil"],
             a.get("zalacznik_sha") or "—") for a in d["autoryzacje"]])
    doc.add_heading("Cele i wyłączenia", 2)
    tabela(("Cel", "Adres", "Zakres", "Wyłączenia"),
           [(z.get("nazwa") or "", z["url"], z["prefiks"], ", ".join(json.loads(z["wylaczenia"] or "[]")) or "brak") for z in d["zakresy"]])
    doc.add_heading("Przebiegi skanera", 2)
    tabela(("Nr", "Plan", "Start", "Koniec", "Ocena"),
           [(p["id"], p["plan"], lokalny(p["start"]), lokalny(p["koniec"]) if p["koniec"] else "—", (p["ocena"] or "").replace("_", " "))
            for p in d["przebiegi"][-40:]])

    doc.add_heading("3. Ustalenia", 1)
    if not d["ustalenia"]:
        doc.add_paragraph("Brak ustaleń.")
    for u in d["ustalenia"]:
        doc.add_heading("%s [%s] %s" % (u["nr"], u["ryzyko"], u["nazwa"]), 2)
        doc.add_paragraph("Stan: %s. Wystąpienia: %d (otwarte %d, naprawione %d). CWE-%s.%s" % (
            u["stan"], len(u["wystapienia"]), u["otwarte"], u["naprawione"], u["cwe"] or "?",
            " Niezweryfikowane: %d." % u["niezweryfikowane"] if u["niezweryfikowane"] else ""))
        doc.add_paragraph(u["opis"])
        p = doc.add_paragraph()
        p.add_run("Zalecenie: ").bold = True
        p.add_run(u["rozwiazanie"] or "—")
        if u["cve"]:
            doc.add_paragraph("CVE i priorytet według Radaru Podatności: %s." % u["cve"])
        tabela(("Metoda", "Adres", "Parametr", "Stan"),
               [(w["metoda"] or "", w["url"], w["parametr"] or "", "#%d %s" % (w["id"], w["status"])) for w in u["wystapienia"][:25]])

    doc.add_heading("4. Stan poprawek", 1)
    tabela(("Nr", "Ustalenie", "Ryzyko", "Otwarte", "Naprawione", "Termin", "Retest"),
           [(u["nr"], u["nazwa"], u["ryzyko"], u["otwarte"], u["naprawione"], u["termin"] or "—", u["retest"] or "—")
            for u in d["ustalenia"]])
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
