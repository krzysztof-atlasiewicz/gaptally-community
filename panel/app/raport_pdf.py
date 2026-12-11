# SPDX-License-Identifier: AGPL-3.0-only
"""Raport PDF w szablonie GapTally: strona tytułowa, podsumowanie dla zarządu, zakres i metoda,
wyniki szczegółowe, stan rejestru. Dane wyłącznie z raportu JSON ZAP i bazy panelu (bez sekretów)."""
import json
import os
import re

from fontTools.ttLib import TTFont
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from . import opisy_pl, uslugi
from .plany import PROFILE as _PROFILE
from .czas import STREFA, lokalny, teraz_utc
from .db import baza

PROFILE_NAZWY = {k: v["nazwa"] for k, v in _PROFILE.items()}

FONTY = os.environ.get("GTZ_FONTY_PDF", os.path.join(os.path.dirname(__file__), "fonty_pdf"))
INK = (16, 20, 24)
SZARY = (90, 98, 108)
JASNY = (244, 246, 248)
LINIA = (220, 224, 230)
ZOLTY = (255, 216, 74)
KOLORY = {"Wysokie": (176, 30, 24), "Średnie": (196, 98, 8), "Niskie": (148, 116, 0), "Informacyjne": (40, 96, 170)}
TLA = {"Wysokie": (253, 236, 235), "Średnie": (254, 243, 226), "Niskie": (255, 248, 214), "Informacyjne": (232, 241, 252)}
POZIOMY = {"Wysokie": ("WYSOKIE", "Wykryto podatności, które mogą pozwolić na przejęcie danych lub kont. Wymagana pilna reakcja."),
           "Średnie": ("UMIARKOWANE", "Wykryto słabości, które ułatwiają atak lub osłabiają ochronę. Zalecana naprawa w najbliższym cyklu."),
           "Niskie": ("NISKIE", "Wykryto drobne niedociągnięcia konfiguracji. Naprawa w ramach bieżącego utrzymania."),
           None: ("MINIMALNE", "Nie wykryto alertów o ryzyku wyższym niż informacyjne.")}
OPIS_PLANU = {"pasywny": "skan pasywny: przeszukanie aplikacji (crawler klasyczny i AJAX) i analiza odpowiedzi bez wysyłania ładunków ataku",
              "aktywny": "skan aktywny: jak pasywny oraz wysyłanie ładunków testowych (m.in. XSS, SQL Injection, wstrzyknięcia poleceń)"}

_CMAP = None


def _cmap():
    global _CMAP
    if _CMAP is None:
        _CMAP = set(TTFont(os.path.join(FONTY, "Manrope-Regular.ttf")).getBestCmap())
    return _CMAP


def t(s) -> str:
    """Tekst bezpieczny dla czcionki: bez znaków sterujących, znaki spoza czcionki zastąpione."""
    s = "" if s is None else str(s)
    s = s.replace("’", "'").replace("‘", "'").replace("“", "”").replace("…", "...")
    cm = _cmap()
    return "".join(c if (c == "\n" or (ord(c) >= 32 and ord(c) in cm)) else ("" if ord(c) < 32 else "?") for c in s)


def skroc(s: str, n: int) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[:n - 1].rsplit(" ", 1)[0] + "…"


# ------------------------------------------------------------------ dane
def dane_raportu(rdzen: str) -> dict:
    rap = uslugi.wczytaj_raport(rdzen)
    # 0.14: polskie nazwy, opisy i rekomendacje najczęstszych reguł (pozostałe: oryginalny tekst ZAP)
    rap["przetlumaczone"] = opisy_pl.przetlumacz(rap["alerty"])
    plan = rdzen.rsplit("-", 1)[1]
    g0 = next((g for g in uslugi.lista_raportow() if g["rdzen"] == rdzen), {})
    pid, projekt = g0.get("przebieg"), g0.get("projekt", 1)
    p = a = z = None
    with baza() as con:
        if pid:
            p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
            if p:
                a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (p["autoryzacja_id"],)).fetchone()
                z = con.execute("SELECT * FROM zakresy WHERE id=?", (p["zakres_id"],)).fetchone()
        rejestr = [dict(r) for r in con.execute("SELECT * FROM rejestr WHERE projekt_id=?", (projekt,))]
        pr = con.execute("SELECT * FROM projekty WHERE id=?", (projekt,)).fetchone()
    klucze = uslugi._klucze(rap)
    kl = {(k[0], k[1], k[2] or "", k[3] or "") for k in klucze}
    rej = [r for r in rejestr if (r["plugin_id"], r["url"], r["metoda"] or "", r["parametr"] or "") in kl]
    licz = {k: 0 for k in KOLORY}
    for al in rap["alerty"]:
        licz[al["ryzyko"]] = licz.get(al["ryzyko"], 0) + 1
    wyst = sum(len(al["instancje"]) or 1 for al in rap["alerty"])
    najwyzsze = next((k for k in ("Wysokie", "Średnie", "Niskie") if licz.get(k)), None)
    poprzednie = [g["rdzen"] for g in uslugi.lista_raportow(projekt) if "json" in g["pliki"] and g["rdzen"] < rdzen and g["plan"] == plan]
    por = uslugi.porownaj(poprzednie[0], rdzen) if poprzednie else None
    return {"rdzen": rdzen, "rap": rap, "plan": plan, "p": p, "a": a, "z": z, "rej": rej, "licz": licz, "wyst": wyst,
            "najwyzsze": najwyzsze, "poprzedni": poprzednie[0] if poprzednie else None, "por": por,
            "projekt": dict(pr) if pr else None}


def _data_raportu(rdzen: str) -> str:
    return "%s.%s.%s %s:%s" % (rdzen[8:10], rdzen[5:7], rdzen[0:4], rdzen[11:13], rdzen[13:15])


# ------------------------------------------------------------------ dokument
class Raport(FPDF):
    def __init__(self, cel: str):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.cel = cel
        self.add_font("Manrope", "", os.path.join(FONTY, "Manrope-Regular.ttf"))
        self.add_font("Manrope", "B", os.path.join(FONTY, "Manrope-Bold.ttf"))
        self.set_margins(18, 20, 18)
        self.set_auto_page_break(True, margin=20)
        self.set_title(t("Raport z testu bezpieczeństwa – " + cel))
        self.set_author("GapTally ZAP Panel")
        self.set_creator("GapTally ZAP Panel")

    def header(self):
        if self.page_no() == 1:
            return
        self.set_font("Manrope", "B", 8)
        self.set_text_color(*SZARY)
        self.set_xy(18, 9)
        self.cell(0, 5, t("GapTally ZAP · Raport z testu bezpieczeństwa · " + self.cel), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_fill_color(*ZOLTY)
        self.rect(18, 15, 174, 0.8, style="F")
        self.set_y(20)

    def footer(self):
        self.set_y(-13)
        self.set_font("Manrope", "", 7.5)
        self.set_text_color(*SZARY)
        self.cell(120, 5, t("Poufne: dokument dla właściciela celu i osób przez niego wskazanych."))
        self.cell(0, 5, t("Strona %d z {nb}" % self.page_no()), align="R")

    # pomocnicze
    def h1(self, tekst):
        if self.get_y() > 240:
            self.add_page()
        self.ln(2)
        self.set_font("Manrope", "B", 16)
        self.set_text_color(*INK)
        y = self.get_y()
        self.set_fill_color(*ZOLTY)
        self.rect(18, y + 1.5, 3, 7, style="F")
        self.set_x(24)
        self.cell(0, 10, t(tekst), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)

    def h2(self, tekst, kolor=INK):
        if self.get_y() > 255:
            self.add_page()
        self.set_font("Manrope", "B", 11)
        self.set_text_color(*kolor)
        self.multi_cell(0, 6, t(tekst), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def akapit(self, tekst, rozmiar=9.5, kolor=INK, odstep=2):
        self.set_font("Manrope", "", rozmiar)
        self.set_text_color(*kolor)
        self.multi_cell(0, rozmiar * 0.52, t(tekst), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(odstep)

    def kv(self, pary, szer=48):
        for k, v in pary:
            self.set_font("Manrope", "B", 9)
            self.set_text_color(*SZARY)
            y = self.get_y()
            self.multi_cell(szer, 5, t(k), new_x=XPos.RIGHT, new_y=YPos.TOP)
            self.set_font("Manrope", "", 9)
            self.set_text_color(*INK)
            self.multi_cell(0, 5, t(v), new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode="CHAR")
            self.set_y(max(self.get_y(), y + 5) + 1)

    def znacznik(self, ryzyko, x=None, y=None):
        kol = KOLORY.get(ryzyko, SZARY)
        self.set_font("Manrope", "B", 7.5)
        w = self.get_string_width(t(ryzyko.upper())) + 5
        if x is not None:
            self.set_xy(x, y)
        self.set_fill_color(*kol)
        self.set_text_color(255, 255, 255)
        self.cell(w, 5, t(ryzyko.upper()), fill=True, align="C")
        return w


def generuj(rdzen: str, kto: str) -> bytes:
    d = dane_raportu(rdzen)
    rap, p, a, z = d["rap"], d["p"], d["a"], d["z"]
    cel_nazwa = (z["nazwa"] if z and "nazwa" in z.keys() and z["nazwa"] else None) or \
        (re.sub(r"^https?://", "", rap["alerty"][0]["cel"]) if rap["alerty"] else rdzen)
    cel_url = z["url"] if z else (p["cel"] if p else "")
    pdf = Raport(cel_nazwa)
    pdf.add_page()

    # ---------------------------------------------------------- strona tytułowa
    pdf.set_fill_color(*ZOLTY)
    pdf.rect(0, 0, 210, 92, style="F")
    pdf.set_fill_color(*INK)
    pdf.rect(18, 20, 14, 14, style="F")
    pdf.set_font("Manrope", "B", 15)
    pdf.set_text_color(*ZOLTY)
    pdf.set_xy(18, 21.5)
    pdf.cell(14, 11, "G", align="C")
    pdf.set_text_color(*INK)
    pdf.set_xy(36, 21)
    pdf.set_font("Manrope", "B", 16)
    pdf.cell(0, 7, "GapTally", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(36)
    pdf.set_font("Manrope", "", 9)
    pdf.cell(0, 5, t("ZAP Panel · testy bezpieczeństwa aplikacji www"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_xy(18, 50)
    pdf.set_font("Manrope", "B", 24)
    pdf.multi_cell(174, 11, t("Raport z testu bezpieczeństwa aplikacji"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Manrope", "", 12)
    pdf.multi_cell(174, 7, t("%s · %s" % (cel_nazwa, cel_url)), new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode="CHAR")

    pdf.set_y(104)
    poziom, opis_poziomu = POZIOMY[d["najwyzsze"]]
    kol = KOLORY.get(d["najwyzsze"], (17, 102, 58))
    pdf.set_fill_color(*kol)
    pdf.rect(18, 104, 174, 22, style="F")
    pdf.set_xy(24, 107)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Manrope", "B", 8)
    pdf.cell(0, 4, t("OGÓLNY POZIOM RYZYKA"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(24)
    pdf.set_font("Manrope", "B", 15)
    pdf.cell(0, 8, t(poziom), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(24)
    pdf.set_font("Manrope", "", 8.5)
    pdf.cell(0, 4, t(opis_poziomu), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_y(136)
    meta = [("Data testu", _data_raportu(rdzen) + " (czas polski)"),
            ("Projekt", (d["projekt"]["nazwa"] + (" (%s)" % d["projekt"]["klient"] if d["projekt"].get("klient") else "")) if d.get("projekt") else "—"),
            ("Rodzaj testu", OPIS_PLANU.get(d["plan"], d["plan"]) + (
                ", profil %s" % PROFILE_NAZWY.get(p["profil"] or "standardowy", p["profil"]) if p and "profil" in p.keys() else "")),
            ("Narzędzie", ("OWASP ZAP %s (Automation Framework), uruchamiany przez GapTally ZAP Panel" % (rap["wersja_zap"] or ""))
             if p else "%s, raport zaimportowany do GapTally ZAP Panel" % rap["narzedzie"]),
            ("Przebieg", ("nr %d, %s – %s, ocena techniczna: %s" % (p["id"], lokalny(p["start"]), lokalny(p["koniec"])[11:] if p["koniec"] else "—",
                                                                   (p["ocena"] or "").replace("_", " "))) if p else "brak powiązanego przebiegu"),
            ("Raport źródłowy", rdzen + ".json")]
    if a:
        meta.append(("Autoryzacja", "nr %d, %s, okno %s – %s, zgoda: %s, zatwierdził: %s" % (
            a["id"], a["tryb"], lokalny(a["od"]), lokalny(a["do"]), a["dokument"], a["zatwierdzil"])))
        if "zalacznik_sha" in a.keys() and a["zalacznik_sha"]:
            meta.append(("Plik zgody (SHA-256)", a["zalacznik_sha"]))
    meta.append(("Wygenerowano", "%s, %s" % (teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), kto)))
    pdf.kv(meta, szer=40)

    # ---------------------------------------------------------- 1. podsumowanie
    pdf.add_page()
    pdf.h1("1. Podsumowanie dla zarządu")
    L = d["licz"]
    n_typow = sum(L.values())
    tekst = ("Automatyczny test (%s) aplikacji %s przeprowadzony %s wykazał %d %s alertów w %d miejscach: "
             "%d o ryzyku wysokim, %d średnim, %d niskim i %d informacyjnych.") % (
        d["plan"], cel_url, _data_raportu(rdzen), n_typow, "rodzaj" if n_typow == 1 else "rodzaje" if n_typow in (2, 3, 4) else "rodzajów",
        d["wyst"], L["Wysokie"], L["Średnie"], L["Niskie"], L["Informacyjne"])
    pdf.akapit(tekst, 10)
    if L["Wysokie"]:
        nazwy = sorted({al["nazwa"] for al in rap["alerty"] if al["ryzyko"] == "Wysokie"})
        pdf.akapit("Najpilniejsze: " + "; ".join(nazwy) + ". Te podatności mogą pozwolić na odczyt lub zmianę danych "
                   "użytkowników albo przejęcie ich sesji. Rekomendujemy naprawę przed kolejnym wydaniem i retest.", 10)
    if d["por"]:
        por = d["por"]
        nowe_w = sum(1 for w in por["nowe"] if w["ryzyko_kod"] == 3)
        pdf.akapit("Zmiana wobec poprzedniego testu tego samego rodzaju (%s): %d nowych wystąpień (w tym wysokie: %d), "
                   "%d wystąpień już niewykrywanych, %d bez zmian." % (_data_raportu(d["poprzedni"]), len(por["nowe"]), nowe_w,
                                                                       len(por["zniknely"]), len(por["bez_zmian"])), 10)
    else:
        pdf.akapit("To pierwszy test tego rodzaju w panelu: brak porównania z wcześniejszym wynikiem.", 10)

    # wykres słupkowy liczby rodzajów alertów
    pdf.ln(1)
    pdf.h2("Rodzaje alertów według ryzyka")
    maks = max(L.values()) or 1
    for k in ("Wysokie", "Średnie", "Niskie", "Informacyjne"):
        y = pdf.get_y()
        pdf.set_font("Manrope", "B", 9)
        pdf.set_text_color(*INK)
        pdf.set_xy(18, y)
        pdf.cell(30, 6, t(k))
        pdf.set_fill_color(*JASNY)
        pdf.rect(50, y + 0.8, 120, 4.4, style="F")
        if L[k]:
            pdf.set_fill_color(*KOLORY[k])
            pdf.rect(50, y + 0.8, max(2, 120 * L[k] / maks), 4.4, style="F")
        pdf.set_xy(173, y)
        pdf.cell(19, 6, str(L[k]), align="R")
        pdf.set_y(y + 7)
    pdf.ln(2)

    # stan rejestru
    rej = d["rej"]
    if rej:
        st = {}
        for r in rej:
            st[r["walidacja"]] = st.get(r["walidacja"], 0) + 1
        otw = sum(1 for r in rej if r["status"] in ("otwarta", "w naprawie", "niezweryfikowane") and r["walidacja"] != "fałszywy alarm")
        pdf.h2("Ocena wyników przez zespół")
        pdf.akapit("Rejestr podatności zawiera %d pozycji z tego raportu: potwierdzone %d, fałszywe alarmy %d, czekające na ocenę %d. "
                   "Otwarte lub w naprawie: %d." % (len(rej), st.get("potwierdzona", 0), st.get("fałszywy alarm", 0),
                                                     st.get("do oceny", 0), otw), 9.5)
    else:
        pdf.h2("Ocena wyników przez zespół")
        pdf.akapit("Wyniki z tego raportu nie zostały jeszcze dodane do rejestru podatności, więc nie są ocenione "
                   "(alert narzędzia nie jest jeszcze potwierdzoną podatnością).", 9.5)

    # rekomendacje
    pdf.h2("Rekomendacje")
    top = [al for al in rap["alerty"] if al["ryzyko"] in ("Wysokie", "Średnie", "Niskie")][:5]
    if top:
        for i, al in enumerate(top, 1):
            y = pdf.get_y()
            pdf.set_font("Manrope", "B", 9.5)
            pdf.set_text_color(*INK)
            pdf.cell(6, 5, "%d." % i)
            w = pdf.znacznik(al["ryzyko"])
            pdf.set_text_color(*INK)
            pdf.set_font("Manrope", "B", 9.5)
            pdf.set_x(24 + w + 2)
            pdf.multi_cell(0, 5, t(al["nazwa"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_x(24)
            pdf.set_font("Manrope", "", 9)
            pdf.multi_cell(0, 4.7, t(skroc(al["rozwiazanie"], 320) or "Zob. opis w części 3."), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1.5)
    else:
        pdf.akapit("Brak alertów wymagających działań naprawczych. Rekomendujemy utrzymanie cyklicznych testów.", 9.5)
    pdf.ln(1)
    pdf.akapit("Zastrzeżenie: test automatyczny wykrywa typowe klasy podatności, ale nie zastępuje ręcznego testu penetracyjnego "
               "(logika biznesowa, uprawnienia, łańcuchy ataków). Brak alertu nie dowodzi braku podatności."
               + (" Skan pasywny nie wysyła ładunków ataku, więc nie wykrywa m.in. XSS odbitego ani SQL Injection." if d["plan"] == "pasywny" else ""),
               8.5, SZARY)

    # ---------------------------------------------------------- 2. zakres i metoda
    pdf.h1("2. Zakres i metoda")
    zakres = [("Adres startowy", cel_url)]
    if z:
        zakres.append(("Dozwolony zakres", z["prefiks"] + "  (wszystko poza nim jest wyłączone w planie)"))
        wyl = json.loads(z["wylaczenia"] or "[]")
        zakres.append(("Wyłączenia", "\n".join(wyl) if wyl else "brak"))
        lg = json.loads(z["logowanie"]) if "logowanie" in z.keys() and z["logowanie"] else None
        zakres.append(("Logowanie do aplikacji", ("tak, formularzem (%s); dane konta testowego przechowywane wyłącznie na serwerze "
                                                  "skanującym, nie w panelu ani w raporcie" % lg["strona"]) if lg else "nie (tylko część publiczna)"))
    zakres.append(("Plan", OPIS_PLANU.get(d["plan"], d["plan"])))
    if p:
        zakres.append(("Wynik techniczny", "kod wyjścia %s; %s" % (p["kod"], p["ocena_opis"] or "")))
    pdf.kv(zakres, szer=44)
    pdf.akapit("Skan był możliwy wyłącznie w oknie ważnej autoryzacji właściciela celu; wykonawca poleceń zatrzymuje skan najpóźniej "
               "o końcu okna. Wszystkie działania (zapis zakresu, start, zakończenie, ocena wyników) są zapisane w dzienniku panelu.", 8.5, SZARY)

    # ---------------------------------------------------------- 3. wyniki
    pdf.h1("3. Wyniki szczegółowe")
    if not rap["alerty"]:
        pdf.akapit("Raport nie zawiera alertów.", 10)
    rej_klucze = {(r["plugin_id"], r["url"], r["metoda"] or "", r["parametr"] or ""): r for r in rej}
    for i, al in enumerate(rap["alerty"], 1):
        if pdf.get_y() > 235:
            pdf.add_page()
        y = pdf.get_y()
        pdf.set_fill_color(*TLA.get(al["ryzyko"], JASNY))
        pdf.rect(18, y, 174, 9, style="F")
        pdf.set_fill_color(*KOLORY.get(al["ryzyko"], SZARY))
        pdf.rect(18, y, 1.5, 9, style="F")
        pdf.set_xy(22, y + 2)
        w = pdf.znacznik(al["ryzyko"])
        pdf.set_xy(22 + w + 2, y + 1.8)
        pdf.set_font("Manrope", "B", 10)
        pdf.set_text_color(*INK)
        pdf.cell(150 - w, 5.4, t("3.%d %s" % (i, skroc(al["nazwa"], 90))))
        pdf.set_y(y + 11)
        pdf.set_font("Manrope", "", 8)
        pdf.set_text_color(*SZARY)
        pdf.cell(0, 4, t(("Reguła ZAP %s" + (" (" + skroc(al["nazwa_zap"], 50) + ")" if al.get("nazwa_zap") else "") + " · pewność: %s · CWE-%s · wystąpienia: %d") % (al["plugin_id"], al["pewnosc"], al["cwe"] or "?",
                                                                                     len(al["instancje"]) or al["liczba"])),
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        pdf.akapit(skroc(al["opis"], 900), 8.8, INK, 1)
        pdf.set_font("Manrope", "B", 8.8)
        pdf.set_text_color(*INK)
        pdf.cell(0, 4.6, t("Jak naprawić"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.akapit(skroc(al["rozwiazanie"], 900) or "—", 8.8, INK, 1.5)
        inst = al["instancje"][:8]
        if inst:
            # tabela dziedziczy bieżący kolor wypełnienia (po znaczniku ryzyka) - wiersze mają być białe
            pdf.set_fill_color(255, 255, 255)
            with pdf.table(cell_fill_mode="NONE",col_widths=(12, 100, 26, 36), text_align="LEFT", line_height=4.2, padding=1,
                           headings_style=_naglowek_tabeli(), first_row_as_headings=True, wrapmode="CHAR",
                           borders_layout="HORIZONTAL_LINES") as tab:
                pdf.set_font("Manrope", "", 7.5)
                pdf.set_text_color(*INK)
                r0 = tab.row()
                for k in ("Metoda", "Adres", "Parametr", "W rejestrze"):
                    r0.cell(t(k))
                for ins in inst:
                    rr = tab.row()
                    rr.cell(t(ins["metoda"]))
                    rr.cell(t(skroc(ins["url"], 160)))
                    rr.cell(t(skroc(ins["parametr"], 40)))
                    r = rej_klucze.get((al["plugin_id"], ins["url"], ins["metoda"] or "", ins["parametr"] or ""))
                    rr.cell(t("#%d %s, %s" % (r["id"], r["walidacja"], r["status"]) if r else "nie"))
            if len(al["instancje"]) > 8:
                pdf.akapit("… oraz %d kolejnych wystąpień (pełna lista w raporcie HTML/JSON)." % (len(al["instancje"]) - 8), 7.5, SZARY, 0)
        pdf.ln(4)

    # ---------------------------------------------------------- załącznik
    pdf.h1("Załącznik: poziomy ryzyka")
    for k, opis in (("Wysokie", "Możliwe przejęcie danych, kont lub sesji użytkowników; zwykle łatwe do wykorzystania."),
                    ("Średnie", "Słabość ułatwiająca atak lub obniżająca poziom ochrony; wykorzystanie wymaga dodatkowych warunków."),
                    ("Niskie", "Niedociągnięcie konfiguracji o ograniczonym wpływie; usuwane w ramach utrzymania."),
                    ("Informacyjne", "Obserwacja bez bezpośredniego wpływu na bezpieczeństwo; przydatna przy przeglądzie.")):
        y = pdf.get_y()
        w = pdf.znacznik(k, 18, y)
        pdf.set_xy(18 + max(w, 26) + 3, y)
        pdf.set_font("Manrope", "", 9)
        pdf.set_text_color(*INK)
        pdf.multi_cell(0, 5, t(opis), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1.5)
    pdf.akapit("Poziom ryzyka i pewność pochodzą z narzędzia OWASP ZAP. Ostateczną ocenę (potwierdzona / fałszywy alarm) "
               "nadaje zespół w rejestrze podatności.", 8.5, SZARY)
    return bytes(pdf.output())


def _naglowek_tabeli():
    from fpdf.fonts import FontFace
    return FontFace(family="Manrope", emphasis="BOLD", color=INK, fill_color=JASNY, size_pt=7.5)
