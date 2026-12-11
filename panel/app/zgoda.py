# SPDX-License-Identifier: AGPL-3.0-only
"""Zgoda generowana z panelu (1.0.0-rc4): dokument zgody na instalację maszyny audytu i skanowanie, wypełniony danymi
projektu (cele i wyłączenia z zakresów, tryb i okna, kontakty). Treść jak we wzorze docs/wzory/zgoda-na-skanowanie.md.

Panel tylko przygotowuje dokument: podpisany PDF wraca do autoryzacji (plik zgody z sumą SHA-256), a cele ze zgody
dopisuje administrator serwera poleceniem `gaptally cel-dodaj`. Kontrola zgodności pokazuje cele zgody, których nie ma na
liście dozwolonych celów wykonawcy.
"""
import io
import json

from fpdf.enums import XPos, YPos

from .czas import STREFA, teraz_utc
from .db import baza
from .raport_pdf import INK, SZARY, ZOLTY, Raport, _naglowek_tabeli, t

POLA_TEKST = ("numer", "data", "umowa", "zam_nazwa", "zam_adres", "zam_nip", "zam_rep", "wyk_nazwa", "wyk_adres", "wyk_nip",
              "wyk_rep", "maszyna_siec", "maszyna_dostep", "maszyna_internet", "okres_od", "okres_do", "konta_testowe",
              "kopia", "przekazanie", "pasywny_od", "pasywny_do", "aktywny_od", "aktywny_do",
              "zatw_imie", "zatw_tel", "zatw_email", "adm_imie", "adm_tel", "adm_email", "kier_imie", "kier_tel", "kier_email")
SRODOWISKA = {"testowe": "testowe / przedprodukcyjne", "produkcyjne": "produkcyjne"}
INTERNET = ("brak", "tylko aktualizacje", "pełny")
UZUPELNIJ = "………………"


def _zakresy(projekt_id: int) -> list[dict]:
    with baza() as con:
        return [dict(r) for r in con.execute(
            "SELECT * FROM zakresy WHERE id IN (SELECT MAX(id) FROM zakresy WHERE projekt_id=? GROUP BY nazwa) ORDER BY nazwa",
            (projekt_id,))]


def zapisane(projekt_id: int) -> dict:
    with baza() as con:
        r = con.execute("SELECT * FROM zgoda_projekt WHERE projekt_id=?", (projekt_id,)).fetchone()
        pr = con.execute("SELECT nazwa, klient FROM projekty WHERE id=?", (projekt_id,)).fetchone()
    d = json.loads(r["dane"]) if r else {}
    d.setdefault("zam_nazwa", (pr["klient"] or "") if pr else "")
    d.setdefault("srodowisko", "testowe")
    d.setdefault("maszyna_internet", "brak")
    d.setdefault("pasywny", True)
    d.setdefault("aktywny", False)
    d.setdefault("cele", None)            # None = wszystkie cele z zakresów projektu
    d["_zmienil"], d["_zmieniono"] = (r["zmienil"], r["zmieniono"]) if r else (None, None)
    return d


def zapisz(projekt_id: int, formularz: dict, kto: str, kiedy: str) -> dict:
    d = {k: str(formularz.get(k, "") or "").strip()[:500] for k in POLA_TEKST}
    d["srodowisko"] = formularz.get("srodowisko") if formularz.get("srodowisko") in SRODOWISKA else "testowe"
    if d["maszyna_internet"] not in INTERNET:
        d["maszyna_internet"] = "brak"
    d["pasywny"] = bool(formularz.get("pasywny"))
    d["aktywny"] = bool(formularz.get("aktywny"))
    nazwy = {z["nazwa"] for z in _zakresy(projekt_id)}
    d["cele"] = [c for c in formularz.get("cele", []) if c in nazwy]
    with baza() as con:
        con.execute("INSERT INTO zgoda_projekt (projekt_id, dane, zmienil, zmieniono) VALUES (?,?,?,?) ON CONFLICT(projekt_id) "
                    "DO UPDATE SET dane=excluded.dane, zmienil=excluded.zmienil, zmieniono=excluded.zmieniono",
                    (projekt_id, json.dumps(d, ensure_ascii=False), kto, kiedy))
    return d


def _objety(prefiks: str, dozwolone: list[str]) -> bool:
    return any(prefiks.startswith(c) for c in dozwolone)


def dane(projekt_id: int, dozwolone: list[str] | None = None) -> dict:
    d = zapisane(projekt_id)
    zak = _zakresy(projekt_id)
    wybrane = d["cele"]
    cele = []
    for z in zak:
        cele.append({"nazwa": z["nazwa"], "url": z["url"], "prefiks": z["prefiks"],
                     "wylaczenia": json.loads(z["wylaczenia"] or "[]"),
                     "wybrany": wybrane is None or z["nazwa"] in wybrane,
                     "u_wykonawcy": _objety(z["prefiks"], dozwolone or []) if dozwolone is not None else None})
    d["lista_celow"] = cele
    d["cele_zgody"] = [c for c in cele if c["wybrany"]]
    d["brak_u_wykonawcy"] = [c for c in d["cele_zgody"] if c["u_wykonawcy"] is False]
    return d


def _w(v) -> str:
    return v if v else UZUPELNIJ


def _okno(d: dict, tryb: str) -> str:
    if not d.get(tryb):
        return "brak zgody"
    od, do = d.get(tryb + "_od", ""), d.get(tryb + "_do", "")
    return "od %s do %s" % ((od or UZUPELNIJ).replace("T", " "), (do or UZUPELNIJ).replace("T", " "))


def tresc(d: dict) -> list[tuple]:
    """Treść dokumentu jako lista bloków (rodzaj, ...), wspólna dla PDF i DOCX."""
    b = [("tytul", "Zgoda na instalację maszyny audytu i na skanowanie bezpieczeństwa"),
         ("meta", "Numer dokumentu: %s     Data: %s" % (_w(d.get("numer")), _w(d.get("data")))),
         ("h", "1. Strony"),
         ("kv", [("Zamawiający (właściciel systemów)", "%s, %s, NIP %s" % (_w(d.get("zam_nazwa")), _w(d.get("zam_adres")), _w(d.get("zam_nip")))),
                 ("reprezentowany przez", _w(d.get("zam_rep"))),
                 ("Wykonawca audytu", "%s, %s, NIP %s" % (_w(d.get("wyk_nazwa")), _w(d.get("wyk_adres")), _w(d.get("wyk_nip")))),
                 ("reprezentowany przez", _w(d.get("wyk_rep"))),
                 ("Umowa, której dotyczy zgoda", _w(d.get("umowa")))]),
         ("h", "2. Maszyna audytu"),
         ("p", "Zamawiający zgadza się na uruchomienie w swoim środowisku maszyny wirtualnej z oprogramowaniem GapTally ZAP Panel "
               "(panel, wykonawca poleceń, skaner OWASP ZAP) na poniższych warunkach. Panel jest dostępny wyłącznie lokalnie na maszynie "
               "(adres 127.0.0.1) przez tunel SSH i nie wystawia żadnej usługi do sieci zamawiającego."),
         ("kv", [("Środowisko i sieć", _w(d.get("maszyna_siec"))),
                 ("Dostęp administracyjny", _w(d.get("maszyna_dostep"))),
                 ("Dostęp maszyny do Internetu", d.get("maszyna_internet") or "brak"),
                 ("Okres utrzymania maszyny", "od %s do %s; po tym terminie dane są usuwane zgodnie z pkt 6" % (
                     _w(d.get("okres_od")), _w(d.get("okres_do"))))]),
         ("h", "3. Cele skanowania"),
         ("p", "Skanowane mogą być wyłącznie poniższe adresy (wraz ze ścieżkami poniżej podanego prefiksu). Wykonawca wpisuje je na "
               "serwerze poleceniem gaptally cel-dodaj; skaner odrzuca każdy inny adres. Ścieżek wyłączonych nie wolno dotykać.")]
    wiersze = [("Lp.", "Adres (prefiks)", "Nazwa celu", "Ścieżki wyłączone")]
    for i, c in enumerate(d["cele_zgody"], 1):
        wiersze.append((str(i), c["prefiks"], c["nazwa"], "\n".join(c["wylaczenia"]) or "brak"))
    if len(wiersze) == 1:
        wiersze.append(("1", UZUPELNIJ, "", ""))
    b.append(("tab", (12, 72, 34, 56), wiersze))
    b += [("h", "4. Tryb i okna czasowe"),
          ("tab", (24, 84, 66), [("Tryb", "Co robi", "Zgoda i okno"),
                                 ("Pasywny", "przegląda strony i analizuje odpowiedzi, nie wysyła ataków", _okno(d, "pasywny")),
                                 ("Aktywny", "wysyła testowe żądania atakujące (np. wstrzyknięcia) do celów z pkt 3", _okno(d, "aktywny"))]),
          ("kv", [("Środowisko", SRODOWISKA.get(d.get("srodowisko"), "testowe")),
                  ("Konta testowe", _w(d.get("konta_testowe")) + " (dane logowania przekazywane osobnym kanałem)"),
                  ("Kopia przed skanem aktywnym", _w(d.get("kopia")))]),
          ("p", "Wykonawca przerywa skan natychmiast na wezwanie osoby kontaktowej zamawiającego. Skaner zatrzymuje się najpóźniej "
                "o końcu okna; wszystkie działania są zapisywane w dzienniku panelu."),
          ("h", "5. Kontakty w czasie skanowania"),
          ("tab", (64, 50, 30, 30), [("Rola", "Imię i nazwisko", "Telefon", "E-mail"),
                                     ("Osoba zatwierdzająca (zamawiający)", d.get("zatw_imie", ""), d.get("zatw_tel", ""), d.get("zatw_email", "")),
                                     ("Administrator aplikacji (dostępny w oknie skanu aktywnego)", d.get("adm_imie", ""), d.get("adm_tel", ""), d.get("adm_email", "")),
                                     ("Kierownik audytu (wykonawca)", d.get("kier_imie", ""), d.get("kier_tel", ""), d.get("kier_email", ""))]),
          ("h", "6. Dane i ich usunięcie"),
          ("p", "Wyniki skanów, raporty i rejestr podatności są przechowywane wyłącznie na maszynie audytu. Wykonawca nie przesyła ich "
                "poza środowisko zamawiającego, chyba że strony ustalą inaczej. Sposób przekazania raportu: %s." % _w(d.get("przekazanie"))),
          ("p", "Po zakończeniu audytu wykonawca eksportuje dane (polecenie gaptally zakoncz-audyt), przekazuje archiwum zgodnie z "
                "umową, usuwa dane z maszyny i sporządza protokół usunięcia podpisywany przez obie strony. Kopie migawkowe i kopie "
                "zapasowe maszyny wykonane przez zamawiającego usuwa zamawiający."),
          ("h", "7. Podpisy"),
          ("tab", (87, 87), [("Za zamawiającego", "Za wykonawcę"),
                             (_w(d.get("zam_rep")), _w(d.get("wyk_rep"))),
                             ("data, podpis:\n\n\n", "data, podpis:\n\n\n")])]
    return b


# ------------------------------------------------------------------ PDF
class DokumentZgody(Raport):
    NAGLOWEK = "Zgoda na skanowanie bezpieczeństwa · "
    STOPKA = "Dokument przygotowany w GapTally ZAP Panel na podstawie wzoru roboczego; nie jest poradą prawną."

    def header(self):
        self.set_font("Manrope", "B", 8)
        self.set_text_color(*SZARY)
        self.set_xy(18, 9)
        self.cell(0, 5, t(self.NAGLOWEK + self.cel), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_fill_color(*ZOLTY)
        self.rect(18, 15, 174, 0.8, style="F")
        self.set_y(20)

    def footer(self):
        self.set_y(-13)
        self.set_font("Manrope", "", 7.5)
        self.set_text_color(*SZARY)
        self.cell(120, 5, t(self.STOPKA))
        self.cell(0, 5, t("Strona %d z {nb}" % self.page_no()), align="R")


def pdf(d: dict) -> bytes:
    doc = DokumentZgody(d.get("numer") or "projekt dokumentu")
    doc.set_title(t("Zgoda na skanowanie " + (d.get("numer") or "")))
    return renderuj_pdf(doc, tresc(d))


def renderuj_pdf(doc, bloki: list[tuple]) -> bytes:
    """Bloki (tytul, meta, h, p, kv, tab) do PDF; wspólne dla zgody i raportu dostępności."""
    doc.add_page()
    for blok in bloki:
        rodzaj = blok[0]
        if rodzaj == "tytul":
            doc.set_font("Manrope", "B", 17)
            doc.set_text_color(*INK)
            doc.multi_cell(0, 8, t(blok[1]), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
            doc.ln(1)
        elif rodzaj == "meta":
            doc.akapit(blok[1], 9.5, SZARY, 3)
        elif rodzaj == "h":
            doc.ln(1)
            doc.h2(blok[1])
            doc.ln(0.5)
        elif rodzaj == "p":
            doc.set_font("Manrope", "", 9.3)
            doc.set_text_color(*INK)
            doc.multi_cell(0, 4.8, t(blok[1]), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
            doc.ln(2)
        elif rodzaj == "kv":
            doc.kv(blok[1], szer=58)
            doc.ln(1)
        elif rodzaj == "img":            # ("img", ścieżka, podpis): zrzut jako dowód, najwyżej 120 mm szerokości
            try:
                if doc.get_y() > 220:
                    doc.add_page()
                doc.image(blok[1], w=min(120, blok[3]) if len(blok) > 3 else 120)
            except Exception:  # noqa: BLE001: uszkodzony obraz nie przerywa raportu
                pass
            doc.akapit(blok[2], 8, SZARY, 3)
        elif rodzaj == "tab":
            doc.set_fill_color(255, 255, 255)
            with doc.table(cell_fill_mode="NONE", col_widths=blok[1], text_align="LEFT", line_height=4.6, padding=1.2,
                           headings_style=_naglowek_tabeli(), first_row_as_headings=True, wrapmode=blok[3] if len(blok) > 3 else "CHAR") as tab:
                doc.set_font("Manrope", "", 8.3)
                doc.set_text_color(*INK)
                for w in blok[2]:
                    r = tab.row()
                    for k in w:
                        r.cell(t(k))
            doc.ln(3)
    doc.akapit("Wygenerowano %s." % teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), 7.5, SZARY, 0)
    return bytes(doc.output())


# ------------------------------------------------------------------ DOCX
def docx(d: dict) -> bytes:
    return renderuj_docx(tresc(d), "Zgoda na skanowanie " + (d.get("numer") or ""), DokumentZgody.STOPKA)


def renderuj_docx(bloki: list[tuple], tytul: str, stopka: str) -> bytes:
    from docx import Document
    from docx.shared import Pt

    doc = Document()
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10.5)
    doc.core_properties.title = tytul
    doc.core_properties.author = "GapTally ZAP Panel"
    for blok in bloki:
        rodzaj = blok[0]
        if rodzaj == "tytul":
            doc.add_heading(blok[1], 0)
        elif rodzaj == "meta":
            doc.add_paragraph(blok[1])
        elif rodzaj == "h":
            doc.add_heading(blok[1], 1)
        elif rodzaj == "p":
            doc.add_paragraph(blok[1])
        elif rodzaj == "img":
            from docx.shared import Mm
            try:
                doc.add_picture(blok[1], width=Mm(min(120, blok[3]) if len(blok) > 3 else 120))
            except Exception:  # noqa: BLE001
                pass
            doc.add_paragraph(blok[2])
        elif rodzaj in ("kv", "tab"):
            wiersze = blok[1] if rodzaj == "kv" else blok[2]
            tab = doc.add_table(rows=0, cols=len(wiersze[0]))
            tab.style = "Table Grid"
            for i, w in enumerate(wiersze):
                kom = tab.add_row().cells
                for j, v in enumerate(w):
                    kom[j].text = str(v)
                    if (rodzaj == "tab" and i == 0) or (rodzaj == "kv" and j == 0):
                        for r in kom[j].paragraphs[0].runs:
                            r.bold = True
            doc.add_paragraph()
    doc.add_paragraph(stopka).runs[0].italic = True
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
