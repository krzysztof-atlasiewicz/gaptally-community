# SPDX-License-Identifier: AGPL-3.0-only
"""Raport miesięczny SLA dla kierownictwa (1.2.0): stan według systemów i istotności, trend i przekroczenia SLA.

SLA to liczba dni od wykrycia do zamknięcia pozycji, ustawiana w projekcie dla każdego poziomu ryzyka (domyślnie
wysokie 14, średnie 30, niskie 90 dni, informacyjne bez SLA). Pozycja przekracza SLA, gdy jest otwarta po terminie SLA
albo zamknięto ją po nim. Fałszywe alarmy nie wchodzą do raportu. Status „niezweryfikowane” liczy się jako otwarty.
System to system (zasób) pozycji, a bez przypisania jej cel (aplikacja albo host z raportu skanera)."""
import csv
import datetime as dt
import io
import json

from .czas import STREFA, teraz_iso, teraz_utc
from .db import baza
from .stan_obslugi import FA, RYZYKA, ZAMKNIETE, _dzien, _mediana

DOMYSLNE = {"Wysokie": 14, "Średnie": 30, "Niskie": 90, "Informacyjne": None}
MAKS_DNI = 3650
TYTUL = "Raport SLA"


def ustawienia(projekt_id: int) -> dict:
    with baza() as con:
        r = con.execute("SELECT dni, zmienil, zmieniono FROM sla_projekt WHERE projekt_id=?", (projekt_id,)).fetchone()
    dni = dict(DOMYSLNE)
    if r:
        dni.update({k: v for k, v in json.loads(r["dni"]).items() if k in DOMYSLNE})
    return {"dni": dni, "zmienil": r["zmienil"] if r else None, "zmieniono": r["zmieniono"] if r else None}


def ustaw(projekt_id: int, wartosci: dict, kto: str) -> dict:
    """wartosci: ryzyko -> tekst liczby dni albo pusty (bez SLA). ValueError przy złej liczbie."""
    dni = {}
    for k in RYZYKA:
        v = (wartosci.get(k) or "").strip()
        if not v:
            dni[k] = None
            continue
        if not v.isdigit() or not 1 <= int(v) <= MAKS_DNI:
            raise ValueError("SLA dla ryzyka %s: podaj liczbę dni od 1 do %d albo zostaw puste (bez SLA)." % (k.lower(), MAKS_DNI))
        dni[k] = int(v)
    with baza() as con:
        con.execute("INSERT INTO sla_projekt (projekt_id, dni, zmienil, zmieniono) VALUES (?,?,?,?) ON CONFLICT(projekt_id) DO UPDATE "
                    "SET dni=excluded.dni, zmienil=excluded.zmienil, zmieniono=excluded.zmieniono",
                    (projekt_id, json.dumps(dni, ensure_ascii=False), kto, teraz_iso()))
    return dni


def popraw_miesiac(m: str) -> str:
    try:
        return dt.date.fromisoformat((m or "") + "-01").strftime("%Y-%m")
    except ValueError:
        return teraz_utc().astimezone(STREFA).strftime("%Y-%m")


def _granice(m: str) -> tuple[str, str]:
    d = dt.date.fromisoformat(m + "-01")
    nast = (d.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    return d.isoformat(), (nast - dt.timedelta(days=1)).isoformat()


def _poprzednie(m: str, ile: int = 6) -> list[str]:
    d = dt.date.fromisoformat(m + "-01")
    wynik = []
    for _ in range(ile):
        wynik.append(d.strftime("%Y-%m"))
        d = (d - dt.timedelta(days=1)).replace(day=1)
    return list(reversed(wynik))


def _otwarta(p: dict, dzien: str) -> bool:
    return bool(p["wykryto_d"]) and p["wykryto_d"] <= dzien and not (p["zamknieta"] and p["zamknieto_d"] and p["zamknieto_d"] <= dzien)


def _po_sla(p: dict, dzien: str) -> bool:
    return _otwarta(p, dzien) and bool(p["termin_sla"]) and dzien > p["termin_sla"]


def _proc(a: int, b: int) -> int | None:
    return round(100 * a / b) if b else None


def dane(projekt_id: int, miesiac: str = "", zakres: list[int] | None = None) -> dict:
    """zakres: systemy właściciela (None = cały projekt)."""
    from . import zasoby
    zasoby.przypisz(projekt_id)
    miesiac = popraw_miesiac(miesiac)
    pocz, kon = _granice(miesiac)
    dzis = teraz_utc().astimezone(STREFA).date().isoformat()
    stan_na = min(kon, dzis)
    ust = ustawienia(projekt_id)
    sla = ust["dni"]
    with baza() as con:
        pr = dict(con.execute("SELECT id, nazwa, klient FROM projekty WHERE id=?", (projekt_id,)).fetchone())
        filtr = "" if zakres is None else (" AND r.zasob_id IN (%s)" % ",".join(str(int(i)) for i in zakres) if zakres else " AND 0")
        poz = [dict(r) for r in con.execute(
            "SELECT r.id, r.wykryto, r.zamknieto, r.nazwa, r.ryzyko, r.url, r.cel, r.status, r.walidacja, r.termin, r.odpowiedzialny, "
            "z.nazwa system_z, z.typ typ_z FROM rejestr r LEFT JOIN zasoby z ON z.id=r.zasob_id "
            "WHERE r.projekt_id=? AND COALESCE(r.walidacja,'')<>?" + filtr + " ORDER BY r.id", (projekt_id, FA))]  # nosec B608
    for p in poz:
        p["wykryto_d"], p["zamknieto_d"] = _dzien(p["wykryto"]), _dzien(p["zamknieto"])
        p["zamknieta"] = p["status"] in ZAMKNIETE
        n = sla.get(p["ryzyko"])
        p["termin_sla"] = (dt.date.fromisoformat(p["wykryto_d"]) + dt.timedelta(days=n)).isoformat() if n and p["wykryto_d"] else None
        p["w_sla"] = None if not p["termin_sla"] or not p["zamknieta"] or not p["zamknieto_d"] else p["zamknieto_d"] <= p["termin_sla"]

    def miesiac_liczby(m: str) -> dict:
        a, b = _granice(m)
        b = min(b, dzis)
        zam = [p for p in poz if p["zamknieta"] and p["zamknieto_d"] and a <= p["zamknieto_d"] <= b]
        z_sla = [p for p in zam if p["w_sla"] is not None]
        return {"miesiac": m, "otwarte": sum(1 for p in poz if _otwarta(p, b)), "po_sla": sum(1 for p in poz if _po_sla(p, b)),
                "zamkniete": len(zam), "zgodnosc": _proc(sum(1 for p in z_sla if p["w_sla"]), len(z_sla))}

    licz = {}
    for k in RYZYKA:
        pk = [p for p in poz if p["ryzyko"] == k]
        zam = [p for p in pk if p["zamknieta"] and p["zamknieto_d"] and pocz <= p["zamknieto_d"] <= stan_na]
        z_sla = [p for p in zam if p["w_sla"] is not None]
        czasy = [(dt.date.fromisoformat(p["zamknieto_d"]) - dt.date.fromisoformat(p["wykryto_d"])).days for p in zam if p["wykryto_d"]]
        licz[k] = {"sla_dni": sla.get(k), "otwarte": sum(1 for p in pk if _otwarta(p, stan_na)),
                   "po_sla": sum(1 for p in pk if _po_sla(p, stan_na)),
                   "wykryte": sum(1 for p in pk if pocz <= p["wykryto_d"] <= stan_na), "zamkniete": len(zam),
                   "zamkniete_w_sla": sum(1 for p in z_sla if p["w_sla"]), "zgodnosc": _proc(sum(1 for p in z_sla if p["w_sla"]), len(z_sla)),
                   "mediana_dni": _mediana([float(c) for c in czasy])}
    systemy: dict[str, dict] = {}
    for p in poz:
        if not _otwarta(p, stan_na):
            continue
        nazwa_s = p["system_z"] or p["cel"] or "(bez celu)"
        s = systemy.setdefault(nazwa_s, {"system": nazwa_s, "typ": p["typ_z"] or "", "otwarte": 0, "po_sla": 0, **{k: 0 for k in RYZYKA}})
        s["otwarte"] += 1
        s[p["ryzyko"] if p["ryzyko"] in RYZYKA else "Informacyjne"] += 1
        s["po_sla"] += 1 if _po_sla(p, stan_na) else 0
    lista_systemow = sorted(systemy.values(), key=lambda s: (-s["po_sla"], -s["Wysokie"], -s["Średnie"], -s["otwarte"], s["system"]))
    przekroczenia = []
    for p in poz:
        if _po_sla(p, stan_na):
            q = {k: p[k] for k in ("id", "ryzyko", "nazwa", "cel", "url", "status", "odpowiedzialny", "termin", "wykryto_d", "termin_sla")}
            q["cel"] = p["system_z"] or p["cel"]
            q["dni_po"] = (dt.date.fromisoformat(stan_na) - dt.date.fromisoformat(p["termin_sla"])).days
            przekroczenia.append(q)
    przekroczenia.sort(key=lambda q: (RYZYKA.index(q["ryzyko"]) if q["ryzyko"] in RYZYKA else 9, -q["dni_po"]))
    zam_po = [p for p in poz if p["w_sla"] is False and pocz <= p["zamknieto_d"] <= stan_na]
    razem = {"otwarte": sum(v["otwarte"] for v in licz.values()), "po_sla": len(przekroczenia),
             "zamkniete": sum(v["zamkniete"] for v in licz.values()),
             "zgodnosc": _proc(sum(v["zamkniete_w_sla"] for v in licz.values()),
                               sum(v["zamkniete_w_sla"] for v in licz.values()) + len(zam_po)),
             "niezweryfikowane": sum(1 for p in poz if p["status"] == "niezweryfikowane" and _otwarta(p, stan_na)),
             "akceptacje": sum(1 for p in poz if p["status"] == "zaakceptowana" and pocz <= p["zamknieto_d"] <= stan_na)}
    d = {"zakres": zakres, "projekt": pr, "miesiac": miesiac, "od": pocz, "do": kon, "stan_na": stan_na, "dzis": dzis, "sla": sla, "ust": ust,
         "licz": licz, "razem": razem, "systemy": lista_systemow, "przekroczenia": przekroczenia, "zamkniete_po_sla": len(zam_po),
         "trend": [miesiac_liczby(m) for m in _poprzednie(miesiac)]}
    d["wnioski"] = wnioski(d)
    return d


def wnioski(d: dict) -> list[str]:
    r, L = d["razem"], d["licz"]
    zd = ["Stan na %s: otwartych %d pozycji, w tym %d po terminie SLA (wysokie %d, średnie %d)." % (
        d["stan_na"], r["otwarte"], r["po_sla"], L["Wysokie"]["po_sla"], L["Średnie"]["po_sla"])]
    if r["zamkniete"]:
        zd.append("W miesiącu %s zamknięto %d pozycji%s." % (
            d["miesiac"], r["zamkniete"], "; zgodność z SLA %d%%" % r["zgodnosc"] if r["zgodnosc"] is not None else ""))
    else:
        zd.append("W miesiącu %s nie zamknięto żadnej pozycji." % d["miesiac"])
    if len(d["trend"]) >= 2:
        a, b = d["trend"][-2], d["trend"][-1]
        zmiana = b["po_sla"] - a["po_sla"]
        zd.append("Pozycji po SLA na koniec miesiąca: %d wobec %d miesiąc wcześniej (%s)." % (
            b["po_sla"], a["po_sla"], "bez zmian" if not zmiana else ("wzrost o %d" % zmiana if zmiana > 0 else "spadek o %d" % -zmiana)))
    if d["systemy"] and d["systemy"][0]["po_sla"]:
        s = d["systemy"][0]
        zd.append("Najwięcej przekroczeń: %s (%d po SLA z %d otwartych)." % (s["system"], s["po_sla"], s["otwarte"]))
    if r["niezweryfikowane"]:
        zd.append("Niezweryfikowane po niepełnym skanie: %d; wymagają ponownego skanu." % r["niezweryfikowane"])
    return zd


def csv_przekroczen(d: dict) -> bytes:
    from .eksport import bez_formul
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["Nr", "Ryzyko", "Pozycja", "System", "Adres", "Wykryto", "Termin SLA", "Dni po SLA", "Status", "Odpowiedzialny"])
    for q in d["przekroczenia"]:
        w.writerow([bez_formul(str(x if x is not None else "")) for x in (q["id"], q["ryzyko"], q["nazwa"], q["cel"], q["url"],
                                                                           q["wykryto_d"], q["termin_sla"], q["dni_po"], q["status"],
                                                                           q["odpowiedzialny"])])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def pdf(d: dict, kto: str) -> bytes:
    from fpdf.enums import XPos, YPos
    from .raport_koncowy import _tabela
    from .raport_pdf import INK, KOLORY, SZARY, ZOLTY, Raport, t

    class RaportSla(Raport):
        def header(self):
            if self.page_no() == 1:
                return
            self.set_font("Manrope", "B", 8)
            self.set_text_color(*SZARY)
            self.set_xy(18, 9)
            self.cell(0, 5, t("GapTally · Raport SLA · " + self.cel), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.set_fill_color(*ZOLTY)
            self.rect(18, 15, 174, 0.8, style="F")
            self.set_y(20)

    pr = d["projekt"]
    nazwa = pr["nazwa"] + (" (%s)" % pr["klient"] if pr.get("klient") else "")
    doc = RaportSla(pr["nazwa"])
    doc.set_title(t("%s %s – %s" % (TYTUL, d["miesiac"], pr["nazwa"])))
    doc.add_page()
    doc.set_fill_color(*ZOLTY)
    doc.rect(0, 0, 210, 70, style="F")
    doc.set_text_color(*INK)
    doc.set_xy(18, 20)
    doc.set_font("Manrope", "B", 9)
    doc.cell(0, 5, t("GAPTALLY · RAPORT MIESIĘCZNY DLA KIEROWNICTWA"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_xy(18, 30)
    doc.set_font("Manrope", "B", 22)
    doc.cell(0, 10, t("%s · %s" % (TYTUL, d["miesiac"])), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_font("Manrope", "", 12)
    doc.multi_cell(174, 7, t("%s · stan na %s" % (nazwa, d["stan_na"])), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    r = d["razem"]
    doc.set_fill_color(*KOLORY.get("Wysokie" if d["licz"]["Wysokie"]["po_sla"] else ("Średnie" if r["po_sla"] else "?"), (17, 102, 58)))
    doc.rect(18, 78, 174, 18, style="F")
    doc.set_xy(24, 81)
    doc.set_text_color(255, 255, 255)
    doc.set_font("Manrope", "B", 13)
    doc.cell(0, 6, t("Otwarte: %d · po SLA: %d · zgodność z SLA w miesiącu: %s" % (
        r["otwarte"], r["po_sla"], "%d%%" % r["zgodnosc"] if r["zgodnosc"] is not None else "—")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_x(24)
    doc.set_font("Manrope", "", 8.5)
    doc.cell(0, 5, t("SLA: " + ", ".join("%s %s" % (k.lower(), "%d dni" % v if v else "bez SLA") for k, v in d["sla"].items())),
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    doc.set_y(104)
    doc.set_text_color(*INK)
    doc.h2("Podsumowanie")
    for z in d["wnioski"]:
        doc.akapit(z, 9.5)
    L = d["licz"]
    _tabela(doc, (28, 18, 20, 20, 22, 24, 22, 20), [("Ryzyko", "SLA (dni)", "Otwarte", "Po SLA", "Wykryte", "Zamknięte",
                                                     "Zgodność z SLA", "Mediana dni")] +
            [(k, str(L[k]["sla_dni"] or "—"), str(L[k]["otwarte"]), str(L[k]["po_sla"]), str(L[k]["wykryte"]), str(L[k]["zamkniete"]),
              "%d%%" % L[k]["zgodnosc"] if L[k]["zgodnosc"] is not None else "—",
              str(L[k]["mediana_dni"]).replace(".", ",") if L[k]["mediana_dni"] is not None else "—") for k in RYZYKA])
    doc.kv([("Wygenerowano", "%s, %s" % (teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d %H:%M"), kto))], szer=36)
    doc.add_page()
    doc.h1("1. Stan według systemów")
    if d["systemy"]:
        _tabela(doc, (62, 18, 18, 18, 18, 20, 20), [("System", "Wysokie", "Średnie", "Niskie", "Inf.", "Otwarte", "Po SLA")] +
                [(s["system"], str(s["Wysokie"]), str(s["Średnie"]), str(s["Niskie"]), str(s["Informacyjne"]), str(s["otwarte"]),
                  str(s["po_sla"])) for s in d["systemy"][:40]])
    else:
        doc.akapit("Brak otwartych pozycji.", 9.5)
    doc.h1("2. Trend z sześciu miesięcy")
    _tabela(doc, (40, 34, 34, 34, 32), [("Miesiąc", "Otwarte na koniec", "Po SLA na koniec", "Zamknięte", "Zgodność z SLA")] +
            [(m["miesiac"], str(m["otwarte"]), str(m["po_sla"]), str(m["zamkniete"]),
              "%d%%" % m["zgodnosc"] if m["zgodnosc"] is not None else "—") for m in d["trend"]])
    doc.h1("3. Przekroczenia SLA")
    if d["przekroczenia"]:
        _tabela(doc, (12, 18, 62, 22, 18, 22, 20), [("Nr", "Ryzyko", "Pozycja i system", "Termin SLA", "Dni po", "Status", "Odpowiedzialny")] +
                [(str(q["id"]), q["ryzyko"], "%s\n%s" % (q["nazwa"], q["cel"] or ""), q["termin_sla"], str(q["dni_po"]), q["status"],
                  q["odpowiedzialny"] or "—") for q in d["przekroczenia"][:80]], rozmiar=7.4)
        if len(d["przekroczenia"]) > 80:
            doc.akapit("Pokazano 80 z %d pozycji; pełna lista w pliku CSV z panelu." % len(d["przekroczenia"]), 8, SZARY)
    else:
        doc.akapit("Brak pozycji po terminie SLA.", 9.5)
    doc.akapit("SLA liczone od daty wykrycia do zamknięcia (naprawa z dowodem, zamknięcie albo akceptacja ryzyka). Fałszywe "
               "alarmy pominięte, „niezweryfikowane” liczone jako otwarte. Zamknięte w miesiącu po terminie SLA: %d."
               % d["zamkniete_po_sla"], 8, SZARY)
    return bytes(doc.output())
