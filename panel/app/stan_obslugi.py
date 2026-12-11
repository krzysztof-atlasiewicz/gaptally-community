# SPDX-License-Identifier: AGPL-3.0-only
"""Stan obsługi podatności za okres (1.2.0, wydzielone z raportu KSC do rdzenia): otwarte według ryzyka, po terminie,
zamknięte w okresie z czasem do zamknięcia, trend miesięczny, decyzje z uzasadnieniem i zamknięcia z dowodem.
Z tych danych korzystają widok wszystkich projektów, raport KSC/NIS2 (moduł) i raport SLA dla kierownictwa.

Fałszywe alarmy nie liczą się do otwartych ani do trendu, ale są wymienione w decyzjach.
"""
import datetime as dt
from collections import Counter

from . import szkolenia
from .czas import STREFA, teraz_utc, z_iso
from .db import baza

RYZYKA = ("Wysokie", "Średnie", "Niskie", "Informacyjne")
ZAMKNIETE = ("naprawiona", "zaakceptowana", "zamknięta")
FA = "fałszywy alarm"


def _dzien(iso: str | None) -> str:
    if not iso:
        return ""
    try:
        return z_iso(iso).astimezone(STREFA).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return str(iso)[:10]


def _mediana(w: list[float]) -> float | None:
    if not w:
        return None
    w = sorted(w)
    n = len(w)
    return round(w[n // 2] if n % 2 else (w[n // 2 - 1] + w[n // 2]) / 2, 1)


def okres_domyslny() -> tuple[str, str]:
    dzis = teraz_utc().astimezone(STREFA).date()
    return (dzis - dt.timedelta(days=89)).isoformat(), dzis.isoformat()


def popraw_okres(od: str, do: str) -> tuple[str, str]:
    d_od, d_do = okres_domyslny()
    try:
        a = dt.date.fromisoformat(od) if od else dt.date.fromisoformat(d_od)
        b = dt.date.fromisoformat(do) if do else dt.date.fromisoformat(d_do)
    except ValueError:
        return d_od, d_do
    if a > b:
        a, b = b, a
    return a.isoformat(), b.isoformat()


def _miesiace(do: str, ile: int = 6) -> list[tuple[str, str, str]]:
    """(etykieta RRRR-MM, pierwszy dzień, ostatni dzień) dla ile miesięcy kończących się miesiącem daty do."""
    d = dt.date.fromisoformat(do).replace(day=1)
    wynik = []
    for _ in range(ile):
        nast = (d.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
        wynik.append((d.strftime("%Y-%m"), d.isoformat(), (nast - dt.timedelta(days=1)).isoformat()))
        d = (d - dt.timedelta(days=1)).replace(day=1)
    return list(reversed(wynik))


def dane(projekt_id: int, od: str = "", do: str = "") -> dict:
    od, do = popraw_okres(od, do)
    dzis = teraz_utc().astimezone(STREFA).date().isoformat()
    with baza() as con:
        pr = dict(con.execute("SELECT id, nazwa, klient FROM projekty WHERE id=?", (projekt_id,)).fetchone())
        poz = [dict(r) for r in con.execute(
            "SELECT id, wykryto, zamknieto, nazwa, plugin_id, ryzyko, url, cel, status, walidacja, termin, odpowiedzialny, "
            "uzasadnienie, zmienil, zmieniono, dowod_naprawy, dowod_plik, dowod_zatwierdzil, dowod_zakres, dowod_data "
            "FROM rejestr WHERE projekt_id=? ORDER BY id", (projekt_id,))]
        zrodla = [dict(r) for r in con.execute(
            "SELECT format, nazwa_pliku, zaimportowano FROM raporty_zewnetrzne WHERE projekt_id=? ORDER BY zaimportowano",
            (projekt_id,))]
        przebiegi = con.execute("SELECT COUNT(*) FROM przebiegi WHERE COALESCE(projekt_id,1)=? AND start>=? AND start<?",
                                (projekt_id, od, (dt.date.fromisoformat(do) + dt.timedelta(days=1)).isoformat())).fetchone()[0]
    for p in poz:
        p["wykryto_d"], p["zamknieto_d"] = _dzien(p["wykryto"]), _dzien(p["zamknieto"])
        p["fa"] = p["walidacja"] == FA
        p["otwarta"] = not p["fa"] and p["status"] not in ZAMKNIETE
    prawdziwe = [p for p in poz if not p["fa"]]
    otwarte = [p for p in prawdziwe if p["otwarta"]]
    po_terminie = sorted((p for p in otwarte if p["termin"] and p["termin"] < dzis and p["status"] != "odroczona"),
                         key=lambda p: (RYZYKA.index(p["ryzyko"]) if p["ryzyko"] in RYZYKA else 9, p["termin"]))
    odroczone_po = [p for p in otwarte if p["status"] == "odroczona" and (p["termin"] or "") < dzis]
    w_okresie = lambda d: d and od <= d <= do  # noqa: E731
    wykryte = [p for p in prawdziwe if w_okresie(p["wykryto_d"])]
    zamkniete = [p for p in prawdziwe if p["status"] in ZAMKNIETE and w_okresie(p["zamknieto_d"])]
    czasy = {k: [] for k in RYZYKA}
    for p in zamkniete:
        if p["zamknieto"] and p["wykryto"] and p["ryzyko"] in czasy:
            try:
                czasy[p["ryzyko"]].append(max(0.0, (z_iso(p["zamknieto"]) - z_iso(p["wykryto"])).total_seconds() / 86400))
            except (TypeError, ValueError):
                pass
    licz = {k: {"otwarte": 0, "po_terminie": 0, "wykryte": 0, "zamkniete": 0, "mediana_dni": _mediana(czasy[k])} for k in RYZYKA}
    for nazwa, lista in (("otwarte", otwarte), ("po_terminie", po_terminie), ("wykryte", wykryte), ("zamkniete", zamkniete)):
        for p in lista:
            if p["ryzyko"] in licz:
                licz[p["ryzyko"]][nazwa] += 1
    trend = []
    for etyk, pocz, kon in _miesiace(do):
        trend.append({"miesiac": etyk,
                      "wykryte": sum(1 for p in prawdziwe if pocz <= p["wykryto_d"] <= kon),
                      "zamkniete": sum(1 for p in prawdziwe if p["status"] in ZAMKNIETE and pocz <= (p["zamknieto_d"] or "") <= kon),
                      "otwarte_na_koniec": sum(1 for p in prawdziwe if p["wykryto_d"] <= kon and
                                               not (p["status"] in ZAMKNIETE and p["zamknieto_d"] and p["zamknieto_d"] <= kon)),
                      "wysokie_na_koniec": sum(1 for p in prawdziwe if p["ryzyko"] == "Wysokie" and p["wykryto_d"] <= kon and
                                               not (p["status"] in ZAMKNIETE and p["zamknieto_d"] and p["zamknieto_d"] <= kon))})
    decyzje = sorted((p for p in poz if p["fa"] or p["status"] in ("odroczona", "zaakceptowana")),
                     key=lambda p: p["zmieniono"] or "", reverse=True)
    for p in decyzje:
        p["decyzja"] = "fałszywy alarm" if p["fa"] else ("akceptacja ryzyka" if p["status"] == "zaakceptowana" else "odroczenie")
    z_dowodem = [p for p in zamkniete if p["status"] in ("naprawiona", "zamknięta")]
    bez_dowodu = [p for p in z_dowodem if not (p["dowod_naprawy"] or p["dowod_plik"])]
    bez_odp = [p for p in otwarte if not (p["odpowiedzialny"] or "").strip()]
    bez_terminu = [p for p in otwarte if not p["termin"] and p["ryzyko"] in ("Wysokie", "Średnie")]
    narzedzia = Counter((z["format"] or "").upper() for z in zrodla if w_okresie(_dzien(z["zaimportowano"])))
    najwyzsze = next((k for k in RYZYKA[:3] if licz[k]["otwarte"]), None)
    return {"projekt": pr, "od": od, "do": do, "dzis": dzis, "licz": licz, "trend": trend,
            "otwarte": len(otwarte), "po_terminie": po_terminie, "odroczone_po_terminie": odroczone_po,
            "wykryte": len(wykryte), "zamkniete": len(zamkniete), "mediana_dni": _mediana(sum(czasy.values(), [])),
            "decyzje": decyzje, "decyzje_licz": Counter(p["decyzja"] for p in decyzje),
            "decyzje_bez_uzasadnienia": [p for p in decyzje if not (p["uzasadnienie"] or "").strip()],
            "z_dowodem": z_dowodem, "bez_dowodu": bez_dowodu, "bez_odpowiedzialnego": bez_odp, "bez_terminu": bez_terminu,
            "narzedzia": dict(narzedzia), "przebiegi": przebiegi, "najwyzsze": najwyzsze,
            "szkolenia": szkolenia.podsumowanie(projekt_id), "GRUPY": szkolenia.GRUPY, "RODZAJE": szkolenia.RODZAJE}
