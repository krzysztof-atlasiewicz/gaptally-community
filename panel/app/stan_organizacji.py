# SPDX-License-Identifier: AGPL-3.0-only
"""Zbiorczy stan napraw w wielu projektach (1.0.0-rc19): dla organizacji z kilkoma serwisami (np. urząd z BIP,
stroną główną i e-usługami) albo dla firmy obsługującej kilku klientów. Liczby z tego samego źródła co raport
„Stan obsługi podatności” (stan_obslugi.dane), żeby widok zbiorczy i raport projektu nigdy się nie rozjechały.

Pokazuje wyłącznie projekty, które konto może otworzyć (administrator: wszystkie aktywne)."""
import csv
import io

from .eksport import bez_formul

from . import stan_obslugi

RYZYKA = stan_obslugi.RYZYKA


def zestawienie(projekty: list[dict], od: str = "", do: str = "") -> dict:
    od, do = stan_obslugi.popraw_okres(od, do)
    wiersze, suma = [], {"otwarte": 0, "wysokie": 0, "srednie": 0, "po_terminie": 0, "odroczone_po_terminie": 0,
                         "wykryte": 0, "zamkniete": 0, "braki": 0}
    for p in projekty:
        d = stan_obslugi.dane(p["id"], od, do)
        L = d["licz"]
        braki = (len(d["bez_odpowiedzialnego"]) + len(d["bez_terminu"]) + len(d["bez_dowodu"])
                 + len(d["decyzje_bez_uzasadnienia"]))
        w = {"id": p["id"], "nazwa": p["nazwa"], "klient": p.get("klient"), "rola": p.get("rola"),
             "otwarte": d["otwarte"], "wysokie": L["Wysokie"]["otwarte"], "srednie": L["Średnie"]["otwarte"],
             "po_terminie": len(d["po_terminie"]), "odroczone_po_terminie": len(d["odroczone_po_terminie"]),
             "wykryte": d["wykryte"], "zamkniete": d["zamkniete"], "mediana_dni": d["mediana_dni"], "braki": braki,
             "trend": [m["otwarte_na_koniec"] for m in d["trend"]], "najwyzsze": d["najwyzsze"]}
        # pilność: najpierw wysokie po terminie, potem wysokie otwarte, potem pozostałe po terminie
        w["pilnosc"] = (sum(1 for x in d["po_terminie"] if x["ryzyko"] == "Wysokie"), w["wysokie"], w["po_terminie"], w["otwarte"])
        wiersze.append(w)
        for k in suma:
            suma[k] += w[k]
    wiersze.sort(key=lambda w: w["pilnosc"], reverse=True)
    return {"od": od, "do": do, "projekty": wiersze, "suma": suma,
            "miesiace": [m[0] for m in stan_obslugi._miesiace(do)]}


def csv_bajty(z: dict) -> bytes:
    buf = io.StringIO()
    wr = csv.writer(buf, delimiter=";")
    wr.writerow(["Projekt", "Klient", "Otwarte", "Wysokie otwarte", "Średnie otwarte", "Po terminie", "Odroczone po terminie",
                 "Wykryte w okresie", "Zamknięte w okresie", "Mediana dni do zamknięcia", "Braki w dokumentacji"]
                + ["Otwarte na koniec %s" % m for m in z["miesiace"]])
    for w in z["projekty"]:
        wr.writerow([bez_formul(w["nazwa"]), bez_formul(w["klient"]), w["otwarte"], w["wysokie"], w["srednie"], w["po_terminie"],
                     w["odroczone_po_terminie"], w["wykryte"], w["zamkniete"],
                     str(w["mediana_dni"]).replace(".", ",") if w["mediana_dni"] is not None else "", w["braki"]] + w["trend"])
    # BOM: Excel w polskich ustawieniach otwiera plik od razu z poprawnymi znakami
    return ("﻿" + buf.getvalue()).encode("utf-8")
