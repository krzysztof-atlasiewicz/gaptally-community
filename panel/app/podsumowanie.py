# SPDX-License-Identifier: AGPL-3.0-only
"""Podsumowanie projektu dla konsoli globalnej (0.16), kontrakt „gaptally-podsumowanie/1”.

Maszyna audytu u klienta (węzeł) może wysłać do konsoli podpisane podsumowanie projektu. Wysyłka jest domyślnie
wyłączona i wymaga trzech rzeczy naraz: adresu konsoli i tokenu węzła w ustawieniach serwera (GTZ_KONSOLA_URL,
GTZ_KONSOLA_TOKEN, host konsoli na liście GTZ_HOSTY_DODATKOWE) oraz poziomu zgody ustawionego w projekcie przez
administratora: „brak” (domyślnie), „stan” (stan przebiegów i liczby pozycji rejestru według ryzyka i statusu)
albo „ustalenia” (dodatkowo lista ustaleń: nazwa, ryzyko, status, reguła, CWE; bez adresów, parametrów i dowodów).

Konsola niczego nie zleca węzłowi: ruch idzie tylko z węzła na zewnątrz. Podpis: HMAC-SHA256 tokenu węzła z treści
(nagłówek X-Gaptally-Podpis: sha256=<hex>), identyfikator węzła w nagłówku X-Gaptally-Wezel.
"""
import hashlib
import hmac
import json
import os
import platform

from . import integracje, moduly, uslugi
from .czas import teraz_iso
from .db import baza
from .wersja import WERSJA

KONTRAKT = "gaptally-podsumowanie/1"
POZIOMY = {"brak": "brak wysyłki", "stan": "stan i liczby", "ustalenia": "stan, liczby i lista ustaleń (bez adresów i dowodów)"}
RYZYKA = ["Wysokie", "Średnie", "Niskie", "Informacyjne"]


def konfiguracja() -> dict:
    url = os.environ.get("GTZ_KONSOLA_URL", "").strip()
    token = os.environ.get("GTZ_KONSOLA_TOKEN", "").strip()
    return {"url": url, "token": token, "wezel": os.environ.get("GTZ_WEZEL", "").strip() or platform.node()[:64],
            "wlaczona": bool(url and len(token) >= 32)}


def zbuduj(projekt_id: int, poziom: str) -> dict:
    """Treść podsumowania dla poziomu „stan” albo „ustalenia” (poziom „brak” nie ma treści)."""
    if poziom not in ("stan", "ustalenia"):
        raise ValueError("Nieznany poziom podsumowania.")
    with baza() as con:
        p = con.execute("SELECT id, nazwa, klient, archiwum FROM projekty WHERE id=?", (projekt_id,)).fetchone()
        if p is None:
            raise ValueError("Nie ma takiego projektu.")
        przebiegi = con.execute("SELECT status, ocena, COUNT(*) n FROM przebiegi WHERE projekt_id=? GROUP BY status, ocena",
                                (projekt_id,)).fetchall()
        ostatni = con.execute("SELECT id, plan, status, ocena, start, koniec FROM przebiegi WHERE projekt_id=? "
                              "ORDER BY id DESC LIMIT 1", (projekt_id,)).fetchone()
        rej = con.execute("SELECT ryzyko, status, COUNT(*) n FROM rejestr WHERE projekt_id=? GROUP BY ryzyko, status",
                          (projekt_id,)).fetchall()
        ustalenia = con.execute("SELECT id, nazwa, ryzyko, status, walidacja, plugin_id, cwe, wykryto, termin, zasob_id, "
                                "CASE WHEN status='niezweryfikowane' THEN przyczyna END przyczyna FROM rejestr "
                                "WHERE projekt_id=? ORDER BY id", (projekt_id,)).fetchall() if poziom == "ustalenia" else []
    rejestr = {"razem": sum(r["n"] for r in rej), "otwarte": {k: 0 for k in RYZYKA}, "wedlug_statusu": {},
               "niezweryfikowane": {k: 0 for k in RYZYKA}}  # 1.3.0: otwarte bez potwierdzenia retestem (niepełny skan)
    for r in rej:
        rejestr["wedlug_statusu"][r["status"]] = rejestr["wedlug_statusu"].get(r["status"], 0) + r["n"]
        if r["status"] == "otwarta":
            rejestr["otwarte"][r["ryzyko"] if r["ryzyko"] in RYZYKA else "Informacyjne"] += r["n"]
        elif r["status"] == "niezweryfikowane":
            rejestr["niezweryfikowane"][r["ryzyko"] if r["ryzyko"] in RYZYKA else "Informacyjne"] += r["n"]
    d = {"kontrakt": KONTRAKT, "utworzono": teraz_iso(), "poziom": poziom,
         "wezel": {"id": konfiguracja()["wezel"], "wersja_panelu": WERSJA},
         "projekt": {"id": p["id"], "nazwa": p["nazwa"], "klient": p["klient"], "archiwum": p["archiwum"]},
         "przebiegi": {"razem": sum(r["n"] for r in przebiegi),
                       "udane": sum(r["n"] for r in przebiegi if r["status"] == "zakonczony" and r["ocena"] == "zakonczony"),
                       "ostatni": dict(ostatni) if ostatni else None},
         "rejestr": rejestr}
    d["sla"], d["zasoby"] = _sla_i_zasoby(projekt_id, poziom)
    # 1.1.0: sekcja „dostepnosc” (uzgodniona z GRC); 1.2.0: null, gdy moduł Dostępność nie jest zainstalowany
    d["dostepnosc"] = moduly.sekcja("dostepnosc", projekt_id)
    if poziom == "ustalenia":
        d["ustalenia"] = []
        for x in ustalenia:
            x = dict(x)
            x["przyczyna_niezweryfikowania"] = uslugi.kategoria_niezweryfikowania(x.pop("przyczyna"))  # 1.3.0: bez adresów
            d["ustalenia"].append(x)
    return d


OTWARTE = ("otwarta", "w naprawie", "niezweryfikowane", "odroczona")


def _sla_i_zasoby(projekt_id: int, poziom: str) -> tuple[dict, dict]:
    """1.4.0: SLA projektu (bez adresów) i systemy z otwartymi podatnościami, z kandydatami na ryzyka zasobów w GRC."""
    from . import raport_sla, zasoby
    s = raport_sla.dane(projekt_id)
    sla = {"miesiac": s["miesiac"], "stan_na": s["stan_na"], "dni": s["sla"],
           "wedlug_ryzyka": {k: {x: v[x] for x in ("otwarte", "po_sla", "zamkniete", "zamkniete_w_sla", "zgodnosc", "mediana_dni")}
                             for k, v in s["licz"].items()},
           "razem": {x: s["razem"][x] for x in ("otwarte", "po_sla", "zamkniete", "zgodnosc", "niezweryfikowane", "akceptacje")},
           "trend": [{x: m[x] for x in ("miesiac", "otwarte", "po_sla", "zamkniete", "zgodnosc")} for m in s["trend"]]}
    po_sla = {x["system"]: x["po_sla"] for x in s["systemy"]}
    with baza() as con:
        licz = con.execute("SELECT zasob_id, ryzyko, status, COUNT(*) n, MIN(wykryto) najstarsze FROM rejestr WHERE projekt_id=? "
                           "AND status IN (%s) GROUP BY zasob_id, ryzyko, status" % ",".join("?" * len(OTWARTE)),  # nosec B608 (stałe)
                           (projekt_id, *OTWARTE)).fetchall()
    lista, bez = [], 0
    for z in zasoby.lista(projekt_id):
        w = [r for r in licz if r["zasob_id"] == z["id"]]
        otw = {k: sum(r["n"] for r in w if r["ryzyko"] == k and r["status"] != "niezweryfikowane") for k in RYZYKA}
        nz = {k: sum(r["n"] for r in w if r["ryzyko"] == k and r["status"] == "niezweryfikowane") for k in RYZYKA}
        poz = {"id": z["id"], "nazwa": z["nazwa"], "typ": z["typ"], "otwarte": otw, "niezweryfikowane": nz,
               "po_sla": po_sla.get(z["nazwa"], 0), "najstarsze_wykrycie": min((r["najstarsze"] for r in w), default=None)}
        # kandydat na ryzyko zasobu w GRC: otwarte albo niepotwierdzone wysokie, albo cokolwiek po terminie SLA
        poz["kandydat_ryzyka"] = bool(otw["Wysokie"] or nz["Wysokie"] or poz["po_sla"])
        if poziom == "ustalenia":
            poz["wlasciciel_biznesowy"] = z.get("wlasciciel_biz") or None
            poz["wlasciciel_techniczny"] = z.get("wlasciciel_tech") or None
        lista.append(poz)
    bez = sum(r["n"] for r in licz if not r["zasob_id"])
    return sla, {"systemy": lista, "otwarte_bez_systemu": bez}


def tresc(d: dict) -> bytes:
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def podpis(dane: bytes, token: str) -> str:
    return "sha256=" + hmac.new(token.encode(), dane, hashlib.sha256).hexdigest()


def wyslij(projekt_id: int, poziom: str) -> dict:
    """Wysyła podsumowanie do konsoli; zwraca {"kod": status HTTP, "rozmiar": bajty}. Błąd konfiguracji: ValueError."""
    k = konfiguracja()
    if not k["wlaczona"]:
        raise ValueError("Wysyłka do konsoli jest wyłączona na tym serwerze (GTZ_KONSOLA_URL i GTZ_KONSOLA_TOKEN).")
    if poziom == "brak":
        raise ValueError("Projekt ma poziom zgody „brak”: podsumowanie nie jest wysyłane.")
    dane = tresc(zbuduj(projekt_id, poziom))
    integracje.waliduj_url(k["url"], "Adres konsoli")
    kod, _ = integracje._post(k["url"], dane, {"X-Gaptally-Podpis": podpis(dane, k["token"]), "X-Gaptally-Wezel": k["wezel"],
                                                "X-Gaptally-Kontrakt": KONTRAKT})
    return {"kod": kod, "rozmiar": len(dane)}
