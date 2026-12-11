#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Skan GapTally ZAP z potoku CI/CD: start, czekanie na koniec, bramka progu ryzyka, raport JSON.

Tylko biblioteka standardowa Pythona 3.8+. Kody wyjścia: 0 = przebieg udany i brak alertów od progu w górę,
1 = alerty od progu w górę, 2 = przebieg nieudany albo przerwany, 3 = błąd (token, autoryzacja, połączenie, czas).

Zmienne: GAPTALLY_URL (adres panelu, np. https://gaptally.firma.pl), GAPTALLY_TOKEN (token projektu).
Przykład:
  python3 gaptally_ci.py --cel sklep --plan pasywny --prog wysokie --raport zap.json
Autoryzacja: --autoryzacja <id>, a bez niej pierwsza ważna autoryzacja projektu obejmująca plan.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request


class Blad(Exception):
    pass


def zapytanie(adres, token, metoda="GET", dane=None, kontekst=None):
    tresc = json.dumps(dane).encode() if dane is not None else None
    req = urllib.request.Request(adres, data=tresc, method=metoda, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json",
        **({"Content-Type": "application/json"} if tresc else {})})
    try:
        with urllib.request.urlopen(req, timeout=60, context=kontekst) as odp:
            surowe = odp.read()
            return odp.status, (json.loads(surowe) if surowe else None), surowe
    except urllib.error.HTTPError as e:
        surowe = e.read()
        try:
            opis = json.loads(surowe).get("blad", surowe.decode(errors="replace"))
        except ValueError:
            opis = surowe.decode(errors="replace")[:300]
        raise Blad("HTTP %d: %s" % (e.code, opis))
    except urllib.error.URLError as e:
        raise Blad("brak połączenia z panelem: %s" % e.reason)


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--cel", required=True, help="nazwa celu w projekcie tokenu")
    a.add_argument("--plan", choices=("pasywny", "aktywny"), default="pasywny")
    a.add_argument("--profil", choices=("standardowy", "szybki", "api"), default=None)
    a.add_argument("--autoryzacja", type=int, default=0)
    a.add_argument("--prog", choices=("wysokie", "srednie", "niskie", "informacyjne", "brak"), default="wysokie",
                   help="najniższe ryzyko, które zatrzymuje potok (brak = nie zatrzymuj z powodu alertów)")
    a.add_argument("--raport", default="", help="zapisz raport JSON ZAP do pliku")
    a.add_argument("--czekaj-min", type=int, default=120, help="najdłuższe czekanie na koniec przebiegu")
    a.add_argument("--co-s", type=int, default=20, help="co ile sekund sprawdzać stan")
    a.add_argument("--potwierdzam-aktywny", action="store_true", help="wymagane przy planie aktywnym")
    o = a.parse_args(argv)
    baza = os.environ.get("GAPTALLY_URL", "").rstrip("/")
    token = os.environ.get("GAPTALLY_TOKEN", "")
    if not baza or not token:
        print("Ustaw GAPTALLY_URL i GAPTALLY_TOKEN.", file=sys.stderr)
        return 3
    kontekst = None
    if os.environ.get("GAPTALLY_CA"):                      # własny urząd certyfikacji (proxy z wewnętrznym certyfikatem)
        kontekst = ssl.create_default_context(cafile=os.environ["GAPTALLY_CA"])
    api = baza + "/api/v1"
    try:
        _, projekt, _ = zapytanie(api + "/projekt", token, kontekst=kontekst)
        print("Projekt %s, token %s (zakres %s, ważny do %s)." % (projekt["projekt"]["nazwa"], projekt["token"]["nazwa"],
                                                                 projekt["token"]["zakres"], projekt["token"]["wygasa"]))
        aid = o.autoryzacja
        if not aid:
            pasujace = [x for x in projekt["autoryzacje"] if o.plan == "pasywny" or x["tryb"] == "aktywny"]
            if not pasujace:
                raise Blad("brak ważnej autoryzacji projektu dla planu %s" % o.plan)
            aid = pasujace[0]["id"]
        start = {"cel": o.cel, "plan": o.plan, "autoryzacja": aid, "potwierdzam_aktywny": o.potwierdzam_aktywny}
        if o.profil:
            start["profil"] = o.profil
        _, p, _ = zapytanie(api + "/przebiegi", token, "POST", start, kontekst)
        pid = p["id"]
        print("Przebieg %d uruchomiony (cel %s, plan %s, autoryzacja %d, zatrzymanie najpóźniej %s)."
              % (pid, o.cel, o.plan, aid, p.get("stop_o")))
        koniec = time.time() + o.czekaj_min * 60
        while True:
            _, p, _ = zapytanie("%s/przebiegi/%d" % (api, pid), token, kontekst=kontekst)
            if p["status"] != "trwa":
                break
            if time.time() > koniec:
                raise Blad("przebieg %d trwa dłużej niż %d min" % (pid, o.czekaj_min))
            print("  postęp %s%%" % p.get("postep", "?"))
            time.sleep(o.co_s)
        print("Przebieg %d: %s (kod %s). %s" % (pid, p["ocena"], p["kod"], p.get("ocena_opis") or ""))
        if not p["udany"]:
            return 2
        if o.raport:
            _, _, surowe = zapytanie("%s/przebiegi/%d/raport.json" % (api, pid), token, kontekst=kontekst)
            with open(o.raport, "wb") as f:
                f.write(surowe)
            print("Raport JSON zapisany: %s." % o.raport)
        _, w, _ = zapytanie("%s/przebiegi/%d/alerty?prog=%s" % (api, pid, o.prog), token, kontekst=kontekst)
        print("Alerty: " + ", ".join("%s %d" % (k, v) for k, v in w["liczby"].items()))
        for x in w["alerty"]:
            print("  [%s] %s (plugin %s, CWE %s, wystąpień %s)" % (x["ryzyko"], x["nazwa"], x["plugin_id"], x["cwe"], x["liczba"]))
        if not w["przechodzi"]:
            print("Bramka: %d alertów od progu „%s” w górę – potok zatrzymany." % (w["ponad_progiem"], o.prog))
            return 1
        print("Bramka: przechodzi (próg „%s”)." % o.prog)
        return 0
    except Blad as e:
        print("Błąd: %s" % e, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
