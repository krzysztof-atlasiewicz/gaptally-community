#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Wysyłka raportu skanera z potoku CI/CD do rejestru GapTally i bramka progu ryzyka (1.0.0-rc17).

Raport ZAP (JSON, XML), SARIF 2.1.0 (Semgrep, Trivy, CodeQL, GitHub code scanning, Snyk), Nuclei (JSON, JSONL)
albo Burp Suite (XML). Panel rozpoznaje format sam, zapisuje raport i nowe pozycje w rejestrze projektu tokenu.
Bramka pomija wystąpienia, które zespół już ocenił w rejestrze: fałszywy alarm, zaakceptowane ryzyko
i odroczenie z terminem w przyszłości. Ten sam plik wysłany drugi raz (ponowione zadanie) nie tworzy kopii.

Tylko biblioteka standardowa Pythona 3.8+. Kody wyjścia: 0 = brak wystąpień od progu w górę,
1 = wystąpienia od progu w górę, 3 = błąd (token, plik, format, połączenie).

Zmienne: GAPTALLY_URL (adres panelu), GAPTALLY_TOKEN (token projektu, zakres co najmniej „pasywny”),
opcjonalnie GAPTALLY_CA (plik urzędu certyfikacji).
Przykład:
  python3 gaptally_raport.py semgrep.sarif --prog wysokie
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("plik", help="raport skanera")
    a.add_argument("--prog", choices=("wysokie", "srednie", "niskie", "informacyjne", "brak"), default="wysokie",
                   help="najniższe ryzyko zatrzymujące potok; „brak” = tylko zapis, bez bramki")
    a.add_argument("--ryzyko-rejestru", type=int, choices=(0, 1, 2, 3), default=1,
                   help="od jakiego ryzyka zapisywać pozycje w rejestrze (0 = informacyjne, 3 = wysokie)")
    a.add_argument("--bez-rejestru", action="store_true", help="zapisz sam raport, bez pozycji w rejestrze")
    o = a.parse_args(argv)
    baza = os.environ.get("GAPTALLY_URL", "").rstrip("/")
    token = os.environ.get("GAPTALLY_TOKEN", "")
    if not baza or not token:
        print("Ustaw GAPTALLY_URL i GAPTALLY_TOKEN.", file=sys.stderr)
        return 3
    try:
        with open(o.plik, "rb") as f:
            dane = f.read()
    except OSError as e:
        print("Błąd: nie można odczytać %s (%s)." % (o.plik, e.strerror), file=sys.stderr)
        return 3
    kontekst = ssl.create_default_context(cafile=os.environ["GAPTALLY_CA"]) if os.environ.get("GAPTALLY_CA") else None
    zapytanie = urllib.parse.urlencode({"prog": o.prog, "do_rejestru": 0 if o.bez_rejestru else 1, "ryzyko": o.ryzyko_rejestru})
    nazwa = os.path.basename(o.plik).encode("ascii", "replace").decode()
    req = urllib.request.Request(baza + "/api/v1/raporty?" + zapytanie, data=dane, method="POST", headers={
        "Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/octet-stream",
        "X-Nazwa-Pliku": nazwa})
    try:
        with urllib.request.urlopen(req, timeout=300, context=kontekst) as odp:
            w = json.loads(odp.read())
    except urllib.error.HTTPError as e:
        surowe = e.read()
        try:
            opis = json.loads(surowe).get("blad", "")
        except ValueError:
            opis = surowe.decode(errors="replace")[:300]
        print("Błąd: HTTP %d: %s" % (e.code, opis), file=sys.stderr)
        return 3
    except urllib.error.URLError as e:
        print("Błąd: brak połączenia z panelem: %s" % e.reason, file=sys.stderr)
        return 3
    if w.get("duplikat"):
        print("Raport %s był już wysłany (%s); liczę tylko bramkę." % (o.plik, w["rdzen"]))
    else:
        print("Raport %s: %s, %d alertów, %d wystąpień; w rejestrze %d nowych pozycji (raport %s)."
              % (o.plik, w["narzedzie"], w["alerty"], w.get("wystapienia", 0), w.get("nowe", 0), w["rdzen"]))
    print("Wystąpienia: " + ", ".join("%s %d" % (k, v) for k, v in w["liczby"].items()))
    for x in w["pominiete_z_rejestru"]:
        print("  pominięte (%s w rejestrze, poz. %s): [%s] %s %s" % (x["powod"], x["rejestr"], x["ryzyko"], x["nazwa"], x["url"]))
    for x in w["blokuja"]:
        print("  [%s] %s – %s%s%s" % (x["ryzyko"], x["nazwa"], x["url"], " (%s)" % x["parametr"] if x["parametr"] else "",
                                     ", poz. %s" % x["rejestr"] if x["rejestr"] else ""))
    if not w["przechodzi"]:
        print("Bramka: %d wystąpień od progu „%s” w górę – potok zatrzymany." % (w["ponad_progiem"], o.prog))
        return 1
    print("Bramka: przechodzi (próg „%s”)." % o.prog)
    return 0


if __name__ == "__main__":
    sys.exit(main())
