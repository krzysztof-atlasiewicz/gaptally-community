# SPDX-License-Identifier: AGPL-3.0-only
"""Identyfikatory CVE w rejestrze (1.2.0, wydzielone z modułu Radar): wyciąganie z tekstów i odczyt pola pozycji."""
import re

CVE_RE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,7}\b")
MAKS_CVE_POZYCJI = 20


def _klucz_cve(c: str):
    _, rok, nr = c.split("-")
    return int(rok), int(nr)


def wyciagnij(*teksty) -> list[str]:
    """Unikalne identyfikatory CVE z tekstów, posortowane, najwyżej MAKS_CVE_POZYCJI."""
    znalezione = set()
    for t in teksty:
        if isinstance(t, str) and t:
            znalezione.update(m.upper() for m in CVE_RE.findall(t.upper()))
    return sorted(znalezione, key=_klucz_cve)[:MAKS_CVE_POZYCJI]


def lista(pole) -> list[str]:
    return [c for c in (pole or "").split(",") if CVE_RE.fullmatch(c)]
