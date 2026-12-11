# SPDX-License-Identifier: AGPL-3.0-only
"""Moduły panelu (1.2.0): rdzeń GapTally działa bez nich, a zainstalowany moduł dokłada trasy, pozycje menu, tematy pomocy,
pracę w tle, sekcje podsumowania i usługi dla rdzenia (priorytety CVE, lekcje przy pozycji rejestru).

Moduł opisuje obiekt `Modul` w lekkim pliku rejestracji (bez importu ciężkiego kodu). Odwołania do kodu modułu są tekstami
„plik:funkcja” rozwiązywanymi dopiero przy użyciu, więc rejestracja nie tworzy cykli importu.

Skąd panel bierze moduły:
* wbudowane pliki rejestracji (app/mod_*.py) – w wydaniu Community ich nie ma i są pomijane;
* pakiety z punktem wejścia w grupie `gaptally.moduly` (osobne repozytorium modułów).
GTZ_MODULY: brak zmiennej = wszystkie dostępne, „brak” = sam rdzeń, lista identyfikatorów po przecinku = tylko te.
"""
import importlib
import logging
import os
from dataclasses import dataclass, field

LOG = logging.getLogger("gaptally.moduly")
GRUPA = "gaptally.moduly"
WBUDOWANE = ("mod_asystent", "mod_dostepnosc", "mod_greenbone", "mod_koordynator", "mod_skanery", "mod_ksc", "mod_radar", "mod_rozpoznanie")


@dataclass(frozen=True)
class Modul:
    id: str
    nazwa: str
    licencja: str = "LicenseRef-GapTally-Jedna-Instalacja"
    routery: tuple = ()                       # moduły z obiektem `router`, np. "trasy.dostepnosc"
    pomoc: tuple = ()                         # tematy pomocy modułu: (identyfikator, tytuł, opis)
    kontekst: dict = field(default_factory=dict)  # pomoc kontekstowa: początek ścieżki -> temat
    synchronizuj: str | None = None           # "plik:funkcja(stan)" – po odczycie stanu wykonawcy
    krok_w_tle: str | None = None             # "plik:funkcja()" – w wątku pracy w tle
    sekcje: dict = field(default_factory=dict)  # nazwa sekcji podsumowania -> "plik:funkcja(projekt_id)"
    uslugi: dict = field(default_factory=dict)  # nazwa usługi dla rdzenia -> "plik:funkcja"
    kontrole: str | None = None               # "plik:funkcja()" – lista kontroli dla monitoringu (1.4.0)
    pakiet: str = __package__ or "app"


def _rozwiaz(m: Modul, ref: str):
    """„plik:funkcja” względem pakietu modułu (wbudowane: pakiet panelu; zewnętrzne: własny pakiet)."""
    plik, _, nazwa = ref.partition(":")
    mod = importlib.import_module("%s.%s" % (m.pakiet, plik))
    return getattr(mod, nazwa) if nazwa else mod


def _wczytaj() -> list[Modul]:
    wybor = os.environ.get("GTZ_MODULY")
    if wybor is not None and wybor.strip().lower() == "brak":
        return []
    znalezione: list[Modul] = []
    for nazwa in WBUDOWANE:
        try:
            znalezione.append(importlib.import_module("%s.%s" % (__package__ or "app", nazwa)).MODUL)
        except ModuleNotFoundError:
            continue                              # wydanie Community: modułu nie ma w obrazie
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group=GRUPA):
            try:
                m = ep.load()
                znalezione.append(m() if callable(m) else m)
            except Exception:                     # nosec B110 – zły moduł nie może zatrzymać rdzenia
                LOG.exception("Nie wczytano modułu %s", ep.name)
    except Exception:                             # nosec B110
        LOG.exception("Błąd odczytu punktów wejścia modułów")
    if wybor is not None and wybor.strip():
        chciane = {x.strip() for x in wybor.split(",") if x.strip()}
        znalezione = [m for m in znalezione if m.id in chciane]
    wynik, ids = [], set()
    for m in znalezione:
        if m.id not in ids:
            ids.add(m.id)
            wynik.append(m)
    return wynik


AKTYWNE: list[Modul] = _wczytaj()


def aktywny(mid: str) -> bool:
    return any(m.id == mid for m in AKTYWNE)


def routery() -> list:
    return [_rozwiaz(m, r + ":router") for m in AKTYWNE for r in m.routery]


def tematy_pomocy() -> list[tuple]:
    return [t for m in AKTYWNE for t in m.pomoc]


def kontekst_pomocy() -> dict:
    return {k: v for m in AKTYWNE for k, v in m.kontekst.items()}


def synchronizuj(stan: dict) -> None:
    for m in AKTYWNE:
        if m.synchronizuj:
            _rozwiaz(m, m.synchronizuj)(stan)


def kroki_w_tle() -> list:
    return [_rozwiaz(m, m.krok_w_tle) for m in AKTYWNE if m.krok_w_tle]


def kontrole() -> list[dict]:
    """Kontrole monitoringu od modułów; błąd modułu to kontrola ze stanem „błąd”, nie wyjątek w rdzeniu."""
    wynik = []
    for m in AKTYWNE:
        if not m.kontrole:
            continue
        try:
            wynik.extend(_rozwiaz(m, m.kontrole)())
        except Exception as e:  # noqa: BLE001
            LOG.exception("Kontrola modułu %s", m.id)
            wynik.append({"klucz": "modul_" + m.id, "nazwa": m.nazwa, "stan": "błąd", "opis": "Kontrola modułu nie działa: %s" % str(e)[:150],
                          "wartosc": None})
    return wynik


def sekcja(nazwa: str, projekt_id: int):
    """Sekcja podsumowania od modułu albo None, gdy żaden aktywny moduł jej nie daje (kontrakt: null = brak modułu)."""
    for m in AKTYWNE:
        if nazwa in m.sekcje:
            return _rozwiaz(m, m.sekcje[nazwa])(projekt_id)
    return None


def usluga(nazwa: str):
    for m in AKTYWNE:
        if nazwa in m.uslugi:
            return _rozwiaz(m, m.uslugi[nazwa])
    return None


# ------------------------------------------------------------------ usługi z wartościami domyślnymi rdzenia
def cve_dane(projekt_id: int) -> dict:
    f = usluga("cve_dane")
    return f(projekt_id) if f else {}


def cve_najwyzszy(cves: list[str], dane: dict):
    f = usluga("cve_najwyzszy")
    return f(cves, dane) if f and dane else None


def cve_ranga(c: str, dane: dict) -> int:
    f = usluga("cve_ranga")
    return f(c, dane) if f else 99


def cve_karta(c: str) -> str:
    f = usluga("cve_karta")
    return f(c) if f else "https://nvd.nist.gov/vuln/detail/%s" % c


def lekcja_dla(plugin_id, cwe, nazwa, cve):
    f = usluga("lekcja_dla")
    return f(plugin_id, cwe, nazwa, cve) if f else None
