# SPDX-License-Identifier: AGPL-3.0-only
"""Projekty klientów (0.6): przynależność obiektów, członkostwo, rola w projekcie i granice adresów.

Każdy cel, autoryzacja, przebieg, pozycja rejestru, pozycja kolejki i harmonogram należy do jednego projektu.
Administrator (rola globalna) widzi wszystkie projekty. Operator i osoba z podglądem widzą tylko projekty,
których są członkami; rola w projekcie nie może być wyższa niż rola globalna konta.

Projekt może mieć listę prefiksów adresów: cele i autoryzacje projektu muszą wtedy leżeć pod jednym z nich.
Adres pod prefiksem innego projektu jest zawsze odrzucany, więc ten sam serwis nie trafi do dwóch klientów.
Niezależnie od tego obowiązuje lista dozwolonych celów wykonawcy.
"""
import json
import re

from .db import baza

DOMYSLNY = 1
RE_NAZWA = re.compile(r"^[A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ ._-]{2,60}$")
PORZADEK = {"podglad": 1, "wlasciciel": 1, "operator": 2, "administrator": 3}


def dostepne(uid: int, rola_globalna: str) -> list[dict]:
    """Projekty, które konto może otworzyć, z rolą w każdym z nich."""
    with baza() as con:
        if rola_globalna == "administrator":
            wiersze = con.execute("SELECT id, nazwa, klient FROM projekty WHERE archiwum IS NULL ORDER BY id").fetchall()
            return [{"id": r["id"], "nazwa": r["nazwa"], "klient": r["klient"], "rola": "administrator"} for r in wiersze]
        wiersze = con.execute("SELECT p.id, p.nazwa, p.klient, c.rola FROM czlonkowie c JOIN projekty p ON p.id=c.projekt_id "
                              "WHERE c.uzytkownik_id=? AND p.archiwum IS NULL ORDER BY p.id", (uid,)).fetchall()
    wynik = []
    for r in wiersze:
        rola = r["rola"] if PORZADEK[r["rola"]] <= PORZADEK[rola_globalna] else rola_globalna
        wynik.append({"id": r["id"], "nazwa": r["nazwa"], "klient": r["klient"], "rola": rola})
    return wynik


def wybierz(lista: list[dict], zadany) -> dict | None:
    """Bieżący projekt: zapisany w sesji, jeśli nadal dostępny; inaczej pierwszy dostępny."""
    return next((p for p in lista if p["id"] == zadany), None) or (lista[0] if lista else None)


def pobierz(pid: int):
    with baza() as con:
        return con.execute("SELECT * FROM projekty WHERE id=?", (pid,)).fetchone()


def prefiksy(p) -> list[str]:
    try:
        return json.loads(p["prefiksy"] or "[]")
    except (ValueError, TypeError):
        return []


def sprawdz_adres(pid: int, url: str, co: str = "Adres"):
    """Adres celu lub autoryzacji musi pasować do projektu i nie może należeć do innego projektu."""
    with baza() as con:
        wszystkie = con.execute("SELECT * FROM projekty WHERE archiwum IS NULL").fetchall()
    wlasny = next((p for p in wszystkie if p["id"] == pid), None)
    if wlasny is None:
        raise ValueError("Projekt jest zarchiwizowany albo nie istnieje.")
    for p in wszystkie:
        if p["id"] != pid and any(url.startswith(x) for x in prefiksy(p)):
            raise ValueError("%s %s należy do innego projektu. Wybierz właściwy projekt albo poproś administratora "
                             "o zmianę prefiksów projektów." % (co, url))
    wl = prefiksy(wlasny)
    if wl and not any(url.startswith(x) for x in wl):
        raise ValueError("%s %s jest poza adresami projektu %s (%s)." % (co, url, wlasny["nazwa"], ", ".join(wl)))


def waliduj_prefiksy(pid: int | None, tekst: str) -> list[str]:
    """Prefiksy projektu: pełne adresy http(s) zakończone /, bez nakładania się z innymi projektami."""
    wynik = []
    for i, linia in enumerate((tekst or "").splitlines(), 1):
        linia = linia.strip()
        if not linia:
            continue
        if not re.match(r"^https?://[A-Za-z0-9.-]+(:\d+)?/[^\s'\"<>\\#?]*$", linia) or not linia.endswith("/"):
            raise ValueError("Prefiks w linii %d: pełny adres http(s) zakończony ukośnikiem, np. https://sklep.example.pl/." % i)
        wynik.append(linia)
    with baza() as con:
        inne = con.execute("SELECT * FROM projekty WHERE archiwum IS NULL AND id != ?", (pid or 0,)).fetchall()
        # cele innych projektów (najnowsza wersja zakresu każdego celu)
        cele = con.execute("SELECT z.nazwa, z.prefiks, p.nazwa projekt FROM zakresy z JOIN projekty p ON p.id=z.projekt_id "
                           "WHERE p.archiwum IS NULL AND z.projekt_id != ? AND z.id IN (SELECT MAX(id) FROM zakresy GROUP BY nazwa)",
                           (pid or 0,)).fetchall()
    for p in inne:
        for x in prefiksy(p):
            for w in wynik:
                if w.startswith(x) or x.startswith(w):
                    raise ValueError("Prefiks %s nakłada się z prefiksem %s projektu %s." % (w, x, p["nazwa"]))
    for c in cele:
        for w in wynik:
            if w.startswith(c["prefiks"]) or c["prefiks"].startswith(w):
                raise ValueError("Prefiks %s nakłada się z zakresem celu %s projektu %s." % (w, c["nazwa"], c["projekt"]))
    return wynik


def projekt_przebiegu(przebieg_id) -> int:
    if not przebieg_id:
        return DOMYSLNY
    with baza() as con:
        r = con.execute("SELECT projekt_id FROM przebiegi WHERE id=?", (przebieg_id,)).fetchone()
    return (r["projekt_id"] if r else None) or DOMYSLNY


def projekt_raportu(rdzen: str) -> int:
    from . import uslugi
    g = next((g for g in uslugi.lista_raportow() if g["rdzen"] == rdzen), None)
    return g["projekt"] if g else DOMYSLNY      # 1.1: lista zna też raporty zaimportowane spoza panelu
