# SPDX-License-Identifier: AGPL-3.0-only
"""Systemy (zasoby) projektu i rola „właściciel systemu” (1.3.0).

System ma nazwę, typ (IT, OT, aplikacja WWW), właściciela biznesowego i technicznego oraz wzorce adresów, po których
pozycje rejestru trafiają do systemu same. Wzorzec z „://” to początek adresu URL, wzorzec zakończony kropką to początek
hosta (np. 10.0.1.), wzorzec „*.domena” to końcówka hosta, a inny wzorzec to dokładna nazwa hosta albo celu.
Pozycję można też przypisać ręcznie; ręcznego wyboru automat nie zmienia (zasob_id 0 to ręcznie „bez systemu”).
Konto z rolą „właściciel systemu” w projekcie widzi tylko pozycje systemów, których jest właścicielem."""
import json
import re
from urllib.parse import urlsplit

from .czas import teraz_iso
from .db import baza

TYPY = {"IT": "IT (serwery, stacje, sieć)", "OT": "OT (automatyka, SCADA)", "WWW": "aplikacja WWW"}
RE_NAZWA = re.compile(r"^[^<>\"\n\r]{2,80}$")
MAKS_WZORCOW = 50


def _host(url: str, cel: str) -> str:
    url = (url or "").strip()
    if "://" in url:
        try:
            return (urlsplit(url).hostname or "").lower()
        except ValueError:
            return ""
    return (url.split()[0] if url else (cel or "")).lower()  # Greenbone: „IP port”


def pasuje(wzorzec: str, url: str, cel: str) -> bool:
    w = wzorzec.strip().lower()
    if not w:
        return False
    if "://" in w:
        return (url or "").lower().startswith(w)
    host = _host(url, cel)
    if w.startswith("*."):
        return host == w[2:] or host.endswith(w[1:])
    if w.endswith("."):
        return host.startswith(w)
    return host == w or (cel or "").lower() == w


def popraw_wzorce(tekst: str) -> list[str]:
    wynik = []
    for w in (tekst or "").replace(",", "\n").splitlines():
        w = w.strip()
        if w and w not in wynik:
            if len(w) > 200 or any(c in w for c in "<>\"' "):
                raise ValueError("Wzorzec „%s” jest za długi albo ma niedozwolone znaki." % w[:40])
            wynik.append(w)
    if len(wynik) > MAKS_WZORCOW:
        raise ValueError("Najwyżej %d wzorców na system." % MAKS_WZORCOW)
    return wynik


def lista(projekt_id: int) -> list[dict]:
    with baza() as con:
        zs = [dict(r) for r in con.execute("SELECT * FROM zasoby WHERE projekt_id=? ORDER BY nazwa", (projekt_id,))]
        wl = con.execute("SELECT w.zasob_id, k.id, k.login, k.nazwa FROM zasoby_wlasciciele w JOIN uzytkownicy k ON k.id=w.uzytkownik_id "
                         "JOIN zasoby z ON z.id=w.zasob_id WHERE z.projekt_id=? ORDER BY k.login", (projekt_id,)).fetchall()
        licz = {r["zasob_id"]: (r["n"], r["otwarte"]) for r in con.execute(
            "SELECT zasob_id, COUNT(*) n, SUM(CASE WHEN status IN ('otwarta','w naprawie','niezweryfikowane','odroczona') THEN 1 ELSE 0 END) "
            "otwarte FROM rejestr WHERE projekt_id=? AND zasob_id>0 GROUP BY zasob_id", (projekt_id,))}
    for z in zs:
        z["wzorce_l"] = json.loads(z["wzorce"] or "[]")
        z["wlasciciele"] = [dict(r) for r in wl if r["zasob_id"] == z["id"]]
        z["pozycji"], z["otwartych"] = licz.get(z["id"], (0, 0))
    return zs


def pobierz(projekt_id: int, zid: int):
    with baza() as con:
        return con.execute("SELECT * FROM zasoby WHERE id=? AND projekt_id=?", (zid, projekt_id)).fetchone()


def nazwy(projekt_id: int) -> dict[int, dict]:
    with baza() as con:
        return {r["id"]: dict(r) for r in con.execute("SELECT id, nazwa, typ FROM zasoby WHERE projekt_id=?", (projekt_id,))}


def zapisz(projekt_id: int, zid: int | None, pola: dict, kto: str) -> int:
    nazwa = (pola.get("nazwa") or "").strip()
    if not RE_NAZWA.match(nazwa):
        raise ValueError("Nazwa systemu: od 2 do 80 znaków, bez znaków < > \".")
    if pola.get("typ") not in TYPY:
        raise ValueError("Wybierz typ systemu: IT, OT albo aplikacja WWW.")
    wzorce = popraw_wzorce(pola.get("wzorce", ""))
    wart = (nazwa, pola["typ"], (pola.get("opis") or "").strip()[:500], (pola.get("wlasciciel_biz") or "").strip()[:200],
            (pola.get("wlasciciel_tech") or "").strip()[:200], json.dumps(wzorce, ensure_ascii=False), kto, teraz_iso())
    with baza() as con:
        inny = con.execute("SELECT id FROM zasoby WHERE projekt_id=? AND nazwa=? AND id<>?", (projekt_id, nazwa, zid or 0)).fetchone()
        if inny:
            raise ValueError("System o nazwie „%s” już jest w projekcie." % nazwa)
        if zid:
            con.execute("UPDATE zasoby SET nazwa=?, typ=?, opis=?, wlasciciel_biz=?, wlasciciel_tech=?, wzorce=?, zmienil=?, zmieniono=? "
                        "WHERE id=? AND projekt_id=?", wart + (zid, projekt_id))
        else:
            zid = con.execute("INSERT INTO zasoby (nazwa, typ, opis, wlasciciel_biz, wlasciciel_tech, wzorce, zmienil, zmieniono, projekt_id) "
                              "VALUES (?,?,?,?,?,?,?,?,?)", wart + (projekt_id,)).lastrowid
    przypisz(projekt_id, wszystkie=True)
    return zid


def usun(projekt_id: int, zid: int) -> None:
    with baza() as con:
        con.execute("UPDATE rejestr SET zasob_id=NULL, zasob_reczny=0 WHERE projekt_id=? AND zasob_id=?", (projekt_id, zid))
        con.execute("DELETE FROM zasoby_wlasciciele WHERE zasob_id=?", (zid,))
        con.execute("DELETE FROM zasoby WHERE id=? AND projekt_id=?", (zid, projekt_id))
    przypisz(projekt_id, wszystkie=True)


def kandydaci_wlascicieli(projekt_id: int) -> list[dict]:
    """Konta z rolą „właściciel systemu” w projekcie."""
    with baza() as con:
        return [dict(r) for r in con.execute(
            "SELECT k.id, k.login, k.nazwa FROM czlonkowie c JOIN uzytkownicy k ON k.id=c.uzytkownik_id "
            "WHERE c.projekt_id=? AND c.rola='wlasciciel' AND k.aktywny=1 ORDER BY k.login", (projekt_id,))]


def ustaw_wlascicieli(projekt_id: int, zid: int, uids: list[int]) -> list[str]:
    dozwolone = {k["id"]: k["login"] for k in kandydaci_wlascicieli(projekt_id)}
    wybrane = [u for u in dict.fromkeys(uids) if u in dozwolone]
    with baza() as con:
        con.execute("DELETE FROM zasoby_wlasciciele WHERE zasob_id=?", (zid,))
        con.executemany("INSERT INTO zasoby_wlasciciele (zasob_id, uzytkownik_id) VALUES (?,?)", [(zid, u) for u in wybrane])
    return [dozwolone[u] for u in wybrane]


def przypisz(projekt_id: int, wszystkie: bool = False) -> int:
    """Przypisuje pozycje bez systemu według wzorców (wszystkie=True: także przypisane automatycznie wcześniej)."""
    with baza() as con:
        zs = [(r["id"], json.loads(r["wzorce"] or "[]")) for r in con.execute(
            "SELECT id, wzorce FROM zasoby WHERE projekt_id=? ORDER BY id", (projekt_id,))]
        warunek = "COALESCE(zasob_reczny,0)=0" if wszystkie else "zasob_id IS NULL"
        poz = con.execute("SELECT id, url, cel, zasob_id FROM rejestr WHERE projekt_id=? AND " + warunek, (projekt_id,)).fetchall()  # nosec B608
        zmiany = []
        for p in poz:
            nowy = next((zid for zid, ws in zs if any(pasuje(w, p["url"], p["cel"]) for w in ws)), None)
            if nowy != p["zasob_id"]:
                zmiany.append((nowy, p["id"]))
        con.executemany("UPDATE rejestr SET zasob_id=? WHERE id=?", zmiany)
    return len(zmiany)


def ustaw_recznie(projekt_id: int, rid: int, zid: int | None) -> None:
    """zid None: wróć do przypisania automatycznego; 0: ręcznie bez systemu."""
    with baza() as con:
        if zid is None:
            con.execute("UPDATE rejestr SET zasob_id=NULL, zasob_reczny=0 WHERE id=? AND projekt_id=?", (rid, projekt_id))
        else:
            con.execute("UPDATE rejestr SET zasob_id=?, zasob_reczny=1 WHERE id=? AND projekt_id=?", (zid, rid, projekt_id))
    if zid is None:
        przypisz(projekt_id)


def zakres(u: dict) -> list[int] | None:
    """Systemy widoczne dla konta: None = wszystkie (rola inna niż właściciel systemu)."""
    if u.get("rola") != "wlasciciel":
        return None
    with baza() as con:
        return [r["zasob_id"] for r in con.execute(
            "SELECT w.zasob_id FROM zasoby_wlasciciele w JOIN zasoby z ON z.id=w.zasob_id WHERE w.uzytkownik_id=? AND z.projekt_id=?",
            (u["id"], u["projekt"]))]


def warunek(u: dict, kolumna: str = "zasob_id") -> str:
    """Fragment SQL zawężający rejestr do systemów właściciela (liczby całkowite z bazy, bez parametrów)."""
    z = zakres(u)
    if z is None:
        return ""
    return " AND %s IN (%s)" % (kolumna, ",".join(str(int(i)) for i in z)) if z else " AND 0"
