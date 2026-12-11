# SPDX-License-Identifier: AGPL-3.0-only
"""Tokeny API per projekt (0.14): skan z potoku CI/CD bez konta w panelu.

Token ma postać `gtz_<8 znaków identyfikatora>_<43 znaki sekretu>`. Panel zapisuje tylko identyfikator
(do wyszukania) i SHA-256 całego tokenu; tokenu nie da się odczytać z bazy ani z kopii. Token należy do jednego
projektu, ma zakres (odczyt / skan pasywny / skan aktywny) i obowiązkową datę ważności."""
import datetime as dt
import hashlib
import hmac
import re
import secrets

from .czas import teraz_iso, teraz_utc, z_iso
from .db import baza

ZAKRESY = {
    "odczyt": "Odczyt (stan, przebiegi, raporty, rejestr)",
    "pasywny": "Odczyt, wysyłka raportów do rejestru i start skanu pasywnego",
    "aktywny": "Odczyt i start skanu pasywnego lub aktywnego",
}
POZIOM = {"odczyt": 0, "pasywny": 1, "aktywny": 2}
MAKS_DNI = 365
RE_TOKEN = re.compile(r"^gtz_([a-f0-9]{8})_([A-Za-z0-9_-]{43})$")


def _skrot(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def utworz(projekt: int, nazwa: str, zakres: str, dni: int, kto: str) -> tuple[int, str]:
    """Nowy token; zwraca (id, token). Token pokazuje się tylko raz."""
    nazwa = (nazwa or "").strip()[:60]
    if len(nazwa) < 2:
        raise ValueError("Podaj nazwę tokenu, np. potok CI aplikacji sklepu.")
    if zakres not in ZAKRESY:
        raise ValueError("Wybierz zakres tokenu.")
    if not 1 <= dni <= MAKS_DNI:
        raise ValueError("Ważność tokenu: od 1 do %d dni." % MAKS_DNI)
    with baza() as con:
        while True:
            ident = secrets.token_hex(4)
            if not con.execute("SELECT 1 FROM api_tokeny WHERE ident=?", (ident,)).fetchone():
                break
        token = "gtz_%s_%s" % (ident, secrets.token_urlsafe(32))
        wygasa = (teraz_utc() + dt.timedelta(days=dni)).isoformat(timespec="seconds")
        tid = con.execute("INSERT INTO api_tokeny (projekt_id, nazwa, ident, skrot, zakres, utworzyl, utworzono, wygasa) "
                          "VALUES (?,?,?,?,?,?,?,?)",
                          (projekt, nazwa, ident, _skrot(token), zakres, kto, teraz_iso(), wygasa)).lastrowid
    return tid, token


def sprawdz(naglowek: str | None) -> tuple[dict | None, str]:
    """Token z nagłówka Authorization: Bearer. Zwraca (token jako słownik, "") albo (None, powód odmowy)."""
    if not naglowek or not naglowek.startswith("Bearer "):
        return None, "brak tokenu"
    token = naglowek[7:].strip()
    m = RE_TOKEN.match(token)
    if not m:
        return None, "zły format tokenu"
    with baza() as con:
        t = con.execute("SELECT t.*, p.nazwa projekt_nazwa, p.archiwum FROM api_tokeny t JOIN projekty p ON p.id=t.projekt_id "
                        "WHERE t.ident=?", (m.group(1),)).fetchone()
        if t is None or not hmac.compare_digest(t["skrot"], _skrot(token)):
            return None, "nieznany token"
        if t["uniewazniony"]:
            return None, "token unieważniony"
        if z_iso(t["wygasa"]) <= teraz_utc():
            return None, "token wygasł"
        if t["archiwum"]:
            return None, "projekt zarchiwizowany"
        con.execute("UPDATE api_tokeny SET ostatnio=? WHERE id=?", (teraz_iso(), t["id"]))
    return dict(t), ""


def pozwala(t: dict, potrzebny: str) -> bool:
    return POZIOM[t["zakres"]] >= POZIOM[potrzebny]


def lista(projekt: int) -> list:
    with baza() as con:
        return con.execute("SELECT * FROM api_tokeny WHERE projekt_id=? ORDER BY uniewazniony IS NOT NULL, id DESC",
                           (projekt,)).fetchall()


def uniewaznij(projekt: int, tid: int, kto: str):
    with baza() as con:
        t = con.execute("SELECT * FROM api_tokeny WHERE id=? AND projekt_id=?", (tid, projekt)).fetchone()
        if t is None:
            return None
        if not t["uniewazniony"]:
            con.execute("UPDATE api_tokeny SET uniewazniony=?, uniewaznil=? WHERE id=?", (teraz_iso(), kto, tid))
    return t
