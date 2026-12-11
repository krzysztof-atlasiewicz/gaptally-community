# SPDX-License-Identifier: AGPL-3.0-only
"""Szyfrowanie sekretów w bazie panelu (od 0.13): AES-256-GCM kluczem z osobnego pliku 0600.

Sekrety: tajny klucz TOTP kont, adres i sekret podpisu webhooków (adresy Teams i Slack same są tokenem dostępu) oraz
token Jira. W bazie leżą jako `gtz1:<id klucza>:<base64(nonce + szyfrogram)>`; wartość bez prefiksu to tekst jawny
z bazy sprzed 0.13 (odczyt działa, migracja 2 i rotacja szyfrują ją przy pierwszej okazji).

Plik klucza (domyślnie `<dane>/sekrety.key`, zmienna GTZ_KLUCZ_SEKRETOW) ma po jednym kluczu w wierszu: `<id> <base64>`.
Pierwszy wiersz to klucz bieżący (nim szyfrujemy), kolejne to klucze wcześniejsze (tylko do odczytu, np. dla kopii
sprzed rotacji). Kopia bazy bez pliku klucza nie zdradza sekretów; plik klucza trzeba zabezpieczać osobno.
"""
import base64
import os
import secrets
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import db

PREFIKS = "gtz1:"
AAD = b"gaptally-zap-panel/sekret"
# (tabela, kolumna klucza głównego, kolumna z sekretem)
POLA = [("uzytkownicy", "id", "totp_sekret"), ("webhooki", "id", "url"), ("webhooki", "id", "sekret"),
        ("jira", "projekt_id", "token")]


class BladKlucza(RuntimeError):
    """Brak pliku klucza, klucza o danym identyfikatorze albo uszkodzony szyfrogram."""


def sciezka() -> str:
    return os.environ.get("GTZ_KLUCZ_SEKRETOW") or os.path.join(db.DANE, "sekrety.key")


def _nowy_wiersz() -> str:
    return "%s %s" % (secrets.token_hex(4), base64.b64encode(AESGCM.generate_key(bit_length=256)).decode())


def _zapisz(wiersze: list[str]) -> None:
    """Zapis atomowy z prawami 0600 (nowy plik obok i zamiana nazwy)."""
    p = sciezka()
    katalog = os.path.dirname(p) or "."
    os.makedirs(katalog, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".sekrety-", dir=katalog)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(wiersze) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def klucze() -> list[tuple[str, bytes]]:
    """Klucze z pliku, bieżący pierwszy. Brak pliku: tworzy nowy z jednym kluczem."""
    p = sciezka()
    if not os.path.exists(p):
        _zapisz([_nowy_wiersz()])
    out = []
    with open(p) as f:
        for nr, w in enumerate(f, 1):
            w = w.strip()
            if not w or w.startswith("#"):
                continue
            try:
                kid, b64 = w.split()
                k = base64.b64decode(b64, validate=True)
            except ValueError as e:
                raise BladKlucza("Plik klucza %s, wiersz %d: zły format." % (p, nr)) from e
            if len(k) != 32:
                raise BladKlucza("Plik klucza %s, wiersz %d: klucz musi mieć 256 bitów." % (p, nr))
            out.append((kid, k))
    if not out:
        raise BladKlucza("Plik klucza %s jest pusty." % p)
    return out


def zaszyfrowany(wartosc) -> bool:
    return isinstance(wartosc, str) and wartosc.startswith(PREFIKS)


def szyfruj(tekst, _klucz: tuple[str, bytes] | None = None):
    """Tekst -> szyfrogram z prefiksem. None i pusty tekst zostają bez zmian (brak sekretu)."""
    if tekst is None or tekst == "" or zaszyfrowany(tekst):
        return tekst
    kid, k = _klucz or klucze()[0]
    nonce = secrets.token_bytes(12)
    sz = AESGCM(k).encrypt(nonce, tekst.encode("utf-8"), AAD)
    return "%s%s:%s" % (PREFIKS, kid, base64.urlsafe_b64encode(nonce + sz).decode())


def odszyfruj(wartosc, _klucze: list | None = None):
    """Szyfrogram -> tekst. Wartość bez prefiksu (baza sprzed 0.13) wraca bez zmian."""
    if not zaszyfrowany(wartosc):
        return wartosc
    try:
        kid, b64 = wartosc[len(PREFIKS):].split(":", 1)
        surowe = base64.urlsafe_b64decode(b64)
    except ValueError as e:
        raise BladKlucza("Uszkodzony zaszyfrowany sekret w bazie.") from e
    k = dict(_klucze or klucze()).get(kid)
    if k is None:
        raise BladKlucza("Brak klucza %s w pliku %s (baza albo kopia z innej instalacji lub sprzed usunięcia "
                         "starych kluczy)." % (kid, sciezka()))
    try:
        return AESGCM(k).decrypt(surowe[:12], surowe[12:], AAD).decode("utf-8")
    except InvalidTag as e:
        raise BladKlucza("Sekret w bazie nie pasuje do klucza %s (uszkodzony albo podmieniony)." % kid) from e


def odszyfruj_lub_brak(wartosc):
    """Jak odszyfruj, ale brak klucza daje None (np. maska adresu na stronie projektu po odtworzeniu obcej kopii)."""
    try:
        return odszyfruj(wartosc)
    except BladKlucza:
        return None


def _przeszyfruj(con, klucz: tuple[str, bytes], wszystkie: list) -> int:
    """Każdy sekret w bazie: odszyfruj (albo weź tekst jawny) i zaszyfruj kluczem `klucz`. Zwraca liczbę zmian."""
    n = 0
    for tabela, pk, kol in POLA:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tabela,)).fetchone():
            continue
        for wiersz in con.execute("SELECT %s, %s FROM %s WHERE %s IS NOT NULL AND %s != ''"  # nosec B608 - nazwy z POLA
                                  % (pk, kol, tabela, kol, kol)).fetchall():
            w = wiersz[1]
            if zaszyfrowany(w) and w[len(PREFIKS):].split(":", 1)[0] == klucz[0]:
                continue
            nowa = szyfruj(odszyfruj(w, wszystkie), klucz)
            con.execute("UPDATE %s SET %s=? WHERE %s=?" % (tabela, kol, pk), (nowa, wiersz[0]))  # nosec B608
            n += 1
    return n


def zaszyfruj_baze(con) -> int:
    """Migracja 2: sekrety zapisane jawnym tekstem szyfruje bieżącym kluczem."""
    wszystkie = klucze()
    return _przeszyfruj(con, wszystkie[0], wszystkie)


def jawne(con) -> int:
    """Liczba sekretów w bazie zapisanych tekstem jawnym (powinno być 0)."""
    n = 0
    for tabela, _pk, kol in POLA:
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tabela,)).fetchone():
            n += con.execute("SELECT COUNT(*) FROM %s WHERE %s IS NOT NULL AND %s != '' AND %s NOT LIKE 'gtz1:%%'"  # nosec B608
                             % (tabela, kol, kol, kol)).fetchone()[0]
    return n


def rotuj(usun_stare: bool = False) -> dict:
    """Nowy klucz bieżący i przeszyfrowanie wszystkich sekretów.

    Kolejność jest odporna na przerwanie: najpierw plik z nowym kluczem na początku i starymi za nim (odczyt działa
    w każdej chwili), potem przeszyfrowanie w jednej transakcji, na końcu (z usun_stare) plik tylko z nowym kluczem.
    Bez usun_stare stare klucze zostają do odczytu kopii sprzed rotacji."""
    stare = klucze()
    nowy = _nowy_wiersz()
    _zapisz([nowy] + ["%s %s" % (kid, base64.b64encode(k).decode()) for kid, k in stare])
    wszystkie = klucze()
    with db.baza() as con:
        n = _przeszyfruj(con, wszystkie[0], wszystkie)
    if usun_stare:
        _zapisz([nowy])
    return {"klucz": wszystkie[0][0], "przeszyfrowane": n, "stare_klucze": 0 if usun_stare else len(stare)}


def stan() -> dict:
    """Do strony stanu instalacji: plik klucza, jego prawa, liczba kluczy i sekretów jawnych."""
    p = sciezka()
    out = {"plik": p, "istnieje": os.path.exists(p), "prawa": None, "kluczy": 0, "biezacy": None, "jawne": None, "blad": None}
    try:
        k = klucze()
        out.update(istnieje=True, prawa=oct(os.stat(p).st_mode & 0o777), kluczy=len(k), biezacy=k[0][0])
        with db.baza() as con:
            out["jawne"] = jawne(con)
    except (BladKlucza, OSError) as e:
        out["blad"] = str(e)
    return out
