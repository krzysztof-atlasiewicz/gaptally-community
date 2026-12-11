# SPDX-License-Identifier: AGPL-3.0-only
"""Zgłoszenia problemów (0.11): zapis zgłoszenia, kontrola załączników i paczka dla wsparcia.

Załączniki trafiają do katalogu danych pod losową nazwą (nazwa od użytkownika jest tylko etykietą).
Obrazy rozpoznaje się po sygnaturze pliku, nie po rozszerzeniu; SVG i pliki wykonywalne są odrzucane.
Panel podaje obrazy jako image/*, a wszystko inne jako application/octet-stream z nagłówkiem attachment.
"""
import hashlib
import io
import json
import os
import re
import secrets
import zipfile

from .db import DANE, baza

KATALOG = os.path.join(DANE, "zgloszenia")
MAKS_PLIK = 10 * 1024 * 1024
MAKS_RAZEM = 25 * 1024 * 1024
MAKS_PLIKOW = 5            # dodatkowe pliki, poza zrzutem ekranu
MAKS_NA_GODZINE = 20       # zgłoszeń jednego konta w ciągu godziny
RODZAJE = {"blad": "Błąd", "pytanie": "Pytanie", "propozycja": "Propozycja"}
STATUSY = ("nowe", "w toku", "rozwiązane", "odrzucone")
ROZSZERZENIA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".txt", ".log", ".json", ".yaml", ".yml", ".csv", ".xml",
                ".pdf", ".zip", ".har", ".html", ".htm", ".md"}


class BladZgloszenia(ValueError):
    pass


def typ_obrazu(dane: bytes) -> str | None:
    if dane.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if dane.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if dane[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if dane[:4] == b"RIFF" and dane[8:12] == b"WEBP":
        return "image/webp"
    return None


def bezpieczna_nazwa(nazwa: str) -> str:
    n = re.sub(r"[^A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ._ -]", "_", os.path.basename(nazwa or "").strip())[:120]
    return n.lstrip(".") or "plik"


def sprawdz_plik(nazwa: str, dane: bytes, zrzut: bool) -> dict:
    """Opis pliku do zapisu albo BladZgloszenia z komunikatem dla użytkownika."""
    nazwa = bezpieczna_nazwa(nazwa)
    if not dane:
        raise BladZgloszenia("Plik %s jest pusty." % nazwa)
    if len(dane) > MAKS_PLIK:
        raise BladZgloszenia("Plik %s jest większy niż 10 MB." % nazwa)
    obraz = typ_obrazu(dane)
    if zrzut:
        if not obraz:
            raise BladZgloszenia("Zrzut ekranu musi być obrazem PNG, JPEG, GIF albo WebP.")
    else:
        rozsz = os.path.splitext(nazwa)[1].lower()
        if rozsz not in ROZSZERZENIA:
            raise BladZgloszenia("Plik %s ma niedozwolony typ. Dozwolone: %s." % (nazwa, ", ".join(sorted(ROZSZERZENIA))))
        if rozsz == ".pdf" and not dane.startswith(b"%PDF-"):
            raise BladZgloszenia("Plik %s nie jest plikiem PDF." % nazwa)
        if rozsz == ".zip" and not dane.startswith(b"PK\x03\x04"):
            raise BladZgloszenia("Plik %s nie jest archiwum ZIP." % nazwa)
        if rozsz in (".png", ".jpg", ".jpeg", ".gif", ".webp") and not obraz:
            raise BladZgloszenia("Plik %s nie jest obrazem, choć ma takie rozszerzenie." % nazwa)
    return {"nazwa": nazwa, "dane": dane, "typ": obraz or "application/octet-stream", "zrzut": 1 if zrzut else 0,
            "rozmiar": len(dane), "sha256": hashlib.sha256(dane).hexdigest()}


def limit_konta(login: str, teraz_minus_godzina: str) -> bool:
    with baza() as con:
        n = con.execute("SELECT COUNT(*) FROM zgloszenia WHERE zglaszajacy=? AND utworzono > ?",
                        (login, teraz_minus_godzina)).fetchone()[0]
    return n >= MAKS_NA_GODZINE


def zapisz(dane: dict, pliki: list[dict]) -> int:
    if sum(p["rozmiar"] for p in pliki) > MAKS_RAZEM:
        raise BladZgloszenia("Załączniki razem przekraczają 25 MB.")
    os.makedirs(KATALOG, exist_ok=True)
    zapisane = []
    try:
        for p in pliki:
            token = secrets.token_hex(16)
            sciezka = os.path.join(KATALOG, token)
            with open(sciezka + ".tmp", "wb") as f:
                f.write(p["dane"])
            os.chmod(sciezka + ".tmp", 0o640)
            os.replace(sciezka + ".tmp", sciezka)
            zapisane.append((token, p))
        with baza() as con:
            cur = con.execute(
                "INSERT INTO zgloszenia (utworzono, zglaszajacy, nazwa_zglaszajacego, projekt_id, rodzaj, tytul, opis, "
                "strona, diagnostyka, status) VALUES (?,?,?,?,?,?,?,?,?, 'nowe')",
                (dane["utworzono"], dane["zglaszajacy"], dane["nazwa_zglaszajacego"], dane["projekt_id"], dane["rodzaj"],
                 dane["tytul"], dane["opis"], dane["strona"], json.dumps(dane["diagnostyka"], ensure_ascii=False)
                 if dane["diagnostyka"] else None))
            zid = cur.lastrowid
            for token, p in zapisane:
                con.execute("INSERT INTO zgloszenia_pliki (zgloszenie_id, nazwa, plik, typ, rozmiar, sha256, zrzut) "
                            "VALUES (?,?,?,?,?,?,?)", (zid, p["nazwa"], token, p["typ"], p["rozmiar"], p["sha256"], p["zrzut"]))
        return zid
    except Exception:
        for token, _ in zapisane:
            try:
                os.remove(os.path.join(KATALOG, token))
            except OSError:
                pass
        raise


def sciezka_pliku(token: str) -> str | None:
    if not re.match(r"^[0-9a-f]{32}$", token or ""):
        return None
    p = os.path.join(KATALOG, token)
    return p if os.path.exists(p) else None


def paczka(z, pliki) -> bytes:
    """ZIP dla wsparcia: zgloszenie.json (bez danych innych zgłoszeń) i załączniki pod numerowanymi nazwami."""
    bufor = io.BytesIO()
    opis = {k: z[k] for k in z.keys() if k != "diagnostyka"}
    opis["diagnostyka"] = json.loads(z["diagnostyka"]) if z["diagnostyka"] else None
    opis["zalaczniki"] = []
    with zipfile.ZipFile(bufor, "w", zipfile.ZIP_DEFLATED) as zf:
        for i, p in enumerate(pliki, 1):
            nazwa = "zalaczniki/%02d-%s" % (i, p["nazwa"])
            opis["zalaczniki"].append({"plik": nazwa, "rozmiar": p["rozmiar"], "sha256": p["sha256"], "zrzut": bool(p["zrzut"])})
            sciezka = sciezka_pliku(p["plik"])
            if sciezka:
                zf.write(sciezka, nazwa)
        zf.writestr("zgloszenie.json", json.dumps(opis, ensure_ascii=False, indent=1))
    return bufor.getvalue()
