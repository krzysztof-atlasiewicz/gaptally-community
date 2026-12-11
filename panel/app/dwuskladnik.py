# SPDX-License-Identifier: AGPL-3.0-only
"""Logowanie dwuskładnikowe TOTP (RFC 6238: HMAC-SHA1, 6 cyfr, krok 30 s), zgodne z aplikacjami uwierzytelniającymi."""
import base64
import hashlib
import hmac
import io
import os
import secrets
import struct
import time
from urllib.parse import quote

KROK = 30
CYFRY = 6
# kto musi mieć TOTP: "administrator" (domyślnie), "wszyscy" albo "brak"
POLITYKA = os.environ.get("GTZ_2FA", "administrator")


def wymagany(rola: str) -> bool:
    return POLITYKA == "wszyscy" or (POLITYKA == "administrator" and rola == "administrator")


def nowy_sekret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _klucz(sekret: str) -> bytes:
    s = sekret.upper().replace(" ", "")
    return base64.b32decode(s + "=" * (-len(s) % 8))


def kod(sekret: str, krok: int | None = None) -> str:
    krok = int(time.time()) // KROK if krok is None else krok
    h = hmac.new(_klucz(sekret), struct.pack(">Q", krok), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** CYFRY).zfill(CYFRY)


def sprawdz(sekret: str, podany: str, ostatni_krok: int = 0) -> int | None:
    """Zwraca krok czasu zaakceptowanego kodu (do zapamiętania przeciw powtórzeniu) albo None.
    Tolerancja ±1 krok (zegar telefonu), kod z kroku już użytego jest odrzucany."""
    podany = (podany or "").strip().replace(" ", "")
    if not (podany.isdigit() and len(podany) == CYFRY):
        return None
    teraz = int(time.time()) // KROK
    for k in (teraz - 1, teraz, teraz + 1):
        if k > (ostatni_krok or 0) and hmac.compare_digest(kod(sekret, k), podany):
            return k
    return None


def uri(sekret: str, login: str) -> str:
    wydawca = "GapTally ZAP"
    return "otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=%d&period=%d" % (
        quote(wydawca), quote(login), sekret, quote(wydawca), CYFRY, KROK)


def qr_data_uri(tekst: str) -> str | None:
    """Kod QR jako obraz SVG w data: URI (CSP panelu dopuszcza img-src data:). None, gdy brak biblioteki."""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    obraz = qrcode.make(tekst, image_factory=qrcode.image.svg.SvgPathFillImage, box_size=10, border=2)
    buf = io.BytesIO()
    obraz.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()
