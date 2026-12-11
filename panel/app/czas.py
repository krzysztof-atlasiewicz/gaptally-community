# SPDX-License-Identifier: AGPL-3.0-only
"""Czas: w bazie UTC (ISO 8601), na ekranie Europe/Warsaw."""
import datetime as dt
from zoneinfo import ZoneInfo

STREFA = ZoneInfo("Europe/Warsaw")


def teraz_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def teraz_iso() -> str:
    return teraz_utc().isoformat(timespec="seconds")


def z_iso(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def lokalny(s) -> str:
    """Do szablonów: ISO (UTC) -> 'RRRR-MM-DD GG:MM' czasu polskiego."""
    try:
        t = z_iso(s) if isinstance(s, str) else s
    except ValueError:
        return str(s)
    if not t:
        return "—"
    return t.astimezone(STREFA).strftime("%Y-%m-%d %H:%M")


MIESIACE = ("sty", "lut", "mar", "kwi", "maj", "cze", "lip", "sie", "wrz", "paź", "lis", "gru")


def krotki(s) -> str:
    """Do tabel (0.14): '8 gru, 13:00' w bieżącym roku, '8 gru 2025, 13:00' w innym; '—' bez daty."""
    try:
        t = z_iso(s) if isinstance(s, str) else s
    except ValueError:
        return str(s)
    if not t:
        return "—"
    t = t.astimezone(STREFA)
    rok = "" if t.year == teraz_utc().astimezone(STREFA).year else " %d" % t.year
    return "%d %s%s, %s" % (t.day, MIESIACE[t.month - 1], rok, t.strftime("%H:%M"))


def z_formularza(s: str) -> dt.datetime:
    """Pole <input type=datetime-local> (czas polski) -> datetime UTC."""
    t = dt.datetime.fromisoformat(s)
    return t.replace(tzinfo=STREFA).astimezone(dt.timezone.utc)


def do_formularza(s: str | None) -> str:
    t = z_iso(s)
    return t.astimezone(STREFA).strftime("%Y-%m-%dT%H:%M") if t else ""


def wzgledny(s) -> str:
    """Do szablonów: 'za 2 h 15 min' / '5 min temu' względem teraz."""
    try:
        t = z_iso(s) if isinstance(s, str) else s
    except ValueError:
        return ""
    if not t:
        return ""
    sek = int((t - teraz_utc()).total_seconds())
    m = abs(sek) // 60
    if m < 1:
        tekst = "mniej niż minutę"
    elif m < 60:
        tekst = "%d min" % m
    elif m < 48 * 60:
        tekst = "%d h %d min" % (m // 60, m % 60) if m % 60 else "%d h" % (m // 60)
    else:
        tekst = "%d dni" % (m // 1440)
    return ("za " + tekst) if sek > 0 else (tekst + " temu")
