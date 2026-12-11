# SPDX-License-Identifier: AGPL-3.0-only
"""Eksport zdarzeń do SIEM (1.3.0): wpisy dziennika zdarzeń jako JSON „gaptally-zdarzenie/1”.

Konfiguracja w /etc/gaptally-zap/panel.env:
  GTZ_SIEM_URL        odbiornik HTTPS (POST, paczka JSON {"schemat", "zdarzenia": [...]}) – np. Logstash, Graylog, Wazuh
  GTZ_SIEM_TOKEN      sekret do podpisu HMAC-SHA256 (nagłówek X-GapTally-Podpis) i nagłówka Authorization: Bearer
  GTZ_SIEM_SYSLOG     syslog RFC 5424 z JSON w treści: tcp+tls://host:6514, tcp://host:514 albo udp://host:514
  GTZ_SIEM_CA         plik CA (PEM) dla HTTPS i syslog TLS
  GTZ_SIEM_OD         „teraz” (domyślnie: od pierwszego uruchomienia eksportu) albo „poczatek” (cały dziennik)
  GTZ_SIEM_HTTP=1     dopuszcza http:// (wyłącznie laboratorium)

Dostarczanie co najmniej raz: kursor (ostatni wysłany wpis) przesuwa się dopiero po potwierdzeniu odbioru, więc awaria
odbiornika nie gubi zdarzeń, a ponowienie może dostarczyć zdarzenie drugi raz z tym samym `id` (UUID5 z węzła, numeru
i czasu wpisu; odbiornik odrzuca duplikaty po `id`). Po błędzie kolejne próby z odstępem 30 s, 1, 2, 4… do 15 min.
Szczegóły zdarzeń nie zawierają sekretów: klucze wyglądające na hasło, token, sekret albo klucz są zastępowane."""
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import urllib.request
import uuid

from .czas import teraz_iso, teraz_utc
from .db import baza

SCHEMAT = "gaptally-zdarzenie/1"
PACZKA = 200
CZAS_S = 10
MAKS_ODSTEP_S = 900
PRZESTRZEN = uuid.UUID("6f1b6c1e-2b8a-5d1e-9c4f-3a7e0b9d2c11")
RE_SEKRET = re.compile(r"(has[lł]o|password|passwd|token|sekret|secret|klucz|api[_-]?key|authorization|cookie|totp)", re.I)
KATEGORIE = (("logowanie", "uwierzytelnienie"), ("wylogowanie", "uwierzytelnienie"), ("2fa", "uwierzytelnienie"),
             ("odmowa dostępu", "dostęp"), ("użytkownik", "konta"), ("członek", "konta"), ("właściciel", "konta"),
             ("skan", "skan"), ("przebieg", "skan"), ("autoryzacja", "skan"), ("zakres", "skan"),
             ("rejestr", "rejestr"), ("pozycj", "rejestr"), ("retest", "rejestr"), ("naprawy", "rejestr"), ("akceptacja", "rejestr"),
             ("kopia", "system"), ("aktualizacja", "system"), ("monitoring", "system"), ("wersja", "system"))


def konfig() -> dict | None:
    url = os.environ.get("GTZ_SIEM_URL", "").strip()
    syslog = os.environ.get("GTZ_SIEM_SYSLOG", "").strip()
    if not url and not syslog:
        return None
    k = {"url": url, "syslog": syslog, "token": os.environ.get("GTZ_SIEM_TOKEN", ""), "ca": os.environ.get("GTZ_SIEM_CA", "").strip() or None,
         "od": os.environ.get("GTZ_SIEM_OD", "teraz").strip().lower(), "http": os.environ.get("GTZ_SIEM_HTTP", "0") == "1",
         "wezel": os.environ.get("GTZ_WEZEL", "").strip() or socket.gethostname()[:64]}
    k["blad"] = None
    if url and not (url.startswith("https://") or (k["http"] and url.startswith("http://"))):
        k["blad"] = "GTZ_SIEM_URL musi zaczynać się od https:// (http:// tylko z GTZ_SIEM_HTTP=1)"
    if syslog and not re.match(r"^(tcp\+tls|tcp|udp)://[^:/\s]+:\d{1,5}$", syslog):
        k["blad"] = "GTZ_SIEM_SYSLOG: tcp+tls://host:port, tcp://host:port albo udp://host:port"
    return k


def _bez_sekretow(v, glebokosc: int = 0):
    if glebokosc > 6:
        return None
    if isinstance(v, dict):
        return {k: ("[usunięto]" if RE_SEKRET.search(str(k)) else _bez_sekretow(x, glebokosc + 1)) for k, x in v.items()}
    if isinstance(v, list):
        return [_bez_sekretow(x, glebokosc + 1) for x in v[:200]]
    if isinstance(v, str):
        return re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[usunięto]", v)[:2000]
    return v


def _kategoria(akcja: str) -> str:
    a = (akcja or "").lower()
    return next((kat for klucz, kat in KATEGORIE if klucz in a), "inne")


def zdarzenie(wpis, wezel: str) -> dict:
    """Wpis dziennika jako zdarzenie gaptally-zdarzenie/1."""
    try:
        szcz = json.loads(wpis["szczegoly"]) if wpis["szczegoly"] and wpis["szczegoly"][:1] in "{[" else wpis["szczegoly"]
    except ValueError:
        szcz = wpis["szczegoly"]
    return {"schemat": SCHEMAT, "id": str(uuid.uuid5(PRZESTRZEN, "%s|%d|%s" % (wezel, wpis["id"], wpis["czas"]))),
            "numer": wpis["id"], "czas": wpis["czas"], "wezel": wezel, "zrodlo": "gaptally-zap-panel",
            "kategoria": _kategoria(wpis["akcja"]), "akcja": wpis["akcja"], "wynik": wpis["wynik"], "obiekt": wpis["obiekt"] or None,
            "uzytkownik": wpis["uzytkownik"] or None, "ip": wpis["ip"] or None,
            "waga": "ostrzeżenie" if wpis["wynik"] != "ok" else "informacja", "szczegoly": _bez_sekretow(szcz)}


def stan() -> dict:
    with baza() as con:
        r = con.execute("SELECT * FROM siem_stan WHERE id=1").fetchone()
        maks = con.execute("SELECT COALESCE(MAX(id),0) FROM dziennik").fetchone()[0]
    s = dict(r) if r else {"kursor": None, "ostatnio_ok": None, "blad": None, "bledy_z_rzedu": 0, "nastepna_proba": None, "wyslane": 0}
    s["zaleglosc"] = max(0, maks - (s["kursor"] or 0)) if s["kursor"] is not None else 0
    return s


def _zapisz_stan(**pola):
    with baza() as con:
        con.execute("INSERT OR IGNORE INTO siem_stan (id, kursor, wyslane, bledy_z_rzedu) VALUES (1, NULL, 0, 0)")
        con.execute("UPDATE siem_stan SET %s WHERE id=1" % ", ".join("%s=?" % k for k in pola), list(pola.values()))  # nosec B608 (stałe nazwy)


def _kontekst_tls(k: dict) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=k["ca"]) if k["ca"] else ssl.create_default_context()


def _wyslij_https(k: dict, zdarzenia: list[dict]):
    tresc = json.dumps({"schemat": SCHEMAT, "wezel": k["wezel"], "zdarzenia": zdarzenia}, ensure_ascii=False, separators=(",", ":")).encode()
    naglowki = {"Content-Type": "application/json", "User-Agent": "GapTally-SIEM/1"}
    if k["token"]:
        naglowki["X-GapTally-Podpis"] = "sha256=" + hmac.new(k["token"].encode(), tresc, hashlib.sha256).hexdigest()
        naglowki["Authorization"] = "Bearer " + k["token"]
    req = urllib.request.Request(k["url"], data=tresc, headers=naglowki, method="POST")
    from .integracje import _BezPrzekierowan
    otw = urllib.request.build_opener(_BezPrzekierowan, urllib.request.HTTPSHandler(context=_kontekst_tls(k)))
    with otw.open(req, timeout=CZAS_S) as odp:  # nosec B310 (adres z konfiguracji serwera, tylko http/https)
        if not 200 <= odp.status < 300:
            raise OSError("odbiornik odpowiedział %d" % odp.status)


def _wyslij_syslog(k: dict, zdarzenia: list[dict]):
    proto, reszta = k["syslog"].split("://", 1)
    host, port = reszta.rsplit(":", 1)
    linie = []
    for z in zdarzenia:
        pri = 13 * 8 + (4 if z["waga"] == "ostrzeżenie" else 6)  # facility log audit (13), warning/informational
        tresc = json.dumps(z, ensure_ascii=False, separators=(",", ":"))
        linie.append(("<%d>1 %s %s gaptally - %s - %s" % (pri, z["czas"], k["wezel"].replace(" ", "_"), z["kategoria"].replace(" ", "_"),
                                                         tresc)).encode())
    if proto == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for linia in linie:
                s.sendto(linia[:8000], (host, int(port)))
        return
    with socket.create_connection((host, int(port)), timeout=CZAS_S) as surowe:
        gniazdo = _kontekst_tls(k).wrap_socket(surowe, server_hostname=host) if proto == "tcp+tls" else surowe
        try:
            for linia in linie:  # RFC 6587: ramkowanie długością
                gniazdo.sendall(b"%d %s" % (len(linia), linia))
        finally:
            if gniazdo is not surowe:
                gniazdo.close()


NADAWCY = {"https": _wyslij_https, "syslog": _wyslij_syslog}


def krok(teraz: dt.datetime | None = None) -> int:
    """Obieg w tle: wysyła zaległe zdarzenia paczkami. Zwraca liczbę wysłanych (0 przy braku konfiguracji albo błędzie)."""
    k = konfig()
    if not k or k["blad"]:
        return 0
    teraz = teraz or teraz_utc()
    s = stan()
    if s["kursor"] is None:
        with baza() as con:
            start = 0 if k["od"] == "poczatek" else con.execute("SELECT COALESCE(MAX(id),0) FROM dziennik").fetchone()[0]
        _zapisz_stan(kursor=start)
        s["kursor"] = start
    if s["nastepna_proba"] and teraz.isoformat() < s["nastepna_proba"]:
        return 0
    wyslane = 0
    while True:
        with baza() as con:
            wpisy = con.execute("SELECT * FROM dziennik WHERE id>? ORDER BY id LIMIT ?", (s["kursor"], PACZKA)).fetchall()
        if not wpisy:
            break
        zd = [zdarzenie(w, k["wezel"]) for w in wpisy]
        try:
            if k["url"]:
                NADAWCY["https"](k, zd)
            if k["syslog"]:
                NADAWCY["syslog"](k, zd)
        except Exception as e:  # noqa: BLE001 – każdy błąd odbiornika: kursor zostaje, ponowienie później
            n = (s["bledy_z_rzedu"] or 0) + 1
            odstep = min(MAKS_ODSTEP_S, 30 * 2 ** (n - 1))
            _zapisz_stan(blad=str(e)[:300], bledy_z_rzedu=n, nastepna_proba=(teraz + dt.timedelta(seconds=odstep)).isoformat())
            return wyslane
        s["kursor"] = wpisy[-1]["id"]
        wyslane += len(wpisy)
        s["wyslane"] = (s.get("wyslane") or 0) + len(wpisy)
        _zapisz_stan(kursor=s["kursor"], ostatnio_ok=teraz_iso(), blad=None, bledy_z_rzedu=0, nastepna_proba=None, wyslane=s["wyslane"])
        s["bledy_z_rzedu"] = 0
        if len(wpisy) < PACZKA:
            break
    return wyslane
