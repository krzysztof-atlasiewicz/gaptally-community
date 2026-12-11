# SPDX-License-Identifier: AGPL-3.0-only
"""Kopie według harmonogramu, retencja i wysyłka poza serwer: SFTP albo S3 (od 0.13).

Konfiguracja w /etc/gaptally-zap/panel.env (odczyt przy każdym użyciu, zmiana wymaga restartu kontenera panelu):

  GTZ_KOPIA_GODZINA=02:30        codzienna kopia automatyczna (czas lokalny); pusta wartość wyłącza harmonogram
  GTZ_KOPIA_RETENCJA_DNI=14      kopie automatyczne starsze niż tyle dni są usuwane z serwera...
  GTZ_KOPIA_MIN=3                ...ale zawsze zostaje co najmniej tyle najnowszych kopii automatycznych
  GTZ_KOPIE_ZDALNE=sftp|s3       miejsce poza serwerem (puste: kopie tylko lokalnie)

  SFTP: GTZ_SFTP_HOST, GTZ_SFTP_PORT (22), GTZ_SFTP_LOGIN, GTZ_SFTP_KATALOG (np. /kopie/gaptally),
        GTZ_SFTP_KLUCZ_HOSTA (wiersz „typ base64” z known_hosts albo ssh-keyscan; bez niego panel nie połączy się).
        Klucz logowania panelu: <dane>/klucze/kopie_sftp (ed25519, 0600), tworzy go
        `python -m app.cli kopie-klucz-sftp`, które wypisuje klucz publiczny do authorized_keys.
  S3:   GTZ_S3_ADRES (np. https://s3.eu-central-1.amazonaws.com albo adres MinIO), GTZ_S3_REGION, GTZ_S3_KOSZYK,
        GTZ_S3_PREFIKS (np. gaptally/), GTZ_S3_KLUCZ_ID, GTZ_S3_SEKRET. Adresowanie ścieżką (adres/koszyk/klucz),
        podpis AWS Signature V4, bez dodatkowych bibliotek.

Na serwer zdalny trafiają plik kopii i plik .sha256. Kopia nie zawiera pliku klucza sekretów (sekrety w bazie są
zaszyfrowane), więc klucz trzeba przechowywać osobno. Retencję po stronie zdalnej ustawia się regułą cyklu życia
koszyka S3 albo na serwerze SFTP: panel niczego zdalnie nie usuwa.
"""
import datetime as dt
import hashlib
import hmac
import io
import logging
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET  # nosec B405 - odpowiedź S3 z adresu skonfigurowanego przez administratora
from urllib.parse import quote, unquote, urlsplit

from . import db
from .czas import STREFA, teraz_iso, teraz_utc, z_iso

LOG = logging.getLogger("gtz.kopie")
RE_KOPIA = re.compile(r"^gaptally-zap-\d{4}-\d{2}-\d{2}-\d{6}\.tar\.gz$")
KTO_HARMONOGRAM = "harmonogram"
LIMIT_S = 120


class BladKopiiZdalnej(RuntimeError):
    pass


def _e(nazwa: str, domyslna: str = "") -> str:
    return os.environ.get(nazwa, domyslna).strip()


def rodzaj() -> str:
    r = _e("GTZ_KOPIE_ZDALNE").lower()
    return r if r in ("sftp", "s3") else ""


def opis() -> str:
    r = rodzaj()
    if r == "sftp":
        return "SFTP %s@%s:%s" % (_e("GTZ_SFTP_LOGIN"), _e("GTZ_SFTP_HOST"), _e("GTZ_SFTP_KATALOG") or ".")
    if r == "s3":
        return "S3 %s/%s/%s" % (_e("GTZ_S3_ADRES").rstrip("/"), _e("GTZ_S3_KOSZYK"), _e("GTZ_S3_PREFIKS"))
    return ""


def katalog_kopii() -> str:
    return os.path.join(db.DANE, "kopie")


# ------------------------------------------------------------------ S3 (AWS Signature V4)
def _hmac(k: bytes, t: str) -> bytes:
    return hmac.new(k, t.encode("utf-8"), hashlib.sha256).digest()


def podpis_s3(metoda: str, url: str, naglowki: dict, skrot_tresci: str, region: str, klucz_id: str, sekret: str,
              teraz: dt.datetime, usluga: str = "s3") -> dict:
    """Nagłówki z podpisem AWS SigV4. `url` ma ścieżkę już zakodowaną (tak trafia do żądania i do podpisu)."""
    c = urlsplit(url)
    amz = teraz.strftime("%Y%m%dT%H%M%SZ")
    n = {k.lower(): str(v).strip() for k, v in naglowki.items()}
    n.update({"host": c.netloc, "x-amz-date": amz, "x-amz-content-sha256": skrot_tresci})
    nazwy = sorted(n)
    pary = sorted((quote(unquote(k), safe="-_.~"), quote(unquote(v), safe="-_.~"))
                  for k, _, v in (p.partition("=") for p in c.query.split("&") if p))
    kanoniczne = "\n".join([metoda, c.path or "/", "&".join("%s=%s" % p for p in pary),
                            "".join("%s:%s\n" % (k, n[k]) for k in nazwy), ";".join(nazwy), skrot_tresci])
    zakres = "%s/%s/%s/aws4_request" % (amz[:8], region, usluga)
    do_podpisu = "\n".join(["AWS4-HMAC-SHA256", amz, zakres, hashlib.sha256(kanoniczne.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + sekret).encode(), amz[:8]), region), usluga), "aws4_request")
    n["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        klucz_id, zakres, ";".join(nazwy), hmac.new(k, do_podpisu.encode(), hashlib.sha256).hexdigest())
    return n


def _s3_url(klucz: str = "", zapytanie: str = "") -> str:
    adres = _e("GTZ_S3_ADRES").rstrip("/")
    if not adres.startswith(("https://", "http://")) or not _e("GTZ_S3_KOSZYK"):
        raise BladKopiiZdalnej("S3: ustaw GTZ_S3_ADRES (https://...) i GTZ_S3_KOSZYK.")
    if adres.startswith("http://") and urlsplit(adres).hostname not in [h.strip() for h in _e("GTZ_HOSTY_HTTP").split(",")]:
        raise BladKopiiZdalnej("S3: adres http:// tylko dla hostów z GTZ_HOSTY_HTTP (laboratorium); użyj https://.")
    sciezka = "/" + quote(_e("GTZ_S3_KOSZYK"), safe="-_.~") + ("/" + quote(klucz, safe="/-_.~") if klucz else "")
    return adres + sciezka + ("?" + zapytanie if zapytanie else "")


def _s3(metoda: str, klucz: str = "", tresc=None, dlugosc: int = 0, skrot: str | None = None, zapytanie: str = "",
        typ: str = "application/octet-stream") -> bytes:
    url = _s3_url(klucz, zapytanie)
    if not (_e("GTZ_S3_KLUCZ_ID") and _e("GTZ_S3_SEKRET")):
        raise BladKopiiZdalnej("S3: ustaw GTZ_S3_KLUCZ_ID i GTZ_S3_SEKRET.")
    nagl = {"content-type": typ} if metoda == "PUT" else {}
    if metoda == "PUT":
        nagl["content-length"] = str(dlugosc)
    nagl = podpis_s3(metoda, url, nagl, skrot or hashlib.sha256(b"").hexdigest(), _e("GTZ_S3_REGION", "us-east-1"),
                     _e("GTZ_S3_KLUCZ_ID"), _e("GTZ_S3_SEKRET"), teraz_utc())
    nagl.pop("host")
    zad = urllib.request.Request(url, data=tresc, method=metoda, headers=nagl)  # nosec B310 - adres z konfiguracji
    try:
        with urllib.request.urlopen(zad, timeout=LIMIT_S, context=ssl.create_default_context()) as odp:  # nosec B310
            return odp.read()
    except urllib.error.HTTPError as e:
        tekst = e.read()[:400].decode("utf-8", "replace")
        kod = re.search(r"<Code>([^<]+)</Code>", tekst)
        raise BladKopiiZdalnej("S3 %s: HTTP %d%s" % (metoda, e.code, " (%s)" % kod.group(1) if kod else "")) from e
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        raise BladKopiiZdalnej("S3: brak połączenia (%s)" % getattr(e, "reason", e)) from e


def _s3_wyslij(sciezka: str, nazwa: str, sha256: str) -> None:
    prefiks = _e("GTZ_S3_PREFIKS")
    with open(sciezka, "rb") as f:
        _s3("PUT", prefiks + nazwa, f, os.path.getsize(sciezka), sha256, typ="application/gzip")
    suma = ("%s  %s\n" % (sha256, nazwa)).encode()
    _s3("PUT", prefiks + nazwa + ".sha256", suma, len(suma), hashlib.sha256(suma).hexdigest(), typ="text/plain")


def _s3_lista() -> list[str]:
    prefiks = _e("GTZ_S3_PREFIKS")
    odp = _s3("GET", "", zapytanie="list-type=2&prefix=" + quote(prefiks, safe=""))
    nazwy = [el.text or "" for el in ET.fromstring(odp).iter() if el.tag.endswith("}Key") or el.tag == "Key"]  # nosec B314
    return [n[len(prefiks):] for n in nazwy if n.startswith(prefiks)]


def _s3_pobierz(nazwa: str) -> tuple[bytes, bytes]:
    prefiks = _e("GTZ_S3_PREFIKS")
    return _s3("GET", prefiks + nazwa), _s3("GET", prefiks + nazwa + ".sha256")


# ------------------------------------------------------------------ SFTP (paramiko, klucz hosta wymagany)
def klucz_sftp_sciezka() -> str:
    return os.path.join(db.DANE, "klucze", "kopie_sftp")


def klucz_sftp(utworz: bool = False):
    import paramiko
    p = klucz_sftp_sciezka()
    if not os.path.exists(p):
        if not utworz:
            raise BladKopiiZdalnej("SFTP: brak klucza panelu %s; utwórz go poleceniem kopie-klucz-sftp." % p)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        pem = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                         serialization.NoEncryption())
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    return paramiko.Ed25519Key.from_private_key_file(p)


def publiczny_sftp(utworz: bool = True) -> str:
    k = klucz_sftp(utworz)
    return "%s %s gaptally-zap-kopie" % (k.get_name(), k.get_base64())


def _sftp():
    import paramiko
    host, login = _e("GTZ_SFTP_HOST"), _e("GTZ_SFTP_LOGIN")
    wzor = _e("GTZ_SFTP_KLUCZ_HOSTA").split()
    if not host or not login:
        raise BladKopiiZdalnej("SFTP: ustaw GTZ_SFTP_HOST i GTZ_SFTP_LOGIN.")
    if len(wzor) < 2:
        raise BladKopiiZdalnej("SFTP: ustaw GTZ_SFTP_KLUCZ_HOSTA (wiersz „typ base64” z ssh-keyscan); panel nie łączy się "
                               "z serwerem o nieznanym kluczu.")
    if len(wzor) >= 3 and not wzor[0].startswith(("ssh-", "ecdsa-")):
        wzor = wzor[1:]  # wiersz known_hosts z nazwą hosta na początku
    port = int(_e("GTZ_SFTP_PORT", "22"))
    try:
        sock = socket.create_connection((host, port), timeout=30)
        t = paramiko.Transport(sock)
        t.banner_timeout = t.auth_timeout = 30
        t.start_client(timeout=30)
        k = t.get_remote_server_key()
        if k.get_name() != wzor[0] or k.get_base64() != wzor[1]:
            t.close()
            raise BladKopiiZdalnej("SFTP: klucz serwera %s:%d (%s) różni się od GTZ_SFTP_KLUCZ_HOSTA. Połączenie przerwane."
                                   % (host, port, k.get_name()))
        t.auth_publickey(login, klucz_sftp())
        s = paramiko.SFTPClient.from_transport(t)
        s.get_channel().settimeout(LIMIT_S)
        return t, s
    except BladKopiiZdalnej:
        raise
    except (OSError, paramiko.SSHException) as e:
        raise BladKopiiZdalnej("SFTP %s:%d: %s" % (host, port, e)) from e


def _sftp_katalog(s) -> str:
    kat = _e("GTZ_SFTP_KATALOG") or "."
    if kat != ".":
        biezacy = ""
        for czlon in kat.strip("/").split("/"):
            biezacy = (biezacy + "/" + czlon) if (biezacy or kat.startswith("/")) else czlon
            try:
                s.stat(biezacy)
            except OSError:
                s.mkdir(biezacy)
    return kat.rstrip("/") or "/"


def _sftp_wyslij(sciezka: str, nazwa: str, sha256: str) -> None:
    t, s = _sftp()
    try:
        kat = _sftp_katalog(s)
        s.put(sciezka, "%s/%s.tmp" % (kat, nazwa), confirm=True)
        s.posix_rename("%s/%s.tmp" % (kat, nazwa), "%s/%s" % (kat, nazwa))
        s.putfo(io.BytesIO(("%s  %s\n" % (sha256, nazwa)).encode()), "%s/%s.sha256" % (kat, nazwa))
    except OSError as e:
        raise BladKopiiZdalnej("SFTP: zapis nieudany (%s)" % e) from e
    finally:
        t.close()


def _sftp_lista() -> list[str]:
    t, s = _sftp()
    try:
        return s.listdir(_e("GTZ_SFTP_KATALOG") or ".")
    except OSError as e:
        raise BladKopiiZdalnej("SFTP: odczyt katalogu nieudany (%s)" % e) from e
    finally:
        t.close()


def _sftp_pobierz(nazwa: str) -> tuple[bytes, bytes]:
    t, s = _sftp()
    try:
        kat = (_e("GTZ_SFTP_KATALOG") or ".").rstrip("/") or "/"
        a, b = io.BytesIO(), io.BytesIO()
        s.getfo("%s/%s" % (kat, nazwa), a)
        s.getfo("%s/%s.sha256" % (kat, nazwa), b)
        return a.getvalue(), b.getvalue()
    except OSError as e:
        raise BladKopiiZdalnej("SFTP: pobranie nieudane (%s)" % e) from e
    finally:
        t.close()


# ------------------------------------------------------------------ wspólne
def wyslij(nazwa: str) -> str:
    """Wysyła kopię i jej sumę na serwer zdalny, zapisuje wynik przy kopii. Zwraca opis miejsca."""
    if not RE_KOPIA.match(nazwa):
        raise BladKopiiZdalnej("Niepoprawna nazwa kopii.")
    r = rodzaj()
    if not r:
        raise BladKopiiZdalnej("Kopie zdalne nie są skonfigurowane (GTZ_KOPIE_ZDALNE).")
    sciezka = os.path.join(katalog_kopii(), nazwa)
    with db.baza() as con:
        w = con.execute("SELECT sha256 FROM kopie WHERE plik=?", (nazwa,)).fetchone()
    if w is None or not os.path.exists(sciezka):
        raise BladKopiiZdalnej("Nie ma takiej kopii.")
    try:
        (_sftp_wyslij if r == "sftp" else _s3_wyslij)(sciezka, nazwa, w["sha256"])
    except BladKopiiZdalnej as e:
        with db.baza() as con:
            con.execute("UPDATE kopie SET zdalnie=NULL, zdalnie_wynik=? WHERE plik=?", ("błąd: %s" % e, nazwa))
        raise
    with db.baza() as con:
        con.execute("UPDATE kopie SET zdalnie=?, zdalnie_wynik=? WHERE plik=?", (teraz_iso(), "ok, " + opis(), nazwa))
    return opis()


def lista_zdalna() -> list[str]:
    r = rodzaj()
    if not r:
        raise BladKopiiZdalnej("Kopie zdalne nie są skonfigurowane (GTZ_KOPIE_ZDALNE).")
    nazwy = _sftp_lista() if r == "sftp" else _s3_lista()
    return sorted((n for n in nazwy if RE_KOPIA.match(n)), reverse=True)


def pobierz(nazwa: str, kto: str) -> dict:
    """Pobiera kopię z serwera zdalnego do katalogu kopii (po sprawdzeniu sumy SHA-256) i dopisuje ją do listy kopii,
    skąd odtwarza się ją jak każdą inną. Istniejącego pliku nie nadpisuje."""
    if not RE_KOPIA.match(nazwa):
        raise BladKopiiZdalnej("Niepoprawna nazwa kopii.")
    cel = os.path.join(katalog_kopii(), nazwa)
    if os.path.exists(cel):
        raise BladKopiiZdalnej("Kopia %s jest już na serwerze panelu." % nazwa)
    dane, suma = (_sftp_pobierz if rodzaj() == "sftp" else _s3_pobierz)(nazwa)
    oczekiwana = suma.decode("ascii", "replace").split()[0] if suma.split() else ""
    faktyczna = hashlib.sha256(dane).hexdigest()
    if not hmac.compare_digest(oczekiwana, faktyczna):
        raise BladKopiiZdalnej("Suma SHA-256 pobranej kopii jest niezgodna z plikiem .sha256. Kopia odrzucona.")
    os.makedirs(katalog_kopii(), exist_ok=True)
    with open(cel + ".tmp", "wb") as f:
        f.write(dane)
    os.replace(cel + ".tmp", cel)
    with open(cel + ".sha256", "w") as f:
        f.write("%s  %s\n" % (faktyczna, nazwa))
    with db.baza() as con:
        con.execute("INSERT INTO kopie (czas, plik, sha256, rozmiar, wykonal, zdalnie, zdalnie_wynik) VALUES (?,?,?,?,?,?,?)",
                    (teraz_iso(), nazwa, faktyczna, len(dane), kto + " (pobrana z serwera zdalnego)", teraz_iso(),
                     "pobrana, " + opis()))
    return {"plik": nazwa, "sha256": faktyczna, "rozmiar": len(dane)}


def retencja(teraz: dt.datetime | None = None) -> list[str]:
    """Usuwa z serwera panelu kopie automatyczne starsze niż GTZ_KOPIA_RETENCJA_DNI, zostawiając GTZ_KOPIA_MIN
    najnowszych. Kopie ręczne i kopie bezpieczeństwa przed odtworzeniem zostają."""
    dni, minimum = int(_e("GTZ_KOPIA_RETENCJA_DNI", "14")), int(_e("GTZ_KOPIA_MIN", "3"))
    granica = (teraz or teraz_utc()) - dt.timedelta(days=dni)
    with db.baza() as con:
        auto = con.execute("SELECT id, czas, plik FROM kopie WHERE wykonal=? ORDER BY czas DESC", (KTO_HARMONOGRAM,)).fetchall()
    usuniete = []
    for w in auto[minimum:]:
        if z_iso(w["czas"]) < granica:
            for p in (w["plik"], w["plik"] + ".sha256"):
                try:
                    os.unlink(os.path.join(katalog_kopii(), p))
                except FileNotFoundError:
                    pass
            with db.baza() as con:
                con.execute("DELETE FROM kopie WHERE id=?", (w["id"],))
            usuniete.append(w["plik"])
    return usuniete


def godzina() -> tuple[int, int] | None:
    g = _e("GTZ_KOPIA_GODZINA", "02:30")
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", g)
    return (int(m.group(1)), int(m.group(2))) if m else None


def krok(teraz: dt.datetime | None = None, trwa_skan: bool = False) -> dict | None:
    """Wołane z pracy w tle: po godzinie z GTZ_KOPIA_GODZINA kopia automatyczna (raz na dzień lokalny), wysyłka na
    serwer zdalny i retencja. Przy trwającym skanie czeka na jego koniec. Zwraca opis wykonanej pracy albo None."""
    g = godzina()
    if g is None:
        return None
    teraz = teraz or teraz_utc()
    lok = teraz.astimezone(STREFA)
    if (lok.hour, lok.minute) < g:
        return None
    poczatek_dnia = lok.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(dt.timezone.utc)
    with db.baza() as con:
        jest = con.execute("SELECT 1 FROM kopie WHERE wykonal=? AND czas >= ?",
                           (KTO_HARMONOGRAM, poczatek_dnia.isoformat(timespec="seconds"))).fetchone()
        niewyslana = con.execute("SELECT plik FROM kopie WHERE wykonal=? AND zdalnie IS NULL ORDER BY id DESC LIMIT 1",
                                 (KTO_HARMONOGRAM,)).fetchone()
    wynik = {}
    if not jest:
        if trwa_skan:
            return None
        from .uslugi import utworz_kopie
        k = utworz_kopie(KTO_HARMONOGRAM)
        wynik["kopia"] = k["plik"]
        niewyslana = {"plik": k["plik"]}
    if rodzaj() and niewyslana and not _ostatnia_proba_niedawno(niewyslana["plik"], teraz):
        try:
            wynik["zdalnie"] = wyslij(niewyslana["plik"])
        except BladKopiiZdalnej as e:
            wynik["zdalnie_blad"] = str(e)
            LOG.warning("kopia zdalna %s: %s", niewyslana["plik"], e)
        _zapisz_probe(niewyslana["plik"], teraz)
    if "kopia" in wynik:
        wynik["usuniete"] = retencja(teraz)
    return wynik or None


_PROBY: dict[str, dt.datetime] = {}


def _ostatnia_proba_niedawno(plik: str, teraz: dt.datetime) -> bool:
    """Ponowna wysyłka po błędzie najwyżej co godzinę (serwer zdalny niedostępny nie zalewa dziennika)."""
    p = _PROBY.get(plik)
    return bool(p and teraz - p < dt.timedelta(hours=1))


def _zapisz_probe(plik: str, teraz: dt.datetime) -> None:
    _PROBY[plik] = teraz
