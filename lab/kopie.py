# SPDX-License-Identifier: AGPL-3.0-only
"""Laboratoryjny serwer kopii: SFTP i atrapa S3 (TYLKO do testów w izolowanej sieci gtz-lab-kopie).

- SFTP na porcie 2222 (paramiko): konto `kopie`, logowanie kluczem publicznym; przyjmuje KAŻDY klucz, bo działa
  wyłącznie w sieci laboratoryjnej bez wyjścia na zewnątrz. Klucz hosta ze zmiennej LAB_KLUCZ_HOSTA_B64 (PEM OpenSSH w base64) albo z pliku LAB_KLUCZ_HOSTA.
- S3 na porcie 9000: PUT, GET obiektu i GET listy (ListObjectsV2) w adresowaniu ścieżką; sprawdza podpis AWS SigV4
  kluczem LAB_S3_KLUCZ_ID / LAB_S3_SEKRET (region dowolny z podpisu) i sumę x-amz-content-sha256.
Pliki leżą w katalogu LAB_KATALOG (domyślnie /tmp/kopie, w kontenerze tmpfs: znikają po restarcie).
"""
import datetime as dt
import hashlib
import hmac
import os
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

import paramiko

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app.kopie_zdalne import podpis_s3  # noqa: E402  (ta sama implementacja podpisu co w panelu)

KATALOG = os.environ.get("LAB_KATALOG", "/tmp/kopie")  # nosec B108 - laboratorium, tmpfs kontenera
LOGIN = "kopie"


# ------------------------------------------------------------------ SFTP
class Serwer(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL if username == LOGIN else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class Uchwyt(paramiko.SFTPHandle):
    def stat(self):
        try:
            return paramiko.SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))
        except OSError as e:
            return paramiko.SFTPServer.convert_errno(e.errno)

    def chattr(self, attr):
        return paramiko.SFTP_OK


class Pliki(paramiko.SFTPServerInterface):
    """Katalog KATALOG jako korzeń; ścieżki spoza niego są odrzucane."""

    def _p(self, sciezka):
        p = os.path.realpath(os.path.join(KATALOG, sciezka.lstrip("/")))
        if p != os.path.realpath(KATALOG) and not p.startswith(os.path.realpath(KATALOG) + os.sep):
            raise PermissionError(13, "poza katalogiem")
        return p

    def _bezpiecznie(f):  # noqa: N805
        def opak(self, *a):
            try:
                return f(self, *a)
            except OSError as e:
                return paramiko.SFTPServer.convert_errno(e.errno)
        return opak

    def canonicalize(self, path):
        rel = os.path.relpath(self._p(path), os.path.realpath(KATALOG))
        return "/" if rel == "." else "/" + rel.replace(os.sep, "/")

    @_bezpiecznie
    def list_folder(self, path):
        p = self._p(path)
        out = []
        for n in os.listdir(p):
            a = paramiko.SFTPAttributes.from_stat(os.stat(os.path.join(p, n)))
            a.filename = n
            out.append(a)
        return out

    @_bezpiecznie
    def stat(self, path):
        return paramiko.SFTPAttributes.from_stat(os.stat(self._p(path)))

    lstat = stat

    @_bezpiecznie
    def open(self, path, flags, attr):
        p = self._p(path)
        fd = os.open(p, flags, 0o600)
        tryb = "rb" if (flags & (os.O_WRONLY | os.O_RDWR)) == 0 else ("ab" if flags & os.O_APPEND else "r+b" if flags & os.O_RDWR else "wb")
        f = os.fdopen(fd, tryb)
        u = Uchwyt(flags)
        u.filename, u.readfile, u.writefile = p, f, f
        return u

    @_bezpiecznie
    def remove(self, path):
        os.remove(self._p(path))
        return paramiko.SFTP_OK

    @_bezpiecznie
    def rename(self, oldpath, newpath):
        os.replace(self._p(oldpath), self._p(newpath))
        return paramiko.SFTP_OK

    posix_rename = rename

    @_bezpiecznie
    def mkdir(self, path, attr):
        os.mkdir(self._p(path), 0o700)
        return paramiko.SFTP_OK

    @_bezpiecznie
    def rmdir(self, path):
        os.rmdir(self._p(path))
        return paramiko.SFTP_OK


def _polaczenie(sock, klucz):
    t = paramiko.Transport(sock)
    t.add_server_key(klucz)
    t.set_subsystem_handler("sftp", paramiko.SFTPServer, Pliki)
    try:
        t.start_server(server=Serwer())
        while t.is_active():
            t.join(1)
    except (paramiko.SSHException, EOFError, OSError):
        pass
    finally:
        t.close()


def sftp(port: int, klucz) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))  # nosec B104 - laboratorium w sieci izolowanej
    s.listen(16)

    def petla():
        while True:
            try:
                k, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=_polaczenie, args=(k, klucz), daemon=True).start()
    threading.Thread(target=petla, daemon=True, name="lab-sftp").start()
    return s


# ------------------------------------------------------------------ S3
class ObslugaS3(BaseHTTPRequestHandler):
    klucz_id = os.environ.get("LAB_S3_KLUCZ_ID", "LABKLUCZ")
    sekret = os.environ.get("LAB_S3_SEKRET", "lab-sekret-s3")

    def log_message(self, *a):
        pass

    def _odp(self, kod, tresc=b"", typ="application/xml"):
        self.send_response(kod)
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(tresc)))
        self.end_headers()
        self.wfile.write(tresc)

    def _blad(self, kod, nazwa):
        self._odp(kod, ("<Error><Code>%s</Code></Error>" % nazwa).encode())

    def _podpis_ok(self, tresc_skrot):
        a = self.headers.get("Authorization", "")
        m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$", a)
        if not m or m.group(1) != self.klucz_id:
            return False
        podpisane = m.group(4).split(";")
        nagl = {k: self.headers.get(k, "") for k in podpisane if k not in ("host", "x-amz-date", "x-amz-content-sha256")}
        teraz = dt.datetime.strptime(self.headers.get("x-amz-date", ""), "%Y%m%dT%H%M%SZ")
        url = "http://%s%s" % (self.headers.get("Host", ""), self.path)
        wzor = podpis_s3(self.command, url, nagl, tresc_skrot, m.group(3), self.klucz_id, self.sekret, teraz)
        return hmac.compare_digest(wzor["authorization"], a)

    def _sciezka(self):
        c = urlsplit(self.path)
        czesci = unquote(c.path).lstrip("/").split("/", 1)
        return czesci[0], (czesci[1] if len(czesci) > 1 else ""), parse_qs(c.query)

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        tresc = self.rfile.read(n)
        skrot = self.headers.get("x-amz-content-sha256", "")
        if hashlib.sha256(tresc).hexdigest() != skrot:
            return self._blad(400, "XAmzContentSHA256Mismatch")
        if not self._podpis_ok(skrot):
            return self._blad(403, "SignatureDoesNotMatch")
        koszyk, klucz, _ = self._sciezka()
        if not klucz or ".." in klucz.split("/"):
            return self._blad(400, "InvalidRequest")
        p = os.path.join(KATALOG, "s3", koszyk, klucz)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(tresc)
        self._odp(200)

    def do_GET(self):
        if not self._podpis_ok(hashlib.sha256(b"").hexdigest()):
            return self._blad(403, "SignatureDoesNotMatch")
        koszyk, klucz, q = self._sciezka()
        baza = os.path.join(KATALOG, "s3", koszyk)
        if not klucz:
            prefiks = q.get("prefix", [""])[0]
            klucze = []
            for kat, _, pliki in os.walk(baza):
                for p in pliki:
                    k = os.path.relpath(os.path.join(kat, p), baza)
                    if k.startswith(prefiks):
                        klucze.append(k)
            xml = "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">%s</ListBucketResult>" % "".join(
                "<Contents><Key>%s</Key></Contents>" % escape(k) for k in sorted(klucze))
            return self._odp(200, xml.encode())
        p = os.path.join(baza, klucz)
        if ".." in klucz.split("/") or not os.path.isfile(p):
            return self._blad(404, "NoSuchKey")
        with open(p, "rb") as f:
            self._odp(200, f.read(), "application/octet-stream")


def s3(port: int) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("0.0.0.0", port), ObslugaS3)  # nosec B104 - laboratorium w sieci izolowanej
    threading.Thread(target=srv.serve_forever, daemon=True, name="lab-s3").start()
    return srv


if __name__ == "__main__":
    os.makedirs(KATALOG, exist_ok=True)
    if os.environ.get("LAB_KLUCZ_HOSTA_B64"):
        import base64
        import io
        klucz = paramiko.Ed25519Key.from_private_key(io.StringIO(base64.b64decode(os.environ["LAB_KLUCZ_HOSTA_B64"]).decode()))
    else:
        klucz = paramiko.Ed25519Key.from_private_key_file(os.environ.get("LAB_KLUCZ_HOSTA", "/klucz"))
    sftp(int(sys.argv[1]) if len(sys.argv) > 1 else 2222, klucz)
    print("lab kopie: SFTP %s, S3 %s, klucz hosta %s %s" % (sys.argv[1:2] or ["2222"], sys.argv[2:3] or ["9000"],
                                                           klucz.get_name(), klucz.get_base64()), flush=True)
    srv = ThreadingHTTPServer(("0.0.0.0", int(sys.argv[2]) if len(sys.argv) > 2 else 9000), ObslugaS3)  # nosec B104
    srv.serve_forever()
