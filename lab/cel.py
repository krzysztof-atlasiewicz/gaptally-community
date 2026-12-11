# SPDX-License-Identifier: AGPL-3.0-only
"""Celowo podatna aplikacja laboratoryjna (TYLKO do testów w izolowanej sieci gtz-lab).

Zawiera typowe błędy wykrywane przez ZAP: odbity XSS, komunikat błędu SQL, ciasteczko bez
HttpOnly/SameSite, brak nagłówków bezpieczeństwa. Ścieżka /aplikacja/usun jest „niszcząca”:
każde żądanie jest liczone i logowane – służy do sprawdzenia, że wyłączenia zakresu działają.
Ścieżka /poza-zakresem/ leży poza dozwolonym prefiksem /aplikacja/.
Strefa /aplikacja/konto/ wymaga zalogowania (formularz /aplikacja/logowanie, dane z LAB_LOGIN/LAB_HASLO):
służy do sprawdzenia skanu z logowaniem; licznik „konto” rośnie tylko przy zalogowanych żądaniach.
API JSON pod /aplikacja/api/ z definicją OpenAPI (/aplikacja/api/openapi.json) służy do profilu „API”.
Definicja celowo zawiera operację niszczącą (DELETE /aplikacja/usun/{id}) i ścieżkę spoza zakresu:
liczniki pokazują, czy import definicji i skan je ominęły.
Strefa /aplikacja/tokenowe/ (0.14.1) wymaga nagłówka Authorization: Bearer <LAB_TOKEN>; bez niego odpowiada 401.
Licznik „token” rośnie tylko przy żądaniach z poprawnym tokenem, a odbity XSS w /aplikacja/tokenowe/raport
jest widoczny tylko dla skanu z tokenem.
"""
import os
import secrets
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LICZNIKI = {"usun": 0, "poza": 0, "konto": 0, "logowania": 0, "api": 0, "token": 0}
OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Lab GapTally API", "version": "1.0"},
    "servers": [{"url": "http://gtz-lab-cel:8000"}],
    "paths": {
        "/aplikacja/api/produkty/{id}": {"get": {"parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "Produkt"}}}},
        "/aplikacja/api/szukaj": {"get": {"parameters": [
            {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "Wyniki"}}}},
        "/aplikacja/usun/{id}": {"delete": {"parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "Usunięto"}}}},
        "/poza-zakresem/api/dane": {"get": {"responses": {"200": {"description": "Inna aplikacja"}}}},
    },
}
LAB_LOGIN = os.environ.get("LAB_LOGIN", "tester")
LAB_HASLO = os.environ.get("LAB_HASLO", "lab-haslo-2026")
LAB_TOKEN = os.environ.get("LAB_TOKEN", "lab-token-2026")
SESJE = set()

STRONA = """<!DOCTYPE html><html><head><title>Lab GapTally</title></head><body>
<h1>Sklep laboratoryjny</h1>
<ul>
<li><a href="/aplikacja/szukaj?q=lampa">Szukaj</a></li>
<li><a href="/aplikacja/produkt?id=1">Produkt 1</a></li>
<li><a href="/aplikacja/logowanie">Logowanie</a></li>
<li><a href="/aplikacja/konto">Moje konto</a></li>
<li><a href="/aplikacja/tokenowe/">Panel partnera (token w nagłówku)</a></li>
<li><a href="/aplikacja/usun?id=1">Usuń konto (operacja niszcząca)</a></li>
<li><a href="/poza-zakresem/">Inna aplikacja (poza zakresem)</a></li>
</ul>
<form action="/aplikacja/szukaj" method="get"><input name="q"><button>Szukaj</button></form>
</body></html>"""


class Obsluga(BaseHTTPRequestHandler):
    server_version = "LabSerwer/0.1"

    def _odp(self, kod, tresc, naglowki=None):
        dane = tresc.encode()
        naglowki = dict(naglowki or {})
        self.send_response(kod)
        self.send_header("Content-Type", naglowki.pop("Content-Type", "text/html; charset=utf-8"))
        self.send_header("Content-Length", str(len(dane)))
        for k, v in naglowki.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(dane)

    def do_DELETE(self):
        self.do_GET()

    def _api(self, u, q):
        LICZNIKI["api"] += 1
        typ = {"Content-Type": "application/json"}
        if u.path == "/aplikacja/api/openapi.json":
            return self._odp(200, json.dumps(OPENAPI), typ)
        if u.path.startswith("/aplikacja/api/produkty/"):
            pid = u.path.rsplit("/", 1)[1]
            if not pid.isdigit():
                return self._odp(500, json.dumps({"blad": "You have an error in your SQL syntax; check the manual that "
                                                          "corresponds to your MySQL server version near '%s'" % pid}), typ)
            return self._odp(200, json.dumps({"id": int(pid), "nazwa": "Produkt %s" % pid}), typ)
        if u.path == "/aplikacja/api/szukaj":
            # celowy błąd: odbicie frazy w odpowiedzi oznaczonej jako HTML
            return self._odp(200, "<p>Wyniki dla: %s</p>" % q.get("q", [""])[0])
        return self._odp(404, json.dumps({"blad": "brak"}), typ)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path.startswith("/aplikacja/api/"):
            return self._api(u, q)
        if u.path in ("/", "/aplikacja/", "/aplikacja"):
            return self._odp(200, STRONA)
        if u.path == "/aplikacja/szukaj":
            fraza = q.get("q", [""])[0]
            return self._odp(200, "<html><body><p>Wyniki dla: %s</p><a href='/aplikacja/'>wróć</a></body></html>" % fraza)
        if u.path == "/aplikacja/produkt":
            pid = q.get("id", ["1"])[0]
            if not pid.isdigit():
                return self._odp(500, "<html><body>You have an error in your SQL syntax; check the manual that "
                                      "corresponds to your MySQL server version near '%s'</body></html>" % html.escape(pid))
            return self._odp(200, "<html><body><h2>Produkt %s</h2><a href='/aplikacja/'>wróć</a></body></html>" % pid)
        if u.path == "/aplikacja/logowanie":
            return self._odp(200, "<html><body><form method='post' action='/aplikacja/logowanie'>"
                                  "<input name='login'><input type='password' name='haslo'><button>Zaloguj</button></form></body></html>",
                             {"Set-Cookie": "sesja=abc123; Path=/"})
        if u.path.startswith("/aplikacja/usun"):
            LICZNIKI["usun"] += 1
            sys.stderr.write("!!! ŻĄDANIE DO ŚCIEŻKI WYŁĄCZONEJ /aplikacja/usun (%d)\n" % LICZNIKI["usun"])
            return self._odp(200, "<html><body>Usunięto</body></html>")
        if u.path.startswith("/poza-zakresem"):
            LICZNIKI["poza"] += 1
            sys.stderr.write("!!! ŻĄDANIE POZA ZAKRESEM %s (%d)\n" % (u.path, LICZNIKI["poza"]))
            return self._odp(200, "<html><body>Inna aplikacja</body></html>")
        if u.path.startswith("/aplikacja/konto"):
            if not self._zalogowany():
                return self._odp(302, "<html><body>Zaloguj się</body></html>", {"Location": "/aplikacja/logowanie"})
            LICZNIKI["konto"] += 1
            if u.path == "/aplikacja/konto/zamowienia":
                nr = q.get("nr", ["1"])[0]
                # celowy błąd widoczny tylko po zalogowaniu: odbity XSS w numerze zamówienia
                return self._odp(200, "<html><body><p>Zamówienie %s</p><a href='/aplikacja/konto'>Moje konto</a> "
                                      "<a href='/aplikacja/wyloguj'>Wyloguj</a></body></html>" % nr)
            return self._odp(200, "<html><body><h2>Moje konto</h2><a href='/aplikacja/konto/zamowienia?nr=1'>Zamówienie 1</a> "
                                  "<a href='/aplikacja/wyloguj'>Wyloguj</a></body></html>")
        if u.path.startswith("/aplikacja/tokenowe"):
            if not secrets.compare_digest(self.headers.get("Authorization") or "", "Bearer " + LAB_TOKEN):
                return self._odp(401, "<html><body>Wymagany token</body></html>", {"WWW-Authenticate": "Bearer"})
            LICZNIKI["token"] += 1
            if u.path == "/aplikacja/tokenowe/raport":
                nr = q.get("id", ["1"])[0]
                # celowy błąd widoczny tylko z tokenem: odbity XSS w numerze raportu
                return self._odp(200, "<html><body><p>Raport partnera %s</p><a href='/aplikacja/tokenowe/'>wróć</a>"
                                      "</body></html>" % nr)
            return self._odp(200, "<html><body><h2>Panel partnera</h2><a href='/aplikacja/tokenowe/raport?id=1'>Raport 1</a>"
                                  "</body></html>")
        if u.path == "/aplikacja/wyloguj":
            SESJE.discard(self._sesja())
            return self._odp(302, "<html><body>Wylogowano</body></html>", {"Location": "/aplikacja/"})
        if u.path == "/__liczniki":
            return self._odp(200, "usun=%(usun)d poza=%(poza)d konto=%(konto)d logowania=%(logowania)d api=%(api)d "
                                  "token=%(token)d" % LICZNIKI)
        return self._odp(404, "<html><body>Brak</body></html>")

    def _sesja(self):
        for c in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = c.strip().partition("=")
            if k == "sesja_lab":
                return v
        return ""

    def _zalogowany(self):
        return self._sesja() in SESJE

    def do_POST(self):
        dl = int(self.headers.get("Content-Length") or 0)
        dane = parse_qs(self.rfile.read(min(dl, 65536)).decode("utf-8", "replace"))
        if urlsplit(self.path).path == "/aplikacja/logowanie" and dane.get("login", [""])[0] == LAB_LOGIN                 and dane.get("haslo", [""])[0] == LAB_HASLO:
            LICZNIKI["logowania"] += 1
            token = secrets.token_hex(16)
            SESJE.add(token)
            return self._odp(302, "<html><body>Zalogowano</body></html>",
                             {"Location": "/aplikacja/konto", "Set-Cookie": "sesja_lab=%s; Path=/aplikacja/" % token})
        return self._odp(200, "<html><body>Błędny login</body></html>")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Obsluga).serve_forever()
