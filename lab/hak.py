# SPDX-License-Identifier: AGPL-3.0-only
"""Laboratoryjny odbiornik webhooków i atrapa API Jira (TYLKO do testów w izolowanej sieci gtz-lab-hak).

- POST na dowolną ścieżkę: zapamiętuje żądanie (ścieżka, typ treści, podpis, treść) i odpowiada 200.
  Ścieżka /blad/... odpowiada 500 (test obsługi błędu), /przekieruj/... odpowiada 302 (panel nie może pójść dalej).
- POST /rest/api/2/issue: jak Jira. Wymaga nagłówka Authorization (Basic lub Bearer) i pól project.key,
  issuetype.name, summary; zwraca 201 z kolejnym kluczem LAB-n, bez uwierzytelnienia 401.
- GET /__odebrane: lista zapamiętanych żądań (JSON) dla testu E2E. Niczego nie przekazuje dalej.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ODEBRANE = []
BLOKADA = threading.Lock()
LICZNIK = [100]


class Obsluga(BaseHTTPRequestHandler):
    server_version = "gtz-lab-hak"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)

    def _odp(self, kod, dane, naglowki=None):
        tresc = json.dumps(dane, ensure_ascii=False).encode()
        self.send_response(kod)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(tresc)))
        for k, v in (naglowki or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(tresc)

    def do_GET(self):
        if self.path == "/__odebrane":
            with BLOKADA:
                self._odp(200, ODEBRANE[-200:])
        else:
            self._odp(404, {"blad": "nie ma"})

    def do_POST(self):
        dl = min(int(self.headers.get("Content-Length") or 0), 1_000_000)
        surowe = self.rfile.read(dl)
        try:
            cialo = json.loads(surowe or b"{}")
        except ValueError:
            cialo = {"_surowe": surowe[:2000].decode("utf-8", "replace")}
        wpis = {"sciezka": self.path, "typ": self.headers.get("Content-Type"), "podpis": self.headers.get("X-GapTally-Podpis"),
                "autoryzacja": (self.headers.get("Authorization") or "").split(" ")[0] or None, "cialo": cialo}
        with BLOKADA:
            ODEBRANE.append(wpis)
        if self.path.startswith("/blad/"):
            return self._odp(500, {"blad": "test"})
        if self.path.startswith("/przekieruj/"):
            return self._odp(302, {}, {"Location": "http://gtz-lab-hak:8080/cel-przekierowania"})
        if self.path == "/rest/api/2/issue":
            if not wpis["autoryzacja"] in ("Basic", "Bearer"):
                return self._odp(401, {"errorMessages": ["Brak uwierzytelnienia"]})
            pola = cialo.get("fields") or {}
            wartosci = {"project": (pola.get("project") or {}).get("key"), "issuetype": (pola.get("issuetype") or {}).get("name"),
                        "summary": pola.get("summary")}
            bledy = {k: "pole wymagane" for k, v in wartosci.items() if not v}
            if bledy:
                return self._odp(400, {"errors": bledy, "errorMessages": []})
            with BLOKADA:
                LICZNIK[0] += 1
                n = LICZNIK[0]
            klucz = "%s-%d" % (pola["project"].get("key", "LAB"), n)
            return self._odp(201, {"id": str(10000 + n), "key": klucz, "self": "http://gtz-lab-hak:8080/rest/api/2/issue/%d" % n})
        self._odp(200, {"ok": True})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print("gtz-lab-hak na porcie %d" % port, flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Obsluga).serve_forever()
