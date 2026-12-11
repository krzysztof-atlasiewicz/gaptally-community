# SPDX-License-Identifier: AGPL-3.0-only
"""Laboratoryjny dostawca tożsamości OpenID Connect (TYLKO do testów logowania SSO panelu w laboratorium).

Przepływ kodu autoryzacji z PKCE (S256), token ID podpisany RS256 kluczem tworzonym przy starcie (tylko w pamięci).
Osoby testowe wybiera się z listy, bez hasła. Nic nie wysyła na zewnątrz.

Zmienne: IDP_ISSUER (adres, pod którym panel łączy się z dostawcą, np. http://gtz-lab-idp:8080),
IDP_PUBLICZNY (adres dla przeglądarki, np. http://127.0.0.1:8096), IDP_KLIENT, IDP_SEKRET,
IDP_POWROT (dozwolone redirect_uri po przecinku), IDP_PO_WYLOGOWANIU (dozwolone post_logout_redirect_uri).
"""
import base64
import hashlib
import html
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

KLUCZ = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "lab-" + secrets.token_hex(4)
KODY: dict = {}
BLOKADA = threading.Lock()
WYDANE: list = []

OSOBY = {
    "anna.admin": {"name": "Anna Admin (lab)", "email": "anna.admin@lab.test", "groups": ["gtz-admin"], "amr": ["pwd", "mfa"]},
    "olek.operator": {"name": "Olek Operator (lab)", "email": "olek.operator@lab.test", "groups": ["gtz-operator", "inna"],
                      "amr": ["pwd", "mfa"]},
    "pola.podglad": {"name": "Pola Podgląd (lab)", "email": "pola.podglad@lab.test", "groups": ["gtz-podglad"],
                     "amr": ["pwd", "mfa"]},
    "jan.bezmfa": {"name": "Jan bez MFA (lab)", "email": "jan.bezmfa@lab.test", "groups": ["gtz-operator"], "amr": ["pwd"]},
    "ewa.bezgrupy": {"name": "Ewa bez grupy (lab)", "email": "ewa.bezgrupy@lab.test", "groups": ["inna"], "amr": ["pwd", "mfa"]},
}


def _env(nazwa, domyslnie=""):
    return os.environ.get(nazwa, domyslnie).strip()


def konfig():
    iss = _env("IDP_ISSUER", "http://127.0.0.1:8096").rstrip("/")
    return {"issuer": iss, "publiczny": _env("IDP_PUBLICZNY", iss).rstrip("/"), "klient": _env("IDP_KLIENT", "gtz-panel"),
            "sekret": _env("IDP_SEKRET", "sekret-lab"),
            "powrot": [x.strip() for x in _env("IDP_POWROT", "http://127.0.0.1:8095/sso/powrot").split(",") if x.strip()],
            "po": [x.strip() for x in _env("IDP_PO_WYLOGOWANIU", "http://127.0.0.1:8095/logowanie").split(",") if x.strip()]}


def _b64(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def jwks():
    pub = KLUCZ.public_key().public_numbers()
    return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID, "n": _b64(pub.n), "e": _b64(pub.e)}]}


def odkrycie(k):
    return {"issuer": k["issuer"], "authorization_endpoint": k["publiczny"] + "/authorize",
            "token_endpoint": k["issuer"] + "/token", "jwks_uri": k["issuer"] + "/jwks",
            "end_session_endpoint": k["publiczny"] + "/logout", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"], "scopes_supported": ["openid", "profile", "email"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"]}


def token_id(k, login, nonce, aud=None, iss=None, wygasa=300, alg="RS256"):
    o = OSOBY[login]
    teraz = int(time.time())
    dane = {"iss": iss or k["issuer"], "sub": "lab-" + hashlib.sha256(login.encode()).hexdigest()[:16], "aud": aud or k["klient"],
            "iat": teraz, "exp": teraz + wygasa, "nonce": nonce, "name": o["name"], "email": o["email"],
            "preferred_username": login, "groups": o["groups"], "amr": o["amr"]}
    if alg == "HS256":
        return jwt.encode(dane, k["sekret"], algorithm="HS256")
    return jwt.encode(dane, KLUCZ, algorithm="RS256", headers={"kid": KID})


STRONA = """<!DOCTYPE html><html lang="pl"><head><meta charset="utf-8"><title>Lab IdP</title>
<style>body{font-family:sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}label{display:block;margin:.5rem 0}
button{padding:.6rem 1.2rem;margin:.8rem .4rem 0 0}</style></head><body>
<h1>Laboratoryjny dostawca tożsamości</h1><p>Tylko do testów GapTally ZAP Panel. Wybierz osobę testową.</p>%s</body></html>"""


class Obsluga(BaseHTTPRequestHandler):
    server_version = "gtz-lab-idp"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)

    def _odp(self, kod, tresc, typ="application/json", naglowki=None):
        if not isinstance(tresc, bytes):
            tresc = (json.dumps(tresc, ensure_ascii=False) if typ == "application/json" else tresc).encode()
        self.send_response(kod)
        self.send_header("Content-Type", typ + ("; charset=utf-8" if typ.startswith("text/") else ""))
        self.send_header("Content-Length", str(len(tresc)))
        self.send_header("Cache-Control", "no-store")
        for n, w in (naglowki or {}).items():
            self.send_header(n, w)
        self.end_headers()
        self.wfile.write(tresc)

    def _przekieruj(self, url):
        self._odp(302, b"", "text/plain", {"Location": url})

    def do_GET(self):
        k = konfig()
        u = urlsplit(self.path)
        q = {a: b[0] for a, b in parse_qs(u.query).items()}
        if u.path == "/.well-known/openid-configuration":
            return self._odp(200, odkrycie(k))
        if u.path == "/jwks":
            return self._odp(200, jwks())
        if u.path == "/__wydane":
            with BLOKADA:
                return self._odp(200, WYDANE[-50:])
        if u.path == "/logout":
            po = q.get("post_logout_redirect_uri")
            link = '<p><a href="%s">Wróć do panelu</a></p>' % html.escape(po) if po in k["po"] else ""
            return self._odp(200, STRONA % ("<p><strong>Wylogowano z laboratoryjnego dostawcy.</strong></p>" + link), "text/html")
        if u.path == "/authorize":
            blad = self._sprawdz_zadanie(k, q)
            if blad:
                return self._odp(400, STRONA % "<p>Błędne żądanie: %s</p>" % html.escape(blad), "text/html")
            ukryte = "".join('<input type="hidden" name="%s" value="%s">' % (html.escape(a), html.escape(b))
                             for a, b in q.items() if a in ("client_id", "redirect_uri", "state", "nonce", "code_challenge",
                                                            "code_challenge_method", "scope", "response_type"))
            osoby = "".join('<label><input type="radio" name="osoba" value="%s"%s> %s <small>(%s; grupy: %s; amr: %s)</small></label>'
                            % (lg, " checked" if i == 0 else "", html.escape(o["name"]), lg, ", ".join(o["groups"]),
                               ", ".join(o["amr"])) for i, (lg, o) in enumerate(OSOBY.items()))
            return self._odp(200, STRONA % ('<form method="post" action="/authorize">%s%s<button name="decyzja" value="ok">'
                                            'Zaloguj</button><button name="decyzja" value="nie">Odmów</button></form>'
                                            % (ukryte, osoby)), "text/html")
        self._odp(404, {"error": "not_found"})

    def _sprawdz_zadanie(self, k, q):
        if q.get("client_id") != k["klient"]:
            return "nieznany client_id"
        if q.get("redirect_uri") not in k["powrot"]:
            return "redirect_uri spoza listy"
        if q.get("response_type") != "code" or "openid" not in q.get("scope", "").split():
            return "wymagane response_type=code i scope openid"
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return "wymagane PKCE S256"
        return None

    def do_POST(self):
        k = konfig()
        dl = min(int(self.headers.get("Content-Length") or 0), 100_000)
        f = {a: b[0] for a, b in parse_qs(self.rfile.read(dl).decode()).items()}
        if self.path == "/authorize":
            blad = self._sprawdz_zadanie(k, f)
            if blad:
                return self._odp(400, STRONA % "<p>Błędne żądanie: %s</p>" % html.escape(blad), "text/html")
            powrot = f["redirect_uri"]
            if f.get("decyzja") != "ok" or f.get("osoba") not in OSOBY:
                return self._przekieruj(powrot + "?" + urlencode({"error": "access_denied", "error_description": "odmowa (lab)",
                                                                  "state": f.get("state", "")}))
            kod = secrets.token_urlsafe(24)
            with BLOKADA:
                KODY[kod] = {"osoba": f["osoba"], "nonce": f.get("nonce", ""), "powrot": powrot, "wyzwanie": f["code_challenge"],
                             "czas": time.time()}
            return self._przekieruj(powrot + "?" + urlencode({"code": kod, "state": f.get("state", "")}))
        if self.path == "/token":
            klient, sekret = f.get("client_id"), f.get("client_secret")
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                klient, _, sekret = base64.b64decode(auth[6:]).decode().partition(":")
            if klient != k["klient"] or not secrets.compare_digest(sekret or "", k["sekret"]):
                return self._odp(401, {"error": "invalid_client"})
            with BLOKADA:
                z = KODY.pop(f.get("code", ""), None)
            if not z or time.time() - z["czas"] > 60 or f.get("grant_type") != "authorization_code":
                return self._odp(400, {"error": "invalid_grant", "error_description": "kod nieważny"})
            if f.get("redirect_uri") != z["powrot"]:
                return self._odp(400, {"error": "invalid_grant", "error_description": "redirect_uri"})
            wyl = base64.urlsafe_b64encode(hashlib.sha256((f.get("code_verifier") or "").encode()).digest()).decode().rstrip("=")
            if not secrets.compare_digest(wyl, z["wyzwanie"]):
                return self._odp(400, {"error": "invalid_grant", "error_description": "PKCE"})
            with BLOKADA:
                WYDANE.append({"osoba": z["osoba"], "czas": int(time.time())})
            return self._odp(200, {"access_token": secrets.token_urlsafe(24), "token_type": "Bearer", "expires_in": 300,
                                   "id_token": token_id(k, z["osoba"], z["nonce"])})
        self._odp(404, {"error": "not_found"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print("gtz-lab-idp na porcie %d, issuer %s" % (port, konfig()["issuer"]), flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Obsluga).serve_forever()
