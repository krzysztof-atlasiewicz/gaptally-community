# SPDX-License-Identifier: AGPL-3.0-only
"""Logowanie SSO (0.8): OpenID Connect, przepływ kodu autoryzacji z PKCE (Microsoft Entra ID, Keycloak, Google i inni).

Konfiguracja jest na serwerze (plik /etc/gaptally-zap/panel.env), nie w panelu:
  GTZ_OIDC_ISSUER     adres wystawcy (issuer), np. https://login.microsoftonline.com/<tenant>/v2.0
  GTZ_OIDC_KLIENT     identyfikator aplikacji (client_id)
  GTZ_OIDC_SEKRET     sekret klienta (client_secret)
  GTZ_OIDC_NAZWA      napis na przycisku, np. „Microsoft” (domyślnie „SSO”)
  GTZ_OIDC_LOGIN      roszczenia z identyfikatorem osoby, po kolei (domyślnie email,preferred_username,upn)
  GTZ_OIDC_GRUPY      roszczenie z grupami albo rolami (domyślnie groups)
  GTZ_OIDC_ADMIN, GTZ_OIDC_OPERATOR, GTZ_OIDC_PODGLAD
                      wartości grup (po przecinku) nadające rolę konta. Gdy ustawione: konto tworzy się przy pierwszym
                      logowaniu, a rola konta jest przy każdym logowaniu ustawiana według grup; bez grupy z listy odmowa.
                      Gdy nieustawione: zalogować się może tylko konto założone w panelu z identyfikatorem SSO.
  GTZ_OIDC_MFA=1      wymaga potwierdzenia MFA u dostawcy (roszczenie amr zawiera „mfa”)
  GTZ_OIDC_HTTP=1     dopuszcza http:// (wyłącznie laboratorium)

Bezpieczeństwo: state i nonce z PKCE (S256) w osobnym, podpisanym ciasteczku SameSite=Lax na 10 minut; token ID
sprawdzany podpisem (tylko algorytmy asymetryczne, klucze z jwks_uri), wystawcą, odbiorcą, czasem i nonce.
Przekierowania przy pobieraniu konfiguracji i kluczy nie są wykonywane; limit czasu 10 s.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

import jwt

from .integracje import _BezPrzekierowan

ALGORYTMY = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"]
CZAS_S = 10
WAZNOSC_STANU_S = 600
_OTWIERACZ = urllib.request.build_opener(_BezPrzekierowan)
_PAMIEC: dict = {}
_BLOKADA = threading.Lock()
ROLE_KOLEJNOSC = ("administrator", "operator", "podglad")


class BladSSO(Exception):
    """Odmowa logowania SSO; komunikat jest dla użytkownika, `opis` do dziennika."""

    def __init__(self, komunikat: str, opis: str | None = None):
        super().__init__(komunikat)
        self.opis = opis or komunikat


def _lista(nazwa: str, domyslnie: str = "") -> list[str]:
    return [x.strip() for x in os.environ.get(nazwa, domyslnie).split(",") if x.strip()]


def konfig() -> dict | None:
    iss = os.environ.get("GTZ_OIDC_ISSUER", "").strip().rstrip("/")
    klient = os.environ.get("GTZ_OIDC_KLIENT", "").strip()
    if not iss or not klient:
        return None
    mapa = {"administrator": _lista("GTZ_OIDC_ADMIN"), "operator": _lista("GTZ_OIDC_OPERATOR"),
            "podglad": _lista("GTZ_OIDC_PODGLAD")}
    return {"issuer": iss, "klient": klient, "sekret": os.environ.get("GTZ_OIDC_SEKRET", ""),
            "nazwa": os.environ.get("GTZ_OIDC_NAZWA", "").strip()[:40] or "SSO",
            "login": _lista("GTZ_OIDC_LOGIN", "email,preferred_username,upn"),
            "grupy": os.environ.get("GTZ_OIDC_GRUPY", "groups").strip() or "groups",
            "mapa": mapa, "mapowanie": any(mapa.values()),
            "mfa": os.environ.get("GTZ_OIDC_MFA", "0") == "1", "http": os.environ.get("GTZ_OIDC_HTTP", "0") == "1"}


def opis_konfiguracji(k: dict | None) -> dict | None:
    """Do pokazania administratorowi (bez sekretu)."""
    if not k:
        return None
    return {"nazwa": k["nazwa"], "issuer": k["issuer"], "klient": k["klient"], "login": ", ".join(k["login"]),
            "grupy": k["grupy"], "mapa": k["mapa"], "mapowanie": k["mapowanie"], "mfa": k["mfa"]}


def _sprawdz_adres(url: str, k: dict, co: str) -> str:
    c = urlsplit(url or "")
    if c.scheme != "https" and not (k["http"] and c.scheme == "http"):
        raise BladSSO("Konfiguracja SSO jest niepoprawna. Skontaktuj się z administratorem.", "%s bez https: %s" % (co, url[:200]))
    if not c.hostname or c.username or c.password:
        raise BladSSO("Konfiguracja SSO jest niepoprawna. Skontaktuj się z administratorem.", "%s: niepoprawny adres" % co)
    return url


def _pobierz(url: str, dane: dict | None = None) -> dict:
    zad = urllib.request.Request(url, data=urlencode(dane).encode() if dane is not None else None,
                                 headers={"Accept": "application/json", "User-Agent": "GapTally-ZAP-Panel"},
                                 method="POST" if dane is not None else "GET")
    try:
        with _OTWIERACZ.open(zad, timeout=CZAS_S) as r:
            return json.loads(r.read(1_000_000))
    except urllib.error.HTTPError as e:
        try:
            tresc = json.loads(e.read(4096) if e.fp else b"{}")
            powod = tresc.get("error_description") or tresc.get("error") or ""
        except ValueError:
            powod = ""
        raise BladSSO("Dostawca tożsamości odrzucił logowanie.", "HTTP %d z %s %s" % (e.code, urlsplit(url).netloc, str(powod)[:200]))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise BladSSO("Brak połączenia z dostawcą tożsamości. Spróbuj później.", "%s: %s" % (urlsplit(url).netloc, str(e)[:200]))


def odkrycie(k: dict) -> dict:
    """Dokument .well-known/openid-configuration (pamięć 1 h)."""
    klucz = ("odkrycie", k["issuer"])
    with _BLOKADA:
        p = _PAMIEC.get(klucz)
    if p and time.time() - p[0] < 3600:
        return p[1]
    url = _sprawdz_adres(k["issuer"] + "/.well-known/openid-configuration", k, "issuer")
    d = _pobierz(url)
    if str(d.get("issuer", "")).rstrip("/") != k["issuer"]:
        raise BladSSO("Konfiguracja SSO jest niepoprawna. Skontaktuj się z administratorem.",
                      "issuer w konfiguracji dostawcy (%s) różni się od GTZ_OIDC_ISSUER" % str(d.get("issuer"))[:200])
    for pole in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        _sprawdz_adres(str(d.get(pole, "")), k, pole)
    if d.get("end_session_endpoint"):
        _sprawdz_adres(str(d["end_session_endpoint"]), k, "end_session_endpoint")
    with _BLOKADA:
        _PAMIEC[klucz] = (time.time(), d)
    return d


def _klucz_podpisu(k: dict, kid: str | None):
    d = odkrycie(k)
    for proba in (0, 1):
        klucz = ("jwks", d["jwks_uri"])
        with _BLOKADA:
            p = _PAMIEC.get(klucz)
        if proba or not p or time.time() - p[0] > 3600:
            p = (time.time(), _pobierz(d["jwks_uri"]))
            with _BLOKADA:
                _PAMIEC[klucz] = p
        klucze = [x for x in p[1].get("keys", []) if x.get("use", "sig") == "sig"]
        pasujace = [x for x in klucze if kid is None or x.get("kid") == kid]
        if pasujace:
            return jwt.PyJWK(pasujace[0])
        if p[0] > time.time() - 60:  # świeżo pobrane, a klucza nie ma
            break
    raise BladSSO("Nie udało się potwierdzić tożsamości.", "brak klucza podpisu kid=%s" % str(kid)[:60])


def _b64(dane: bytes) -> str:
    return base64.urlsafe_b64encode(dane).decode().rstrip("=")


def nowy_stan() -> dict:
    weryfikator = _b64(secrets.token_bytes(32))
    return {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "weryfikator": weryfikator,
            "czas": int(time.time())}


def adres_logowania(k: dict, stan: dict, powrot: str) -> str:
    d = odkrycie(k)
    par = {"response_type": "code", "client_id": k["klient"], "redirect_uri": powrot, "scope": "openid profile email",
           "state": stan["state"], "nonce": stan["nonce"], "response_mode": "query",
           "code_challenge": _b64(hashlib.sha256(stan["weryfikator"].encode()).digest()), "code_challenge_method": "S256"}
    sep = "&" if "?" in d["authorization_endpoint"] else "?"
    return d["authorization_endpoint"] + sep + urlencode(par)


def adres_wylogowania(k: dict | None, po: str) -> str | None:
    if not k:
        return None
    try:
        d = odkrycie(k)
    except BladSSO:
        return None
    if not d.get("end_session_endpoint"):
        return None
    sep = "&" if "?" in d["end_session_endpoint"] else "?"
    return d["end_session_endpoint"] + sep + urlencode({"client_id": k["klient"], "post_logout_redirect_uri": po})


def zakoncz(k: dict, stan: dict | None, state: str, kod: str, powrot: str) -> dict:
    """Wymiana kodu na token ID i jego sprawdzenie. Zwraca roszczenia."""
    if not stan or not state or not secrets.compare_digest(str(stan.get("state", "")), state):
        raise BladSSO("Sesja logowania wygasła albo pochodzi z innej karty. Zaloguj się ponownie.", "niezgodny state")
    if time.time() - int(stan.get("czas", 0)) > WAZNOSC_STANU_S:
        raise BladSSO("Sesja logowania wygasła. Zaloguj się ponownie.", "state starszy niż 10 min")
    if not kod or len(kod) > 4096:
        raise BladSSO("Dostawca tożsamości nie zwrócił kodu logowania.", "brak kodu")
    d = odkrycie(k)
    odp = _pobierz(d["token_endpoint"], {"grant_type": "authorization_code", "code": kod, "redirect_uri": powrot,
                                         "client_id": k["klient"], "client_secret": k["sekret"],
                                         "code_verifier": stan["weryfikator"]})
    tok = odp.get("id_token")
    if not isinstance(tok, str):
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "brak id_token w odpowiedzi")
    try:
        naglowek = jwt.get_unverified_header(tok)
    except jwt.PyJWTError as e:
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "token ID nieczytelny: %s" % e)
    if naglowek.get("alg") not in ALGORYTMY:
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "niedozwolony algorytm tokenu: %s" % str(naglowek.get("alg"))[:20])
    klucz = _klucz_podpisu(k, naglowek.get("kid"))
    try:
        r = jwt.decode(tok, klucz.key, algorithms=[naglowek["alg"]], audience=k["klient"], issuer=d["issuer"],
                       leeway=60, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.PyJWTError as e:
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "token ID odrzucony: %s" % str(e)[:200])
    if not secrets.compare_digest(str(r.get("nonce", "")), str(stan["nonce"])):
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "niezgodny nonce")
    if isinstance(r.get("aud"), list) and len(r["aud"]) > 1 and r.get("azp") != k["klient"]:
        raise BladSSO("Nie udało się potwierdzić tożsamości.", "azp różny od client_id")
    if k["mfa"] and "mfa" not in (r.get("amr") or []):
        raise BladSSO("Panel wymaga logowania z drugim składnikiem (MFA) u dostawcy tożsamości.", "brak mfa w amr")
    return r


def profil(k: dict, r: dict) -> dict:
    """Identyfikator osoby, nazwa, e-mail, grupy i rola wynikająca z grup (None: brak grupy z listy)."""
    ident = next((str(r[c]).strip().lower() for c in k["login"] if r.get(c)), None)
    grupy = r.get(k["grupy"]) or []
    if isinstance(grupy, str):
        grupy = [grupy]
    grupy = [str(g) for g in grupy][:500]
    rola = next((rola for rola in ROLE_KOLEJNOSC if set(k["mapa"][rola]) & set(grupy)), None)
    email = str(r.get("email") or "").strip()[:200] or None
    nazwa = str(r.get("name") or "").strip()[:100] or ident or r["sub"][:40]
    return {"podmiot": "%s|%s" % (r["iss"], r["sub"]), "ident": ident, "nazwa": nazwa, "email": email, "grupy": grupy,
            "rola": rola, "nadwyzka": "_claim_names" in r and k["grupy"] in (r.get("_claim_names") or {})}


def login_z_identyfikatora(ident: str | None, zajete) -> str:
    """Login konta tworzonego przy pierwszym logowaniu: część przed @, dozwolone znaki, unikalny."""
    baza_l = re.sub(r"[^a-z0-9._-]", "", (ident or "sso").split("@")[0].lower())[:28] or "sso"
    if len(baza_l) < 3:
        baza_l = (baza_l + "sso")[:28]
    login, n = baza_l, 2
    while zajete(login):
        login, n = "%s%d" % (baza_l, n), n + 1
    return login


def wyczysc_pamiec():
    with _BLOKADA:
        _PAMIEC.clear()
