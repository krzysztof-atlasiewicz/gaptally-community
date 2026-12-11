# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy logowania (hasło, kod TOTP, SSO), wylogowania i ustawień konta."""
import re
import secrets
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from itsdangerous import BadSignature
from .. import ldap_ad, szyfr
from .. import dwuskladnik, sso, uslugi
from ..bezpieczenstwo import HASLO_SSO, hash_hasla, logowanie_haslem_dozwolone, ocen_haslo, sprawdz_haslo, zaloguj, zaloguj_kod, zaloguj_sso, zapisz_dziennik
from ..db import baza
from . import wspolne
from .wspolne import CSRF, PODGLAD, _STAN_SSO, komunikat, strona, szablony, wroc

router = APIRouter()


@router.get("/logowanie", response_class=HTMLResponse)
def logowanie_form(request: Request):
    request.session.setdefault("csrf", secrets.token_urlsafe(32))
    k = sso.konfig()
    kl = ldap_ad.konfig()
    return strona(request, "logowanie.html", None, sso_nazwa=k["nazwa"] if k else None,
                  ldap_nazwa=kl["nazwa"] if kl and not kl["blad"] else None,
                  tylko_admin_haslem=not logowanie_haslem_dozwolone("operator"))


def _powrot_sso() -> str:
    return uslugi.PANEL_URL + "/sso/powrot"


def _sso_wynik(request: Request, blad: str | None = None, status: int = 200):
    k = sso.konfig()
    odp = szablony.TemplateResponse(request, "sso_wynik.html", {"u": None, "blad": blad, "komunikaty": [], "csrf": "",
                                                                "sciezka": request.url.path,
                                                                "sso_nazwa": k["nazwa"] if k else "SSO"},
                                    status_code=status)
    odp.delete_cookie("gtz_sso", path="/sso")
    return odp


@router.get("/sso/start")
def sso_start(request: Request):
    k = sso.konfig()
    if not k:
        raise HTTPException(404, "Logowanie SSO nie jest skonfigurowane.")
    stan = sso.nowy_stan()
    try:
        adres = sso.adres_logowania(k, stan, _powrot_sso())
    except sso.BladSSO as e:
        zapisz_dziennik(request, "logowanie", "SSO", e.opis, "odmowa", uzytkownik="?")
        return _sso_wynik(request, str(e), 502)
    odp = RedirectResponse(adres, status_code=303)
    # osobne ciasteczko SameSite=Lax: sesja panelu (Strict) nie wraca z przekierowania od dostawcy tożsamości
    odp.set_cookie("gtz_sso", _STAN_SSO.dumps(stan), max_age=sso.WAZNOSC_STANU_S, path="/sso", httponly=True,
                   samesite="lax", secure=wspolne.HTTPS)
    return odp


@router.get("/sso/powrot", response_class=HTMLResponse)
def sso_powrot(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = ""):
    k = sso.konfig()
    if not k:
        raise HTTPException(404, "Logowanie SSO nie jest skonfigurowane.")
    try:
        stan = _STAN_SSO.loads(request.cookies.get("gtz_sso", ""), max_age=sso.WAZNOSC_STANU_S)
    except BadSignature:
        stan = None
    try:
        if error:
            raise sso.BladSSO("Logowanie zostało anulowane albo odrzucone przez dostawcę tożsamości.",
                              "dostawca: %s %s" % (error[:60], error_description[:200]))
        roszczenia = sso.zakoncz(k, stan, state[:200], code, _powrot_sso())
        zaloguj_sso(request, k, sso.profil(k, roszczenia))
    except sso.BladSSO as e:
        request.session.clear()
        zapisz_dziennik(request, "logowanie", "SSO", e.opis, "odmowa", uzytkownik="?")
        return _sso_wynik(request, str(e), 403)
    # strona z odświeżeniem zamiast przekierowania: przejście do panelu jest już nawigacją z tej samej witryny,
    # więc przeglądarka wyśle ciasteczko sesji SameSite=Strict
    return _sso_wynik(request)


@router.post("/logowanie", dependencies=CSRF)
def logowanie(request: Request, login: str = Form(...), haslo: str = Form(...)):
    blad = zaloguj(request, login.strip()[:64], haslo[:256])
    if blad:
        komunikat(request, blad, "blad")
        return wroc("/logowanie")
    if request.session.get("2fa_uid"):
        return wroc("/logowanie/kod")
    return wroc("/haslo" if request.session.get("zmiana_hasla") else "/")


@router.get("/logowanie/kod", response_class=HTMLResponse)
def logowanie_kod_form(request: Request):
    if not request.session.get("2fa_uid"):
        return wroc("/logowanie")
    return strona(request, "logowanie_kod.html", None)


@router.post("/logowanie/kod", dependencies=CSRF)
def logowanie_kod(request: Request, kod: str = Form(...)):
    blad = zaloguj_kod(request, kod[:16])
    if blad:
        komunikat(request, blad, "blad")
        return wroc("/logowanie/kod" if request.session.get("2fa_uid") else "/logowanie")
    return wroc("/haslo" if request.session.get("zmiana_hasla") else "/")


@router.post("/wyloguj", dependencies=CSRF)
def wyloguj(request: Request):
    zapisz_dziennik(request, "wylogowanie", request.session.get("login", ""))
    bylo_sso = request.session.get("sso")
    request.session.clear()
    return wroc("/wylogowano" if bylo_sso else "/logowanie")


@router.get("/wylogowano", response_class=HTMLResponse)
def wylogowano(request: Request):
    k = sso.konfig()
    return strona(request, "wylogowano.html", None, sso_nazwa=k["nazwa"] if k else None,
                  wyloguj_idp=sso.adres_wylogowania(k, uslugi.PANEL_URL + "/logowanie"))


@router.get("/haslo", response_class=HTMLResponse)
def haslo_form(request: Request, u=Depends(PODGLAD)):
    return strona(request, "haslo.html", u, wymuszona=request.session.get("zmiana_hasla"),
                  tylko_sso=_konto(u["id"])["haslo"] == HASLO_SSO)


@router.post("/haslo", dependencies=CSRF)
def haslo(request: Request, u=Depends(PODGLAD), obecne: str = Form(...), nowe: str = Form(...), powtorz: str = Form(...)):
    with baza() as con:
        r = con.execute("SELECT haslo FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
    if r["haslo"] == HASLO_SSO:
        komunikat(request, "To konto loguje się przez SSO i nie ma hasła w panelu.", "blad")
        return wroc("/haslo")
    if not sprawdz_haslo(obecne, r["haslo"]):
        komunikat(request, "Obecne hasło jest niepoprawne.", "blad")
        return wroc("/haslo")
    if nowe != powtorz:
        komunikat(request, "Nowe hasła różnią się.", "blad")
        return wroc("/haslo")
    if nowe == obecne:
        komunikat(request, "Nowe hasło musi różnić się od obecnego.", "blad")
        return wroc("/haslo")
    if (b := ocen_haslo(nowe, u["login"])):
        komunikat(request, b, "blad")
        return wroc("/haslo")
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET haslo=?, zmiana_hasla=0 WHERE id=?", (hash_hasla(nowe), u["id"]))
    request.session["zmiana_hasla"] = False
    zapisz_dziennik(request, "zmiana hasła", u["login"])
    komunikat(request, "Hasło zmienione.")
    return wroc("/")


def _konto(uid: int):
    with baza() as con:
        return con.execute("SELECT * FROM uzytkownicy WHERE id=?", (uid,)).fetchone()


@router.get("/konto/2fa", response_class=HTMLResponse)
def konto_2fa(request: Request, u=Depends(PODGLAD)):
    k = _konto(u["id"])
    qr = sekret = None
    if not k["totp_sekret"]:
        sekret = request.session.get("2fa_nowy") or dwuskladnik.nowy_sekret()
        request.session["2fa_nowy"] = sekret
        qr = dwuskladnik.qr_data_uri(dwuskladnik.uri(sekret, k["login"]))
    return strona(request, "konto_2fa.html", u, k=k, sekret=sekret, qr=qr, wymagany=dwuskladnik.wymagany(u["rola"]),
                  smtp=bool(uslugi.SMTP_HOST), sesja_sso=bool(request.session.get("sso")), tylko_sso=k["haslo"] == HASLO_SSO)


@router.post("/konto/2fa", dependencies=CSRF)
def konto_2fa_wlacz(request: Request, u=Depends(PODGLAD), kod: str = Form(...)):
    sekret = request.session.get("2fa_nowy")
    krok = dwuskladnik.sprawdz(sekret, kod) if sekret else None
    if krok is None:
        zapisz_dziennik(request, "włączenie TOTP", u["login"], "błędny kod", "odmowa")
        komunikat(request, "Kod nie pasuje. Sprawdź czas w telefonie i wpisz nowy kod.", "blad")
        return wroc("/konto/2fa")
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET totp_sekret=?, totp_krok=? WHERE id=?", (szyfr.szyfruj(sekret), krok, u["id"]))
    request.session.pop("2fa_nowy", None)
    request.session["wymagany_2fa"] = False
    zapisz_dziennik(request, "włączenie TOTP", u["login"])
    komunikat(request, "Logowanie dwuskładnikowe włączone. Od następnego logowania panel poprosi o kod.")
    return wroc("/")


@router.post("/konto/2fa/wylacz", dependencies=CSRF)
def konto_2fa_wylacz(request: Request, u=Depends(PODGLAD), kod: str = Form(...)):
    k = _konto(u["id"])
    if dwuskladnik.wymagany(u["rola"]):
        komunikat(request, "Dla Twojej roli logowanie dwuskładnikowe jest obowiązkowe.", "blad")
        return wroc("/konto/2fa")
    if not k["totp_sekret"] or dwuskladnik.sprawdz(szyfr.odszyfruj_lub_brak(k["totp_sekret"]) or "", kod, k["totp_krok"]) is None:
        zapisz_dziennik(request, "wyłączenie TOTP", u["login"], "błędny kod", "odmowa")
        komunikat(request, "Niepoprawny kod.", "blad")
        return wroc("/konto/2fa")
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET totp_sekret=NULL, totp_krok=0 WHERE id=?", (u["id"],))
    zapisz_dziennik(request, "wyłączenie TOTP", u["login"])
    komunikat(request, "Logowanie dwuskładnikowe wyłączone.")
    return wroc("/konto/2fa")


@router.post("/konto/powiadomienia", dependencies=CSRF)
def konto_powiadomienia(request: Request, u=Depends(PODGLAD), email: str = Form(""), powiadomienia: str = Form("")):
    email = email.strip()[:200]
    if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        komunikat(request, "Niepoprawny adres e-mail.", "blad")
        return wroc("/konto/2fa#powiadomienia")
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET email=?, powiadomienia=? WHERE id=?",
                    (email or None, 1 if (powiadomienia and email) else 0, u["id"]))
    zapisz_dziennik(request, "ustawienia powiadomień", u["login"], {"email": bool(email), "wlaczone": bool(powiadomienia and email)})
    komunikat(request, "Ustawienia powiadomień zapisane.")
    return wroc("/konto/2fa#powiadomienia")


@router.post("/konto/powiadomienia/test", dependencies=CSRF)
def konto_powiadomienia_test(request: Request, u=Depends(PODGLAD)):
    k = _konto(u["id"])
    if not uslugi.SMTP_HOST or not k["email"]:
        komunikat(request, "Najpierw zapisz adres e-mail (serwer poczty musi być skonfigurowany).", "blad")
        return wroc("/konto/2fa#powiadomienia")
    try:
        uslugi.wyslij_email([k["email"]], "[GapTally ZAP] Wiadomość testowa",
                            "To jest wiadomość testowa z panelu GapTally ZAP (%s).\nKonto: %s" % (uslugi.PANEL_URL, k["login"]))
        zapisz_dziennik(request, "powiadomienie e-mail (test)", k["login"])
        komunikat(request, "Wysłano wiadomość testową na %s." % k["email"])
    except Exception as e:  # noqa: BLE001
        zapisz_dziennik(request, "powiadomienie e-mail (test)", k["login"], str(e)[:300], "błąd")
        komunikat(request, "Nie udało się wysłać: %s" % str(e)[:200], "blad")
    return wroc("/konto/2fa#powiadomienia")
