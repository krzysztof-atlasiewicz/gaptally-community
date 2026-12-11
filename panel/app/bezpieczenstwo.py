# SPDX-License-Identifier: AGPL-3.0-only
"""Hasła, sesje, role, CSRF i dziennik działań."""
import base64
import datetime as dt
import hashlib
import hmac
import re
import json
import os
import secrets

from fastapi import HTTPException, Request

from . import szyfr
from . import dwuskladnik
from .czas import teraz_iso, teraz_utc
from .db import baza

ROLE = {"podglad": 1, "wlasciciel": 1, "operator": 2, "administrator": 3}
NAZWY_RO = {"podglad": "podgląd", "wlasciciel": "właściciel systemu", "operator": "operator", "administrator": "administrator"}
# 1.3.0: właściciel systemu widzi tylko rejestr swoich systemów, raport SLA, pomoc i konto
TRASY_WLASCICIELA = re.compile(r"^/(rejestr(/\d+(/dowod|/naprawa)?)?|raport-sla(\.pdf|\.csv)?|pomoc(/.*)?|konto(/.*)?|haslo|wyloguj|projekt)$")
MAX_NIEUDANYCH = 5
BLOKADA_MIN = 15
BEZCZYNNOSC_MIN = 30
MIN_DLUGOSC_HASLA = 12
HASLO_SSO = "sso"  # konto bez hasła lokalnego (utworzone przy logowaniu SSO): sprawdz_haslo zawsze odmawia


def logowanie_haslem_dozwolone(rola: str) -> bool:
    """0.8: GTZ_HASLA=administrator zostawia hasło tylko kontom administratorów (dostęp awaryjny przy SSO)."""
    return os.environ.get("GTZ_HASLA", "wszyscy") != "administrator" or rola == "administrator"


# ---------------------------------------------------------------- hasła (scrypt, biblioteka standardowa)
def hash_hasla(haslo: str) -> str:
    sol = secrets.token_bytes(16)
    h = hashlib.scrypt(haslo.encode(), salt=sol, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (base64.b64encode(sol).decode(), base64.b64encode(h).decode())


# 0.15: stały skrót do wyrównania czasu odmowy (nieznany login, konto wyłączone) – jedno scrypt jak przy znanym koncie
_SKROT_WYROWNANIA = hash_hasla(secrets.token_urlsafe(16))


def sprawdz_haslo(haslo: str, zapis: str) -> bool:
    try:
        _, sol, h = zapis.split("$")
        wyl = hashlib.scrypt(haslo.encode(), salt=base64.b64decode(sol), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(wyl, base64.b64decode(h))
    except Exception:  # noqa: BLE001
        return False


def ocen_haslo(haslo: str, login: str = "") -> str | None:
    if len(haslo) < MIN_DLUGOSC_HASLA:
        return "Hasło musi mieć co najmniej %d znaków." % MIN_DLUGOSC_HASLA
    if login and login.lower() in haslo.lower():
        return "Hasło nie może zawierać loginu."
    klasy = sum([any(c.islower() for c in haslo), any(c.isupper() for c in haslo),
                 any(c.isdigit() for c in haslo), any(not c.isalnum() for c in haslo)])
    if klasy < 3:
        return "Hasło musi zawierać znaki z co najmniej 3 grup: małe, wielkie litery, cyfry, znaki specjalne."
    return None


# ---------------------------------------------------------------- dziennik
def zapisz_dziennik(request: Request | None, akcja: str, obiekt: str = "", szczegoly=None,
                    wynik: str = "ok", uzytkownik: str | None = None):
    if uzytkownik is None and request is not None:
        uzytkownik = request.session.get("login")
    ip = request.client.host if request is not None and request.client else None
    if isinstance(szczegoly, (dict, list)):
        szczegoly = json.dumps(szczegoly, ensure_ascii=False)
    with baza() as con:
        con.execute(
            "INSERT INTO dziennik (czas, uzytkownik, ip, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?,?)",
            (teraz_iso(), uzytkownik, ip, akcja, obiekt, szczegoly, wynik),
        )


# ---------------------------------------------------------------- logowanie
def zaloguj(request: Request, login: str, haslo: str) -> str | None:
    """Zwraca komunikat błędu albo None po udanym logowaniu."""
    from . import ldap_ad
    zle = "Niepoprawny login lub hasło."
    odmowa = None  # (komunikat, opis do dziennika)
    k_ldap = ldap_ad.konfig()
    if k_ldap:
        # 1.3.0: konto bez hasła lokalnego (albo nieznane w panelu) loguje się hasłem domenowym
        with baza() as con:
            u0 = con.execute("SELECT * FROM uzytkownicy WHERE login=?", (login,)).fetchone()
        if u0 is None or u0["haslo"] == HASLO_SSO:
            return _zaloguj_ldap(request, k_ldap, login, haslo, u0)
    with baza() as con:
        u = con.execute("SELECT * FROM uzytkownicy WHERE login=?", (login,)).fetchone()
        if u is None:
            sprawdz_haslo(haslo, _SKROT_WYROWNANIA)  # wyrównanie czasu odpowiedzi
            odmowa = (zle, "nieznany login")
        elif not u["aktywny"]:
            sprawdz_haslo(haslo, _SKROT_WYROWNANIA)
            odmowa = (zle, "konto wyłączone")
        elif u["blokada_do"] and dt.datetime.fromisoformat(u["blokada_do"]) > teraz_utc():
            odmowa = ("Konto czasowo zablokowane po nieudanych próbach. Spróbuj później.", "konto czasowo zablokowane")
        elif not logowanie_haslem_dozwolone(u["rola"]) and sprawdz_haslo(haslo, u["haslo"]):
            odmowa = ("Logowanie hasłem jest wyłączone dla tego konta. Użyj logowania SSO.", "hasło wyłączone (GTZ_HASLA)")
        elif not sprawdz_haslo(haslo, u["haslo"]):
            n = u["nieudane"] + 1
            blok = None
            if n >= MAX_NIEUDANYCH:
                blok = (teraz_utc() + dt.timedelta(minutes=BLOKADA_MIN)).isoformat(timespec="seconds")
                n = 0
            con.execute("UPDATE uzytkownicy SET nieudane=?, blokada_do=? WHERE id=?", (n, blok, u["id"]))
            odmowa = (zle, "błędne hasło" + (", blokada %d min" % BLOKADA_MIN if blok else ""))
        else:
            con.execute("UPDATE uzytkownicy SET nieudane=0, blokada_do=NULL WHERE id=?", (u["id"],))
    if odmowa:
        zapisz_dziennik(request, "logowanie", login, odmowa[1], "odmowa", uzytkownik=login)
        return odmowa[0]
    request.session.clear()
    if u["totp_sekret"]:
        # drugi krok: hasło poprawne, sesja jeszcze nie jest zalogowana
        request.session.update({"2fa_uid": u["id"], "2fa_od": teraz_utc().timestamp(), "csrf": secrets.token_urlsafe(32)})
        zapisz_dziennik(request, "logowanie", login, "hasło poprawne, oczekuje na kod TOTP", uzytkownik=login)
        return None
    _ustaw_sesje(request, u)
    zapisz_dziennik(request, "logowanie", login)
    return None


def _zaloguj_ldap(request: Request, k: dict, login: str, haslo: str, u0) -> str | None:
    """Logowanie hasłem domenowym: bind w katalogu, potem konto panelu jak przy SSO (powiązanie, utworzenie, rola z grup).
    Drugi składnik TOTP z panelu obowiązuje jak przy haśle lokalnym."""
    from . import ldap_ad
    from .sso import BladSSO
    if u0 is not None and u0["blokada_do"] and dt.datetime.fromisoformat(u0["blokada_do"]) > teraz_utc():
        zapisz_dziennik(request, "logowanie", login, "konto czasowo zablokowane (LDAP)", "odmowa", uzytkownik=login)
        return "Konto czasowo zablokowane po nieudanych próbach. Spróbuj później."
    try:
        p = ldap_ad.uwierzytelnij(k, login, haslo)
    except ldap_ad.BladLDAP as e:
        if u0 is not None and e.komunikat == ldap_ad.ZLE:
            n, blok = u0["nieudane"] + 1, None
            if n >= MAX_NIEUDANYCH:
                blok, n = (teraz_utc() + dt.timedelta(minutes=BLOKADA_MIN)).isoformat(timespec="seconds"), 0
            with baza() as con:
                con.execute("UPDATE uzytkownicy SET nieudane=?, blokada_do=? WHERE id=?", (n, blok, u0["id"]))
        zapisz_dziennik(request, "logowanie", login, "LDAP: " + e.opis, "odmowa", uzytkownik=login)
        return e.komunikat
    try:
        u = _konto_zewnetrzne(request, k, p, "LDAP")
    except BladSSO as e:
        zapisz_dziennik(request, "logowanie", login, "LDAP: " + e.opis, "odmowa", uzytkownik=login)
        return str(e)
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET nieudane=0, blokada_do=NULL WHERE id=?", (u["id"],))
    request.session.clear()
    if u["totp_sekret"]:
        request.session.update({"2fa_uid": u["id"], "2fa_od": teraz_utc().timestamp(), "csrf": secrets.token_urlsafe(32)})
        zapisz_dziennik(request, "logowanie", u["login"], "hasło domenowe poprawne, oczekuje na kod TOTP", uzytkownik=u["login"])
        return None
    _ustaw_sesje(request, u, zewnetrzne=True)
    zapisz_dziennik(request, "logowanie", u["login"], "LDAP (%s)" % k["nazwa"])
    return None


def _ustaw_sesje(request: Request, u, sso: bool = False, zewnetrzne: bool = False):
    """Sesja po logowaniu. Przy SSO drugi składnik i hasło są sprawą dostawcy tożsamości; przy LDAP hasło jest
    w katalogu (bez wymuszania zmiany w panelu), a drugi składnik zostaje w panelu."""
    request.session.clear()
    request.session.update({
        "uid": u["id"], "login": u["login"], "rola": u["rola"], "nazwa": u["nazwa"],
        "csrf": secrets.token_urlsafe(32), "aktywnosc": teraz_utc().timestamp(),
        "zmiana_hasla": bool(u["zmiana_hasla"]) and not sso and not zewnetrzne,
        "wymagany_2fa": dwuskladnik.wymagany(u["rola"]) and not u["totp_sekret"] and not sso,
        "sso": sso,
    })


def zaloguj_sso(request: Request, k: dict, p: dict) -> str:
    """Logowanie po sprawdzonym tokenie ID. Zwraca login albo podnosi sso.BladSSO.
    Kolejność: konto powiązane z podmiotem (iss|sub), konto z identyfikatorem SSO nadanym w panelu (wiązane przy
    pierwszym logowaniu), nowe konto, gdy grupy dają rolę. Przy mapowaniu grup rola konta jest synchronizowana."""
    u = _konto_zewnetrzne(request, k, p, "SSO")
    _ustaw_sesje(request, u, sso=True)
    zapisz_dziennik(request, "logowanie", u["login"], "SSO (%s)" % k["nazwa"])
    return u["login"]


def _konto_zewnetrzne(request: Request, k: dict, p: dict, zrodlo: str):
    """Konto panelu dla tożsamości z SSO albo LDAP (profil jak sso.profil). Podnosi sso.BladSSO."""
    from .sso import BladSSO, login_z_identyfikatora
    if p["nadwyzka"] and k["mapowanie"]:
        raise BladSSO("Dostawca tożsamości nie przekazał listy grup (zbyt wiele grup). Skontaktuj się z administratorem.",
                      "nadwyżka grup w tokenie (użyj ról aplikacji: GTZ_OIDC_GRUPY=roles)")
    if k["mapowanie"] and not p["rola"]:
        raise BladSSO("Twoje konto u dostawcy tożsamości nie ma dostępu do panelu.",
                      "brak grupy uprawniającej (%s)" % (p["ident"] or p["podmiot"]))
    teraz = teraz_iso()
    nowe = None
    with baza() as con:
        u = con.execute("SELECT * FROM uzytkownicy WHERE sso_podmiot=?", (p["podmiot"],)).fetchone()
        if u is None and p["ident"]:
            u = con.execute("SELECT * FROM uzytkownicy WHERE sso_id=? AND sso_podmiot IS NULL", (p["ident"],)).fetchone()
            if u is not None:
                con.execute("UPDATE uzytkownicy SET sso_podmiot=? WHERE id=?", (p["podmiot"], u["id"]))
        if u is None:
            if not k["mapowanie"]:
                raise BladSSO("Nie ma konta panelu powiązanego z tą tożsamością. Poproś administratora o założenie konta.",
                              "brak konta dla %s" % (p["ident"] or p["podmiot"]))
            if p["ident"] and con.execute("SELECT 1 FROM uzytkownicy WHERE sso_id=?", (p["ident"],)).fetchone():
                raise BladSSO("Konto panelu z tym identyfikatorem jest powiązane z inną tożsamością. Skontaktuj się z administratorem.",
                              "identyfikator %s powiązany z innym podmiotem" % p["ident"])
            login = login_z_identyfikatora(p["ident"], lambda x: con.execute(
                "SELECT 1 FROM uzytkownicy WHERE login=?", (x,)).fetchone() is not None)
            con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono, email, sso_id, sso_podmiot) "
                        "VALUES (?,?,?,?,0,?,?,?,?)", (login, p["nazwa"], p["rola"], HASLO_SSO, teraz, p["email"],
                                                       p["ident"], p["podmiot"]))
            u = con.execute("SELECT * FROM uzytkownicy WHERE login=?", (login,)).fetchone()
            nowe = login
        if not u["aktywny"]:
            raise BladSSO("Konto panelu jest wyłączone.", "konto wyłączone: %s" % u["login"])
        zmiana_roli = k["mapowanie"] and p["rola"] != u["rola"]
        con.execute("UPDATE uzytkownicy SET sso_ostatnio=?, rola=?, nazwa=?, email=COALESCE(email, ?) WHERE id=?",
                    (teraz, p["rola"] if k["mapowanie"] else u["rola"], p["nazwa"] or u["nazwa"], p["email"], u["id"]))
        u = con.execute("SELECT * FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
    if nowe:
        zapisz_dziennik(request, "użytkownik dodany", nowe, {"rola": u["rola"], "zrodlo": zrodlo, "id": p["ident"]},
                        uzytkownik=nowe)
    if zmiana_roli:
        zapisz_dziennik(request, "użytkownik zmieniony", u["login"], {"rola": "według grup %s: %s" % (zrodlo, u["rola"])},
                        uzytkownik=u["login"])
    return u


def zaloguj_kod(request: Request, podany: str) -> str | None:
    """Drugi krok logowania. Błędny kod liczy się do blokady konta jak błędne hasło."""
    s = request.session
    uid = s.get("2fa_uid")
    if not uid or teraz_utc().timestamp() - s.get("2fa_od", 0) > 300:
        s.clear()
        return "Czas na kod minął. Zaloguj się ponownie."
    odmowa = None
    with baza() as con:
        u = con.execute("SELECT * FROM uzytkownicy WHERE id=?", (uid,)).fetchone()
        if u is None or not u["aktywny"] or not u["totp_sekret"]:
            odmowa = ("Zaloguj się ponownie.", "konto niedostępne")
        elif u["blokada_do"] and dt.datetime.fromisoformat(u["blokada_do"]) > teraz_utc():
            odmowa = ("Konto czasowo zablokowane po nieudanych próbach. Spróbuj później.", "konto czasowo zablokowane")
        elif szyfr.odszyfruj_lub_brak(u["totp_sekret"]) is None:
            odmowa = ("Nie można sprawdzić kodu: na serwerze brakuje klucza sekretów. Skontaktuj się z administratorem.",
                      "brak klucza sekretów")
        else:
            krok = dwuskladnik.sprawdz(szyfr.odszyfruj(u["totp_sekret"]), podany, u["totp_krok"])
            if krok is None:
                n = u["nieudane"] + 1
                blok = None
                if n >= MAX_NIEUDANYCH:
                    blok = (teraz_utc() + dt.timedelta(minutes=BLOKADA_MIN)).isoformat(timespec="seconds")
                    n = 0
                con.execute("UPDATE uzytkownicy SET nieudane=?, blokada_do=? WHERE id=?", (n, blok, uid))
                odmowa = ("Niepoprawny kod.", "błędny kod TOTP" + (", blokada %d min" % BLOKADA_MIN if blok else ""))
            else:
                con.execute("UPDATE uzytkownicy SET nieudane=0, blokada_do=NULL, totp_krok=? WHERE id=?", (krok, uid))
    login = u["login"] if u else "?"
    if odmowa:
        zapisz_dziennik(request, "logowanie (kod)", login, odmowa[1], "odmowa", uzytkownik=login)
        if odmowa[1] != "błędny kod TOTP":
            s.clear()
        return odmowa[0]
    _ustaw_sesje(request, u)
    zapisz_dziennik(request, "logowanie", login, "hasło i kod TOTP")
    return None


class WymaganeLogowanie(Exception):
    pass


def biezacy_uzytkownik(request: Request) -> dict:
    s = request.session
    if not s.get("uid"):
        raise WymaganeLogowanie()
    if teraz_utc().timestamp() - s.get("aktywnosc", 0) > BEZCZYNNOSC_MIN * 60:
        zapisz_dziennik(request, "wylogowanie", s.get("login", ""), "koniec sesji po bezczynności")
        s.clear()
        raise WymaganeLogowanie()
    with baza() as con:
        u = con.execute("SELECT aktywny, rola FROM uzytkownicy WHERE id=?", (s["uid"],)).fetchone()
    if u is None or not u["aktywny"]:
        s.clear()
        raise WymaganeLogowanie()
    s["aktywnosc"] = teraz_utc().timestamp()
    # 0.6: rola obowiązuje w bieżącym projekcie (administrator: wszystkie projekty)
    from . import projekty
    lista = projekty.dostepne(s["uid"], u["rola"])
    p = projekty.wybierz(lista, s.get("projekt"))
    s["projekt"] = p["id"] if p else None
    rola = p["rola"] if p else ("administrator" if u["rola"] == "administrator" else "podglad")
    s["rola"] = rola
    return {"id": s["uid"], "login": s["login"], "rola": rola, "rola_globalna": u["rola"], "nazwa": s["nazwa"],
            "projekt": p["id"] if p else -1, "projekt_nazwa": p["nazwa"] if p else None, "projekty": lista}


def wymagaj(rola: str):
    """Zależność FastAPI: zalogowany użytkownik z rolą co najmniej `rola`."""
    def _dep(request: Request) -> dict:
        u = biezacy_uzytkownik(request)
        if request.session.get("zmiana_hasla") and request.url.path not in ("/haslo", "/wyloguj"):
            raise HTTPException(status_code=303, headers={"Location": "/haslo"})
        if request.session.get("wymagany_2fa") and request.url.path not in ("/konto/2fa", "/wyloguj", "/haslo"):
            raise HTTPException(status_code=303, headers={"Location": "/konto/2fa"})
        if u["rola"] == "wlasciciel" and not TRASY_WLASCICIELA.match(request.url.path):
            if request.url.path == "/":
                raise HTTPException(status_code=303, headers={"Location": "/rejestr"})
            zapisz_dziennik(request, "odmowa dostępu", request.url.path, "rola: właściciel systemu", "odmowa")
            raise HTTPException(status_code=403, detail="Brak uprawnień (rola właściciel systemu widzi rejestr swoich systemów i raport SLA).")
        if ROLE[u["rola"]] < ROLE[rola]:
            zapisz_dziennik(request, "odmowa dostępu", request.url.path, "wymagana rola: " + rola, "odmowa")
            raise HTTPException(status_code=403, detail="Brak uprawnień (wymagana rola: %s)." % NAZWY_RO[rola])
        return u
    return _dep


async def sprawdz_csrf(request: Request):
    if request.method == "POST":
        form = await request.form()
        token = form.get("csrf", "")
        if not token or not hmac.compare_digest(str(token), request.session.get("csrf", "-")):
            raise HTTPException(status_code=400, detail="Nieprawidłowy token formularza. Odśwież stronę i spróbuj ponownie.")
