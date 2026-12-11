# SPDX-License-Identifier: AGPL-3.0-only
"""Logowanie kontem domenowym przez LDAP/Active Directory (1.3.0).

Konfiguracja jest na serwerze (plik /etc/gaptally-zap/panel.env), nie w panelu:
  GTZ_LDAP_URL        adres serwera, np. ldaps://dc1.gmina.local:636 (albo ldap://… z GTZ_LDAP_STARTTLS=1)
  GTZ_LDAP_STARTTLS=1 szyfrowanie StartTLS na ldap://
  GTZ_LDAP_CA         plik z certyfikatem CA katalogu (PEM); bez niego systemowe CA
  GTZ_LDAP_BAZA       baza wyszukiwania, np. OU=Pracownicy,DC=gmina,DC=local
  GTZ_LDAP_KONTO, GTZ_LDAP_HASLO
                      konto usługowe (tylko odczyt) do wyszukania osoby; bez niego logowanie od razu na UPN
  GTZ_LDAP_UPN        wzór UPN bez konta usługowego, np. {login}@gmina.local
  GTZ_LDAP_FILTR      filtr osoby (domyślnie AD: (&(objectClass=user)(sAMAccountName={login})); OpenLDAP: (uid={login}))
  GTZ_LDAP_NAZWA      nazwa na stronie logowania (domyślnie „Active Directory”)
  GTZ_LDAP_ADMIN, GTZ_LDAP_OPERATOR, GTZ_LDAP_PODGLAD
                      grupy nadające rolę konta: nazwy CN po przecinku albo pełne DN po średniku. Gdy ustawione:
                      konto tworzy się przy pierwszym logowaniu, a rola jest ustawiana przy każdym logowaniu według
                      memberOf; bez grupy z listy odmowa. Gdy nieustawione: zalogować się może tylko konto założone w panelu
                      z identyfikatorem SSO równym nazwie konta w domenie.
  GTZ_LDAP_BEZ_TLS=1  dopuszcza ldap:// bez szyfrowania (wyłącznie laboratorium)

Hasło trafia tylko do serwera katalogu (bind); panel go nie zapisuje. Pusty login albo hasło są odrzucane przed
połączeniem (pusty bind w LDAP oznacza logowanie anonimowe). Login jest ucieczkowany w filtrze (RFC 4515).
Konta mające hasło lokalne logują się nim jak dotąd (dostęp awaryjny bez katalogu)."""
import os
import re
import ssl

ROLE_KOLEJNOSC = ("administrator", "operator", "podglad")
CZAS_S = 10
RE_LOGIN = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
ATRYBUTY = ["mail", "displayName", "cn", "memberOf", "sAMAccountName", "uid", "userPrincipalName"]
ZLE = "Niepoprawny login lub hasło."
NIEDOSTEPNE = "Logowanie domenowe jest chwilowo niedostępne. Spróbuj później albo skontaktuj się z administratorem."
_STRATEGIA = None  # testy: ldap3.MOCK_SYNC


class BladLDAP(Exception):
    def __init__(self, komunikat: str, opis: str):
        super().__init__(komunikat)
        self.komunikat, self.opis = komunikat, opis


def _grupy(nazwa: str) -> list[str]:
    tekst = os.environ.get(nazwa, "")
    sep = ";" if "=" in tekst else ","
    return [x.strip() for x in tekst.split(sep) if x.strip()]


def konfig() -> dict | None:
    url = os.environ.get("GTZ_LDAP_URL", "").strip()
    if not url:
        return None
    mapa = {"administrator": _grupy("GTZ_LDAP_ADMIN"), "operator": _grupy("GTZ_LDAP_OPERATOR"), "podglad": _grupy("GTZ_LDAP_PODGLAD")}
    k = {"url": url, "starttls": os.environ.get("GTZ_LDAP_STARTTLS", "0") == "1", "bez_tls": os.environ.get("GTZ_LDAP_BEZ_TLS", "0") == "1",
         "ca": os.environ.get("GTZ_LDAP_CA", "").strip() or None, "baza": os.environ.get("GTZ_LDAP_BAZA", "").strip(),
         "konto": os.environ.get("GTZ_LDAP_KONTO", "").strip(), "haslo": os.environ.get("GTZ_LDAP_HASLO", ""),
         "upn": os.environ.get("GTZ_LDAP_UPN", "").strip(),
         "filtr": os.environ.get("GTZ_LDAP_FILTR", "").strip() or "(&(objectClass=user)(sAMAccountName={login}))",
         "nazwa": os.environ.get("GTZ_LDAP_NAZWA", "").strip()[:40] or "Active Directory", "mapa": mapa,
         "mapowanie": any(mapa.values())}
    k["blad"] = blad_konfiguracji(k)
    return k


def blad_konfiguracji(k: dict) -> str | None:
    if not re.match(r"^ldaps?://[^/\s]+$", k["url"], re.I):
        return "GTZ_LDAP_URL musi mieć postać ldaps://serwer[:port] albo ldap://serwer[:port]"
    if k["url"].lower().startswith("ldap://") and not k["starttls"] and not k["bez_tls"]:
        return "ldap:// bez szyfrowania: ustaw ldaps://, GTZ_LDAP_STARTTLS=1 albo (tylko laboratorium) GTZ_LDAP_BEZ_TLS=1"
    if not k["baza"]:
        return "brak GTZ_LDAP_BAZA"
    if not k["konto"] and "{login}" not in k["upn"]:
        return "ustaw konto usługowe (GTZ_LDAP_KONTO, GTZ_LDAP_HASLO) albo wzór GTZ_LDAP_UPN z {login}"
    if "{login}" not in k["filtr"]:
        return "GTZ_LDAP_FILTR musi zawierać {login}"
    return None


def opis_konfiguracji(k: dict | None) -> dict | None:
    if not k:
        return None
    return {"nazwa": k["nazwa"], "url": k["url"], "tls": "StartTLS" if k["starttls"] else ("brak (laboratorium)" if k["url"].lower().startswith("ldap://") else "LDAPS"),
            "baza": k["baza"], "konto_uslugowe": bool(k["konto"]), "mapowanie": k["mapowanie"], "mapa": k["mapa"], "blad": k["blad"]}


def _serwer(k: dict):
    from ldap3 import Server, Tls
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=k["ca"], version=ssl.PROTOCOL_TLS_CLIENT)
    return Server(k["url"], use_ssl=k["url"].lower().startswith("ldaps://"), tls=tls, connect_timeout=CZAS_S, get_info=None)


def _polacz(k: dict, serwer, uzytkownik: str, haslo: str):
    from ldap3 import Connection
    opcje = {"client_strategy": _STRATEGIA} if _STRATEGIA else {}
    c = Connection(serwer, user=uzytkownik, password=haslo, receive_timeout=CZAS_S, read_only=True, raise_exceptions=False, **opcje)
    if k["starttls"] and not _STRATEGIA:
        c.open()
        if not c.start_tls():
            raise BladLDAP(NIEDOSTEPNE, "StartTLS nieudany")
    return c


def _wartosc(wpis, nazwa: str) -> str:
    try:
        v = wpis[nazwa].value
    except (KeyError, IndexError, AttributeError):  # brak atrybutu
        return ""
    if isinstance(v, list):
        v = v[0] if v else ""
    return str(v or "").strip()


def _lista(wpis, nazwa: str) -> list[str]:
    try:
        v = wpis[nazwa].values
    except (KeyError, IndexError, AttributeError):
        return []
    return [str(x) for x in v][:1000]


def _cn(dn: str) -> str:
    m = re.match(r"^\s*cn=([^,]+)", dn, re.I)
    return m.group(1).strip() if m else dn


def rola_z_grup(k: dict, grupy: list[str]) -> str | None:
    mam = {g.lower() for g in grupy} | {_cn(g).lower() for g in grupy}
    return next((r for r in ROLE_KOLEJNOSC if any(w.lower() in mam for w in k["mapa"][r])), None)


def uwierzytelnij(k: dict, login: str, haslo: str) -> dict:
    """Bind osoby w katalogu. Zwraca profil jak sso.profil (podmiot ldap|dn) albo podnosi BladLDAP."""
    from ldap3 import SUBTREE
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.conv import escape_filter_chars
    if k.get("blad"):
        raise BladLDAP(NIEDOSTEPNE, "konfiguracja LDAP: " + k["blad"])
    if not RE_LOGIN.match(login or "") or not haslo:
        raise BladLDAP(ZLE, "pusty albo niedozwolony login lub puste hasło")
    filtr = k["filtr"].replace("{login}", escape_filter_chars(login))
    try:
        serwer = _serwer(k)
        if k["konto"]:
            c = _polacz(k, serwer, k["konto"], k["haslo"])
            if not c.bind():
                raise BladLDAP(NIEDOSTEPNE, "bind konta usługowego nieudany: %s" % (c.result or {}).get("description"))
            c.search(k["baza"], filtr, SUBTREE, attributes=ATRYBUTY, size_limit=2)
            wpisy = list(c.entries)
            c.unbind()
            if len(wpisy) != 1:
                raise BladLDAP(ZLE, "osoba nieznaleziona w katalogu" if not wpisy else "filtr zwrócił wiele wpisów")
            wpis = wpisy[0]
            c2 = _polacz(k, serwer, wpis.entry_dn, haslo)
            if not c2.bind():
                raise BladLDAP(ZLE, "błędne hasło w katalogu")
            c2.unbind()
        else:
            c = _polacz(k, serwer, k["upn"].replace("{login}", login), haslo)
            if not c.bind():
                raise BladLDAP(ZLE, "błędne hasło w katalogu")
            c.search(k["baza"], filtr, SUBTREE, attributes=ATRYBUTY, size_limit=2)
            wpisy = list(c.entries)
            c.unbind()
            if len(wpisy) != 1:
                raise BladLDAP(ZLE, "konto bez jednoznacznego wpisu w bazie wyszukiwania")
            wpis = wpisy[0]
    except LDAPException as e:
        raise BladLDAP(NIEDOSTEPNE, "błąd LDAP: %s" % str(e)[:200])
    grupy = _lista(wpis, "memberOf")
    ident = (_wartosc(wpis, "sAMAccountName") or _wartosc(wpis, "uid") or login).lower()[:64]
    return {"podmiot": "ldap|%s" % wpis.entry_dn.lower()[:400], "ident": ident,
            "nazwa": (_wartosc(wpis, "displayName") or _wartosc(wpis, "cn") or ident)[:100],
            "email": _wartosc(wpis, "mail")[:200] or None, "grupy": grupy, "rola": rola_z_grup(k, grupy), "nadwyzka": False}
