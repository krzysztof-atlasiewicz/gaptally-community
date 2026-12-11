# SPDX-License-Identifier: AGPL-3.0-only
"""Wspólne elementy tras: szablony, zależności ról i CSRF, pomocnicze funkcje stron."""
import json
import logging
import os
import re
import secrets
from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import SignatureExpired, TimestampSigner, URLSafeTimedSerializer
from .. import pomoc, projekty, tryb, uslugi
from ..bezpieczenstwo import NAZWY_RO, ROLE, sprawdz_csrf, wymagaj
from ..czas import do_formularza, krotki, lokalny, teraz_iso, wzgledny
from ..db import DANE, baza, inicjuj
from ..wykonawca import stan_bezpieczny


from ..wersja import WERSJA, ZRODLO  # noqa: E402


LOG = logging.getLogger("gtz.panel")


KATALOG = os.path.dirname(os.path.dirname(__file__))

# 0.13: tryb HTTPS za serwerem proxy z TLS (nginx, Caddy): ciasteczka z flagą Secure i nagłówek HSTS.
# Włącza go GTZ_HTTPS=1 albo adres panelu (GTZ_PANEL_URL) zaczynający się od https://.
HTTPS = os.environ.get("GTZ_HTTPS", "") == "1" or uslugi.PANEL_URL.startswith("https://")
HSTS_S = int(os.environ.get("GTZ_HSTS_S", "31536000"))


def _sekret() -> str:
    sciezka = os.path.join(DANE, "sekret.key")
    if not os.path.exists(sciezka):
        os.makedirs(DANE, exist_ok=True)
        fd = os.open(sciezka, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(48))
    with open(sciezka) as f:
        return f.read().strip()


inicjuj()


class PodpisTolerancyjny(TimestampSigner):
    """0.17: zegar systemowy cofnięty o kilka sekund (korekta NTP, maszyna wirtualna pod obciążeniem) dawał
    ujemny wiek podpisu ciasteczka; itsdangerous odrzuca wtedy podpis, sesja znikała, a formularz kończył się
    błędem 400 „Nieprawidłowy token formularza”. Tolerujemy cofnięcie do 60 s; podpis dalej jest sprawdzany."""

    def unsign(self, value, max_age=None, return_timestamp=False):
        try:
            return super().unsign(value, max_age=max_age, return_timestamp=return_timestamp)
        except SignatureExpired as e:
            if e.date_signed is None or "< 0" not in str(e):
                raise
            if e.date_signed.timestamp() - self.get_timestamp() > 60:
                raise
            return (e.payload, e.date_signed) if return_timestamp else e.payload


_STAN_SSO = URLSafeTimedSerializer(_sekret(), salt="gtz-sso-stan", signer=PodpisTolerancyjny)


szablony = Jinja2Templates(directory=os.path.join(KATALOG, "templates"))


szablony.env.globals.update(lokalny=lokalny, NAZWY_RO=NAZWY_RO, ROLE=ROLE, WERSJA=WERSJA, ZRODLO=ZRODLO, do_formularza=do_formularza)


def czas_html(s) -> str:
    """<time> z krótką datą i pełną datą w podpowiedzi (0.14, tabele)."""
    from markupsafe import Markup, escape
    if not s:
        return Markup("—")
    return Markup('<time datetime="%s" title="%s">%s</time>') % (escape(s), escape(lokalny(s)), escape(krotki(s)))


szablony.env.globals.update(krotki=krotki, czas=czas_html)
szablony.env.globals.update(TRYB_REJESTR=tryb.rejestr)  # 1.1: menu i pasek bez skanowania
from .. import moduly as _moduly  # noqa: E402
from .. import zasoby as _zasoby  # noqa: E402
szablony.env.globals.update(MODUL=_moduly.aktywny, CVE_KARTA=_moduly.cve_karta)  # 1.2.0: menu i odnośniki do modułów


def etykieta_oceny(o) -> str:
    """1.0.1: stan przebiegu po polsku (w bazie bez znaków diakrytycznych)."""
    return {"zakonczony": "zakończony", "zakonczony_ostrzezenia": "zakończony z ostrzeżeniami", "nieudany": "nieudany",
            "przerwany": "przerwany", "przerwany_limit": "przerwany (limit czasu)", "trwa": "trwa"}.get(o or "", (o or "–").replace("_", " "))


def alert_pl(plugin_id, nazwa) -> dict:
    """1.0.3: nazwa alertu po polsku (słownik reguł ZAP) i narzędzie, z którego pochodzi (moduł importu „moduł:reguła”)."""
    from .. import opisy_pl
    pid = str(plugin_id or "")
    pl = opisy_pl.OPISY.get(pid)
    narzedzie = pid.split(":", 1)[0] if ":" in pid else ("ZAP" if pid.isdigit() else "")
    return {"nazwa": pl[0] if pl else (nazwa or ""), "oryginal": nazwa if pl and pl[0] != nazwa else "", "narzedzie": narzedzie}


szablony.env.globals.update(etykieta_oceny=etykieta_oceny, alert_pl=alert_pl)
NA_STRONE = 100


def stronicuj(request: Request, lista, na_strone: int = 25):
    """1.0.1: lista już pobrana, pokazywana po na_strone pozycji (długie tabele autoryzacji, raportów i kopii)."""
    lista = list(lista)
    st = stronicowanie(request, len(lista), na_strone)
    return lista[st["od"]:st["od"] + st["limit"]], st


def stronicowanie(request: Request, razem: int, na_strone: int = 0) -> dict:
    """Numer strony z ?strona=, przesunięcie dla SQL i adresy poprzedniej/następnej strony (0.14)."""
    try:
        nr = max(1, int(request.query_params.get("strona", "1")))
    except ValueError:
        nr = 1
    na_strone = na_strone or NA_STRONE
    stron = max(1, (razem + na_strone - 1) // na_strone)
    nr = min(nr, stron)
    adres = lambda n: str(request.url.include_query_params(strona=n))  # noqa: E731
    return {"nr": nr, "stron": stron, "razem": razem, "od": (nr - 1) * na_strone, "limit": na_strone,
            "poprzednia": adres(nr - 1) if nr > 1 else None, "nastepna": adres(nr + 1) if nr < stron else None}


szablony.env.filters["fromjson"] = json.loads


szablony.env.filters["wzgledny"] = wzgledny


szablony.env.filters["sciezka_url"] = lambda u: re.sub(r"^https?://[^/]+", "", u or "") or "/"


CSRF = [Depends(sprawdz_csrf)]


PODGLAD, OPERATOR, ADMIN = wymagaj("podglad"), wymagaj("operator"), wymagaj("administrator")


def _u_opcjonalnie(request: Request):
    s = request.session
    return {"login": s["login"], "rola": s["rola"], "nazwa": s["nazwa"]} if s.get("uid") else None


def komunikat(request: Request, tekst: str, rodzaj: str = "ok"):
    request.session.setdefault("komunikaty", []).append([rodzaj, tekst])


def strona(request: Request, szablon: str, u: dict | None, **kontekst):
    kontekst.update({"u": u, "komunikaty": request.session.pop("komunikaty", []),
                     "csrf": request.session.get("csrf", ""), "sciezka": request.url.path,
                     # 0.14: ?odswiez=0 wstrzymuje samoczynne odświeżanie strony (np. przy czytaniu logu)
                     "wstrzymane": request.query_params.get("odswiez") == "0",
                     "kreator_aktywny": bool(request.session.get("kreator")),
                     "adres_wstrzymaj": str(request.url.include_query_params(odswiez="0")),
                     "adres_wznow": str(request.url.remove_query_params("odswiez"))})
    kontekst.setdefault("temat_pomocy", pomoc.temat_dla(request.url.path))
    kontekst.setdefault("teraz", teraz_iso())
    if u:
        # pasek stanu na każdej stronie: skaner i liczba alertów czekających na ocenę
        kontekst.setdefault("st", stan_bezpieczny())
        kontekst["st"] = _st_dla(u, kontekst["st"])
        with baza() as con:
            kontekst["do_oceny"] = con.execute("SELECT COUNT(*) FROM rejestr WHERE walidacja='do oceny' AND projekt_id=?" + _zasoby.warunek(u),  # nosec B608
                                               (u.get("projekt", -1),)).fetchone()[0]
            if u.get("rola_globalna") == "administrator":
                # 0.9: pigułka monitoringu na pasku stanu (tylko administrator)
                kontekst["monitoring"] = {r["stan"]: r["n"] for r in con.execute(
                    "SELECT stan, COUNT(*) n FROM monitoring WHERE stan != 'ok' GROUP BY stan")}
                kontekst["nowe_zgloszenia"] = con.execute("SELECT COUNT(*) FROM zgloszenia WHERE status='nowe'").fetchone()[0]
    return szablony.TemplateResponse(request, szablon, kontekst)


def _skan_obcy(u: dict, st: dict) -> bool:
    """Trwający przebieg należy do innego projektu niż bieżący projekt konta."""
    s = st.get("skan")
    return bool(s and s.get("przebieg") and projekty.projekt_przebiegu(s["przebieg"]) != u.get("projekt"))


def _st_dla(u: dict, st: dict) -> dict:
    """Stan skanera do pokazania: przebieg innego projektu bez numeru, planu i celu (administrator widzi wszystko)."""
    if not _skan_obcy(u, st) or u.get("rola_globalna") == "administrator":
        return st
    s = st["skan"]
    return dict(st, skan={"status": s.get("status"), "obcy": True, "stop_o": s.get("stop_o"), "start": s.get("start"),
                          "przebieg": "innego projektu", "plan": "-", "cel": []})


def _moj(u: dict, wiersz, opis: str):
    """404, gdy obiekt nie istnieje albo należy do innego projektu niż bieżący projekt konta."""
    if wiersz is None or (wiersz["projekt_id"] or projekty.DOMYSLNY) != u["projekt"]:
        raise HTTPException(404, opis)
    return wiersz


def _raport_moj(u: dict, rdzen: str):
    if projekty.projekt_raportu(rdzen) != u["projekt"]:
        raise HTTPException(404, "Nie ma takiego raportu w bieżącym projekcie.")


def wroc(url: str):
    return RedirectResponse(url, status_code=303)


def stan_i_synchronizacja() -> dict:
    st = stan_bezpieczny()
    uslugi.synchronizuj(st)
    from .. import moduly               # 1.2.0: moduły (spis powierzchni, badanie dostępności) zapisują swoje wyniki
    moduly.synchronizuj(st)
    return st
