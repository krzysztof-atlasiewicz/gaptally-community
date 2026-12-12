# SPDX-License-Identifier: AGPL-3.0-only
"""GapTally ZAP Panel: aplikacja FastAPI (nagłówki, obsługa błędów, kontrola zdrowia) i moduły tras z app/trasy/."""
import os
import threading
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from . import tryb
from .bezpieczenstwo import WymaganeLogowanie
from .wykonawca import BladWykonawcy, wywolaj
from .trasy.wspolne import KATALOG, PodpisTolerancyjny, _sekret, _u_opcjonalnie, szablony
from .trasy.logika import _praca_w_tle
from .trasy import wspolne
from .trasy import api, konto, skany, wyniki, instalacja, organizacja, pomoc_zgloszenia, kreator, zgoda, zasoby as trasy_zasoby
from . import moduly

# nazwy używane przez testy i narzędzia (app.main.<nazwa>) z czasów jednego modułu
from .trasy.logika import aktywny_zakres, cele, harmonogram_krok, kolejka_krok, uruchom, _przelacz_cel  # noqa: F401

# kopia numeru wersji dla skryptu aktualizacji 0.12 (czyta go z main.py); test pilnuje zgodności z app/wersja.py
WERSJA = "1.5.1"


@asynccontextmanager
async def _cykl_zycia(_app):
    # praca w tle (harmonogram, kolejka, przypomnienia, monitoring) startuje razem z serwerem
    if os.environ.get("GTZ_TLO", "1") == "1":
        threading.Thread(target=_praca_w_tle, daemon=True, name="gtz-tlo").start()
    yield


app = FastAPI(title="GapTally ZAP Panel", version=WERSJA, docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=_cykl_zycia)


class SesjaPanelu(SessionMiddleware):
    def __init__(self, app_asgi, secret_key, **kw):
        super().__init__(app_asgi, secret_key=secret_key, **kw)
        self.signer = PodpisTolerancyjny(str(secret_key))


app.add_middleware(SesjaPanelu, secret_key=_sekret(), session_cookie="gtz_sesja",
                   same_site="strict", https_only=wspolne.HTTPS, max_age=8 * 3600)


app.mount("/static", StaticFiles(directory=os.path.join(KATALOG, "static")), name="static")


MAKS_ZADANIE = 64 * 1024 * 1024  # 0.15: największe żądanie (zgłoszenie: zrzut + 5 plików po 10 MB)


class LimitRozmiaru:
    """Czysty middleware ASGI (0.17): odrzuca żądanie z Content-Length ponad limit, zanim cokolwiek je przeczyta.
    W 0.15 był to drugi BaseHTTPMiddleware; dwa takie middleware naraz sporadycznie gubiły treść formularza
    (pusty token CSRF, odpowiedź 400) – dlatego bez opakowywania strumienia żądania."""

    def __init__(self, app_asgi):
        self.app = app_asgi

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            dlugosc = dict(scope.get("headers") or []).get(b"content-length", b"")
            if dlugosc and (not dlugosc.isdigit() or int(dlugosc) > MAKS_ZADANIE):
                await PlainTextResponse("Żądanie jest za duże.", status_code=413)(scope, receive, send)
                return
        await self.app(scope, receive, send)


app.add_middleware(LimitRozmiaru)


class TrybRejestr:
    """1.1: instalacja w trybie Rejestr – pulpit prowadzi do rejestru, strony skanowania odpowiadają 404 z wyjaśnieniem.
    Czysty ASGI (jak LimitRozmiaru), bez opakowywania strumienia żądania."""

    def __init__(self, app_asgi):
        self.app = app_asgi

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and tryb.rejestr():
            sciezka = scope.get("path", "")
            if sciezka == "/" and scope.get("method") == "GET":
                await RedirectResponse("/rejestr", status_code=303)(scope, receive, send)
                return
            if tryb.zablokowana(sciezka):
                opis = "Ta instalacja działa w trybie Rejestr: bez skanera ZAP. Raporty z ZAP uruchomionego gdzie indziej " \
                       "wgrasz na stronie Raporty (import raportu), a listy z innych narzędzi na stronie Rejestr."
                if sciezka.startswith("/api/"):
                    odp = JSONResponse({"blad": opis}, status_code=404)
                else:
                    req = Request(scope, receive)
                    odp = szablony.TemplateResponse(req, "blad.html", {"kod": 404, "opis": opis, "sciezka": sciezka,
                                                                       "u": _u_opcjonalnie(req) if "session" in scope else None},
                                                    status_code=404)
                await odp(scope, receive, send)
                return
        await self.app(scope, receive, send)


app.add_middleware(TrybRejestr)


@app.middleware("http")
async def naglowki(request: Request, call_next):
    odp = await call_next(request)
    # 0.11: jedyny wyjątek od zasady „bez JavaScriptu” – formularz zgłoszenia (zrzut ekranu, wklejanie ze schowka),
    # i to tylko skrypt z własnego serwera; bez skryptu formularz działa jak zwykłe pole pliku
    skrypt = "'self'" if request.url.path == "/zgloszenie" else "'none'"
    odp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                              "script-src %s; frame-ancestors 'none'; form-action 'self'; base-uri 'none'" % skrypt)
    odp.headers["X-Frame-Options"] = "DENY"
    odp.headers["X-Content-Type-Options"] = "nosniff"
    odp.headers["Referrer-Policy"] = "no-referrer"
    odp.headers["Cache-Control"] = "no-store"
    if wspolne.HTTPS:
        # 0.13: za proxy z TLS przeglądarka ma łączyć się z panelem tylko przez HTTPS
        odp.headers["Strict-Transport-Security"] = "max-age=%d" % wspolne.HSTS_S
    return odp


@app.exception_handler(WymaganeLogowanie)
async def _logowanie(request: Request, _e):
    return RedirectResponse("/logowanie", status_code=303)


@app.exception_handler(RequestValidationError)
async def _blad_danych(request: Request, e: RequestValidationError):
    # 0.14: API dostaje zwięzły opis błędnych pól po polsku zamiast pełnej struktury błędu
    pola = ", ".join(".".join(str(x) for x in b.get("loc", [])[1:]) or "treść" for b in e.errors())
    return JSONResponse({"blad": "Błędne albo brakujące pola: %s." % pola}, status_code=422)


@app.exception_handler(HTTPException)
async def _blad(request: Request, e: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"blad": e.detail}, status_code=e.status_code, headers=e.headers)
    if e.status_code in (302, 303) and e.headers and "Location" in e.headers:
        return RedirectResponse(e.headers["Location"], status_code=303)
    return szablony.TemplateResponse(request, "blad.html", {"kod": e.status_code, "opis": e.detail, "sciezka": request.url.path,
                                                            "u": _u_opcjonalnie(request)}, status_code=e.status_code)


@app.get("/zdrowie", response_class=PlainTextResponse)
def zdrowie(wykonawca: int = 0):
    # ?wykonawca=1: także połączenie z wykonawcą poleceń (kontrola po instalacji i aktualizacji)
    if wykonawca:
        try:
            wywolaj("stan", timeout=5)
        except BladWykonawcy:
            return PlainTextResponse("brak połączenia z wykonawcą", status_code=503)
    return "ok"


for _m in (api, konto, skany, wyniki, instalacja, organizacja, pomoc_zgloszenia, kreator, zgoda, trasy_zasoby):
    app.include_router(_m.router)
for _r in moduly.routery():  # 1.2.0: trasy zainstalowanych modułów (rdzeń działa bez nich)
    app.include_router(_r)
