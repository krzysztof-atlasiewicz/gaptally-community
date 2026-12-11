# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy wersji ZAP, kopii zapasowych, stanu instalacji, metryk i dziennika."""
import os
import secrets
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from .. import kopie_zdalne
from .. import monitoring, uslugi
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import teraz_iso
from ..db import baza
from ..wykonawca import BladWykonawcy, stan_bezpieczny, wywolaj
from .wspolne import ADMIN, CSRF, OPERATOR, PODGLAD, WERSJA, komunikat, stan_i_synchronizacja, strona, stronicowanie, stronicuj, wroc
from .logika import uruchom

router = APIRouter()


@router.get("/wersje", response_class=HTMLResponse)
def wersje(request: Request, u=Depends(PODGLAD)):
    st = stan_i_synchronizacja()
    with baza() as con:
        hist = con.execute("SELECT * FROM wersje ORDER BY id DESC").fetchall()
        z = con.execute("SELECT * FROM zakresy ORDER BY id DESC LIMIT 1").fetchone()
        akt = st.get("aktualizacja") or {}
        kontrolny = None
        if akt.get("digest"):
            kontrolny = con.execute("SELECT * FROM przebiegi WHERE rodzaj='kontrolny' AND obraz=? ORDER BY id DESC LIMIT 1",
                                    (akt["digest"],)).fetchone()
    autor = uslugi.pasujace_autoryzacje("pasywny", z["prefiks"], projekt=u["projekt"]) if z else []
    return strona(request, "wersje.html", u, st=st, hist=hist, akt=akt, kontrolny=kontrolny, autoryzacje=autor)


@router.post("/wersje/sprawdz", dependencies=CSRF)
def wersje_sprawdz(request: Request, u=Depends(OPERATOR), obraz: str = Form("biezacy")):
    try:
        w = wywolaj("obraz_wersja", timeout=320, obraz=obraz)
    except BladWykonawcy as e:
        komunikat(request, str(e), "blad")
        return wroc("/wersje")
    with baza() as con:
        con.execute("INSERT INTO wersje (czas, zdarzenie, biezacy, wersja_zap, uwagi, wykonal) VALUES (?,?,?,?,?,?)",
                    (teraz_iso(), "sprawdzenie wersji", w.get("id"), w.get("wersja"), "obraz: %s" % obraz, u["login"]))
    zapisz_dziennik(request, "sprawdzenie wersji ZAP", obraz, w)
    komunikat(request, "Obraz %s: ZAP %s." % (obraz, w.get("wersja") or "nieustalona"))
    return wroc("/wersje")


@router.post("/wersje/pobierz", dependencies=CSRF)
def wersje_pobierz(request: Request, u=Depends(ADMIN)):
    try:
        wywolaj("obraz_pobierz")
        zrodlo = stan_bezpieczny().get("obraz_zrodlo", "ghcr.io/zaproxy/zaproxy:stable")
        zapisz_dziennik(request, "aktualizacja: pobieranie", zrodlo)
        komunikat(request, "Rozpoczęto pobieranie %s. Odśwież stronę, aby zobaczyć wynik." % zrodlo)
    except BladWykonawcy as e:
        komunikat(request, str(e), "blad")
    return wroc("/wersje")


@router.post("/wersje/kontrolny", dependencies=CSRF)
def wersje_kontrolny(request: Request, u=Depends(ADMIN), autoryzacja: int = Form(0)):
    akt = (stan_bezpieczny().get("aktualizacja") or {})
    if not akt.get("digest") or not akt.get("nowa_wersja"):
        komunikat(request, "Brak pobranej nowej wersji do sprawdzenia.", "blad")
        return wroc("/wersje")
    try:
        pid = uruchom(u["login"], "pasywny", autoryzacja, rodzaj="kontrolny", obraz=akt["digest"], request=request)
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/wersje")
    komunikat(request, "Przebieg kontrolny %d nowej wersji uruchomiony." % pid)
    return wroc("/przebiegi/%d" % pid)


@router.post("/wersje/przelacz", dependencies=CSRF)
def wersje_przelacz(request: Request, u=Depends(ADMIN)):
    st = stan_i_synchronizacja()
    akt = st.get("aktualizacja") or {}
    with baza() as con:
        k = con.execute("SELECT * FROM przebiegi WHERE rodzaj='kontrolny' AND obraz=? ORDER BY id DESC LIMIT 1",
                        (akt.get("digest"),)).fetchone() if akt.get("digest") else None
    if not k or k["ocena"] not in ("zakonczony", "zakonczony_ostrzezenia"):
        komunikat(request, "Przełączenie wymaga poprawnego przebiegu kontrolnego nowej wersji.", "blad")
        return wroc("/wersje")
    try:
        w = wywolaj("obraz_przelacz", digest=akt["digest"])
    except BladWykonawcy as e:
        komunikat(request, str(e), "blad")
        return wroc("/wersje")
    with baza() as con:
        con.execute("INSERT INTO wersje (czas, zdarzenie, biezacy, poprzedni, przebieg_kontrolny, uwagi, wykonal) VALUES (?,?,?,?,?,?,?)",
                    (teraz_iso(), "aktualizacja (przełączenie)", w["po"]["biezacy"], w["po"]["poprzedni"], k["id"],
                     "digest %s" % akt["digest"], u["login"]))
    zapisz_dziennik(request, "aktualizacja: przełączenie", akt["digest"], w)
    komunikat(request, "Bieżąca wersja przełączona. Poprzednia zachowana jako gaptally-zap:poprzedni.")
    return wroc("/wersje")


@router.post("/wersje/powrot", dependencies=CSRF)
def wersje_powrot(request: Request, u=Depends(ADMIN)):
    try:
        w = wywolaj("obraz_powrot")
    except BladWykonawcy as e:
        komunikat(request, str(e), "blad")
        return wroc("/wersje")
    with baza() as con:
        con.execute("INSERT INTO wersje (czas, zdarzenie, biezacy, poprzedni, uwagi, wykonal) VALUES (?,?,?,?,?,?)",
                    (teraz_iso(), "powrót do poprzedniej wersji", w["po"]["biezacy"], w["po"]["poprzedni"],
                     "przed: %s" % w["przed"]["biezacy"], u["login"]))
    zapisz_dziennik(request, "powrót do poprzedniej wersji", "gaptally-zap:biezacy", w)
    komunikat(request, "Przywrócono poprzednią wersję ZAP jako bieżącą.")
    return wroc("/wersje")


@router.get("/kopie", response_class=HTMLResponse)
def kopie(request: Request, u=Depends(PODGLAD)):
    with baza() as con:
        lista = con.execute("SELECT * FROM kopie ORDER BY id DESC").fetchall()
    g = kopie_zdalne.godzina()
    lista, st = stronicuj(request, lista)
    return strona(request, "kopie.html", u, lista=lista, stronice=st, zdalnie=kopie_zdalne.opis(),
                  harmonogram="%02d:%02d" % g if g else None, retencja=(kopie_zdalne._e("GTZ_KOPIA_RETENCJA_DNI", "14"),
                                                                         kopie_zdalne._e("GTZ_KOPIA_MIN", "3")))


@router.post("/kopie", dependencies=CSRF)
def kopia_utworz(request: Request, u=Depends(OPERATOR)):
    st = stan_bezpieczny()
    if st.get("skan") and st["skan"].get("status") == "trwa":
        komunikat(request, "Trwa skan – kopię wykonuje się po jego zakończeniu.", "blad")
        return wroc("/kopie")
    k = uslugi.utworz_kopie(u["login"])
    zapisz_dziennik(request, "kopia utworzona", k["plik"], k)
    komunikat(request, "Kopia %s utworzona (SHA-256 %s…)." % (k["plik"], k["sha256"][:16]))
    return wroc("/kopie")


@router.post("/kopie/{nazwa}/wyslij", dependencies=CSRF)
def kopia_wyslij(request: Request, nazwa: str, u=Depends(OPERATOR)):
    if not uslugi.RE_KOPIA.match(nazwa):
        raise HTTPException(404, "Nie ma takiej kopii.")
    try:
        gdzie = kopie_zdalne.wyslij(nazwa)
    except kopie_zdalne.BladKopiiZdalnej as e:
        zapisz_dziennik(request, "kopia wysłana poza serwer", nazwa, str(e), "błąd")
        komunikat(request, "Wysyłka kopii %s nieudana: %s" % (nazwa, e), "blad")
        return wroc("/kopie")
    zapisz_dziennik(request, "kopia wysłana poza serwer", nazwa, gdzie)
    komunikat(request, "Kopia %s wysłana: %s." % (nazwa, gdzie))
    return wroc("/kopie")


@router.get("/kopie/zdalne", response_class=HTMLResponse)
def kopie_zdalne_lista(request: Request, u=Depends(ADMIN)):
    blad, lista = None, []
    try:
        lista = kopie_zdalne.lista_zdalna()
    except kopie_zdalne.BladKopiiZdalnej as e:
        blad = str(e)
    with baza() as con:
        lokalne = {r["plik"] for r in con.execute("SELECT plik FROM kopie")}
    return strona(request, "kopie_zdalne.html", u, lista=lista, lokalne=lokalne, blad=blad, gdzie=kopie_zdalne.opis())


@router.post("/kopie/zdalne/pobierz", dependencies=CSRF)
def kopia_pobierz_zdalna(request: Request, u=Depends(ADMIN), nazwa: str = Form(...)):
    try:
        k = kopie_zdalne.pobierz(nazwa, u["login"])
    except kopie_zdalne.BladKopiiZdalnej as e:
        zapisz_dziennik(request, "kopia pobrana z serwera zdalnego", nazwa, str(e), "błąd")
        komunikat(request, str(e), "blad")
        return wroc("/kopie/zdalne")
    zapisz_dziennik(request, "kopia pobrana z serwera zdalnego", nazwa, k)
    komunikat(request, "Kopia %s pobrana, suma SHA-256 zgodna. Odtworzysz ją z listy kopii." % nazwa)
    return wroc("/kopie")


@router.post("/kopie/{nazwa}/sprawdz", dependencies=CSRF)
def kopia_sprawdz(request: Request, nazwa: str, u=Depends(OPERATOR)):
    if not uslugi.RE_KOPIA.match(nazwa):
        raise HTTPException(404, "Nie ma takiej kopii.")
    ok = uslugi.sprawdz_kopie(nazwa)
    zapisz_dziennik(request, "weryfikacja kopii", nazwa, {"zgodna": ok}, "ok" if ok else "błąd")
    komunikat(request, "Suma SHA-256 kopii %s: %s." % (nazwa, "zgodna" if ok else "NIEZGODNA"), "ok" if ok else "blad")
    return wroc("/kopie")


@router.post("/kopie/{nazwa}/odtworz", dependencies=CSRF)
def kopia_odtworz(request: Request, nazwa: str, u=Depends(ADMIN), rozumiem: str = Form("")):
    if not uslugi.RE_KOPIA.match(nazwa):
        raise HTTPException(404, "Nie ma takiej kopii.")
    if not rozumiem:
        komunikat(request, "Zaznacz potwierdzenie odtworzenia.", "blad")
        return wroc("/kopie")
    st = stan_i_synchronizacja()
    if st.get("blad") or (st.get("skan") and st["skan"].get("status") == "trwa"):
        komunikat(request, "Odtworzenie jest możliwe tylko przy wolnym skanerze i działającym wykonawcy.", "blad")
        return wroc("/kopie")
    with baza() as con:
        if con.execute("SELECT COUNT(*) FROM kolejka WHERE status IN ('oczekuje','uruchamianie')").fetchone()[0]:
            komunikat(request, "W kolejce czekają starty. Anuluj je przed odtworzeniem kopii.", "blad")
            return wroc("/kopie")
    login = u["login"]
    try:
        w = uslugi.odtworz_kopie(nazwa, login)
    except ValueError as e:
        zapisz_dziennik(request, "odtworzenie kopii", nazwa, str(e), "odmowa")
        komunikat(request, str(e), "blad")
        return wroc("/kopie")
    zapisz_dziennik(request, "odtworzenie kopii", nazwa, w)
    # konta i uprawnienia pochodzą teraz z kopii: bieżąca sesja wygasa
    request.session.clear()
    komunikat(request, "Odtworzono dane z kopii %s. Stan sprzed odtworzenia zapisano w kopii %s. Zaloguj się ponownie."
              % (nazwa, w["kopia_bezpieczenstwa"]))
    return wroc("/logowanie")


@router.get("/pliki/kopie/{nazwa}")
def kopia_plik(request: Request, nazwa: str, u=Depends(ADMIN)):
    if not (uslugi.RE_KOPIA.match(nazwa) or (nazwa.endswith(".sha256") and uslugi.RE_KOPIA.match(nazwa[:-7]))):
        raise HTTPException(404, "Nie ma takiego pliku.")
    zapisz_dziennik(request, "pobranie kopii", nazwa)
    return FileResponse(os.path.join(uslugi.KOPIE, nazwa), filename=nazwa, media_type="application/octet-stream")


@router.get("/stan", response_class=HTMLResponse)
def stan_instalacji(request: Request, u=Depends(ADMIN)):
    lista = monitoring.kontrole(WERSJA)
    monitoring.zapisz_i_alarmuj(lista)
    with baza() as con:
        od = {r["klucz"]: r["od"] for r in con.execute("SELECT klucz, od FROM monitoring")}
        zmiany = con.execute("SELECT * FROM dziennik WHERE akcja='monitoring: zmiana stanu' ORDER BY id DESC LIMIT 20").fetchall()
    return strona(request, "stan.html", u, lista=lista, od=od, ogolny=monitoring.ogolny(lista), zmiany=zmiany,
                  metryki=bool(os.environ.get("GTZ_METRYKI_TOKEN")), co=int(monitoring._f("GTZ_MONITORING_CO", 300)))


@router.get("/metryki", response_class=PlainTextResponse)
def metryki(request: Request):
    """Metryki w formacie Prometheus; wymagają nagłówka Authorization: Bearer <GTZ_METRYKI_TOKEN>."""
    token = os.environ.get("GTZ_METRYKI_TOKEN", "")
    if len(token) < 16:
        raise HTTPException(404, "Nie ma takiej strony.")
    podany = request.headers.get("authorization", "")
    if not secrets.compare_digest(podany.encode(), ("Bearer " + token).encode()):
        return PlainTextResponse("brak uprawnień", status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return PlainTextResponse(monitoring.metryki(WERSJA), media_type="text/plain; version=0.0.4")


@router.get("/dziennik", response_class=HTMLResponse)
def dziennik(request: Request, u=Depends(ADMIN), uzytkownik: str = "", akcja: str = ""):
    sql, par = "SELECT * FROM dziennik WHERE 1=1", []
    if uzytkownik:
        sql += " AND uzytkownik=?"; par.append(uzytkownik)  # noqa: E702
    if akcja:
        sql += " AND akcja LIKE ?"; par.append("%" + akcja[:50] + "%")  # noqa: E702
    with baza() as con:
        razem = con.execute(sql.replace("SELECT *", "SELECT COUNT(*)", 1), par).fetchone()[0]
        st = stronicowanie(request, razem, 50)
        lista = con.execute(sql + " ORDER BY id DESC LIMIT ? OFFSET ?", par + [st["limit"], st["od"]]).fetchall()
    return strona(request, "dziennik.html", u, lista=lista, f={"uzytkownik": uzytkownik, "akcja": akcja}, stronice=st)
