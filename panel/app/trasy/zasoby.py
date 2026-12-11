# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy systemów (zasobów) projektu i zgłoszeń naprawy przez właściciela systemu (1.3.0)."""
import re
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from .. import uslugi, zasoby
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import STREFA, teraz_iso, teraz_utc
from ..db import baza
from .wspolne import ADMIN, CSRF, OPERATOR, PODGLAD, _moj, komunikat, strona, wroc

router = APIRouter()


@router.get("/zasoby", response_class=HTMLResponse)
def zasoby_strona(request: Request, u=Depends(OPERATOR), edytuj: int = 0):
    zasoby.przypisz(u["projekt"])
    lista = zasoby.lista(u["projekt"])
    with baza() as con:
        bez = con.execute("SELECT COUNT(*) FROM rejestr WHERE projekt_id=? AND COALESCE(zasob_id,0)=0", (u["projekt"],)).fetchone()[0]
    return strona(request, "zasoby.html", u, lista=lista, TYPY=zasoby.TYPY, bez_systemu=bez,
                  edycja=next((z for z in lista if z["id"] == edytuj), None), kandydaci=zasoby.kandydaci_wlascicieli(u["projekt"]))


@router.post("/zasoby", dependencies=CSRF)
def zasoby_zapisz(request: Request, u=Depends(OPERATOR), zid: int = Form(0), nazwa: str = Form(""), typ: str = Form(""),
                  opis: str = Form(""), wlasciciel_biz: str = Form(""), wlasciciel_tech: str = Form(""), wzorce: str = Form("")):
    if zid and not zasoby.pobierz(u["projekt"], zid):
        raise HTTPException(404, "Nie ma takiego systemu.")
    pola = {"nazwa": nazwa, "typ": typ, "opis": opis, "wlasciciel_biz": wlasciciel_biz, "wlasciciel_tech": wlasciciel_tech, "wzorce": wzorce}
    try:
        nowy = zasoby.zapisz(u["projekt"], zid or None, pola, u["login"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/zasoby?edytuj=%d#formularz" % zid if zid else "/zasoby#formularz")
    zapisz_dziennik(request, "system zmieniony" if zid else "system dodany", "system %d" % nowy,
                    {k: v for k, v in pola.items() if k != "opis"})
    komunikat(request, "System %s zapisany. Pozycje rejestru przypisano według wzorców." % nazwa.strip())
    return wroc("/zasoby")


@router.post("/zasoby/{zid}/usun", dependencies=CSRF)
def zasoby_usun(request: Request, zid: int, u=Depends(OPERATOR)):
    z = zasoby.pobierz(u["projekt"], zid)
    if not z:
        raise HTTPException(404, "Nie ma takiego systemu.")
    zasoby.usun(u["projekt"], zid)
    zapisz_dziennik(request, "system usunięty", "system %d" % zid, {"nazwa": z["nazwa"]})
    komunikat(request, "System %s usunięty; jego pozycje wróciły do przypisania według wzorców." % z["nazwa"])
    return wroc("/zasoby")


@router.post("/zasoby/{zid}/wlasciciele", dependencies=CSRF)
async def zasoby_wlasciciele(request: Request, zid: int, u=Depends(ADMIN)):
    z = zasoby.pobierz(u["projekt"], zid)
    if not z:
        raise HTTPException(404, "Nie ma takiego systemu.")
    form = await request.form()
    uids = [int(x) for x in form.getlist("konto") if str(x).isdigit()]
    loginy = zasoby.ustaw_wlascicieli(u["projekt"], zid, uids)
    zapisz_dziennik(request, "właściciele systemu", "system %d" % zid, {"nazwa": z["nazwa"], "konta": loginy})
    komunikat(request, "Właściciele systemu %s: %s." % (z["nazwa"], ", ".join(loginy) or "brak"))
    return wroc("/zasoby")


@router.post("/rejestr/{rid}/zasob", dependencies=CSRF)
def pozycja_zasob(request: Request, rid: int, u=Depends(OPERATOR), zasob: str = Form("auto")):
    with baza() as con:
        r = _moj(u, con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone(), "Nie ma takiej pozycji.")
    if zasob == "auto":
        zid = None
    elif zasob == "0":
        zid = 0
    elif zasob.isdigit() and zasoby.pobierz(u["projekt"], int(zasob)):
        zid = int(zasob)
    else:
        raise HTTPException(400, "Nie ma takiego systemu.")
    zasoby.ustaw_recznie(u["projekt"], rid, zid)
    zapisz_dziennik(request, "system pozycji", "pozycja %d" % rid, {"przed": r["zasob_id"], "po": zasob})
    komunikat(request, "System pozycji %d zapisany." % rid)
    return wroc("/rejestr/%d" % rid)


@router.post("/rejestr/{rid}/naprawa", dependencies=CSRF)
def pozycja_naprawa(request: Request, rid: int, u=Depends(PODGLAD), opis: str = Form(""), odpowiedzialny: str = Form(""),
                    planowany: str = Form("")):
    """Właściciel systemu (albo operator) zgłasza naprawę: pozycja przechodzi do „w naprawie”, audytor zamyka ją po reteście."""
    if u["rola"] == "podglad":
        raise HTTPException(403, "Brak uprawnień (wymagana rola: właściciel systemu albo operator).")
    with baza() as con:
        r = _moj(u, con.execute("SELECT * FROM rejestr WHERE id=?" + zasoby.warunek(u), (rid,)).fetchone(), "Nie ma takiej pozycji.")  # nosec B608
    if r["status"] in uslugi.STATUSY_ZAMKNIETE:
        komunikat(request, "Pozycja jest już zamknięta.", "blad")
        return wroc("/rejestr/%d" % rid)
    opis = opis.strip()[:2000]
    if len(opis) < 10:
        komunikat(request, "Opisz naprawę (co najmniej 10 znaków): co zmieniono albo co jest zaplanowane.", "blad")
        return wroc("/rejestr/%d#naprawa" % rid)
    dzis = teraz_utc().astimezone(STREFA).strftime("%Y-%m-%d")
    if planowany and (not re.match(r"^\d{4}-\d{2}-\d{2}$", planowany) or planowany < dzis):
        komunikat(request, "Planowana data naprawy: dziś albo później, w formacie RRRR-MM-DD.", "blad")
        return wroc("/rejestr/%d#naprawa" % rid)
    wpis = "[%s] %s: zgłoszenie naprawy%s: %s" % (dzis, u["login"], (" (plan: %s)" % planowany) if planowany else "", opis)
    uwagi = ((r["uwagi"] or "") + "\n" + wpis).strip()[-4000:]
    nowy_status = "w naprawie" if r["status"] in ("otwarta", "niezweryfikowane") else r["status"]
    odp = odpowiedzialny.strip()[:200] or r["odpowiedzialny"]
    with baza() as con:
        con.execute("UPDATE rejestr SET status=?, uwagi=?, odpowiedzialny=?, zmieniono=?, zmienil=? WHERE id=?",
                    (nowy_status, uwagi, odp, teraz_iso(), u["login"], rid))
    zapisz_dziennik(request, "zgłoszenie naprawy", "pozycja %d" % rid,
                    {"status": [r["status"], nowy_status], "planowany": planowany or None, "odpowiedzialny": odp})
    komunikat(request, "Zgłoszenie naprawy zapisane. Audytor potwierdzi naprawę retestem.")
    return wroc("/rejestr/%d" % rid)
