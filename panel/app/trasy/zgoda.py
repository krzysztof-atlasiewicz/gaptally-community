# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy zgody generowanej z panelu (1.0.0-rc4)."""
import re
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response

from .. import zgoda
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import teraz_iso, teraz_utc
from .wspolne import CSRF, OPERATOR, komunikat, stan_i_synchronizacja, strona, wroc

router = APIRouter()


def _dane(u: dict) -> dict:
    st = stan_i_synchronizacja()
    return zgoda.dane(u["projekt"], st.get("dozwolone_cele") if not st.get("blad") else None)


@router.get("/zgoda", response_class=HTMLResponse)
def zgoda_strona(request: Request, u=Depends(OPERATOR)):
    d = _dane(u)
    prefill = None
    if d["cele_zgody"]:
        tryb = "aktywny" if d.get("aktywny") else "pasywny"
        prefill = "/autoryzacje?" + urlencode({
            "cel": d["cele_zgody"][0]["prefiks"], "tryb": tryb, "od": d.get(tryb + "_od", ""), "do": d.get(tryb + "_do", ""),
            "dokument": d.get("numer", ""), "zatwierdzil": d.get("zatw_imie", ""),
            "kontakt": " ".join(x for x in (d.get("adm_tel", ""), d.get("adm_email", "")) if x)}) + "#nowa"
    return strona(request, "zgoda.html", u, d=d, SRODOWISKA=zgoda.SRODOWISKA, INTERNET=zgoda.INTERNET, prefill=prefill)


@router.post("/zgoda", dependencies=CSRF)
async def zgoda_zapisz(request: Request, u=Depends(OPERATOR)):
    form = await request.form()
    dane_f = {k: form.get(k, "") for k in zgoda.POLA_TEKST + ("srodowisko", "pasywny", "aktywny")}
    dane_f["cele"] = form.getlist("cele")
    d = zgoda.zapisz(u["projekt"], dane_f, u["login"], teraz_iso())
    zapisz_dziennik(request, "zgoda: dane dokumentu", "projekt %d" % u["projekt"],
                    {"numer": d["numer"], "cele": d["cele"], "pasywny": d["pasywny"], "aktywny": d["aktywny"]})
    komunikat(request, "Dane dokumentu zgody zapisane.")
    return wroc("/zgoda")


def _plik(request: Request, u: dict, rodzaj: str) -> Response:
    d = _dane(u)
    tresc = zgoda.pdf(d) if rodzaj == "pdf" else zgoda.docx(d)
    nazwa = "zgoda-%s-%s.%s" % (re.sub(r"[^A-Za-z0-9_-]+", "-", d.get("numer") or "projekt").strip("-")[:40] or "projekt",
                                teraz_utc().strftime("%Y%m%d"), rodzaj)
    zapisz_dziennik(request, "zgoda " + rodzaj.upper(), "projekt %d" % u["projekt"], {"numer": d.get("numer"), "rozmiar": len(tresc)})
    typ = "application/pdf" if rodzaj == "pdf" else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    return Response(tresc, media_type=typ, headers={"Content-Disposition": 'attachment; filename="%s"' % nazwa})


@router.get("/zgoda.pdf")
def zgoda_pdf(request: Request, u=Depends(OPERATOR)):
    return _plik(request, u, "pdf")


@router.get("/zgoda.docx")
def zgoda_docx(request: Request, u=Depends(OPERATOR)):
    return _plik(request, u, "docx")
