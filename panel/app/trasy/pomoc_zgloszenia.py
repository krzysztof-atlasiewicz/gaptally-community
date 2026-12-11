# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy pomocy i zgłoszeń problemów."""
import datetime as dt
import json
import re
import threading
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from starlette.datastructures import UploadFile as StarletteUploadFile
from .. import plany, pomoc, uslugi, zgloszenia
from ..bezpieczenstwo import NAZWY_RO, zapisz_dziennik
from ..czas import lokalny, teraz_iso, teraz_utc
from ..db import baza
from ..wykonawca import stan_bezpieczny
from .wspolne import ADMIN, CSRF, LOG, PODGLAD, WERSJA, _skan_obcy, komunikat, strona, wroc
from .skany import _trasa

router = APIRouter()


def _szybki_start(u: dict, st: dict) -> list[dict]:
    """Lista kontrolna pierwszego uruchomienia (administrator): stan liczony z instalacji, nie zapamiętany."""
    with baza() as con:
        k = con.execute("SELECT totp_sekret, sso_podmiot FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
        n_kont = con.execute("SELECT COUNT(*) FROM uzytkownicy WHERE aktywny=1").fetchone()[0]
        n_proj = con.execute("SELECT COUNT(*) FROM projekty WHERE archiwum IS NULL AND prefiksy != '[]'").fetchone()[0]
        n_kopii = con.execute("SELECT COUNT(*) FROM kopie").fetchone()[0]
    cele_w = st.get("dozwolone_cele") or []
    return [
        {"nazwa": "Wykonawca poleceń połączony", "ok": not st.get("blad"), "link": "/stan", "akcja": "Stan instalacji",
         "opis": "Panel rozmawia z wykonawcą przez gniazdo; bez niego nie ruszy żaden skan." if not st.get("blad") else st["blad"]},
        {"nazwa": "Cele na liście wykonawcy", "ok": bool(cele_w), "link": "/pomoc/zakres#dozwolone", "akcja": "Jak dodać cel",
         "opis": ("%d %s w pliku konfiguracyjnym wykonawcy na serwerze." % (len(cele_w), "cel" if len(cele_w) == 1 else "cele/celów"))
         if cele_w else "Lista dozwolonych celów jest pusta: cel wpisuje administrator serwera w pliku wykonawcy."},
        {"nazwa": "Twoje konto chronione drugim składnikiem", "ok": bool(k and (k["totp_sekret"] or k["sso_podmiot"])),
         "link": "/konto/2fa", "akcja": "Włącz 2FA", "opis": "Kod z aplikacji (TOTP) albo logowanie przez SSO."},
        {"nazwa": "Projekt klienta z prefiksami adresów", "ok": n_proj > 0, "link": "/projekty", "akcja": "Projekty",
         "opis": "Prefiksy projektu ograniczają cele i autoryzacje do adresów tego klienta."},
        {"nazwa": "Konta operatorów i osób z podglądem", "ok": n_kont > 1, "link": "/uzytkownicy", "akcja": "Użytkownicy",
         "opis": "Każda osoba pracuje na własnym koncie; dziennik zapisuje, kto co zrobił."},
        {"nazwa": "Powiadomienia e-mail", "ok": bool(uslugi.SMTP_HOST), "link": "/pomoc/integracje", "akcja": "Jak włączyć",
         "opis": "Serwer poczty ustawia się w pliku panel.env (GTZ_SMTP_HOST); opcjonalne, ale bez niego nie będzie przypomnień."},
        {"nazwa": "Pierwsza kopia danych", "ok": n_kopii > 0, "link": "/kopie", "akcja": "Kopie",
         "opis": "Kopia obejmuje bazę, plany, raporty, załączniki i zgłoszenia."},
    ]


@router.get("/pomoc", response_class=HTMLResponse)
def pomoc_spis(request: Request, u=Depends(PODGLAD), q: str = ""):
    q = q.strip()[:100]
    return strona(request, "pomoc_spis.html", u, tematy=pomoc.TEMATY, q=q, wyniki=pomoc.szukaj(q) if q else None)


@router.get("/pomoc/{temat}", response_class=HTMLResponse)
def pomoc_temat(request: Request, temat: str, u=Depends(PODGLAD)):
    if temat not in pomoc.TYTULY:
        raise HTTPException(404, "Nie ma takiego tematu pomocy.")
    kontekst = {}
    if temat == "start":
        st = stan_bezpieczny()
        pr = u["projekt"]
        with baza() as con:
            zakres_ = con.execute("SELECT * FROM zakresy WHERE projekt_id=? ORDER BY id DESC LIMIT 1", (pr,)).fetchone()
            do_oceny = con.execute("SELECT COUNT(*) FROM rejestr WHERE walidacja='do oceny' AND projekt_id=?", (pr,)).fetchone()[0]
            ost = con.execute("SELECT * FROM przebiegi WHERE status='zakonczony' AND projekt_id=? ORDER BY id DESC LIMIT 1",
                              (pr,)).fetchone()
            ukryty = con.execute("SELECT przewodnik_ukryty FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
        kontekst["trasa"] = _trasa(st, zakres_, plany.odczytaj(), ost, do_oceny, pr, _skan_obcy(u, st))
        kontekst["przewodnik_ukryty"] = bool(ukryty and ukryty[0])
        if u["rola_globalna"] == "administrator":
            kontekst["pierwsze"] = _szybki_start(u, st)
    i = [k for k, _, _ in pomoc.TEMATY].index(temat)
    return strona(request, "pomoc/" + temat + ".html", u, temat=temat, tytul=pomoc.TYTULY[temat], tematy=pomoc.TEMATY,
                  poprzedni=pomoc.TEMATY[i - 1] if i > 0 else None,
                  nastepny_t=pomoc.TEMATY[i + 1] if i + 1 < len(pomoc.TEMATY) else None, **kontekst)


@router.post("/pomoc/przewodnik", dependencies=CSRF)
def pomoc_przewodnik(request: Request, u=Depends(PODGLAD), pokaz: str = Form("")):
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET przewodnik_ukryty=? WHERE id=?", (0 if pokaz else 1, u["id"]))
    komunikat(request, "Zaproszenie do szybkiego startu %s na pulpicie." % ("wróci" if pokaz else "nie będzie się już pokazywać"))
    return wroc("/pomoc/start" if pokaz else "/")


def _strona_zgl(s: str) -> str:
    """Ścieżka strony, z której przyszło zgłoszenie: tylko ścieżka w panelu, bez hosta i zapytania."""
    s = (s or "").strip()[:300]
    return s if re.match(r"^/(?!/)[^\s?#]*$", s) else ""


def _diagnostyka(request: Request, u: dict, strona_: str) -> dict:
    st = stan_bezpieczny()
    s = st.get("skan")
    with baza() as con:
        ost = con.execute("SELECT id, plan, ocena, status FROM przebiegi WHERE projekt_id=? ORDER BY id DESC LIMIT 1",
                          (u["projekt"],)).fetchone()
    return {
        "wersja_panelu": WERSJA, "czas": lokalny(teraz_iso()), "strona": strona_ or None, "rola": NAZWY_RO.get(u["rola"]),
        "projekt": u.get("projekt_nazwa"),
        "skaner": "wykonawca niedostępny" if st.get("blad") else ("skan trwa" if s and s.get("status") == "trwa" else "wolny"),
        "obraz_zap": (st.get("obrazy") or {}).get("biezacy", "")[:19] or None,
        "ostatni_przebieg": ("%d (%s, %s)" % (ost["id"], ost["plan"], (ost["ocena"] or ost["status"] or "").replace("_", " "))) if ost else None,
        "przegladarka": request.headers.get("user-agent", "")[:300] or None,
    }


def _zgl_moje(u: dict, zid: int):
    with baza() as con:
        z = con.execute("SELECT * FROM zgloszenia WHERE id=?", (zid,)).fetchone()
        pliki = con.execute("SELECT * FROM zgloszenia_pliki WHERE zgloszenie_id=? ORDER BY zrzut DESC, id", (zid,)).fetchall() if z else []
    if z is None or (u["rola_globalna"] != "administrator" and z["zglaszajacy"] != u["login"]):
        raise HTTPException(404, "Nie ma takiego zgłoszenia.")
    return z, pliki


def _powiadom_o_zgloszeniu(zid: int, tytul: str, kto: str, rodzaj: str):
    with baza() as con:
        do = [r["email"] for r in con.execute("SELECT email FROM uzytkownicy WHERE aktywny=1 AND powiadomienia=1 AND "
                                              "email IS NOT NULL AND rola='administrator'")]
    if not uslugi.SMTP_HOST or not do:
        return

    def _wyslij():
        try:
            uslugi.wyslij_email(do, "[GapTally ZAP] Zgłoszenie %d (%s): %s" % (zid, zgloszenia.RODZAJE[rodzaj].lower(), tytul[:80]),
                                "Nowe zgłoszenie w panelu od %s.\n\nTytuł: %s\nPanel: /zgloszenia/%d\n" % (kto, tytul, zid))
        except Exception as e:  # noqa: BLE001 – powiadomienie nie może zatrzymać zgłoszenia
            LOG.warning("powiadomienie o zgłoszeniu %d: %s", zid, e)
    threading.Thread(target=_wyslij, daemon=True).start()


@router.get("/zgloszenie", response_class=HTMLResponse)
def zgloszenie_formularz(request: Request, u=Depends(PODGLAD), strona_: str = "", kod: int = 0):
    strona_ = _strona_zgl(request.query_params.get("strona", strona_))
    f = {"rodzaj": "blad", "tytul": ("Błąd %d na stronie %s" % (kod, strona_)) if kod and strona_ else "", "opis": "",
         "strona": strona_, "diagnostyka": True}
    return strona(request, "zgloszenie.html", u, f=f, diag=_diagnostyka(request, u, strona_), Z=zgloszenia)


@router.post("/zgloszenie", dependencies=CSRF)
async def zgloszenie_wyslij(request: Request, u=Depends(PODGLAD)):
    form = await request.form()
    f = {"rodzaj": str(form.get("rodzaj", "")), "tytul": str(form.get("tytul", "")).strip(), "opis": str(form.get("opis", "")).strip(),
         "strona": _strona_zgl(str(form.get("strona", ""))), "diagnostyka": bool(form.get("diagnostyka"))}
    diag = _diagnostyka(request, u, f["strona"])
    pliki = []
    try:
        if f["rodzaj"] not in zgloszenia.RODZAJE:
            raise zgloszenia.BladZgloszenia("Wybierz rodzaj zgłoszenia.")
        if not f["tytul"] or not f["opis"]:
            raise zgloszenia.BladZgloszenia("Podaj tytuł i opis problemu.")
        if len(f["tytul"]) > 200 or len(f["opis"]) > 10000:
            raise zgloszenia.BladZgloszenia("Tytuł może mieć do 200 znaków, a opis do 10 000 znaków.")
        if zgloszenia.limit_konta(u["login"], (teraz_utc() - dt.timedelta(hours=1)).isoformat(timespec="seconds")):
            raise zgloszenia.BladZgloszenia("Wysłano już %d zgłoszeń w ciągu godziny. Spróbuj później." % zgloszenia.MAKS_NA_GODZINE)
        zrzut = form.get("zrzut")
        if isinstance(zrzut, StarletteUploadFile) and zrzut.filename:
            dane = await zrzut.read(zgloszenia.MAKS_PLIK + 1)
            if dane:
                pliki.append(zgloszenia.sprawdz_plik(zrzut.filename, dane, zrzut=True))
        dodatkowe = [p for p in form.getlist("pliki") if isinstance(p, StarletteUploadFile) and p.filename]
        if len(dodatkowe) > zgloszenia.MAKS_PLIKOW:
            raise zgloszenia.BladZgloszenia("Można dołączyć najwyżej %d dodatkowych plików." % zgloszenia.MAKS_PLIKOW)
        for p in dodatkowe:
            dane = await p.read(zgloszenia.MAKS_PLIK + 1)
            pliki.append(zgloszenia.sprawdz_plik(p.filename, dane, zrzut=False))
        zid = zgloszenia.zapisz({"utworzono": teraz_iso(), "zglaszajacy": u["login"], "nazwa_zglaszajacego": u["nazwa"],
                                 "projekt_id": u["projekt"] if u["projekt"] != -1 else None, "rodzaj": f["rodzaj"],
                                 "tytul": f["tytul"], "opis": f["opis"], "strona": f["strona"] or None,
                                 "diagnostyka": diag if f["diagnostyka"] else None}, pliki)
    except zgloszenia.BladZgloszenia as e:
        komunikaty = request.session.pop("komunikaty", [])
        request.session["komunikaty"] = komunikaty + [["blad", str(e) + (" Wybierz pliki ponownie." if pliki or form.getlist("pliki") else "")]]
        odp = strona(request, "zgloszenie.html", u, f=f, diag=diag, Z=zgloszenia)
        odp.status_code = 400
        return odp
    zapisz_dziennik(request, "zgłoszenie problemu", "zgłoszenie %d" % zid,
                    {"rodzaj": f["rodzaj"], "tytul": f["tytul"][:120], "zalaczniki": [[p["nazwa"], p["rozmiar"], p["sha256"]] for p in pliki]})
    _powiadom_o_zgloszeniu(zid, f["tytul"], u["login"], f["rodzaj"])
    komunikat(request, "Zgłoszenie %d przyjęte%s. Administrator panelu zobaczy je na liście zgłoszeń; status sprawdzisz tutaj."
              % (zid, " z %d %s" % (len(pliki), "załącznikiem" if len(pliki) == 1 else "załącznikami") if pliki else ""))
    return wroc("/zgloszenia/%d" % zid)


@router.get("/zgloszenia", response_class=HTMLResponse)
def zgloszenia_lista(request: Request, u=Depends(PODGLAD), status: str = ""):
    admin = u["rola_globalna"] == "administrator"
    sql, par = ("SELECT z.*, (SELECT COUNT(*) FROM zgloszenia_pliki p WHERE p.zgloszenie_id=z.id) n_plikow "
                "FROM zgloszenia z WHERE 1=1"), []
    if not admin:
        sql += " AND zglaszajacy=?"; par.append(u["login"])  # noqa: E702
    if status in zgloszenia.STATUSY:
        sql += " AND status=?"; par.append(status)  # noqa: E702
    with baza() as con:
        lista = con.execute(sql + " ORDER BY id DESC LIMIT 300", par).fetchall()
    return strona(request, "zgloszenia.html", u, lista=lista, status=status, admin=admin, Z=zgloszenia)


@router.get("/zgloszenia/{zid}", response_class=HTMLResponse)
def zgloszenie_szczegoly(request: Request, zid: int, u=Depends(PODGLAD)):
    z, pliki = _zgl_moje(u, zid)
    return strona(request, "zgloszenie_szczegoly.html", u, z=z, pliki=pliki, Z=zgloszenia,
                  diag=json.loads(z["diagnostyka"]) if z["diagnostyka"] else None, admin=u["rola_globalna"] == "administrator")


@router.post("/zgloszenia/{zid}", dependencies=CSRF)
def zgloszenie_zmien(request: Request, zid: int, u=Depends(ADMIN), status: str = Form(...), notatka: str = Form("")):
    z, _ = _zgl_moje(u, zid)
    if status not in zgloszenia.STATUSY:
        komunikat(request, "Nieznany status.", "blad")
        return wroc("/zgloszenia/%d" % zid)
    with baza() as con:
        con.execute("UPDATE zgloszenia SET status=?, notatka=?, zmienil=?, zmieniono=? WHERE id=?",
                    (status, notatka.strip()[:5000] or None, u["login"], teraz_iso(), zid))
    zapisz_dziennik(request, "zgłoszenie zmienione", "zgłoszenie %d" % zid, {"status": [z["status"], status]})
    komunikat(request, "Zapisano zgłoszenie %d." % zid)
    return wroc("/zgloszenia/%d" % zid)


@router.get("/zgloszenia/{zid}/pliki/{pid}")
def zgloszenie_plik(request: Request, zid: int, pid: int, u=Depends(PODGLAD), pobierz: int = 0):
    _, pliki = _zgl_moje(u, zid)
    p = next((x for x in pliki if x["id"] == pid), None)
    sciezka = zgloszenia.sciezka_pliku(p["plik"]) if p else None
    if not sciezka:
        raise HTTPException(404, "Nie ma takiego załącznika.")
    obraz = p["typ"].startswith("image/") and not pobierz
    return FileResponse(sciezka, filename=p["nazwa"], media_type=p["typ"] if obraz else "application/octet-stream",
                        content_disposition_type="inline" if obraz else "attachment")


@router.get("/zgloszenia/{zid}/paczka.zip")
def zgloszenie_paczka(request: Request, zid: int, u=Depends(ADMIN)):
    z, pliki = _zgl_moje(u, zid)
    zapisz_dziennik(request, "paczka zgłoszenia pobrana", "zgłoszenie %d" % zid)
    return Response(zgloszenia.paczka(z, pliki), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="zgloszenie-%d.zip"' % zid})
