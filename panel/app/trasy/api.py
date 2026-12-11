# SPDX-License-Identifier: AGPL-3.0-only
"""API v1 (0.14): start skanu z potoku CI/CD, stan przebiegu, alerty z progiem, raport JSON, rejestr.

Uwierzytelnienie wyłącznie tokenem projektu (Authorization: Bearer gtz_…), bez ciasteczek sesji, więc bez CSRF.
Te same reguły co w panelu: cel z projektu tokenu, autoryzacja z tego projektu i w oknie czasowym; wykonawca
sprawdza plany jak przy każdym innym starcie. Odpowiedzi i błędy jako JSON ({"blad": "…"})."""
import hashlib
import json
import os
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from .. import api_tokeny, importy, plany, projekty, uslugi
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import teraz_iso
from ..db import baza
from .logika import cele, uruchom
from .wspolne import stan_i_synchronizacja

router = APIRouter(prefix="/api/v1")

PROGI = {"wysokie": 3, "srednie": 2, "niskie": 1, "informacyjne": 0, "brak": 4}


def _token(request: Request) -> dict:
    t, powod = api_tokeny.sprawdz(request.headers.get("authorization"))
    if t is None:
        zapisz_dziennik(request, "odmowa API", request.url.path, powod, "odmowa", uzytkownik="api")
        raise HTTPException(401, "Brak ważnego tokenu API (%s)." % powod, headers={"WWW-Authenticate": "Bearer"})
    t["kto"] = "api:%s" % t["nazwa"]
    return t


def _wymagaj(t: dict, zakres: str, request: Request):
    if not api_tokeny.pozwala(t, zakres):
        zapisz_dziennik(request, "odmowa API", request.url.path, "zakres tokenu %s, wymagany %s" % (t["zakres"], zakres),
                        "odmowa", uzytkownik=t["kto"])
        raise HTTPException(403, "Token ma zakres „%s”; ta operacja wymaga zakresu „%s”." % (t["zakres"], zakres))


def _przebieg(t: dict, pid: int):
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
    if p is None or (p["projekt_id"] or projekty.DOMYSLNY) != t["projekt_id"]:
        raise HTTPException(404, "Nie ma takiego przebiegu w projekcie tokenu.")
    return p


def _raport_json(p) -> str | None:
    js = [n for n in json.loads(p["pliki"] or "[]") if n.endswith(".json")]
    return js[0].rsplit(".", 1)[0] if js else None


def _opis_przebiegu(p) -> dict:
    d = {k: p[k] for k in ("id", "plan", "profil", "cel", "status", "start", "stop_o", "koniec", "kod", "ocena", "ocena_opis",
                           "uruchomil", "autoryzacja_id")}
    d["raport"] = _raport_json(p)
    if p["status"] == "trwa":
        d["postep"] = uslugi.postep(p["plan"], uslugi.czytaj_log(p["id"]), uslugi.zadania_przebiegu(p))["procent"]
    # udany = technicznie zakończony (kod 0, wszystkie zadania, raporty); tylko taki wynik nadaje się do bramki
    d["udany"] = p["status"] == "zakonczony" and p["ocena"] == "zakonczony"
    return d


@router.get("/projekt")
def api_projekt(request: Request, t=Depends(_token)):
    st = stan_i_synchronizacja()
    s = st.get("skan") or {}
    trwa = s.get("status") == "trwa"
    wlasny = trwa and projekty.projekt_przebiegu(s.get("przebieg")) == t["projekt_id"]
    with baza() as con:
        autor = con.execute("SELECT id, cel, tryb, od, do FROM autoryzacje WHERE projekt_id=? AND uniewazniona IS NULL AND do > ? "
                            "ORDER BY od", (t["projekt_id"], teraz_iso())).fetchall()
    return {"projekt": {"id": t["projekt_id"], "nazwa": t["projekt_nazwa"]},
            "token": {"nazwa": t["nazwa"], "zakres": t["zakres"], "wygasa": t["wygasa"]},
            "skaner": {"trwa": trwa, "przebieg": s.get("przebieg") if wlasny else None, "innego_projektu": trwa and not wlasny},
            "cele": [{"nazwa": c["nazwa"], "prefiks": c["prefiks"], "profile": plany.profile_celu(c)} for c in cele(t["projekt_id"])],
            "autoryzacje": [dict(a) for a in autor]}


class Start(BaseModel):
    cel: str
    plan: str
    autoryzacja: int
    profil: str | None = None
    potwierdzam_aktywny: bool = False


@router.post("/przebiegi", status_code=201)
def api_start(request: Request, dane: Start, t=Depends(_token)):
    if dane.plan not in plany.PLANY:
        raise HTTPException(422, "Nieznany plan: pasywny albo aktywny.")
    _wymagaj(t, dane.plan, request)
    if dane.plan == "aktywny" and not dane.potwierdzam_aktywny:
        raise HTTPException(422, "Skan aktywny wymaga pola potwierdzam_aktywny=true (jak potwierdzenie w panelu).")
    if dane.profil is not None and dane.profil not in plany.PROFILE:
        raise HTTPException(422, "Nieznany profil: %s." % ", ".join(plany.PROFILE))
    if not any(c["nazwa"] == dane.cel for c in cele(t["projekt_id"])):
        zapisz_dziennik(request, "start skanu odrzucony", dane.cel, "cel spoza projektu tokenu", "odmowa", uzytkownik=t["kto"])
        raise HTTPException(404, "Nie ma celu %s w projekcie tokenu." % dane.cel)
    try:
        pid = uruchom(t["kto"], dane.plan, dane.autoryzacja, cel=dane.cel, profil=dane.profil)
    except ValueError as e:
        raise HTTPException(409, str(e))
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
    return JSONResponse(_opis_przebiegu(p), status_code=201, headers={"Location": "/api/v1/przebiegi/%d" % pid})


@router.get("/przebiegi")
def api_przebiegi(request: Request, t=Depends(_token), limit: int = 20):
    stan_i_synchronizacja()
    with baza() as con:
        lista = con.execute("SELECT * FROM przebiegi WHERE projekt_id=? ORDER BY id DESC LIMIT ?",
                            (t["projekt_id"], max(1, min(limit, 200)))).fetchall()
    return [_opis_przebiegu(p) for p in lista]


@router.get("/przebiegi/{pid}")
def api_przebieg(request: Request, pid: int, t=Depends(_token)):
    stan_i_synchronizacja()
    return _opis_przebiegu(_przebieg(t, pid))


@router.get("/przebiegi/{pid}/alerty")
def api_alerty(request: Request, pid: int, t=Depends(_token), prog: str = "wysokie"):
    """Alerty raportu przebiegu z bramką: `przechodzi` = brak alertów o ryzyku równym progowi lub wyższym."""
    if prog not in PROGI:
        raise HTTPException(422, "Próg: %s." % ", ".join(PROGI))
    p = _przebieg(t, pid)
    rdzen = _raport_json(p)
    if p["status"] == "trwa" or not rdzen:
        raise HTTPException(409, "Przebieg %d nie ma jeszcze raportu (status %s)." % (pid, p["status"]))
    r = uslugi.wczytaj_raport(rdzen)
    liczby = {n: 0 for n in uslugi.RYZYKA.values()}
    for a in r["alerty"]:
        liczby[a["ryzyko"]] = liczby.get(a["ryzyko"], 0) + 1
    ponad = [a for a in r["alerty"] if int(a["ryzyko_kod"]) >= PROGI[prog]]
    udany = p["ocena"] == "zakonczony"
    return {"przebieg": pid, "raport": rdzen, "prog": prog, "liczby": liczby, "ponad_progiem": len(ponad),
            "udany": udany, "przechodzi": udany and not ponad,
            "alerty": [{k: a[k] for k in ("nazwa", "ryzyko", "pewnosc", "plugin_id", "cwe", "liczba")} for a in r["alerty"]]}


@router.get("/przebiegi/{pid}/raport.json")
def api_raport(request: Request, pid: int, t=Depends(_token)):
    p = _przebieg(t, pid)
    rdzen = _raport_json(p)
    if not rdzen or not os.path.exists(os.path.join(uslugi.RAPORTY, rdzen + ".json")):
        raise HTTPException(404, "Przebieg %d nie ma raportu JSON." % pid)
    zapisz_dziennik(request, "pobranie raportu (API)", rdzen + ".json", uzytkownik=t["kto"])
    return FileResponse(os.path.join(uslugi.RAPORTY, rdzen + ".json"), media_type="application/json",
                        filename=rdzen + ".json")


@router.get("/rejestr")
def api_rejestr(request: Request, t=Depends(_token), status: str = "", ryzyko: str = "", walidacja: str = ""):
    war, arg = ["projekt_id=?"], [t["projekt_id"]]
    for kol, wart in (("status", status), ("ryzyko", ryzyko), ("walidacja", walidacja)):
        if wart:
            war.append("%s=?" % kol)
            arg.append(wart)
    with baza() as con:
        lista = con.execute("SELECT id, wykryto, przebieg_id, cel, nazwa, plugin_id, ryzyko, pewnosc, url, metoda, parametr, cwe, "  # nosec B608
                            "walidacja, status, odpowiedzialny, termin, retest, jira_klucz FROM rejestr WHERE %s ORDER BY id"
                            % " AND ".join(war), arg).fetchall()
    return [dict(r) for r in lista]


@router.post("/raporty", status_code=201)
async def api_raport(request: Request, t=Depends(_token), prog: str = "wysokie", do_rejestru: int = 1, ryzyko: int = 1):
    """rc17: raport skanera z potoku CI (ZAP, SARIF, Nuclei, Burp) w treści żądania: import, zapis do rejestru
    i bramka progu. Ten sam plik wysłany drugi raz (ponowione zadanie CI) nie tworzy kopii, tylko liczy bramkę."""
    _wymagaj(t, "pasywny", request)
    if prog not in PROGI:
        raise HTTPException(422, "Próg: %s." % ", ".join(PROGI))
    bufor = bytearray()
    async for kawalek in request.stream():
        bufor += kawalek
        if len(bufor) > uslugi.MAKS_RAPORT_ZEWN:
            raise HTTPException(413, "Raport większy niż %d MB." % (uslugi.MAKS_RAPORT_ZEWN // (1024 * 1024)))
    dane = bytes(bufor)
    nazwa = request.headers.get("x-nazwa-pliku", "") or "raport-ci"
    with baza() as con:
        byl = con.execute("SELECT rdzen, format, alerty FROM raporty_zewnetrzne WHERE projekt_id=? AND sha256=?",
                          (t["projekt_id"], hashlib.sha256(dane).hexdigest())).fetchone()
    if byl:
        w = {"rdzen": byl["rdzen"], "format": byl["format"], "alerty": byl["alerty"], "duplikat": True, "nowe": 0}
        kod = 200
    else:
        try:
            w = uslugi.importuj_raport_zap(dane, nazwa, t["projekt_id"], t["kto"])
        except uslugi.BladRaportu as e:
            zapisz_dziennik(request, "import raportu ZAP odrzucony", nazwa[:120], str(e)[:500], "odmowa", uzytkownik=t["kto"])
            raise HTTPException(422, str(e))
        w["duplikat"] = False
        if do_rejestru:
            w["nowe"], w["pominiete_duplikaty"] = uslugi.importuj_do_rejestru(w["rdzen"], None, max(0, min(3, ryzyko)), t["kto"],
                                                                             t["projekt_id"])
        zapisz_dziennik(request, "import raportu ZAP", w["rdzen"], w, uzytkownik=t["kto"])
        kod = 201
    w["prog"] = prog
    w.update(uslugi.bramka_raportu(w["rdzen"], t["projekt_id"], PROGI[prog]))
    return JSONResponse(w, status_code=kod)


@router.post("/importy", status_code=201)
async def api_import(request: Request, t=Depends(_token)):
    """Paczka gaptally-import/1 (ZIP) w treści żądania; zakres tokenu co najmniej „pasywny” (zapis do rejestru)."""
    _wymagaj(t, "pasywny", request)
    # 0.15: treść czytana strumieniowo z limitem (bez wczytywania dowolnie dużego żądania do pamięci)
    bufor = bytearray()
    async for kawalek in request.stream():
        bufor += kawalek
        if len(bufor) > importy.MAKS_PACZKA:
            raise HTTPException(413, "Paczka większa niż %d MB." % (importy.MAKS_PACZKA // (1024 * 1024)))
    dane = bytes(bufor)
    try:
        w = importy.importuj(dane, t["projekt_id"], t["kto"], request.headers.get("x-nazwa-pliku", "api.zip"))
    except importy.BladImportu as e:
        zapisz_dziennik(request, "import paczki odrzucony", "", str(e)[:500], "odmowa", uzytkownik=t["kto"])
        raise HTTPException(422, str(e))
    zapisz_dziennik(request, "import paczki", "import %d" % w["id"], w, uzytkownik=t["kto"])
    return JSONResponse(w, status_code=201)
