# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy pulpitu, autoryzacji, zakresu, startu skanu, kolejki i harmonogramu."""
import datetime as dt
import json
import os
import re
from urllib.parse import quote
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from starlette.datastructures import UploadFile as StarletteUploadFile
from .. import plany, projekty, uslugi
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import do_formularza, lokalny, teraz_iso, teraz_utc, z_formularza, z_iso
from ..db import baza
from ..wykonawca import BladWykonawcy, stan_bezpieczny, wywolaj
from .wspolne import ADMIN, CSRF, OPERATOR, PODGLAD, _moj, _skan_obcy, komunikat, stan_i_synchronizacja, strona, stronicuj, wroc
from .logika import aktywny_zakres, cele, uruchom

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def pulpit(request: Request, u=Depends(PODGLAD)):
    st = stan_i_synchronizacja()
    pr = u["projekt"]
    with baza() as con:
        przebiegi = con.execute("SELECT * FROM przebiegi WHERE projekt_id=? ORDER BY id DESC LIMIT 5", (pr,)).fetchall()
        autor = con.execute("SELECT * FROM autoryzacje WHERE uniewazniona IS NULL AND do > ? AND projekt_id=? ORDER BY od",
                            (teraz_iso(), pr)).fetchall()
        zakres = con.execute("SELECT * FROM zakresy WHERE projekt_id=? ORDER BY id DESC LIMIT 1", (pr,)).fetchone()
        rej = con.execute("SELECT ryzyko, COUNT(*) n FROM rejestr WHERE status NOT IN ('naprawiona','zamknięta') "
                          "AND walidacja != 'fałszywy alarm' AND projekt_id=? GROUP BY ryzyko", (pr,)).fetchall()
        do_oceny = con.execute("SELECT COUNT(*) FROM rejestr WHERE walidacja='do oceny' AND projekt_id=?", (pr,)).fetchone()[0]
        ost = con.execute("SELECT * FROM przebiegi WHERE status='zakonczony' AND projekt_id=? ORDER BY id DESC LIMIT 1",
                          (pr,)).fetchone()
        ukryty = con.execute("SELECT przewodnik_ukryty FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
    pliki = plany.odczytaj()
    trasa = _trasa(st, zakres, pliki, ost, do_oceny, pr, _skan_obcy(u, st))
    stan_kreatora = None
    if u["rola_globalna"] == "administrator":
        from . import kreator  # 0.17: pasek kreatora pierwszego uruchomienia na pulpicie administratora
        stan_kreatora = kreator.postep(kreator.kroki(u, st))
    return strona(request, "pulpit.html", u, st=st, przebiegi=przebiegi, autoryzacje=autor, zakres=zakres,
                  rejestr={r["ryzyko"]: r["n"] for r in rej}, pliki=pliki, trasa=trasa,
                  przewodnik=not (ukryty and ukryty[0]), kreator=stan_kreatora,
                  nastepny=next((s for s in trasa if s["stan"] != "ok"), None))


def _trasa(st: dict, zakres, pliki: dict, ost, do_oceny: int, projekt: int = projekty.DOMYSLNY,
           obcy: bool = False) -> list[dict]:
    """Trasa skanu na pulpicie: 5 stacji z oceną stanu i następnym krokiem (jak trasa na gaptally.com)."""
    trwa = bool(st.get("skan") and st["skan"].get("status") == "trwa") and not obcy
    s1 = {"nr": 1, "nazwa": "Zakres", "link": "/zakres"}
    if zakres and pliki["zgodne"]:
        s1.update(stan="ok", opis=plany.re.sub(r"^https?://", "", zakres["url"]), akcja="Zmień zakres")
    else:
        s1.update(stan="brak", opis="Zakres nie jest zapisany albo plany są niezgodne.", akcja="Ustaw zakres")
    s2 = {"nr": 2, "nazwa": "Autoryzacja", "link": "/autoryzacje"}
    ok = []
    if zakres:
        ok = [a for a, zg, _, _ in uslugi.pasujace_autoryzacje("pasywny", zakres["prefiks"], projekt=projekt) if zg]
    if ok:
        s2.update(stan="ok", opis="%d w oknie, najdłuższa do %s" % (len(ok), lokalny(max(a["do"] for a in ok))[11:]),
                  akcja="Autoryzacje")
    else:
        s2.update(stan="brak", opis="Brak autoryzacji pozwalającej teraz na start.", akcja="Dodaj autoryzację")
    s3 = {"nr": 3, "nazwa": "Skan", "link": "/skan"}
    if trwa:
        s3.update(stan="trwa", opis="Trwa przebieg %s (%s)" % (st["skan"]["przebieg"], st["skan"]["plan"]), akcja="Podgląd postępu")
    elif ost:
        s3.update(stan="ok" if ost["ocena"] in ("zakonczony", "zakonczony_ostrzezenia") else "uwaga",
                  opis="Ostatni: przebieg %d, %s, %s" % (ost["id"], ost["plan"], (ost["ocena"] or "").replace("_", " ")),
                  akcja="Uruchom skan")
    else:
        s3.update(stan="brak", opis="Jeszcze nie było przebiegu.", akcja="Uruchom skan")
    s4 = {"nr": 4, "nazwa": "Raport", "link": "/raporty"}
    rap = uslugi.lista_raportow(projekt)
    if rap:
        s4.update(stan="ok", opis="Najnowszy: " + rap[0]["rdzen"], akcja="Alerty", link="/raporty/" + rap[0]["rdzen"]
                  if "json" in rap[0]["pliki"] else "/raporty")
    else:
        s4.update(stan="brak", opis="Brak raportów.", akcja="Raporty")
    s5 = {"nr": 5, "nazwa": "Rejestr", "link": "/rejestr?walidacja=do+oceny"}
    if do_oceny:
        s5.update(stan="uwaga", opis="%d alertów czeka na ocenę" % do_oceny, akcja="Oceń alerty")
    else:
        s5.update(stan="ok", opis="Wszystkie pozycje ocenione.", akcja="Rejestr", link="/rejestr")
    return [s1, s2, s3, s4, s5]


@router.get("/autoryzacje", response_class=HTMLResponse)
def autoryzacje(request: Request, u=Depends(PODGLAD)):
    with baza() as con:
        lista = con.execute("SELECT * FROM autoryzacje WHERE projekt_id=? ORDER BY id DESC", (u["projekt"],)).fetchall()
        z = con.execute("SELECT prefiks FROM zakresy WHERE projekt_id=? ORDER BY id DESC LIMIT 1", (u["projekt"],)).fetchone()
    # podpowiedź formularza: cel = bieżący zakres, okno od bieżącej minuty na 4 godziny (1.5.2: wcześniej od najbliższej
    # pełnej piątki minut, przez co pierwszy skan po instalacji czekał do 5 minut)
    t0 = teraz_utc().replace(second=0, microsecond=0)
    domyslne = {"cel": z["prefiks"] if z else "", "od": do_formularza(t0.isoformat()),
                "do": do_formularza((t0 + dt.timedelta(hours=4)).isoformat()), "tryb": "pasywny",
                "dokument": "", "zatwierdzil": "", "kontakt": ""}
    # 1.0.0-rc4: podpowiedź z dokumentu zgody (/zgoda -> „Utwórz autoryzację z tej zgody”); walidacja jak zwykle przy zapisie
    q = request.query_params
    for k in ("cel", "od", "do", "dokument", "zatwierdzil", "kontakt"):
        if q.get(k):
            domyslne[k] = q[k][:200]
    if q.get("tryb") in ("pasywny", "aktywny"):
        domyslne["tryb"] = q["tryb"]
    lista, st = stronicuj(request, lista)
    return strona(request, "autoryzacje.html", u, lista=lista, teraz=teraz_iso(), domyslne=domyslne, stronice=st)


@router.post("/autoryzacje", dependencies=CSRF)
def autoryzacja_dodaj(request: Request, u=Depends(ADMIN), cel: str = Form(...), tryb: str = Form(...),
                      od: str = Form(...), do: str = Form(...), dokument: str = Form(...),
                      zatwierdzil: str = Form(...), kontakt: str = Form(""), uwagi: str = Form(""),
                      zgoda: UploadFile | str | None = File(None)):
    zal = None
    try:
        if "://" in cel:
            plany._sprawdz_url(cel.strip(), "Cel")
            projekty.sprawdz_adres(u["projekt"], cel.strip(), "Cel autoryzacji")
        else:
            plany.sprawdz_cel_sieciowy(cel.strip())   # 1.5.0: host, IP albo sieć CIDR dla skanerów sieciowych i Greenbone
        if tryb not in ("pasywny", "aktywny"):
            raise plany.BladZakresu("Tryb musi być pasywny albo aktywny.")
        t_od, t_do = z_formularza(od), z_formularza(do)
        if t_do <= t_od:
            raise plany.BladZakresu("Koniec okna musi być po jego początku.")
        if (t_do - t_od).days > 31:
            raise plany.BladZakresu("Okno nie może być dłuższe niż 31 dni.")
        if not dokument.strip() or not zatwierdzil.strip():
            raise plany.BladZakresu("Podaj sygnaturę dokumentu zgody i osobę zatwierdzającą.")
        zal = _czytaj_pdf(zgoda)
    except (ValueError, plany.BladZakresu) as e:
        komunikat(request, str(e) or "Niepoprawne dane.", "blad")
        return wroc("/autoryzacje")
    with baza() as con:
        cur = con.execute(
            "INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, kontakt, uwagi, utworzyl, utworzono, "
            "zalacznik_sha, zalacznik_nazwa, zalacznik_rozmiar, projekt_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cel.strip(), tryb, t_od.isoformat(), t_do.isoformat(), dokument.strip()[:200], zatwierdzil.strip()[:200],
             kontakt.strip()[:200], uwagi.strip()[:1000], u["login"], teraz_iso(), *(zal or (None, None, None)), u["projekt"]))
    zapisz_dziennik(request, "autoryzacja dodana", "autoryzacja %d" % cur.lastrowid,
                    {"projekt": u["projekt_nazwa"], "cel": cel.strip(), "tryb": tryb, "od": lokalny(t_od), "do": lokalny(t_do),
                     "dokument": dokument.strip(),
                     "zgoda_pdf_sha256": zal[0] if zal else None})
    komunikat(request, "Autoryzacja %d zapisana%s." % (cur.lastrowid, " z plikiem zgody (SHA-256 %s…)" % zal[0][:16] if zal else ""))
    return wroc("/autoryzacje")


def _czytaj_pdf(plik):
    """(sha256, nazwa, rozmiar) zapisanego PDF zgody albo None, gdy pliku nie wybrano."""
    if not isinstance(plik, StarletteUploadFile) or not plik.filename:
        return None
    dane = plik.file.read(uslugi.MAKS_PDF + 1)
    if not dane:
        return None
    sha, rozmiar = uslugi.zapisz_zalacznik(dane)
    nazwa = re.sub(r"[^A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ._ -]", "_", os.path.basename(plik.filename))[:120] or "zgoda.pdf"
    return sha, nazwa, rozmiar


@router.post("/autoryzacje/{aid}/zgoda", dependencies=CSRF)
def autoryzacja_zgoda(request: Request, aid: int, u=Depends(ADMIN), zgoda: UploadFile | str | None = File(None)):
    with baza() as con:
        a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (aid,)).fetchone()
    _moj(u, a, "Nie ma takiej autoryzacji.")
    if a["zalacznik_sha"]:
        komunikat(request, "Autoryzacja %d ma już plik zgody. Pliku nie można podmienić – w razie zmiany zgody "
                           "unieważnij autoryzację i wpisz nową." % aid, "blad")
        return wroc("/autoryzacje#aut-%d" % aid)
    try:
        zal = _czytaj_pdf(zgoda)
        if zal is None:
            raise ValueError("Wybierz plik PDF.")
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/autoryzacje#aut-%d" % aid)
    with baza() as con:
        con.execute("UPDATE autoryzacje SET zalacznik_sha=?, zalacznik_nazwa=?, zalacznik_rozmiar=? WHERE id=? AND zalacznik_sha IS NULL",
                    (*zal, aid))
    zapisz_dziennik(request, "plik zgody dołączony", "autoryzacja %d" % aid, {"sha256": zal[0], "plik": zal[1], "rozmiar": zal[2]})
    komunikat(request, "Plik zgody dołączony do autoryzacji %d (SHA-256 %s…)." % (aid, zal[0][:16]))
    return wroc("/autoryzacje#aut-%d" % aid)


@router.get("/pliki/zgody/{aid}")
def autoryzacja_zgoda_plik(request: Request, aid: int, u=Depends(PODGLAD)):
    with baza() as con:
        a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (aid,)).fetchone()
    _moj(u, a, "Brak pliku zgody.")
    sciezka = uslugi.sciezka_zalacznika(a["zalacznik_sha"])
    if not sciezka:
        raise HTTPException(404, "Brak pliku zgody.")
    zapisz_dziennik(request, "pobranie pliku zgody", "autoryzacja %d" % aid)
    return FileResponse(sciezka, filename=a["zalacznik_nazwa"] or "zgoda-%d.pdf" % aid, media_type="application/pdf",
                        content_disposition_type="attachment")


@router.post("/autoryzacje/{aid}/uniewaznij", dependencies=CSRF)
def autoryzacja_uniewaznij(request: Request, aid: int, u=Depends(ADMIN)):
    with baza() as con:
        _moj(u, con.execute("SELECT * FROM autoryzacje WHERE id=?", (aid,)).fetchone(), "Nie ma takiej autoryzacji.")
        con.execute("UPDATE autoryzacje SET uniewazniona=?, uniewaznil=? WHERE id=? AND uniewazniona IS NULL",
                    (teraz_iso(), u["login"], aid))
    zapisz_dziennik(request, "autoryzacja unieważniona", "autoryzacja %d" % aid)
    komunikat(request, "Autoryzacja %d unieważniona." % aid)
    return wroc("/autoryzacje")


@router.get("/zakres", response_class=HTMLResponse)
def zakres(request: Request, u=Depends(PODGLAD), cel: str = "", nowy: str = ""):
    lista_celow = cele(u["projekt"])
    akt = aktywny_zakres()
    akt = next((c for c in lista_celow if akt and c["nazwa"] == akt["nazwa"]), None) and akt
    if nowy:
        biezacy = None
    else:
        biezacy = next((c for c in lista_celow if c["nazwa"] == cel), None) or \
            next((c for c in lista_celow if akt and c["nazwa"] == akt["nazwa"]), None) or (lista_celow[0] if lista_celow else None)
    with baza() as con:
        historia = con.execute("SELECT * FROM zakresy WHERE nazwa=? AND projekt_id=? ORDER BY id DESC LIMIT 20",
                               (biezacy["nazwa"], u["projekt"])).fetchall() if biezacy else []
    st = stan_bezpieczny()
    lg = json.loads(biezacy["logowanie"]) if biezacy and biezacy["logowanie"] else {}
    obecne = set()
    if biezacy:
        wyl = json.loads(biezacy["wylaczenia"])
        obecne = {k for k in plany.SZABLONY_WYLACZEN if plany.wylaczenia_z_szablonow(biezacy["prefiks"], [k])[0] in wyl}
    wl_zapisany = json.loads(biezacy["wlasny"]) if biezacy and biezacy["wlasny"] else None
    wl = wl_zapisany or plany.WLASNY_DOMYSLNY
    return strona(request, "zakres.html", u, historia=historia, biezacy=biezacy, lg=lg, cele=lista_celow, aktywny=akt,
                  wl=wl, wl_zapisany=wl_zapisany, wl_minuty=plany.minuty_wlasnego(wl), reguly_tekst=plany.reguly_tekst(wl),
                  zawsze_wylaczone=plany.REGULY_ZAWSZE_WYLACZONE,
                  poziomy={"low": "niska (low)", "medium": "średnia (medium)", "high": "wysoka (high)"},
                  szablony_obecne=obecne, profile=plany.PROFILE,
                  pliki=plany.odczytaj(), dozwolone=st.get("dozwolone_cele", []),
                  logowanie_cele=st.get("logowanie_cele", []), naglowek_cele=st.get("naglowek_cele", []),
                  szablony=plany.SZABLONY_WYLACZEN)


@router.post("/zakres", dependencies=CSRF)
def zakres_zapisz(request: Request, u=Depends(OPERATOR), url: str = Form(...), prefiks: str = Form(""),
                  wylaczenia: str = Form(""), nazwa: str = Form(""), szablon: list[str] = Form([]),
                  lg_strona: str = Form(""), lg_wysylka: str = Form(""),
                  lg_tresc: str = Form(""), lg_zalogowany: str = Form(""), lg_wylogowany: str = Form(""),
                  api_url: str = Form(""), potwierdzam_api: str = Form(""), naglowek: str = Form("")):
    st = stan_bezpieczny()
    if st.get("skan") and st["skan"].get("status") == "trwa":
        komunikat(request, "Trwa skan – zakresu nie można zmienić w trakcie przebiegu.", "blad")
        return wroc("/zakres")
    try:
        nazwa = plany.nazwa_celu(nazwa, url)
        z = plany.waliduj(url, prefiks, wylaczenia, [s for s in szablon if s in plany.SZABLONY_WYLACZEN])
        z["logowanie"] = plany.waliduj_logowanie(z, lg_strona, lg_wysylka, lg_tresc, lg_zalogowany, lg_wylogowany)
        z["api_url"] = plany.waliduj_api(z, api_url)
        if naglowek and z["logowanie"]:
            raise plany.BladZakresu("Wybierz jeden sposób logowania do aplikacji: formularz albo token w nagłówku.")
        if any(c["nazwa"] == nazwa and c["projekt_id"] != u["projekt"] for c in cele()):
            raise plany.BladZakresu("Nazwa celu %s jest zajęta w innym projekcie. Podaj inną nazwę." % nazwa)
        try:
            projekty.sprawdz_adres(u["projekt"], z["prefiks"], "Prefiks zakresu")
        except ValueError as e:
            raise plany.BladZakresu(str(e))
        poprz = next((c for c in cele(u["projekt"]) if c["nazwa"] == nazwa), None)
        if z["api_url"] and z["api_url"] != (poprz["api_url"] if poprz else None) and not potwierdzam_api:
            raise plany.BladZakresu("Potwierdź, że operacje z definicji OpenAPI (także POST, PUT, DELETE) wolno wywołać "
                                    "na tym celu albo że ich ścieżki są wyłączone.")
        profil = plany.DOMYSLNY_PROFIL  # profil wybiera się przy starcie; zapis zakresu = plany standardowe
    except plany.BladZakresu as e:
        komunikat(request, str(e), "blad")
        zapisz_dziennik(request, "zakres odrzucony", "plany AF", {"url": url, "blad": str(e)}, "odmowa")
        return wroc("/zakres" + ("?cel=" + quote(nazwa) if nazwa and any(c["nazwa"] == nazwa for c in cele(u["projekt"]))
                                 else "?nowy=1"))
    dozwolone = st.get("dozwolone_cele")
    if dozwolone and not any(z["prefiks"].startswith(p) for p in dozwolone):
        komunikat(request, "Zakres spoza listy dozwolonych celów wykonawcy (%s). Wykonawca odmówi skanu – "
                           "listę zmienia administrator serwera." % ", ".join(dozwolone), "blad")
        return wroc("/zakres?nowy=1")
    inny = next((c for c in cele() if c["nazwa"] != nazwa and c["prefiks"] == z["prefiks"]), None)
    if inny and inny["projekt_id"] != u["projekt"]:
        komunikat(request, "Ten prefiks ma już cel w innym projekcie. Podaj inny prefiks.", "blad")
        return wroc("/zakres?nowy=1")
    if inny:
        komunikat(request, "Ten zakres ma już cel %s. Zmień tamten cel albo podaj inny prefiks." % inny["nazwa"], "blad")
        return wroc("/zakres?cel=" + quote(inny["nazwa"]))
    sumy = plany.zapisz(z, profil)
    poprz = next((c for c in cele(u["projekt"]) if c["nazwa"] == nazwa), None)
    with baza() as con:
        cur = con.execute("INSERT INTO zakresy (url, prefiks, wylaczenia, sha_pasywny, sha_aktywny, zapisal, zapisano, logowanie, nazwa, "
                          "profil, api_url, projekt_id, wlasny, naglowek) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (z["url"], z["prefiks"], json.dumps(z["wylaczenia"]), sumy["pasywny"], sumy["aktywny"],
                           u["login"], teraz_iso(), json.dumps(z["logowanie"]) if z["logowanie"] else None, nazwa,
                           profil, z["api_url"], u["projekt"], poprz["wlasny"] if poprz else None, 1 if naglowek else 0))
    zapisz_dziennik(request, "zakres zapisany", "plany AF (wersja %d)" % cur.lastrowid,
                    {"projekt": u["projekt_nazwa"], "cel": nazwa, "url": z["url"], "prefiks": z["prefiks"],
                     "wylaczenia": z["wylaczenia"], "sha256": sumy,
                     "logowanie": z["logowanie"], "api_url": z["api_url"], "profil": profil, "token_w_naglowku": bool(naglowek)})
    tekst = "Zakres celu %s zapisany do obu planów (pasywny i aktywny). Sekcje env identyczne. Ten cel jest teraz aktywny." % nazwa
    if z["logowanie"] and z["prefiks"] not in (st.get("logowanie_cele") or []):
        tekst += (" Uwaga: wykonawca nie ma jeszcze danych logowania dla tego celu – start skanu zostanie odrzucony, "
                  "dopóki administrator serwera nie wpisze ich w /etc/gaptally-zap/poswiadczenia.json.")
    if naglowek and not any(z["prefiks"].startswith(c) for c in (st.get("naglowek_cele") or [])):
        tekst += (" Uwaga: wykonawca nie ma jeszcze tokenu nagłówka dla tego celu – start skanu zostanie odrzucony, "
                  "dopóki administrator serwera nie wpisze go w /etc/gaptally-zap/poswiadczenia.json.")
    komunikat(request, tekst)
    return wroc("/zakres?cel=" + quote(nazwa))


@router.post("/zakres/wlasny", dependencies=CSRF)
async def zakres_wlasny(request: Request, u=Depends(OPERATOR)):
    """0.14: ustawienia profilu własnego celu (nowa wersja zakresu z tymi samymi adresami; plany standardowe na dysku)."""
    form = await request.form()
    cel, akcja = str(form.get("cel", "")), str(form.get("akcja", "zapisz"))
    st = stan_bezpieczny()
    z = next((c for c in cele(u["projekt"]) if c["nazwa"] == cel), None)
    if z is None:
        raise HTTPException(404, "Nie ma takiego celu w bieżącym projekcie.")
    powrot = "/zakres?cel=" + quote(cel) + "#wlasny"
    if st.get("skan") and st["skan"].get("status") == "trwa":
        komunikat(request, "Trwa skan – ustawień celu nie można zmienić w trakcie przebiegu.", "blad")
        return wroc(powrot)
    try:
        w = None if akcja == "usun" else plany.waliduj_wlasny({k: form.get(k) for k in form.keys()})
    except plany.BladZakresu as e:
        komunikat(request, str(e), "blad")
        zapisz_dziennik(request, "profil własny odrzucony", cel, str(e), "odmowa")
        return wroc(powrot)
    d = plany.waliduj(z["url"], z["prefiks"], "\n".join(json.loads(z["wylaczenia"])))
    d["logowanie"] = json.loads(z["logowanie"]) if z["logowanie"] else None
    d["api_url"] = z["api_url"]
    d["wlasny"] = w
    if w:
        plany.zbuduj("aktywny", d, "wlasny")                       # kontrola, że plan powstaje
    sumy = plany.zapisz(d, plany.DOMYSLNY_PROFIL)
    with baza() as con:
        cur = con.execute("INSERT INTO zakresy (url, prefiks, wylaczenia, sha_pasywny, sha_aktywny, zapisal, zapisano, logowanie, nazwa, "
                          "profil, api_url, projekt_id, wlasny, naglowek) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (z["url"], z["prefiks"], z["wylaczenia"], sumy["pasywny"], sumy["aktywny"], u["login"], teraz_iso(),
                           z["logowanie"], cel, plany.DOMYSLNY_PROFIL, z["api_url"], u["projekt"], json.dumps(w) if w else None,
                           z["naglowek"] or 0))
    zapisz_dziennik(request, "profil własny " + ("usunięty" if not w else "zapisany"), "plany AF (wersja %d)" % cur.lastrowid,
                    {"cel": cel, "ustawienia": w, "minuty": plany.minuty_wlasnego(w) if w else None})
    if w:
        m = plany.minuty_wlasnego(w)
        komunikat(request, "Profil własny celu %s zapisany: przebieg pasywny do %d min, aktywny do %d min. Wybierz go przy starcie skanu."
                  % (cel, m["pasywny"], m["aktywny"]))
    else:
        komunikat(request, "Profil własny celu %s usunięty." % cel)
    return wroc(powrot)


@router.get("/skan", response_class=HTMLResponse)
def skan(request: Request, u=Depends(PODGLAD), cel: str = "", profil: str = ""):
    st = stan_i_synchronizacja()
    lista_celow = cele(u["projekt"])
    akt = aktywny_zakres()
    akt = next((c for c in lista_celow if akt and c["nazwa"] == akt["nazwa"]), None) and akt
    # wybrany cel: z parametru, aktywny (którego plany leżą na dysku), jeśli jest w projekcie, albo pierwszy cel projektu
    z = next((c for c in lista_celow if c["nazwa"] == cel), None) or \
        next((c for c in lista_celow if akt and c["nazwa"] == akt["nazwa"]), None) or (lista_celow[0] if lista_celow else None)
    oceny, do_kolejki = {}, {}
    dostepne = plany.profile_celu(z) if z else []
    wybrany = profil if profil in dostepne else plany.DOMYSLNY_PROFIL
    if wybrany not in dostepne and dostepne:
        wybrany = dostepne[0]
    if z:
        for plan in plany.PLANY:
            oceny[plan] = uslugi.pasujace_autoryzacje(plan, z["prefiks"], wybrany, projekt=u["projekt"])
            do_kolejki[plan] = [(a, zg, pw) for a, zg, pw, _ in oceny[plan] if zg or pw.startswith("okno jeszcze")]
    trwa = st.get("skan") and st["skan"].get("status") == "trwa"
    pst = None
    log = ""
    obcy = _skan_obcy(u, st) and u["rola_globalna"] != "administrator"
    if st.get("skan") and not obcy:
        log = uslugi.czytaj_log(st["skan"]["przebieg"], 6000)
        with baza() as con:
            pb = con.execute("SELECT * FROM przebiegi WHERE id=?", (st["skan"]["przebieg"],)).fetchone()
        pst = uslugi.postep(st["skan"]["plan"], uslugi.czytaj_log(st["skan"]["przebieg"]), uslugi.zadania_przebiegu(pb))
    with baza() as con:
        kolejka = con.execute("SELECT * FROM kolejka WHERE projekt_id=? AND (status IN ('oczekuje','uruchamianie') OR zmieniono > ?) "
                              "ORDER BY CASE WHEN status='oczekuje' THEN 0 ELSE 1 END, start_po, id DESC LIMIT 30",
                              (u["projekt"], (teraz_utc() - dt.timedelta(days=7)).isoformat())).fetchall()
    return strona(request, "skan.html", u, st=st, zakres=z, aktywny=akt, cele=lista_celow, oceny=oceny,
                  do_kolejki=do_kolejki, kolejka=kolejka, trwa=trwa, postep=pst, log=log, obcy=obcy,
                  profile=plany.PROFILE, dostepne=dostepne, profil=wybrany,
                  maks=plany.PROFILE[wybrany]["maks"], zapas=plany.ZAPAS_MINUT)


@router.post("/skan/start", dependencies=CSRF)
def skan_start(request: Request, u=Depends(OPERATOR), plan: str = Form(...), autoryzacja: int = Form(0),
               cel: str = Form(""), potwierdzam: str = Form(""), potwierdzam_aktywny: str = Form(""),
               profil: str = Form("")):
    powrot = "/skan" + ("?cel=" + quote(cel) if cel else "")
    if plan not in plany.PLANY:
        komunikat(request, "Nieznany plan.", "blad")
        return wroc(powrot)
    if not potwierdzam or (plan == "aktywny" and not potwierdzam_aktywny):
        komunikat(request, "Zaznacz wymagane potwierdzenia.", "blad")
        return wroc(powrot)
    if not cel:
        akt = aktywny_zakres()
        cel = akt["nazwa"] if akt else ""
    if not any(c["nazwa"] == cel for c in cele(u["projekt"])):
        zapisz_dziennik(request, "start skanu odrzucony", cel or "-", "cel spoza bieżącego projektu", "odmowa")
        komunikat(request, "Wybierz cel z bieżącego projektu.", "blad")
        return wroc("/skan")
    try:
        pid = uruchom(u["login"], plan, autoryzacja, cel=cel, request=request,
                      profil=profil if profil in plany.PROFILE else None)
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc(powrot)
    komunikat(request, "Przebieg %d (%s, profil %s) uruchomiony." % (pid, plan, plany.PROFILE[plany.profil_lub_domyslny(profil)]["nazwa"]))
    return wroc("/skan")


@router.post("/kolejka", dependencies=CSRF)
def kolejka_dodaj(request: Request, u=Depends(OPERATOR), plan: str = Form(...), autoryzacja: int = Form(0),
                  cel: str = Form(...), start_po: str = Form(""), potwierdzam: str = Form(""),
                  potwierdzam_aktywny: str = Form(""), profil: str = Form("")):
    powrot = "/skan?cel=" + quote(cel)
    try:
        if plan not in plany.PLANY:
            raise ValueError("Nieznany plan.")
        if not potwierdzam or (plan == "aktywny" and not potwierdzam_aktywny):
            raise ValueError("Zaznacz wymagane potwierdzenia.")
        z = next((c for c in cele(u["projekt"]) if c["nazwa"] == cel), None)
        if z is None:
            raise ValueError("Nie ma takiego celu w bieżącym projekcie.")
        profil = plany.profil_lub_domyslny(profil)
        if profil not in plany.profile_celu(z):
            raise ValueError("Profil API wymaga adresu definicji OpenAPI w zakresie celu.")
        with baza() as con:
            a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (autoryzacja,)).fetchone()
        if a is None or (a["projekt_id"] or projekty.DOMYSLNY) != u["projekt"]:
            raise ValueError("Wybierz autoryzację.")
        # pełne sekundy: kolejka porównuje start_po z teraz_iso() (bez ułamków sekundy)
        t = (z_formularza(start_po) if start_po.strip() else max(teraz_utc(), z_iso(a["od"]))).replace(microsecond=0)
        if t < teraz_utc() - dt.timedelta(minutes=1):
            raise ValueError("Godzina startu jest w przeszłości.")
        zgoda, powod, _ = uslugi.ocena_autoryzacji(a, plan, z["prefiks"], teraz=t, profil=profil)
        if not zgoda:
            raise ValueError("O tej godzinie start nie byłby możliwy: %s." % powod)
    except ValueError as e:
        komunikat(request, str(e) or "Niepoprawne dane.", "blad")
        return wroc(powrot)
    with baza() as con:
        cur = con.execute("INSERT INTO kolejka (plan, cel, autoryzacja_id, start_po, utworzyl, utworzono, zmieniono, profil, projekt_id) "
                          "VALUES (?,?,?,?,?,?,?,?,?)", (plan, cel, a["id"], t.isoformat(), u["login"], teraz_iso(), teraz_iso(), profil,
                                                       u["projekt"]))
    zapisz_dziennik(request, "start dodany do kolejki", "kolejka %d" % cur.lastrowid,
                    {"plan": plan, "profil": profil, "cel": cel, "autoryzacja": a["id"], "start_po": lokalny(t)})
    komunikat(request, "Start %s dla celu %s zaplanowany na %s (pozycja kolejki %d). Panel uruchomi go, gdy skaner "
                       "będzie wolny, i tylko w oknie autoryzacji." % (plan, cel, lokalny(t), cur.lastrowid))
    return wroc(powrot)


@router.post("/kolejka/{kid}/anuluj", dependencies=CSRF)
def kolejka_anuluj(request: Request, kid: int, u=Depends(OPERATOR)):
    with baza() as con:
        zm = con.execute("UPDATE kolejka SET status='anulowany', powod=?, zmieniono=? WHERE id=? AND status='oczekuje' "
                         "AND projekt_id=?", ("anulował %s" % u["login"], teraz_iso(), kid, u["projekt"])).rowcount
    if zm:
        zapisz_dziennik(request, "start z kolejki anulowany", "kolejka %d" % kid)
        komunikat(request, "Pozycja kolejki %d anulowana." % kid)
    else:
        komunikat(request, "Tej pozycji nie można już anulować.", "blad")
    return wroc("/skan")


DNI = ["pon", "wt", "śr", "czw", "pt", "sob", "nd"]


@router.get("/harmonogram", response_class=HTMLResponse)
def harmonogram(request: Request, u=Depends(PODGLAD)):
    with baza() as con:
        lista = con.execute("SELECT * FROM harmonogram WHERE projekt_id=? ORDER BY aktywny DESC, godzina, id",
                            (u["projekt"],)).fetchall()
    return strona(request, "harmonogram.html", u, lista=lista, cele=cele(u["projekt"]), DNI=DNI, profile=plany.PROFILE)


@router.post("/harmonogram", dependencies=CSRF)
def harmonogram_dodaj(request: Request, u=Depends(OPERATOR), cel: str = Form(...), plan: str = Form(...),
                      dni: list[str] = Form([]), godzina: str = Form(...), potwierdzam_aktywny: str = Form(""),
                      profil: str = Form("standardowy")):
    try:
        zc = next((c for c in cele(u["projekt"]) if c["nazwa"] == cel), None)
        if zc is None:
            raise ValueError("Nie ma takiego celu w bieżącym projekcie.")
        if profil not in plany.PROFILE:
            raise ValueError("Nieznany profil planu.")
        if profil not in plany.profile_celu(zc):
            raise ValueError("Profil API wymaga adresu definicji OpenAPI w zakresie celu.")
        if plan not in plany.PLANY:
            raise ValueError("Nieznany plan.")
        if plan == "aktywny" and u["rola"] != "administrator":
            raise ValueError("Cykliczny skan aktywny może zaplanować tylko administrator.")
        if plan == "aktywny" and not potwierdzam_aktywny:
            raise ValueError("Potwierdź pisemną akceptację cyklicznego skanu aktywnego.")
        d = sorted({int(x) for x in dni if x in ("1", "2", "3", "4", "5", "6", "7")})
        if not d:
            raise ValueError("Wybierz co najmniej jeden dzień tygodnia.")
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", godzina):
            raise ValueError("Godzina w formacie GG:MM.")
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/harmonogram")
    with baza() as con:
        cur = con.execute("INSERT INTO harmonogram (cel, plan, dni, godzina, utworzyl, utworzono, profil, projekt_id) "
                          "VALUES (?,?,?,?,?,?,?,?)", (cel, plan, ",".join(map(str, d)), godzina, u["login"], teraz_iso(), profil,
                                                     u["projekt"]))
    zapisz_dziennik(request, "harmonogram dodany", "harmonogram %d" % cur.lastrowid,
                    {"cel": cel, "plan": plan, "profil": profil, "dni": [DNI[i - 1] for i in d], "godzina": godzina})
    komunikat(request, "Harmonogram %d zapisany: %s (%s, profil %s), %s o %s. Start nastąpi tylko w oknie ważnej autoryzacji."
              % (cur.lastrowid, cel, plan, plany.PROFILE[profil]["nazwa"], ", ".join(DNI[i - 1] for i in d), godzina))
    return wroc("/harmonogram")


@router.post("/harmonogram/{hid}/{akcja}", dependencies=CSRF)
def harmonogram_zmien(request: Request, hid: int, akcja: str, u=Depends(OPERATOR)):
    with baza() as con:
        h = con.execute("SELECT * FROM harmonogram WHERE id=?", (hid,)).fetchone()
    if h is None or akcja not in ("wlacz", "wylacz", "usun") or (h["projekt_id"] or projekty.DOMYSLNY) != u["projekt"]:
        raise HTTPException(404, "Nie ma takiego harmonogramu.")
    if h["plan"] == "aktywny" and u["rola"] != "administrator":
        komunikat(request, "Harmonogram skanu aktywnego zmienia tylko administrator.", "blad")
        return wroc("/harmonogram")
    with baza() as con:
        if akcja == "usun":
            con.execute("DELETE FROM harmonogram WHERE id=?", (hid,))
        else:
            con.execute("UPDATE harmonogram SET aktywny=? WHERE id=?", (1 if akcja == "wlacz" else 0, hid))
    opis = {"wlacz": "włączony", "wylacz": "wyłączony", "usun": "usunięty"}[akcja]
    zapisz_dziennik(request, "harmonogram " + opis, "harmonogram %d" % hid, {"cel": h["cel"], "plan": h["plan"]})
    komunikat(request, "Harmonogram %d %s." % (hid, opis))
    return wroc("/harmonogram")


@router.post("/skan/stop", dependencies=CSRF)
def skan_stop(request: Request, u=Depends(OPERATOR)):
    if _skan_obcy(u, stan_bezpieczny()) and u["rola_globalna"] != "administrator":
        zapisz_dziennik(request, "zatrzymanie skanu", "kontener gtz-zap", "przebieg innego projektu", "odmowa")
        komunikat(request, "Trwający przebieg należy do innego projektu. Zatrzymać go może administrator.", "blad")
        return wroc("/skan")
    try:
        w = wywolaj("skan_stop", timeout=90)
        zapisz_dziennik(request, "zatrzymanie skanu", "kontener gtz-zap", w)
        komunikat(request, "Polecenie zatrzymania wysłane. Przebieg zostanie oznaczony jako przerwany (niepełny).")
    except BladWykonawcy as e:
        zapisz_dziennik(request, "zatrzymanie skanu", "kontener gtz-zap", str(e), "odmowa")
        komunikat(request, str(e), "blad")
    return wroc("/skan")
