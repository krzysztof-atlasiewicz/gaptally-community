# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy przebiegów, raportów, porównań i rejestru podatności."""
import json
import os
import datetime as dt
import re
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response
from starlette.datastructures import UploadFile as StarletteUploadFile
from .. import eksport, importy, integracje, moduly, opisy_pl, plany, raport_koncowy, raport_pdf, raport_sla, stan_organizacji, szkolenia, uslugi, zasoby
from .. import cve as cve_mod
from ..bezpieczenstwo import zapisz_dziennik
from ..czas import teraz_iso, teraz_utc
from ..db import baza
from .wspolne import ADMIN, CSRF, OPERATOR, PODGLAD, _moj, _raport_moj, komunikat, stan_i_synchronizacja, strona, stronicowanie, stronicuj, wroc
from .organizacja import _do_jira

router = APIRouter()


@router.get("/przebiegi", response_class=HTMLResponse)
def przebiegi(request: Request, u=Depends(PODGLAD)):
    stan_i_synchronizacja()
    with baza() as con:
        razem = con.execute("SELECT COUNT(*) FROM przebiegi WHERE projekt_id=?", (u["projekt"],)).fetchone()[0]
        st = stronicowanie(request, razem)
        lista = con.execute("SELECT * FROM przebiegi WHERE projekt_id=? ORDER BY id DESC LIMIT ? OFFSET ?",
                            (u["projekt"], st["limit"], st["od"])).fetchall()
    return strona(request, "przebiegi.html", u, lista=lista, stronice=st)


@router.get("/przebiegi/{pid}", response_class=HTMLResponse)
def przebieg(request: Request, pid: int, u=Depends(PODGLAD)):
    st = stan_i_synchronizacja()
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
        a = con.execute("SELECT * FROM autoryzacje WHERE id=?", (p["autoryzacja_id"],)).fetchone() if p else None
    _moj(u, p, "Nie ma takiego przebiegu.")
    log = uslugi.czytaj_log(pid)
    return strona(request, "przebieg.html", u, p=p, a=a, log=log[-20000:],
                  postep=uslugi.postep(p["plan"], log, uslugi.zadania_przebiegu(p)), profile=plany.PROFILE,
                  pliki=json.loads(p["pliki"] or "[]"), trwa=p["status"] == "trwa")


@router.get("/raporty", response_class=HTMLResponse)
def raporty(request: Request, u=Depends(PODGLAD)):
    stan_i_synchronizacja()
    lista, st = stronicuj(request, uslugi.lista_raportow(u["projekt"]))
    return strona(request, "raporty.html", u, lista=lista, stronice=st)


@router.get("/raporty/{rdzen}", response_class=HTMLResponse)
def raport(request: Request, rdzen: str, u=Depends(PODGLAD)):
    _raport_moj(u, rdzen)
    try:
        r = uslugi.wczytaj_raport(rdzen)
        opisy_pl.przetlumacz(r["alerty"])
    except (FileNotFoundError, ValueError):
        raise HTTPException(404, "Nie ma takiego raportu.")
    przebieg_id = next((g.get("przebieg") for g in uslugi.lista_raportow() if g["rdzen"] == rdzen), None)
    return strona(request, "raport.html", u, r=r, przebieg_id=przebieg_id)


@router.get("/raporty/{rdzen}/pdf")
def raport_pdf_pobierz(request: Request, rdzen: str, u=Depends(PODGLAD)):
    if not uslugi.RE_RAPORT.match(rdzen + ".json") or not os.path.exists(os.path.join(uslugi.RAPORTY, rdzen + ".json")):
        raise HTTPException(404, "Nie ma takiego raportu.")
    _raport_moj(u, rdzen)
    dane = raport_pdf.generuj(rdzen, "%s (%s)" % (u["nazwa"], u["login"]))
    zapisz_dziennik(request, "raport PDF", rdzen, {"rozmiar": len(dane)})
    return Response(dane, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="raport-gaptally-zap-%s.pdf"' % rdzen})


@router.get("/pliki/raporty/{nazwa}")
def raport_plik(request: Request, nazwa: str, u=Depends(PODGLAD)):
    if not uslugi.RE_RAPORT.match(nazwa):
        raise HTTPException(404, "Nie ma takiego pliku.")
    _raport_moj(u, nazwa.rsplit(".", 1)[0])
    zapisz_dziennik(request, "pobranie raportu", nazwa)
    # zawsze jako załącznik: raport HTML ZAP zawiera własne skrypty i nie jest wyświetlany w domenie panelu
    return FileResponse(os.path.join(uslugi.RAPORTY, nazwa), filename=nazwa,
                        media_type="application/octet-stream", content_disposition_type="attachment")


@router.post("/raporty/import", dependencies=CSRF)
def raport_import(request: Request, u=Depends(OPERATOR), plik: UploadFile | str | None = File(None),
                  do_rejestru: str = Form(""), ryzyko: int = Form(1)):
    """1.1: raport ZAP zrobiony poza panelem (ZAP Desktop, potok CI, inny audytor), bez uruchamiania skanu;
    rc16: także SARIF (GitHub, Semgrep, Trivy, CodeQL), Nuclei i Burp Suite."""
    if not isinstance(plik, StarletteUploadFile) or not plik.filename:
        komunikat(request, "Wybierz plik raportu (ZAP, SARIF, Nuclei albo Burp).", "blad")
        return wroc("/raporty#import")
    dane = plik.file.read(uslugi.MAKS_RAPORT_ZEWN + 1)
    try:
        w = uslugi.importuj_raport_zap(dane, plik.filename, u["projekt"], u["login"])
    except uslugi.BladRaportu as e:
        zapisz_dziennik(request, "import raportu ZAP odrzucony", plik.filename[:120], str(e)[:500], "odmowa")
        komunikat(request, "Raport odrzucony: %s" % e, "blad")
        return wroc("/raporty#import")
    tekst = "Zaimportowano raport %s (%s, %d alertów, %d wystąpień)." % (w["nazwa_pliku"], w["narzedzie"], w["alerty"], w["wystapienia"])
    if do_rejestru:
        nowe, pom = uslugi.importuj_do_rejestru(w["rdzen"], None, max(0, min(3, ryzyko)), u["login"], u["projekt"])
        w.update(nowe=nowe, pominiete_duplikaty=pom, min_ryzyko=ryzyko)
        tekst += " Do rejestru dodano %d pozycji (pominięto %d już zarejestrowanych)." % (nowe, pom)
    zapisz_dziennik(request, "import raportu ZAP", w["rdzen"], w)
    komunikat(request, tekst)
    return wroc("/rejestr" if do_rejestru else "/raporty/%s" % w["rdzen"])


@router.post("/raporty/{rdzen}/do-rejestru", dependencies=CSRF)
def raport_do_rejestru(request: Request, rdzen: str, u=Depends(OPERATOR), ryzyko: int = Form(1)):
    _raport_moj(u, rdzen)
    przebieg_id = next((g.get("przebieg") for g in uslugi.lista_raportow() if g["rdzen"] == rdzen), None)
    try:
        nowe, pom = uslugi.importuj_do_rejestru(rdzen, przebieg_id, max(0, min(3, ryzyko)), u["login"], u["projekt"])
    except (FileNotFoundError, ValueError):
        raise HTTPException(404, "Nie ma takiego raportu.")
    zapisz_dziennik(request, "import do rejestru", rdzen, {"nowe": nowe, "pominiete_duplikaty": pom, "min_ryzyko": ryzyko})
    komunikat(request, "Dodano %d pozycji do rejestru (pominięto %d już zarejestrowanych)." % (nowe, pom))
    return wroc("/rejestr")


@router.get("/porownanie", response_class=HTMLResponse)
def porownanie(request: Request, u=Depends(PODGLAD), a: str = "", b: str = ""):
    raporty_json = [g["rdzen"] for g in uslugi.lista_raportow(u["projekt"]) if "json" in g["pliki"]]
    if not b and raporty_json:
        b = raporty_json[0]
    if not a and b:
        plan_b = b.rsplit("-", 1)[1]
        starsze = [r for r in raporty_json if r < b]
        a = next((r for r in starsze if r.endswith("-" + plan_b)), starsze[0] if starsze else "")
    wynik = None
    if a and b:
        if a not in raporty_json or b not in raporty_json:
            raise HTTPException(404, "Nie ma takiego raportu.")
        if a == b:
            komunikat(request, "Wybierz dwa różne raporty.", "blad")
        else:
            wynik = uslugi.porownaj(a, b)
    return strona(request, "porownanie.html", u, raporty=raporty_json, wa=a, wb=b, w=wynik)


@router.post("/porownanie/retest", dependencies=CSRF)
def porownanie_retest(request: Request, u=Depends(OPERATOR), a: str = Form(...), b: str = Form(...), niepelny: str = Form("")):
    raporty_json = [g["rdzen"] for g in uslugi.lista_raportow(u["projekt"]) if "json" in g["pliki"]]
    if a not in raporty_json or b not in raporty_json:
        raise HTTPException(404, "Nie ma takiego raportu.")
    try:
        w = uslugi.zapisz_retest(a, b, u["login"], niepelny)
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/porownanie?a=%s&b=%s" % (a, b))
    zapisz_dziennik(request, "retest w rejestrze", "%s -> %s" % (a, b), w)
    komunikat(request, "Retest zapisany: %d pozycji nie wykryto ponownie (zamknij je z dowodem naprawy), %d niezweryfikowanych "
              "(skan nie mógł tego potwierdzić, zostają otwarte), %d otwarto ponownie."
              % (len(w["nie_wykryto"]), len(w["niezweryfikowane"]), len(w["ponownie"])))
    return wroc("/porownanie?a=%s&b=%s" % (a, b))


WALIDACJA = ["do oceny", "potwierdzona", "fałszywy alarm"]


STATUSY = ["otwarta", "w naprawie", "niezweryfikowane", "nie wykryto ponownie", "naprawiona", "odroczona", "zaakceptowana", "zamknięta"]
# etykiety w formularzu (wartość w bazie bez zmian, eksport i API znają te same słowa)
ETYKIETY_STATUSOW = {"zaakceptowana": "zaakceptowana (akceptacja ryzyka)", "odroczona": "odroczona (z nowym terminem)",
                     "nie wykryto ponownie": "nie wykryto ponownie (po reteście)",
                     "niezweryfikowane": "niezweryfikowane (niepełny skan, zostaje otwarta)"}


RYZYKA = ["Wysokie", "Średnie", "Niskie", "Informacyjne"]


SORTOWANIE = {"ryzyko": "CASE ryzyko WHEN 'Wysokie' THEN 0 WHEN 'Średnie' THEN 1 WHEN 'Niskie' THEN 2 ELSE 3 END, id",
               "nr": "id DESC", "alert": "nazwa COLLATE NOCASE, id", "termin": "termin IS NULL, termin, id",
               "walidacja": "walidacja, id", "status": "status, id"}


def _grupy_rejestru(lista) -> list[dict]:
    """1.0.2: widok według reguły – ten sam alert z wielu adresów jako jeden wiersz z liczbą i stanem oceny."""
    kol = {"Wysokie": 0, "Średnie": 1, "Niskie": 2}
    g: dict = {}
    for r in lista:
        k = (r["plugin_id"] or "", r["nazwa"])
        x = g.setdefault(k, {"plugin_id": r["plugin_id"] or "", "nazwa": r["nazwa"], "ryzyko": r["ryzyko"], "ids": [], "do_oceny": 0,
                             "potwierdzone": 0, "falszywe": 0, "zamkniete": 0, "adresy": []})
        x["ids"].append(r["id"])
        if kol.get(r["ryzyko"], 3) < kol.get(x["ryzyko"], 3):
            x["ryzyko"] = r["ryzyko"]
        x["do_oceny"] += r["walidacja"] == "do oceny"
        x["potwierdzone"] += r["walidacja"] == "potwierdzona"
        x["falszywe"] += r["walidacja"] == "fałszywy alarm"
        x["zamkniete"] += r["status"] in uslugi.STATUSY_ZAMKNIETE
        if len(x["adresy"]) < 3:
            x["adresy"].append(r["url"])
    return sorted(g.values(), key=lambda x: (kol.get(x["ryzyko"], 3), -x["do_oceny"], x["nazwa"] or ""))


@router.get("/rejestr", response_class=HTMLResponse)
def rejestr(request: Request, u=Depends(PODGLAD), ryzyko: str = "", status: str = "", walidacja: str = "", szukaj: str = "",
            po_terminie: str = "", widok: str = "", sort: str = "ryzyko", zasob: str = "", akceptacje: str = ""):
    zasoby.przypisz(u["projekt"])
    sql, par = "SELECT * FROM rejestr WHERE projekt_id=?" + zasoby.warunek(u), [u["projekt"]]  # nosec B608 (warunek: liczby z bazy)
    zakres = zasoby.zakres(u)
    zalegle = {r["id"] for r in uslugi.po_terminie(u["projekt"]) if zakres is None or r["zasob_id"] in zakres}
    nazwy_z = zasoby.nazwy(u["projekt"])
    do_przegladu = {r["id"] for r in uslugi.akceptacje_do_przegladu(u["projekt"]) if zakres is None or r["zasob_id"] in zakres}
    if akceptacje:
        sql += " AND id IN (%s)" % ",".join(str(int(i)) for i in do_przegladu) if do_przegladu else " AND 0"
    if zasob == "0":
        sql += " AND COALESCE(zasob_id,0)=0"
    elif zasob.isdigit() and int(zasob) in nazwy_z:
        sql += " AND zasob_id=?"; par.append(int(zasob))  # noqa: E702
    else:
        zasob = ""
    if po_terminie:
        sql += " AND id IN (%s)" % ",".join(str(int(i)) for i in zalegle) if zalegle else " AND 0"
    if ryzyko in RYZYKA:
        sql += " AND ryzyko=?"; par.append(ryzyko)  # noqa: E702
    if status in STATUSY:
        sql += " AND status=?"; par.append(status)  # noqa: E702
    if walidacja in WALIDACJA:
        sql += " AND walidacja=?"; par.append(walidacja)  # noqa: E702
    if szukaj.strip():
        sql += " AND (nazwa LIKE ? OR url LIKE ? OR parametr LIKE ?)"
        par += ["%" + szukaj.strip()[:100] + "%"] * 3
    sort = sort if sort in SORTOWANIE else "ryzyko"
    sql += " ORDER BY " + SORTOWANIE[sort]
    with baza() as con:
        lista = con.execute(sql, par).fetchall()
    razem = len(lista)
    grupy = _grupy_rejestru(lista) if widok == "reguly" else None
    lista, st = stronicuj(request, lista, 50)
    dane_radar = moduly.cve_dane(u["projekt"])
    prio = {r["id"]: moduly.cve_najwyzszy(cve_mod.lista(r["cve"]), dane_radar) for r in lista if r["cve"]}
    return strona(request, "rejestr.html", u, lista=lista, prio=prio, jira=integracje.konfig_jira(u["projekt"]), razem=razem,
                  grupy=grupy, widok="reguly" if grupy is not None else "", sort=sort, stronice=st, WALIDACJA_GRUPY=("potwierdzona", "fałszywy alarm"),
                  do_zgloszenia=len(_do_zgloszenia(u["projekt"])), f={"ryzyko": ryzyko, "status": status, "walidacja": walidacja,
                  "szukaj": szukaj, "po_terminie": bool(po_terminie), "zasob": zasob, "akceptacje": bool(akceptacje)}, ZASOBY=nazwy_z,
                  akceptacje_przeglad=len(do_przegladu), RYZYKA=RYZYKA, STATUSY=STATUSY, WALIDACJA=WALIDACJA,
                  importy=importy.lista(u["projekt"]), zalegle=zalegle, ZAMKNIETE=uslugi.STATUSY_ZAMKNIETE)


@router.post("/rejestr/grupa", dependencies=CSRF)
def rejestr_grupa(request: Request, u=Depends(OPERATOR), plugin_id: str = Form(""), nazwa: str = Form(""), walidacja: str = Form(""),
                  odpowiedzialny: str = Form(""), termin: str = Form(""), uzasadnienie: str = Form(""), zakres: str = Form("do_oceny")):
    """1.0.2: ocena zbiorcza pozycji jednej reguły (bez zmiany statusu: zamknięcie nadal wymaga dowodu dla każdej pozycji)."""
    wroc_do = "/rejestr?widok=reguly"
    if walidacja not in ("", "potwierdzona", "fałszywy alarm") or zakres not in ("do_oceny", "otwarte"):
        raise HTTPException(400, "Niepoprawna wartość.")
    if termin and not re.match(r"^\d{4}-\d{2}-\d{2}$", termin):
        raise HTTPException(400, "Niepoprawna data.")
    if not (walidacja or odpowiedzialny.strip() or termin):
        komunikat(request, "Wybierz ocenę, odpowiedzialnego albo termin.", "blad")
        return wroc(wroc_do)
    if walidacja == "fałszywy alarm" and len(uzasadnienie.strip()) < MIN_UZASADNIENIE:
        komunikat(request, "Fałszywy alarm wymaga uzasadnienia (co najmniej %d znaków): dlaczego i kto o tym zdecydował."
                  % MIN_UZASADNIENIE, "blad")
        return wroc(wroc_do)
    zamkniete = (uslugi.STATUSY_ZAMKNIETE + ("", "", ""))[:3]
    sql = ("SELECT * FROM rejestr WHERE projekt_id=? AND COALESCE(plugin_id,'')=? AND nazwa=? AND status NOT IN (?,?,?) "
           "AND (?='otwarte' OR walidacja='do oceny')")
    par = [u["projekt"], plugin_id, nazwa, *zamkniete, zakres]
    teraz, wpisy = teraz_iso(), []
    with baza() as con:
        pozycje = [dict(r) for r in con.execute(sql, par)]
        for r in pozycje:
            nowe = {"walidacja": walidacja or r["walidacja"], "odpowiedzialny": odpowiedzialny.strip()[:200] or r["odpowiedzialny"],
                    "termin": termin or r["termin"],
                    "uzasadnienie": uzasadnienie.strip()[:4000] if walidacja == "fałszywy alarm" else r["uzasadnienie"]}
            con.execute("UPDATE rejestr SET walidacja=?, odpowiedzialny=?, termin=?, uzasadnienie=?, zmieniono=?, zmienil=? WHERE id=?",
                        (nowe["walidacja"], nowe["odpowiedzialny"], nowe["termin"], nowe["uzasadnienie"], teraz, u["login"], r["id"]))
            zmiany = {k: [r[k], v] for k, v in nowe.items() if r[k] != v}
            if zmiany:
                wpisy.append((r["id"], zmiany))
    for rid, zmiany in wpisy:
        zapisz_dziennik(request, "zmiana pozycji rejestru (zbiorczo)", "pozycja %d" % rid, zmiany)
    komunikat(request, "Zmieniono %d %s reguły „%s”." % (len(pozycje), "pozycję" if len(pozycje) == 1 else "pozycji", nazwa[:80])
              if pozycje else "Brak pozycji do zmiany w tej regule.", "ok" if pozycje else "blad")
    return wroc(wroc_do)


@router.post("/rejestr/import", dependencies=CSRF)
def rejestr_import(request: Request, u=Depends(OPERATOR), paczka: UploadFile | str | None = File(None)):
    """0.14: import paczki wyników modułu (kontrakt gaptally-import/1) do rejestru bieżącego projektu."""
    if not isinstance(paczka, StarletteUploadFile) or not paczka.filename:
        komunikat(request, "Wybierz plik paczki (.zip).", "blad")
        return wroc("/rejestr#import")
    dane = paczka.file.read(importy.MAKS_PACZKA + 1)
    try:
        w = importy.importuj(dane, u["projekt"], u["login"], paczka.filename)
    except importy.BladImportu as e:
        zapisz_dziennik(request, "import paczki odrzucony", paczka.filename[:120], str(e)[:500], "odmowa")
        komunikat(request, "Paczka odrzucona: %s" % e, "blad")
        return wroc("/rejestr#import")
    zapisz_dziennik(request, "import paczki", "import %d" % w["id"], dict(w, projekt=u["projekt_nazwa"]))
    komunikat(request, "Zaimportowano paczkę modułu %s %s: %d nowych pozycji, %d pominiętych duplikatów (SHA-256 %s…)."
              % (w["modul"], w["wersja_modulu"], w["nowe"], w["pominiete"], w["sha256"][:16]))
    return wroc("/rejestr")


@router.get("/rejestr.xlsx")
def rejestr_xlsx(request: Request, u=Depends(PODGLAD)):
    dane = eksport.xlsx(u["projekt"])
    zapisz_dziennik(request, "eksport rejestru XLSX", "rejestr")
    nazwa = "rejestr_podatnosci_%s.xlsx" % teraz_utc().strftime("%Y%m%d-%H%M")
    return Response(dane, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % nazwa})


@router.get("/eksport-danych.zip")
def eksport_danych_zip(request: Request, u=Depends(ADMIN)):
    """rc14: pełny eksport danych projektu (rejestr, historia, dowody, raporty) – zawsze dostępny, bez warunku licencji."""
    from .. import eksport_danych
    dane, info = eksport_danych.zbuduj(u["projekt"])
    zapisz_dziennik(request, "pełny eksport danych", "projekt %d" % u["projekt"], info)
    return Response(dane, media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % eksport_danych.nazwa_pliku(u["projekt"])})


@router.get("/rejestr.csv")
def rejestr_csv(request: Request, u=Depends(PODGLAD)):
    dane = eksport.csv_rejestr(u["projekt"])
    zapisz_dziennik(request, "eksport rejestru CSV", "rejestr")
    nazwa = "rejestr_podatnosci_%s.csv" % teraz_utc().strftime("%Y%m%d-%H%M")
    return Response(dane, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="%s"' % nazwa})


def _do_zgloszenia(projekt: int) -> list:
    with baza() as con:
        return con.execute("SELECT * FROM rejestr WHERE projekt_id=? AND walidacja='potwierdzona' AND jira_klucz IS NULL "
                           "AND status NOT IN ('naprawiona','zamknięta','zaakceptowana') ORDER BY CASE ryzyko WHEN 'Wysokie' THEN 0 "
                           "WHEN 'Średnie' THEN 1 WHEN 'Niskie' THEN 2 ELSE 3 END, id", (projekt,)).fetchall()


@router.get("/rejestr/jira.csv")
def rejestr_jira_csv(request: Request, u=Depends(PODGLAD)):
    lista = _do_zgloszenia(u["projekt"])
    zapisz_dziennik(request, "eksport CSV dla Jira", "rejestr", {"pozycje": len(lista)})
    nazwa = "jira_import_%s.csv" % teraz_utc().strftime("%Y%m%d-%H%M")
    return Response(integracje.jira_csv(lista, uslugi.PANEL_URL), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % nazwa})


@router.post("/rejestr/jira", dependencies=CSRF)
def rejestr_jira_zbiorczo(request: Request, u=Depends(OPERATOR)):
    lista = _do_zgloszenia(u["projekt"])[:50]
    if not lista:
        komunikat(request, "Brak potwierdzonych, otwartych pozycji bez zgłoszenia.", "blad")
        return wroc("/rejestr")
    klucze, bledy = [], []
    for r in lista:
        try:
            klucze.append(_do_jira(request, u, r))
        except ValueError as e:
            bledy.append(str(e))
            if "Brak połączenia" in str(e) or "nie ma skonfigurowanej" in str(e):
                break
    if klucze:
        komunikat(request, "Utworzono %d zgłoszeń w Jira: %s." % (len(klucze), ", ".join(klucze)))
    if bledy:
        komunikat(request, "Nie utworzono %d: %s" % (len(bledy), bledy[0]), "blad")
    return wroc("/rejestr")


@router.post("/rejestr/{rid}/jira", dependencies=CSRF)
def pozycja_jira(request: Request, rid: int, u=Depends(OPERATOR)):
    with baza() as con:
        r = con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone()
    _moj(u, r, "Nie ma takiej pozycji.")
    try:
        klucz = _do_jira(request, u, r)
        komunikat(request, "Zgłoszenie %s utworzone w Jira." % klucz)
    except ValueError as e:
        komunikat(request, str(e), "blad")
    return wroc("/rejestr/%d" % rid)


@router.get("/rejestr/{rid}", response_class=HTMLResponse)
def pozycja(request: Request, rid: int, u=Depends(PODGLAD)):
    with baza() as con:
        r = con.execute("SELECT * FROM rejestr WHERE id=?" + zasoby.warunek(u), (rid,)).fetchone()  # nosec B608
    _moj(u, r, "Nie ma takiej pozycji.")
    zasoby_p = zasoby.nazwy(u["projekt"])
    dane_radar = moduly.cve_dane(u["projekt"])
    lista_cve = [(c, dane_radar.get(c)) for c in cve_mod.lista(r["cve"])]
    return strona(request, "pozycja.html", u, r=r, STATUSY=STATUSY, ETYKIETY=ETYKIETY_STATUSOW, WALIDACJA=WALIDACJA, cve=lista_cve, karta=moduly.cve_karta,
                  jira=integracje.konfig_jira(u["projekt"]), lekcja=moduly.lekcja_dla(r["plugin_id"], r["cwe"], r["nazwa"], r["cve"]),
                  pl=opisy_pl.OPISY.get(str(r["plugin_id"] or "")), ZASOBY=zasoby_p, TYPY_Z=zasoby.TYPY,
                  zasob=zasoby.pobierz(u["projekt"], r["zasob_id"]) if r["zasob_id"] else None,
                  historia=uslugi.historia(rid), pokrycie=uslugi.pokrycie_retestem(rid))


@router.get("/rejestr/{rid}/dowod")
def pozycja_dowod(request: Request, rid: int, u=Depends(PODGLAD)):
    with baza() as con:
        r = con.execute("SELECT * FROM rejestr WHERE id=?" + zasoby.warunek(u), (rid,)).fetchone()  # nosec B608
    _moj(u, r, "Nie ma takiej pozycji.")
    sciezka = uslugi.sciezka_dowodu(r["dowod_plik"])
    if not sciezka:
        raise HTTPException(404, "Pozycja nie ma pliku dowodu.")
    zapisz_dziennik(request, "pobranie dowodu naprawy", "pozycja %d" % rid)
    # zawsze jako załącznik (plik przesłany przez użytkownika nie jest wyświetlany w domenie panelu)
    return FileResponse(sciezka, filename=r["dowod_nazwa"] or os.path.basename(sciezka),
                        media_type="application/octet-stream", content_disposition_type="attachment")


MIN_DOWOD = 10
MIN_UZASADNIENIE = 10


@router.post("/rejestr/{rid}", dependencies=CSRF)
def pozycja_zapisz(request: Request, rid: int, u=Depends(OPERATOR), walidacja: str = Form(...), status: str = Form(...),
                   odpowiedzialny: str = Form(""), termin: str = Form(""), retest: str = Form(""), uwagi: str = Form(""),
                   cve: str | None = Form(None), dowod_naprawy: str | None = Form(None), czas_dodaj: str = Form(""),
                   dowod_plik: UploadFile | str | None = File(None), uzasadnienie: str | None = Form(None),
                   dowod_zatwierdzil: str | None = Form(None), dowod_zakres: str | None = Form(None),
                   dowod_data: str | None = Form(None), akceptacja_do: str | None = Form(None),
                   srodki_kompensacyjne: str | None = Form(None), pokrycie_reczne: str = Form("")):
    if walidacja not in WALIDACJA or status not in STATUSY:
        raise HTTPException(400, "Niepoprawna wartość.")
    for d in (termin, retest, dowod_data or "", akceptacja_do or ""):
        if d and not re.match(r"^\d{4}-\d{2}-\d{2}$", d):
            raise HTTPException(400, "Niepoprawna data.")
    minuty = 0
    if czas_dodaj.strip():
        if not re.match(r"^-?\d{1,4}$", czas_dodaj.strip()) or abs(int(czas_dodaj)) > 1440:
            komunikat(request, "Czas pracy podaj w minutach, najwyżej 1440 naraz (ujemna liczba poprawia pomyłkę).", "blad")
            return wroc("/rejestr/%d" % rid)
        minuty = int(czas_dodaj)
    with baza() as con:
        _moj(u, con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone(), "Nie ma takiej pozycji.")
        przed = dict(con.execute("SELECT walidacja, status, odpowiedzialny, termin, retest, uwagi, cve, dowod_naprawy, dowod_plik, "
                                 "dowod_nazwa, czas_min, zamknieto, uzasadnienie, dowod_zatwierdzil, dowod_zakres, dowod_data, "
                                 "akceptacja_do, srodki_kompensacyjne "
                                 "FROM rejestr WHERE id=?", (rid,)).fetchone() or {})
    plik = nazwa_pliku = None
    if isinstance(dowod_plik, StarletteUploadFile) and dowod_plik.filename:
        try:
            plik, nazwa_pliku = uslugi.zapisz_dowod(dowod_plik.file.read(uslugi.MAKS_DOWOD + 1), dowod_plik.filename)
        except ValueError as e:
            komunikat(request, str(e), "blad")
            return wroc("/rejestr/%d" % rid)
    nowy_dowod = (przed.get("dowod_naprawy") or "") if dowod_naprawy is None else dowod_naprawy.strip()[:4000]
    nowy_plik, nowa_nazwa = (plik, nazwa_pliku) if plik else (przed.get("dowod_plik"), przed.get("dowod_nazwa"))
    def _pole(nowe, klucz, n):
        return (przed.get(klucz) or "") if nowe is None else nowe.strip()[:n]
    nowe_uzas = _pole(uzasadnienie, "uzasadnienie", 4000)
    zatw, zakres, data_d = _pole(dowod_zatwierdzil, "dowod_zatwierdzil", 200), _pole(dowod_zakres, "dowod_zakres", 1000), \
        _pole(dowod_data, "dowod_data", 10)
    zamykana = status in uslugi.STATUSY_ZAMKNIETE and przed.get("status") not in uslugi.STATUSY_ZAMKNIETE
    zmiana_statusu = status != przed.get("status")
    # 1.1/rc14: zamknięcie naprawą wymaga dowodu: opisu albo pliku oraz kto zatwierdził, zakres sprawdzenia i data
    # fałszywy alarm nie ma czego naprawiać: jego zamknięcie wymaga uzasadnienia (niżej), nie dowodu naprawy
    if status in uslugi.STATUSY_Z_DOWODEM and (zamykana or zmiana_statusu) and walidacja != "fałszywy alarm":
        braki = []
        if len(nowy_dowod) < MIN_DOWOD and not nowy_plik:
            braki.append("opis (co najmniej %d znaków) albo plik" % MIN_DOWOD)
        if len(zatw) < 3:
            braki.append("kto zatwierdził")
        if len(zakres) < 3:
            braki.append("zakres sprawdzenia")
        if not data_d:
            braki.append("data sprawdzenia")
        # 1.3.0: brak alertu nie jest dowodem: zamknięcie po pełnym, porównywalnym reteście bez wykrycia
        # albo po ręcznym sprawdzeniu pokrycia, które audytor potwierdza wprost
        pokrycie = uslugi.pokrycie_retestem(rid)
        if not pokrycie and not pokrycie_reczne:
            braki.append("potwierdzenie pokrycia (pełny retest bez wykrycia po ostatnim wykryciu albo zaznaczone sprawdzenie ręczne)")
        if braki:
            komunikat(request, "Status „%s” wymaga dowodu naprawy. Brakuje: %s." % (status, ", ".join(braki)), "blad")
            return wroc("/rejestr/%d#dowod" % rid)
    # rc14: odroczenie, akceptacja ryzyka i fałszywy alarm wymagają uzasadnienia; odroczenie także nowego terminu
    if ((status in uslugi.STATUSY_Z_UZASADNIENIEM and zmiana_statusu)
            or (walidacja == "fałszywy alarm" and przed.get("walidacja") != "fałszywy alarm")) and len(nowe_uzas) < MIN_UZASADNIENIE:
        co = "Fałszywy alarm" if walidacja == "fałszywy alarm" and przed.get("walidacja") != "fałszywy alarm" else "Status „%s”" % status
        komunikat(request, "%s wymaga uzasadnienia (co najmniej %d znaków): dlaczego i kto o tym zdecydował."
                  % (co, MIN_UZASADNIENIE), "blad")
        return wroc("/rejestr/%d#uzasadnienie" % rid)
    akc_do = _pole(akceptacja_do, "akceptacja_do", 10)
    srodki = _pole(srodki_kompensacyjne, "srodki_kompensacyjne", 2000)
    dzis_pl = teraz_utc().astimezone(uslugi.STREFA).strftime("%Y-%m-%d")
    if status == "zaakceptowana" and (zmiana_statusu or akc_do != (przed.get("akceptacja_do") or "")):
        granica = (dt.date.fromisoformat(dzis_pl) + dt.timedelta(days=uslugi.AKCEPTACJA_MAKS_DNI)).isoformat()
        if not akc_do or akc_do <= dzis_pl or akc_do > granica:
            komunikat(request, "Akceptacja ryzyka wymaga daty ważności: po dniu dzisiejszym, najdalej za %d dni. Po tej dacie "
                      "pozycja wróci do obsługi." % uslugi.AKCEPTACJA_MAKS_DNI, "blad")
            return wroc("/rejestr/%d#uzasadnienie" % rid)
    if status == "odroczona" and zmiana_statusu and (not termin or termin <= teraz_utc().astimezone(uslugi.STREFA).strftime("%Y-%m-%d")):
        komunikat(request, "Odroczenie wymaga nowego terminu naprawy w przyszłości.", "blad")
        return wroc("/rejestr/%d#uzasadnienie" % rid)
    zamknieto = teraz_iso() if zamykana else (przed.get("zamknieto") if status in uslugi.STATUSY_ZAMKNIETE else None)
    czas_min = max(0, int(przed.get("czas_min") or 0) + minuty)
    nowe_cve = przed.get("cve") if cve is None else (",".join(cve_mod.wyciagnij(cve)) or None)
    with baza() as con:
        con.execute("UPDATE rejestr SET walidacja=?, status=?, odpowiedzialny=?, termin=?, retest=?, uwagi=?, cve=?, dowod_naprawy=?, "
                    "dowod_plik=?, dowod_nazwa=?, czas_min=?, zamknieto=?, uzasadnienie=?, dowod_zatwierdzil=?, dowod_zakres=?, "
                    "dowod_data=?, akceptacja_do=?, srodki_kompensacyjne=?, zmieniono=?, zmienil=? WHERE id=?",
                    (walidacja, status, odpowiedzialny.strip()[:200], termin or None, retest or None, uwagi.strip()[:4000], nowe_cve,
                     nowy_dowod or None, nowy_plik, nowa_nazwa, czas_min, zamknieto, nowe_uzas or None, zatw or None,
                     zakres or None, data_d or None, akc_do or None, srodki or None, teraz_iso(), u["login"], rid))
    po = {"walidacja": walidacja, "status": status, "odpowiedzialny": odpowiedzialny.strip(), "termin": termin or None,
          "retest": retest or None, "uwagi": uwagi.strip(), "cve": nowe_cve, "dowod_naprawy": nowy_dowod or None,
          "dowod_plik": nowy_plik, "czas_min": czas_min, "uzasadnienie": nowe_uzas or None, "dowod_zatwierdzil": zatw or None,
          "dowod_zakres": zakres or None, "dowod_data": data_d or None, "akceptacja_do": akc_do or None,
          "srodki_kompensacyjne": srodki or None}
    zmiany = {k: [przed.get(k), v] for k, v in po.items() if przed.get(k) != v}
    if zamykana:
        with baza() as con:
            pk = uslugi.pokrycie_retestem(rid) if status in uslugi.STATUSY_Z_DOWODEM else None
            uslugi.obserwuj(con, rid, "decyzja:%s" % teraz_iso(), "zamknięto",
                            "%s; %s" % (status, ("retest %s" % pk["raport"]) if pk else ("sprawdzenie ręczne: " + zakres) if pokrycie_reczne
                                        else (nowe_uzas or "")[:200]), u["login"])
    zapisz_dziennik(request, "zmiana w rejestrze", "pozycja %d" % rid, zmiany)
    komunikat(request, "Pozycja %d zapisana." % rid)
    return wroc("/rejestr/%d" % rid)


@router.get("/rejestr-czas", response_class=HTMLResponse)
def rejestr_czas(request: Request, u=Depends(PODGLAD)):
    """1.1: zestawienie czasu pracy i czasu do zamknięcia (do pomiaru „o ile szybciej niż w arkuszu”)."""
    return strona(request, "rejestr_czas.html", u, z=uslugi.zestawienie_czasu(u["projekt"]))


# ------------------------------------------------------------------ raport miesięczny SLA (1.2.0)
def _plik_sla(d: dict, rozszerzenie: str) -> str:
    return "raport-sla-%s-%s.%s" % (re.sub(r"[^A-Za-z0-9_-]+", "-", d["projekt"]["nazwa"]).strip("-")[:40] or "projekt", d["miesiac"], rozszerzenie)


@router.get("/raport-sla", response_class=HTMLResponse)
def raport_sla_strona(request: Request, u=Depends(PODGLAD), miesiac: str = ""):
    return strona(request, "raport_sla.html", u, d=raport_sla.dane(u["projekt"], miesiac, zasoby.zakres(u)), RYZYKA=raport_sla.RYZYKA)


@router.get("/raport-sla.pdf")
def raport_sla_pdf(request: Request, u=Depends(PODGLAD), miesiac: str = ""):
    d = raport_sla.dane(u["projekt"], miesiac, zasoby.zakres(u))
    dane = raport_sla.pdf(d, "%s (%s)" % (u["nazwa"], u["login"]))
    zapisz_dziennik(request, "raport SLA PDF", "projekt %d" % u["projekt"],
                    {"miesiac": d["miesiac"], "otwarte": d["razem"]["otwarte"], "po_sla": d["razem"]["po_sla"], "rozmiar": len(dane)})
    return Response(dane, media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="%s"' % _plik_sla(d, "pdf")})


@router.get("/raport-sla.csv")
def raport_sla_csv(request: Request, u=Depends(PODGLAD), miesiac: str = ""):
    d = raport_sla.dane(u["projekt"], miesiac, zasoby.zakres(u))
    zapisz_dziennik(request, "przekroczenia SLA CSV", "projekt %d" % u["projekt"], {"miesiac": d["miesiac"], "wierszy": len(d["przekroczenia"])})
    return Response(raport_sla.csv_przekroczen(d), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % _plik_sla(d, "csv")})


@router.post("/raport-sla/ustawienia", dependencies=CSRF)
def raport_sla_ustawienia(request: Request, u=Depends(ADMIN), wysokie: str = Form(""), srednie: str = Form(""),
                          niskie: str = Form(""), informacyjne: str = Form("")):
    przed = raport_sla.ustawienia(u["projekt"])["dni"]
    try:
        po = raport_sla.ustaw(u["projekt"], {"Wysokie": wysokie, "Średnie": srednie, "Niskie": niskie, "Informacyjne": informacyjne},
                              u["login"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/raport-sla#sla")
    zapisz_dziennik(request, "zmiana SLA projektu", "projekt %d" % u["projekt"], {"przed": przed, "po": po})
    komunikat(request, "SLA projektu zapisane.")
    return wroc("/raport-sla")


# ------------------------------------------------------------------ rejestr szkoleń (1.0.0-rc20)
@router.get("/szkolenia", response_class=HTMLResponse)
def szkolenia_strona(request: Request, u=Depends(PODGLAD)):
    return strona(request, "szkolenia.html", u, lista=szkolenia.lista(u["projekt"]), p=szkolenia.podsumowanie(u["projekt"]),
                  kampanie=szkolenia.kampanie(u["projekt"]),
                  GRUPY=szkolenia.GRUPY, RODZAJE=szkolenia.RODZAJE, dzis=szkolenia.dzis())


@router.post("/szkolenia", dependencies=CSRF)
def szkolenie_dodaj(request: Request, u=Depends(OPERATOR), osoba: str = Form(""), grupa: str = Form(""), rodzaj: str = Form(""),
                    temat: str = Form(""), data: str = Form(""), waznosc: str = Form(""), prowadzacy: str = Form(""),
                    dowod_plik: UploadFile | str | None = File(None)):
    plik = nazwa = None
    try:
        if isinstance(dowod_plik, StarletteUploadFile) and dowod_plik.filename:
            plik, nazwa = uslugi.zapisz_dowod(dowod_plik.file.read(uslugi.MAKS_DOWOD + 1), dowod_plik.filename)
        sid = szkolenia.dodaj(u["projekt"], osoba, grupa, rodzaj, temat, data, waznosc, prowadzacy, plik, nazwa, u["login"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/szkolenia#dodaj")
    zapisz_dziennik(request, "szkolenie dodane", "szkolenie %d" % sid,
                    {"osoba": osoba.strip()[:120], "grupa": grupa, "rodzaj": rodzaj, "data": data, "dowod": bool(plik)})
    komunikat(request, "Szkolenie zapisane.")
    return wroc("/szkolenia")


@router.post("/szkolenia/phishing", dependencies=CSRF)
def szkolenia_phishing(request: Request, u=Depends(OPERATOR), plik: UploadFile | str | None = File(None), nazwa: str = Form(""),
                       grupa: str = Form("")):
    if not isinstance(plik, StarletteUploadFile) or not plik.filename:
        komunikat(request, "Wybierz plik wyników kampanii z GoPhish (CSV albo JSON).", "blad")
        return wroc("/szkolenia#phishing")
    try:
        lic = szkolenia.czytaj_gophish(plik.file.read(szkolenia.MAKS_PLIK_PHISHING + 1), plik.filename)
        kid = szkolenia.dodaj_kampanie(u["projekt"], lic, nazwa, grupa, u["login"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/szkolenia#phishing")
    zapisz_dziennik(request, "kampania phishingowa zaimportowana", "kampania %d" % kid,
                    {k: lic[k] for k in ("wyslane", "otwarte", "klikniete", "dane", "zgloszone", "bledy", "zrodlo")})
    komunikat(request, "Kampania zapisana: wysłano %d, kliknięto %d, zgłoszono %d. Panel przechowuje tylko liczby, bez adresów i nazwisk."
              % (lic["wyslane"], lic["klikniete"], lic["zgloszone"]))
    return wroc("/szkolenia#phishing")


@router.post("/szkolenia/phishing/{kid}/usun", dependencies=CSRF)
def szkolenia_phishing_usun(request: Request, kid: int, u=Depends(ADMIN)):
    r = szkolenia.usun_kampanie(u["projekt"], kid)
    if r is None:
        raise HTTPException(404, "Nie ma takiej kampanii.")
    zapisz_dziennik(request, "kampania phishingowa usunięta", "kampania %d" % kid, {"nazwa": r["nazwa"], "wyslane": r["wyslane"]})
    komunikat(request, "Kampania usunięta (zapis w dzienniku zostaje).")
    return wroc("/szkolenia#phishing")


@router.post("/szkolenia/{sid}/usun", dependencies=CSRF)
def szkolenie_usun(request: Request, sid: int, u=Depends(ADMIN)):
    r = szkolenia.usun(u["projekt"], sid)
    if r is None:
        raise HTTPException(404, "Nie ma takiego szkolenia.")
    zapisz_dziennik(request, "szkolenie usunięte", "szkolenie %d" % sid, {"osoba": r["osoba"], "data": r["data"], "temat": r["temat"]})
    komunikat(request, "Wpis szkolenia usunięty (zapis w dzienniku zostaje).")
    return wroc("/szkolenia")


@router.get("/szkolenia/{sid}/dowod")
def szkolenie_dowod(request: Request, sid: int, u=Depends(PODGLAD)):
    with baza() as con:
        r = con.execute("SELECT * FROM szkolenia WHERE id=? AND projekt_id=?", (sid, u["projekt"])).fetchone()
    sciezka = uslugi.sciezka_dowodu(r["dowod_plik"]) if r else None
    if not sciezka:
        raise HTTPException(404, "Szkolenie nie ma pliku dowodu.")
    zapisz_dziennik(request, "pobranie dowodu szkolenia", "szkolenie %d" % sid)
    return FileResponse(sciezka, filename=r["dowod_nazwa"] or os.path.basename(sciezka),
                        media_type="application/octet-stream", content_disposition_type="attachment")


# ------------------------------------------------------------------ wiele projektów naraz (1.0.0-rc19)
@router.get("/organizacja", response_class=HTMLResponse)
def stan_organizacji_strona(request: Request, u=Depends(PODGLAD), od: str = "", do: str = ""):
    return strona(request, "stan_organizacji.html", u, z=stan_organizacji.zestawienie(u["projekty"], od, do))


@router.get("/organizacja.csv")
def stan_organizacji_csv(request: Request, u=Depends(PODGLAD), od: str = "", do: str = ""):
    z = stan_organizacji.zestawienie(u["projekty"], od, do)
    zapisz_dziennik(request, "zestawienie projektów CSV", "", {"projekty": len(z["projekty"]), "od": z["od"], "do": z["do"]})
    return Response(stan_organizacji.csv_bajty(z), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="stan-projektow-%s-%s.csv"' % (z["od"], z["do"])})


# ------------------------------------------------------------------ raport końcowy z audytu (1.0.0-rc3)
@router.get("/raport-koncowy", response_class=HTMLResponse)
def raport_koncowy_strona(request: Request, u=Depends(PODGLAD)):
    return strona(request, "raport_koncowy.html", u, d=raport_koncowy.dane(u["projekt"]), RYZYKA=raport_koncowy.RYZYKA)


@router.post("/raport-koncowy", dependencies=CSRF)
def raport_koncowy_zapisz(request: Request, u=Depends(OPERATOR), tytul: str = Form(""), wnioski: str = Form(""),
                          do_oceny: str = Form("")):
    raport_koncowy.zapisz_ustawienia(u["projekt"], tytul, wnioski, bool(do_oceny), u["login"], teraz_iso())
    zapisz_dziennik(request, "raport końcowy: ustawienia", "projekt %d" % u["projekt"],
                    {"tytul": tytul.strip()[:200], "wnioski_znaki": len(wnioski.strip()), "do_oceny": bool(do_oceny)})
    komunikat(request, "Ustawienia raportu końcowego zapisane.")
    return wroc("/raport-koncowy")


def _plik_raportu_koncowego(request: Request, u: dict, rodzaj: str) -> Response:
    d = raport_koncowy.dane(u["projekt"])
    kto = "%s (%s)" % (u["nazwa"], u["login"])
    dane = raport_koncowy.pdf(d, kto) if rodzaj == "pdf" else raport_koncowy.docx(d, kto)
    nazwa = "raport-koncowy-%s-%s.%s" % (re.sub(r"[^A-Za-z0-9_-]+", "-", d["projekt"]["nazwa"]).strip("-")[:40] or "projekt",
                                         teraz_utc().strftime("%Y%m%d"), rodzaj)
    zapisz_dziennik(request, "raport końcowy " + rodzaj.upper(), "projekt %d" % u["projekt"],
                    {"rozmiar": len(dane), "ustalenia": len(d["ustalenia"])})
    typ = "application/pdf" if rodzaj == "pdf" else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    return Response(dane, media_type=typ, headers={"Content-Disposition": 'attachment; filename="%s"' % nazwa})


@router.get("/raport-koncowy.pdf")
def raport_koncowy_pdf(request: Request, u=Depends(PODGLAD)):
    return _plik_raportu_koncowego(request, u, "pdf")


@router.get("/raport-koncowy.docx")
def raport_koncowy_docx(request: Request, u=Depends(PODGLAD)):
    return _plik_raportu_koncowego(request, u, "docx")
