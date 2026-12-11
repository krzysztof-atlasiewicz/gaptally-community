# SPDX-License-Identifier: AGPL-3.0-only
"""Trasy projektów (członkowie, webhooki, Jira) i użytkowników."""
import json
import re
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from .. import szyfr
from .. import api_tokeny, integracje, ldap_ad, podsumowanie, projekty, sso, uslugi
from ..bezpieczenstwo import HASLO_SSO, NAZWY_RO, ROLE, hash_hasla, logowanie_haslem_dozwolone, ocen_haslo, zapisz_dziennik
from ..czas import teraz_iso
from ..db import baza
from .wspolne import ADMIN, CSRF, PODGLAD, komunikat, strona, wroc

router = APIRouter()


@router.post("/projekt", dependencies=CSRF)
def projekt_przelacz(request: Request, u=Depends(PODGLAD), projekt: int = Form(...), wroc_do: str = Form("/")):
    p = next((x for x in u["projekty"] if x["id"] == projekt), None)
    if p is None:
        zapisz_dziennik(request, "przełączenie projektu", "projekt %d" % projekt, "brak dostępu", "odmowa")
        raise HTTPException(404, "Nie ma takiego projektu.")
    request.session["projekt"] = p["id"]
    zapisz_dziennik(request, "przełączenie projektu", "projekt %d" % p["id"], {"nazwa": p["nazwa"], "rola": p["rola"]})
    komunikat(request, "Bieżący projekt: %s (Twoja rola: %s)." % (p["nazwa"], NAZWY_RO[p["rola"]]))
    # powrót tylko na listy (szczegóły obiektu z poprzedniego projektu dałyby 404)
    cel = "/" + (wroc_do or "/").lstrip("/").split("/", 1)[0].split("?", 1)[0]
    return wroc(cel if re.match(r"^/[a-z-]*$", cel) else "/")


def _projekt_lub_404(pid: int):
    p = projekty.pobierz(pid)
    if p is None:
        raise HTTPException(404, "Nie ma takiego projektu.")
    return p


@router.get("/projekty", response_class=HTMLResponse)
def projekty_lista(request: Request, u=Depends(ADMIN)):
    with baza() as con:
        lista = con.execute(
            "SELECT p.*, (SELECT COUNT(*) FROM czlonkowie c WHERE c.projekt_id=p.id) czlonkow, "
            "(SELECT COUNT(DISTINCT nazwa) FROM zakresy z WHERE z.projekt_id=p.id) celow, "
            "(SELECT COUNT(*) FROM przebiegi b WHERE b.projekt_id=p.id) przebiegow, "
            "(SELECT COUNT(*) FROM rejestr r WHERE r.projekt_id=p.id AND r.status NOT IN ('naprawiona','zamknięta') "
            "AND r.walidacja != 'fałszywy alarm') otwartych FROM projekty p ORDER BY p.archiwum IS NOT NULL, p.id").fetchall()
    return strona(request, "projekty.html", u, lista=lista, prefiksy=projekty.prefiksy)


@router.post("/projekty", dependencies=CSRF)
def projekt_dodaj(request: Request, u=Depends(ADMIN), nazwa: str = Form(...), klient: str = Form(""), opis: str = Form(""),
                  prefiksy: str = Form("")):
    nazwa = nazwa.strip()
    try:
        if not projekty.RE_NAZWA.match(nazwa):
            raise ValueError("Nazwa projektu: 2–60 znaków (litery, cyfry, spacja, . _ -).")
        lista = projekty.waliduj_prefiksy(None, prefiksy)
        with baza() as con:
            if con.execute("SELECT 1 FROM projekty WHERE nazwa=?", (nazwa,)).fetchone():
                raise ValueError("Projekt o tej nazwie już istnieje.")
            pid = con.execute("INSERT INTO projekty (nazwa, klient, opis, prefiksy, utworzyl, utworzono) VALUES (?,?,?,?,?,?)",
                              (nazwa, klient.strip()[:200] or None, opis.strip()[:2000] or None, json.dumps(lista),
                               u["login"], teraz_iso())).lastrowid
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty")
    zapisz_dziennik(request, "projekt utworzony", "projekt %d" % pid, {"nazwa": nazwa, "klient": klient.strip(), "prefiksy": lista})
    komunikat(request, "Projekt %s utworzony. Dodaj członków i przełącz się na projekt, aby wpisać jego cele i autoryzacje." % nazwa)
    return wroc("/projekty/%d" % pid)


@router.get("/projekty/{pid}", response_class=HTMLResponse)
def projekt_szczegoly(request: Request, pid: int, u=Depends(ADMIN)):
    return _strona_projektu(request, pid, u)


def _strona_projektu(request: Request, pid: int, u: dict, nowy_token: dict | None = None):
    p = _projekt_lub_404(pid)
    with baza() as con:
        czl = con.execute("SELECT c.*, k.login, k.nazwa, k.rola rola_konta, k.aktywny FROM czlonkowie c "
                          "JOIN uzytkownicy k ON k.id=c.uzytkownik_id WHERE c.projekt_id=? ORDER BY k.login", (pid,)).fetchall()
        konta = con.execute("SELECT id, login, nazwa, rola FROM uzytkownicy WHERE aktywny=1 AND rola != 'administrator' "
                            "AND id NOT IN (SELECT uzytkownik_id FROM czlonkowie WHERE projekt_id=?) ORDER BY login",
                            (pid,)).fetchall()
        cele_p = con.execute("SELECT nazwa, MAX(id) wersja, prefiks FROM zakresy WHERE projekt_id=? GROUP BY nazwa ORDER BY nazwa",
                             (pid,)).fetchall()
        haki = con.execute("SELECT * FROM webhooki WHERE projekt_id=? ORDER BY id", (pid,)).fetchall()
    return strona(request, "projekt.html", u, p=p, czlonkowie=czl, konta=konta, cele_p=cele_p,
                  pref="\n".join(projekty.prefiksy(p)), haki=haki, jira=integracje.konfig_jira(pid),
                  RODZAJE=integracje.RODZAJE, ZDARZENIA=integracje.ZDARZENIA, maska=integracje.maska,
                  hosty=integracje.hosty_dozwolone(), tokeny=api_tokeny.lista(pid), ZAKRESY_API=api_tokeny.ZAKRESY,
                  nowy_token=nowy_token, POZIOMY=podsumowanie.POZIOMY, konsola=podsumowanie.konfiguracja())


# ------------------------------------------------------------------ konsola globalna (0.16)
@router.post("/projekty/{pid}/konsola", dependencies=CSRF)
def konsola_poziom(request: Request, pid: int, u=Depends(ADMIN), poziom: str = Form(...)):
    p = _projekt_lub_404(pid)
    if poziom not in podsumowanie.POZIOMY:
        raise HTTPException(400, "Nieznany poziom zgody.")
    with baza() as con:
        con.execute("UPDATE projekty SET konsola=? WHERE id=?", (poziom, pid))
    zapisz_dziennik(request, "zgoda na wysyłkę do konsoli", "projekt %d" % pid, {"poziom": [p["konsola"], poziom]})
    komunikat(request, "Wysyłka do konsoli: %s." % podsumowanie.POZIOMY[poziom])
    return wroc("/projekty/%d#konsola" % pid)


@router.get("/projekty/{pid}/podsumowanie.json")
def konsola_podglad(request: Request, pid: int, u=Depends(ADMIN), poziom: str = "stan"):
    """Podgląd dokładnie tej treści, którą węzeł wysłałby do konsoli (pobranie nie wysyła niczego)."""
    _projekt_lub_404(pid)
    if poziom not in ("stan", "ustalenia"):
        raise HTTPException(400, "Poziom podglądu: stan albo ustalenia.")
    dane = podsumowanie.tresc(podsumowanie.zbuduj(pid, poziom))
    zapisz_dziennik(request, "podgląd podsumowania", "projekt %d" % pid, {"poziom": poziom, "rozmiar": len(dane)})
    return Response(dane, media_type="application/json", headers={
        "Content-Disposition": 'attachment; filename="podsumowanie-projekt-%d-%s.json"' % (pid, poziom)})


@router.post("/projekty/{pid}/konsola/wyslij", dependencies=CSRF)
def konsola_wyslij(request: Request, pid: int, u=Depends(ADMIN)):
    p = _projekt_lub_404(pid)
    try:
        w = podsumowanie.wyslij(pid, p["konsola"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d#konsola" % pid)
    except Exception as e:  # noqa: BLE001 – błąd sieci
        zapisz_dziennik(request, "wysyłka do konsoli", "projekt %d" % pid, str(e)[:300], "błąd")
        komunikat(request, "Brak połączenia z konsolą: %s" % str(e)[:200], "blad")
        return wroc("/projekty/%d#konsola" % pid)
    ok = 200 <= w["kod"] < 300
    if ok:
        with baza() as con:
            con.execute("UPDATE projekty SET konsola_wyslano=? WHERE id=?", (teraz_iso(), pid))
    zapisz_dziennik(request, "wysyłka do konsoli", "projekt %d" % pid, dict(w, poziom=p["konsola"]), "ok" if ok else "błąd")
    komunikat(request, "Konsola przyjęła podsumowanie (%d B)." % w["rozmiar"] if ok else
              "Konsola odrzuciła podsumowanie (HTTP %d)." % w["kod"], "ok" if ok else "blad")
    return wroc("/projekty/%d#konsola" % pid)


@router.post("/projekty/{pid}/tokeny", dependencies=CSRF)
def token_utworz(request: Request, pid: int, u=Depends(ADMIN), nazwa: str = Form(...), zakres: str = Form(...),
                 dni: int = Form(90)):
    p = _projekt_lub_404(pid)
    try:
        if p["archiwum"]:
            raise ValueError("Projekt jest zarchiwizowany.")
        tid, token = api_tokeny.utworz(pid, nazwa, zakres, dni, u["login"])
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d#api" % pid)
    zapisz_dziennik(request, "token API utworzony", "token %d" % tid, {"projekt": p["nazwa"], "nazwa": nazwa.strip()[:60],
                                                                    "zakres": zakres, "dni": dni})
    # token tylko w tej odpowiedzi (bez przekierowania i bez zapisu w ciasteczku sesji)
    return _strona_projektu(request, pid, u, nowy_token={"nazwa": nazwa.strip()[:60], "token": token})


@router.post("/projekty/{pid}/tokeny/{tid}/uniewaznij", dependencies=CSRF)
def token_uniewaznij(request: Request, pid: int, tid: int, u=Depends(ADMIN)):
    p = _projekt_lub_404(pid)
    t = api_tokeny.uniewaznij(pid, tid, u["login"])
    if t is None:
        raise HTTPException(404, "Nie ma takiego tokenu.")
    zapisz_dziennik(request, "token API unieważniony", "token %d" % tid, {"projekt": p["nazwa"], "nazwa": t["nazwa"]})
    komunikat(request, "Token %s unieważniony." % t["nazwa"])
    return wroc("/projekty/%d#api" % pid)


@router.post("/projekty/{pid}", dependencies=CSRF)
def projekt_zapisz(request: Request, pid: int, u=Depends(ADMIN), klient: str = Form(""), opis: str = Form(""),
                   prefiksy: str = Form("")):
    p = _projekt_lub_404(pid)
    try:
        lista = projekty.waliduj_prefiksy(pid, prefiksy)
        # istniejące cele i autoryzacje projektu muszą zmieścić się w nowych prefiksach
        with baza() as con:
            adresy = [r[0] for r in con.execute("SELECT prefiks FROM zakresy WHERE projekt_id=? AND id IN "
                                                "(SELECT MAX(id) FROM zakresy GROUP BY nazwa)", (pid,))]
            adresy += [r[0] for r in con.execute("SELECT cel FROM autoryzacje WHERE projekt_id=? AND uniewazniona IS NULL "
                                                 "AND do > ?", (pid, teraz_iso()))]
        poza = sorted({a for a in adresy if lista and not any(a.startswith(x) for x in lista)})
        if poza:
            raise ValueError("Nowe prefiksy nie obejmują adresów, których projekt już używa: %s." % ", ".join(poza[:5]))
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d" % pid)
    przed = {"klient": p["klient"], "opis": p["opis"], "prefiksy": projekty.prefiksy(p)}
    po = {"klient": klient.strip()[:200] or None, "opis": opis.strip()[:2000] or None, "prefiksy": lista}
    with baza() as con:
        con.execute("UPDATE projekty SET klient=?, opis=?, prefiksy=? WHERE id=?", (po["klient"], po["opis"], json.dumps(lista), pid))
    zapisz_dziennik(request, "projekt zmieniony", "projekt %d" % pid, {k: [przed[k], v] for k, v in po.items() if przed[k] != v})
    komunikat(request, "Projekt %s zapisany." % p["nazwa"])
    return wroc("/projekty/%d" % pid)


@router.post("/projekty/{pid}/czlonkowie", dependencies=CSRF)
def projekt_czlonek_dodaj(request: Request, pid: int, u=Depends(ADMIN), uzytkownik: int = Form(...), rola: str = Form(...)):
    p = _projekt_lub_404(pid)
    with baza() as con:
        k = con.execute("SELECT * FROM uzytkownicy WHERE id=?", (uzytkownik,)).fetchone()
    if k is None or rola not in ("operator", "podglad", "wlasciciel") or k["rola"] == "administrator":
        komunikat(request, "Wybierz konto operatora albo podglądu i rolę w projekcie.", "blad")
        return wroc("/projekty/%d" % pid)
    if p["archiwum"]:
        komunikat(request, "Projekt jest zarchiwizowany.", "blad")
        return wroc("/projekty/%d" % pid)
    efekt = rola if projekty.PORZADEK[rola] <= projekty.PORZADEK[k["rola"]] else k["rola"]
    with baza() as con:
        con.execute("INSERT INTO czlonkowie (projekt_id, uzytkownik_id, rola, dodal, dodano) VALUES (?,?,?,?,?) "
                    "ON CONFLICT (projekt_id, uzytkownik_id) DO UPDATE SET rola=excluded.rola, dodal=excluded.dodal, "
                    "dodano=excluded.dodano", (pid, k["id"], rola, u["login"], teraz_iso()))
    zapisz_dziennik(request, "członek projektu dodany", "projekt %d" % pid, {"konto": k["login"], "rola": rola})
    tekst = "Konto %s ma w projekcie %s rolę: %s." % (k["login"], p["nazwa"], NAZWY_RO[rola])
    if efekt != rola:
        tekst += " Rola konta to %s, więc w praktyce obowiązuje %s." % (NAZWY_RO[k["rola"]], NAZWY_RO[efekt])
    komunikat(request, tekst)
    return wroc("/projekty/%d" % pid)


@router.post("/projekty/{pid}/czlonkowie/{uid}/usun", dependencies=CSRF)
def projekt_czlonek_usun(request: Request, pid: int, uid: int, u=Depends(ADMIN)):
    _projekt_lub_404(pid)
    with baza() as con:
        k = con.execute("SELECT login FROM uzytkownicy WHERE id=?", (uid,)).fetchone()
        n = con.execute("DELETE FROM czlonkowie WHERE projekt_id=? AND uzytkownik_id=?", (pid, uid)).rowcount
    if n and k:
        zapisz_dziennik(request, "członek projektu usunięty", "projekt %d" % pid, {"konto": k["login"]})
        komunikat(request, "Konto %s nie jest już członkiem projektu." % k["login"])
    return wroc("/projekty/%d" % pid)


@router.post("/projekty/{pid}/archiwizuj", dependencies=CSRF)
def projekt_archiwizuj(request: Request, pid: int, u=Depends(ADMIN), potwierdzam: str = Form("")):
    p = _projekt_lub_404(pid)
    try:
        if pid == projekty.DOMYSLNY:
            raise ValueError("Projektu domyślnego nie można zarchiwizować.")
        if p["archiwum"]:
            raise ValueError("Projekt jest już zarchiwizowany.")
        if not potwierdzam:
            raise ValueError("Zaznacz potwierdzenie archiwizacji.")
        with baza() as con:
            if con.execute("SELECT COUNT(*) FROM kolejka WHERE projekt_id=? AND status IN ('oczekuje','uruchamianie')",
                           (pid,)).fetchone()[0]:
                raise ValueError("W kolejce czekają starty tego projektu. Anuluj je przed archiwizacją.")
            if con.execute("SELECT COUNT(*) FROM przebiegi WHERE projekt_id=? AND status='trwa'", (pid,)).fetchone()[0]:
                raise ValueError("Trwa przebieg tego projektu.")
            con.execute("UPDATE projekty SET archiwum=? WHERE id=?", (teraz_iso(), pid))
            con.execute("UPDATE harmonogram SET aktywny=0 WHERE projekt_id=?", (pid,))
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d" % pid)
    zapisz_dziennik(request, "projekt zarchiwizowany", "projekt %d" % pid, {"nazwa": p["nazwa"]})
    komunikat(request, "Projekt %s zarchiwizowany: znika z przełącznika, harmonogramy wyłączone, dane zostają w bazie i kopiach."
              % p["nazwa"])
    return wroc("/projekty")


@router.post("/projekty/{pid}/webhooki", dependencies=CSRF)
def webhook_dodaj(request: Request, pid: int, u=Depends(ADMIN), nazwa: str = Form(...), rodzaj: str = Form(...),
                  url: str = Form(...), sekret: str = Form(""), zdarzenia: list[str] = Form([])):
    p = _projekt_lub_404(pid)
    try:
        if p["archiwum"]:
            raise ValueError("Projekt jest zarchiwizowany.")
        nazwa = nazwa.strip()[:60]
        if len(nazwa) < 2:
            raise ValueError("Podaj nazwę webhooka, np. kanał zespołu.")
        if rodzaj not in integracje.RODZAJE:
            raise ValueError("Wybierz rodzaj webhooka.")
        url = integracje.waliduj_url(url, "Adres webhooka")
        zd = [z for z in zdarzenia if z in integracje.ZDARZENIA]
        if not zd:
            raise ValueError("Wybierz co najmniej jedno zdarzenie.")
        if rodzaj == "telegram":
            integracje.waliduj_telegram(url, sekret)
        if rodzaj == "json" and len(sekret.strip()) < 16:
            raise ValueError("Webhook JSON wymaga sekretu podpisu (co najmniej 16 znaków).")
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d#webhooki" % pid)
    with baza() as con:
        wid = con.execute("INSERT INTO webhooki (projekt_id, nazwa, rodzaj, url, sekret, zdarzenia, utworzyl, utworzono) "
                          "VALUES (?,?,?,?,?,?,?,?)", (pid, nazwa, rodzaj, szyfr.szyfruj(url), szyfr.szyfruj(sekret.strip()) or None, json.dumps(zd),
                                                       u["login"], teraz_iso())).lastrowid
    zapisz_dziennik(request, "webhook dodany", "webhook %d" % wid, {"projekt": p["nazwa"], "nazwa": nazwa, "rodzaj": rodzaj,
                                                                   "adres": integracje.maska(url), "zdarzenia": zd})
    komunikat(request, "Webhook %s zapisany. Wyślij wiadomość testową, aby sprawdzić połączenie." % nazwa)
    return wroc("/projekty/%d#webhooki" % pid)


@router.post("/projekty/{pid}/webhooki/{wid}/{akcja}", dependencies=CSRF)
def webhook_zmien(request: Request, pid: int, wid: int, akcja: str, u=Depends(ADMIN)):
    p = _projekt_lub_404(pid)
    with baza() as con:
        w = con.execute("SELECT * FROM webhooki WHERE id=? AND projekt_id=?", (wid, pid)).fetchone()
    if w is None or akcja not in ("test", "wlacz", "wylacz", "usun"):
        raise HTTPException(404, "Nie ma takiego webhooka.")
    if akcja == "test":
        ok, opis = integracje.wyslij_webhook(w, "test", "[GapTally ZAP] Wiadomość testowa",
                                             "Webhook %s projektu %s działa." % (w["nazwa"], p["nazwa"]),
                                             "%s/projekty/%d" % (uslugi.PANEL_URL, pid), p["nazwa"])
        with baza() as con:
            con.execute("UPDATE webhooki SET ostatnio=?, wynik=? WHERE id=?", (teraz_iso(), ("ok, " if ok else "błąd, ") + opis, wid))
        zapisz_dziennik(request, "webhook (test)", "webhook %d" % wid, opis, "ok" if ok else "błąd")
        komunikat(request, "Wiadomość testowa do %s: %s." % (w["nazwa"], "dostarczona (%s)" % opis if ok else "błąd: " + opis),
                  "ok" if ok else "blad")
        return wroc("/projekty/%d#webhooki" % pid)
    with baza() as con:
        if akcja == "usun":
            con.execute("DELETE FROM webhooki WHERE id=?", (wid,))
        else:
            con.execute("UPDATE webhooki SET aktywny=? WHERE id=?", (1 if akcja == "wlacz" else 0, wid))
    opis = {"wlacz": "włączony", "wylacz": "wyłączony", "usun": "usunięty"}[akcja]
    zapisz_dziennik(request, "webhook " + opis, "webhook %d" % wid, {"projekt": p["nazwa"], "nazwa": w["nazwa"]})
    komunikat(request, "Webhook %s %s." % (w["nazwa"], opis))
    return wroc("/projekty/%d#webhooki" % pid)


@router.post("/projekty/{pid}/jira", dependencies=CSRF)
def jira_zapisz(request: Request, pid: int, u=Depends(ADMIN), url: str = Form(...), klucz: str = Form(...),
                typ: str = Form("Bug"), uwierz: str = Form("cloud"), login: str = Form(""), token: str = Form(""),
                priorytet: str = Form(""), termin: str = Form("")):
    p = _projekt_lub_404(pid)
    stary = integracje.konfig_jira(pid)
    try:
        k = integracje.waliduj_jira(url, klucz, typ, uwierz, login)
        token = token.strip()
        if not token and not (stary and stary["token"]):
            raise ValueError("Podaj token API (Jira Cloud) albo osobisty token dostępu (Jira Data Center).")
        if len(token) > 500 or re.search(r"\s", token):
            raise ValueError("Niepoprawny token.")
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/projekty/%d#jira" % pid)
    with baza() as con:
        con.execute("INSERT INTO jira (projekt_id, url, klucz, typ, uwierz, login, token, priorytet, termin, zmienil, zmieniono) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (projekt_id) DO UPDATE SET url=excluded.url, klucz=excluded.klucz, "
                    "typ=excluded.typ, uwierz=excluded.uwierz, login=excluded.login, token=excluded.token, "
                    "priorytet=excluded.priorytet, termin=excluded.termin, zmienil=excluded.zmienil, zmieniono=excluded.zmieniono",
                    (pid, k["url"], k["klucz"], k["typ"], k["uwierz"], k["login"], szyfr.szyfruj(token) if token else stary["token"],
                     1 if priorytet else 0, 1 if termin else 0, u["login"], teraz_iso()))
    zapisz_dziennik(request, "Jira skonfigurowana", "projekt %d" % pid,
                    {"projekt": p["nazwa"], "adres": k["url"], "klucz": k["klucz"], "typ": k["typ"], "uwierzytelnienie": k["uwierz"],
                     "token": "nowy" if token else "bez zmian"})
    komunikat(request, "Jira dla projektu %s zapisana (projekt %s, typ %s). Zgłoszenia tworzy operator przy potwierdzonej "
                       "pozycji rejestru." % (p["nazwa"], k["klucz"], k["typ"]))
    return wroc("/projekty/%d#jira" % pid)


@router.post("/projekty/{pid}/jira/usun", dependencies=CSRF)
def jira_usun(request: Request, pid: int, u=Depends(ADMIN)):
    _projekt_lub_404(pid)
    with baza() as con:
        n = con.execute("DELETE FROM jira WHERE projekt_id=?", (pid,)).rowcount
    if n:
        zapisz_dziennik(request, "Jira odłączona", "projekt %d" % pid)
        komunikat(request, "Konfiguracja Jira i token usunięte. Klucze zgłoszeń w rejestrze zostają.")
    return wroc("/projekty/%d#jira" % pid)


def _do_jira(request: Request, u: dict, r) -> str:
    """Tworzy zgłoszenie dla pozycji rejestru i zapisuje klucz; ValueError z powodem odmowy."""
    if r["jira_klucz"]:
        raise ValueError("Pozycja %d ma już zgłoszenie %s." % (r["id"], r["jira_klucz"]))
    if r["walidacja"] != "potwierdzona":
        raise ValueError("Do Jira trafiają tylko pozycje potwierdzone (pozycja %d: %s)." % (r["id"], r["walidacja"]))
    try:
        klucz, adres = integracje.utworz_zgloszenie(integracje.konfig_jira(u["projekt"]), r, uslugi.PANEL_URL)
    except ValueError as e:
        zapisz_dziennik(request, "zgłoszenie Jira", "pozycja %d" % r["id"], str(e)[:300], "błąd")
        raise
    except Exception as e:  # noqa: BLE001 – błąd sieci
        zapisz_dziennik(request, "zgłoszenie Jira", "pozycja %d" % r["id"], str(e)[:300], "błąd")
        raise ValueError("Brak połączenia z Jira: %s" % str(e)[:200])
    with baza() as con:
        con.execute("UPDATE rejestr SET jira_klucz=?, jira_url=?, zmieniono=?, zmienil=? WHERE id=? AND jira_klucz IS NULL",
                    (klucz, adres, teraz_iso(), u["login"], r["id"]))
    zapisz_dziennik(request, "zgłoszenie Jira", "pozycja %d" % r["id"], {"klucz": klucz, "adres": adres})
    return klucz


@router.get("/uzytkownicy", response_class=HTMLResponse)
def uzytkownicy(request: Request, u=Depends(ADMIN)):
    with baza() as con:
        lista = con.execute("SELECT * FROM uzytkownicy ORDER BY login").fetchall()
        czl = {}
        for c in con.execute("SELECT c.uzytkownik_id, c.rola, p.nazwa FROM czlonkowie c JOIN projekty p ON p.id=c.projekt_id "
                             "WHERE p.archiwum IS NULL ORDER BY p.id"):
            czl.setdefault(c["uzytkownik_id"], []).append((c["nazwa"], c["rola"]))
    return strona(request, "uzytkownicy.html", u, lista=lista, czl=czl, sso_k=sso.opis_konfiguracji(sso.konfig()),
                  ldap_k=ldap_ad.opis_konfiguracji(ldap_ad.konfig()),
                  tylko_admin_haslem=not logowanie_haslem_dozwolone("operator"), HASLO_SSO=HASLO_SSO)


def _sso_id(wartosc: str) -> str | None:
    w = (wartosc or "").strip().lower()
    if not w:
        return None
    if len(w) > 200 or re.search(r"[\s<>\"']", w):
        raise ValueError("Identyfikator SSO: e-mail lub nazwa konta u dostawcy (bez spacji, do 200 znaków).")
    return w


@router.post("/uzytkownicy", dependencies=CSRF)
def uzytkownik_dodaj(request: Request, u=Depends(ADMIN), login: str = Form(...), nazwa: str = Form(...),
                     rola: str = Form(...), haslo: str = Form(""), sso_id: str = Form("")):
    login = login.strip().lower()
    if not re.match(r"^[a-z0-9._-]{3,32}$", login) or rola not in ROLE:
        komunikat(request, "Login: 3–32 znaki (małe litery, cyfry, . _ -); rola z listy.", "blad")
        return wroc("/uzytkownicy")
    try:
        ident = _sso_id(sso_id)
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/uzytkownicy")
    if ident and not haslo:
        if not sso.konfig():
            komunikat(request, "Konto bez hasła wymaga skonfigurowanego logowania SSO.", "blad")
            return wroc("/uzytkownicy")
        zapis_hasla, zmiana = HASLO_SSO, 0
    elif (b := ocen_haslo(haslo, login)):
        komunikat(request, b, "blad")
        return wroc("/uzytkownicy")
    else:
        zapis_hasla, zmiana = hash_hasla(haslo), 1
    try:
        with baza() as con:
            con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono, sso_id) VALUES (?,?,?,?,?,?,?)",
                        (login, nazwa.strip()[:100], rola, zapis_hasla, zmiana, teraz_iso(), ident))
    except Exception:  # noqa: BLE001
        komunikat(request, "Taki login albo identyfikator SSO już istnieje.", "blad")
        return wroc("/uzytkownicy")
    if rola != "administrator" and u["projekt"] > 0:
        with baza() as con:
            nowe_id = con.execute("SELECT id FROM uzytkownicy WHERE login=?", (login,)).fetchone()["id"]
            con.execute("INSERT OR IGNORE INTO czlonkowie (projekt_id, uzytkownik_id, rola, dodal, dodano) VALUES (?,?,?,?,?)",
                        (u["projekt"], nowe_id, rola, u["login"], teraz_iso()))
    zapisz_dziennik(request, "użytkownik dodany", login, {"rola": rola, "projekt": u["projekt_nazwa"], "sso": ident})
    komunikat(request, "Dodano konto %s (%s). %s%s"
              % (login, NAZWY_RO[rola], "Logowanie przez SSO jako %s." % ident if zapis_hasla == HASLO_SSO else
                 "Przy pierwszym logowaniu wymagana zmiana hasła.", "" if rola == "administrator" else
                 " Konto jest członkiem projektu %s; inne projekty dodasz na stronie Projekty." % u["projekt_nazwa"]))
    return wroc("/uzytkownicy")


@router.post("/uzytkownicy/{uid}", dependencies=CSRF)
def uzytkownik_zmien(request: Request, uid: int, u=Depends(ADMIN), rola: str = Form(...), aktywny: str = Form(""),
                     nowe_haslo: str = Form(""), reset_2fa: str = Form(""), sso_id: str = Form("")):
    if rola not in ROLE:
        raise HTTPException(400, "Niepoprawna rola.")
    try:
        ident = _sso_id(sso_id)
    except ValueError as e:
        komunikat(request, str(e), "blad")
        return wroc("/uzytkownicy")
    with baza() as con:
        cel = con.execute("SELECT * FROM uzytkownicy WHERE id=?", (uid,)).fetchone()
        if cel is None:
            raise HTTPException(404, "Nie ma takiego konta.")
        if uid == u["id"] and (rola != "administrator" or not aktywny):
            komunikat(request, "Nie można odebrać sobie roli administratora ani wyłączyć własnego konta.", "blad")
            return wroc("/uzytkownicy")
        zmiany = {}
        if rola != cel["rola"]:
            zmiany["rola"] = [cel["rola"], rola]
        if bool(aktywny) != bool(cel["aktywny"]):
            zmiany["aktywny"] = [bool(cel["aktywny"]), bool(aktywny)]
        con.execute("UPDATE uzytkownicy SET rola=?, aktywny=? WHERE id=?", (rola, 1 if aktywny else 0, uid))
        if ident != cel["sso_id"]:
            if ident and con.execute("SELECT 1 FROM uzytkownicy WHERE sso_id=? AND id != ?", (ident, uid)).fetchone():
                komunikat(request, "Identyfikator SSO %s ma już inne konto." % ident, "blad")
                return wroc("/uzytkownicy")
            if not ident and cel["haslo"] == HASLO_SSO and not nowe_haslo:
                komunikat(request, "Konto bez hasła musi mieć identyfikator SSO (albo nadaj mu hasło).", "blad")
                return wroc("/uzytkownicy")
            # nowy identyfikator: powiązanie z tożsamością ustali się przy następnym logowaniu
            con.execute("UPDATE uzytkownicy SET sso_id=?, sso_podmiot=NULL WHERE id=?", (ident, uid))
            zmiany["sso"] = [cel["sso_id"], ident]
        if reset_2fa and cel["totp_sekret"]:
            con.execute("UPDATE uzytkownicy SET totp_sekret=NULL, totp_krok=0 WHERE id=?", (uid,))
            zmiany["totp"] = "zresetowane przez administratora (nowa konfiguracja przy logowaniu)"
        if nowe_haslo:
            if (b := ocen_haslo(nowe_haslo, cel["login"])):
                komunikat(request, b, "blad")
                return wroc("/uzytkownicy")
            con.execute("UPDATE uzytkownicy SET haslo=?, zmiana_hasla=1, nieudane=0, blokada_do=NULL WHERE id=?",
                        (hash_hasla(nowe_haslo), uid))
            zmiany["haslo"] = "nadane przez administratora (wymagana zmiana)"
    zapisz_dziennik(request, "użytkownik zmieniony", cel["login"], zmiany)
    komunikat(request, "Zapisano konto %s." % cel["login"])
    return wroc("/uzytkownicy")
