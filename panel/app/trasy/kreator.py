# SPDX-License-Identifier: AGPL-3.0-only
"""Kreator pierwszego uruchomienia (0.17): lista kroków od instalacji do pierwszego raportu, liczona ze stanu.

Kreator niczego nie zapisuje sam: każdy krok prowadzi do istniejącej strony panelu (te same uprawnienia, walidacja
i dziennik). Po wejściu do kreatora sesja pamięta, że administrator przez niego przechodzi, i na innych stronach
pokazuje pasek „Wróć do kreatora”. Krok, którego panel nie może wykonać (lista dozwolonych celów wykonawcy),
podaje polecenie dla administratora serwera.
"""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from .. import plany, projekty, uslugi
from ..db import baza
from .wspolne import ADMIN, CSRF, komunikat, stan_i_synchronizacja, strona, wroc

router = APIRouter()


def kroki(u: dict, st: dict) -> list[dict]:
    pr = u["projekt"]
    with baza() as con:
        konto = con.execute("SELECT totp_sekret FROM uzytkownicy WHERE id=?", (u["id"],)).fetchone()
        inne_projekty = con.execute("SELECT COUNT(*) FROM projekty WHERE id != 1 AND archiwum IS NULL").fetchone()[0]
        zakres = con.execute("SELECT * FROM zakresy WHERE projekt_id=? ORDER BY id DESC LIMIT 1", (pr,)).fetchone()
        przebieg = con.execute("SELECT id, plan, ocena FROM przebiegi WHERE projekt_id=? AND status='zakonczony' "
                               "AND ocena IN ('zakonczony','zakonczony_ostrzezenia') ORDER BY id DESC LIMIT 1", (pr,)).fetchone()
        w_rejestrze = con.execute("SELECT COUNT(*) FROM rejestr WHERE projekt_id=?", (pr,)).fetchone()[0]
    cele = st.get("dozwolone_cele") or []
    lab = st.get("siec") == "gtz-lab" or any("gtz-lab-" in c for c in cele)
    k = []
    blad = st.get("blad")
    k.append({"id": "instalacja", "nazwa": "Instalacja działa", "ok": not blad and bool(st.get("wersja_wykonawcy")),
              "opis": ("Panel nie łączy się z wykonawcą: %s" % blad) if blad else (
                  "Wykonawca %s, silnik %s, %s." % (st.get("wersja_wykonawcy", "?"), st.get("silnik", "?"),
                                                    "laboratorium" if lab else "maszyna audytu (profil „węzeł”)")),
              "link": "/stan", "akcja": "Stan instalacji"})
    k.append({"id": "cele", "nazwa": "Dozwolone cele wykonawcy", "ok": bool(cele),
              "opis": ("%d: %s" % (len(cele), ", ".join(cele[:3]) + (" …" if len(cele) > 3 else ""))) if cele else
              "Lista jest pusta: wykonawca odrzuci każdy skan. Cele ze zgody klienta dopisuje administrator serwera.",
              "polecenie": None if cele else "sudo gaptally cel-dodaj https://aplikacja.klient.pl/"})
    k.append({"id": "konto", "nazwa": "Twoje konto zabezpieczone", "ok": bool(konto and konto["totp_sekret"]),
              "opis": "Logowanie dwuskładnikowe (TOTP) włączone." if konto and konto["totp_sekret"] else
              "Włącz kod z aplikacji (TOTP) dla konta administratora.", "link": "/konto/2fa", "akcja": "Konto i 2FA"})
    k.append({"id": "projekt", "nazwa": "Projekt klienta", "ok": inne_projekty > 0 or pr != projekty.DOMYSLNY,
              "opcjonalny": True,
              "opis": "Bieżący projekt: %s." % (u.get("projekt_nazwa") or "—") if inne_projekty or pr != projekty.DOMYSLNY else
              "Osobny projekt na audyt oddziela cele, autoryzacje i wyniki tego klienta. Można pracować w projekcie domyślnym.",
              "link": "/projekty", "akcja": "Projekty"})
    pliki = plany.odczytaj()
    k.append({"id": "zakres", "nazwa": "Zakres celu", "ok": bool(zakres and pliki["zgodne"]),
              "opis": ("Cel %s, adres %s." % (zakres["nazwa"], zakres["url"])) if zakres else
              "Adres startowy celu, prefiks i wyłączenia ścieżek, których nie wolno dotykać (np. usuwanie, wylogowanie).",
              "link": "/zakres", "akcja": "Zakres"})
    zgody = []
    if zakres:
        zgody = [a for a, zg, _, _ in uslugi.pasujace_autoryzacje("pasywny", zakres["prefiks"], projekt=pr) if zg]
    z_plikiem = [a for a in zgody if a["zalacznik_sha"]]
    k.append({"id": "autoryzacja", "nazwa": "Autoryzacja z plikiem zgody", "ok": bool(z_plikiem),
              "opis": ("Autoryzacja %s w oknie, z plikiem zgody." % z_plikiem[0]["dokument"]) if z_plikiem else
              ("Autoryzacja w oknie jest, ale bez pliku zgody klienta (PDF)." if zgody else
               "Dokument zgody klienta: cel, tryb, okno czasowe, osoba zatwierdzająca; plik PDF dołączony do autoryzacji."),
              "link": "/autoryzacje" if z_plikiem else "/zgoda", "akcja": "Autoryzacje" if z_plikiem else "Przygotuj zgodę"})
    k.append({"id": "skan", "nazwa": "Pierwszy przebieg", "ok": bool(przebieg),
              "opis": ("Przebieg %d (%s) zakończony." % (przebieg["id"], przebieg["plan"])) if przebieg else
              "Zacznij od przebiegu pasywnego w profilu „Szybki” (kilka minut).",
              "link": "/skan?profil=szybki", "akcja": "Skan"})
    k.append({"id": "rejestr", "nazwa": "Raport i rejestr", "ok": w_rejestrze > 0,
              "opis": ("%d pozycji w rejestrze projektu." % w_rejestrze) if w_rejestrze else
              "Przejrzyj alerty raportu i przenieś je do rejestru, gdzie się je ocenia i przypisuje.",
              "link": "/raporty", "akcja": "Raporty"})
    return k


def postep(k: list[dict]) -> dict:
    wymagane = [x for x in k if not x.get("opcjonalny")]
    gotowe = sum(1 for x in wymagane if x["ok"])
    nastepny = next((x for x in k if not x["ok"] and not x.get("opcjonalny")), None)
    # 1.0.2: gdy jest już przebieg i pozycje w rejestrze, panel jest w użyciu: pulpit nie przypomina o kreatorze
    w_uzyciu = all(x["ok"] for x in k if x["id"] in ("skan", "rejestr"))
    return {"gotowe": gotowe, "razem": len(wymagane), "nastepny": nastepny, "koniec": nastepny is None, "w_uzyciu": w_uzyciu}


@router.get("/start", response_class=HTMLResponse)
def kreator(request: Request, u=Depends(ADMIN)):
    st = stan_i_synchronizacja()
    k = kroki(u, st)
    request.session["kreator"] = 1
    return strona(request, "kreator.html", u, st=st, kroki=k, postep=postep(k))


@router.post("/start/zamknij", dependencies=CSRF)
def kreator_zamknij(request: Request, u=Depends(ADMIN)):
    request.session.pop("kreator", None)
    komunikat(request, "Kreator zamknięty. Wrócisz do niego z pulpitu albo pod adresem /start.")
    return wroc("/")
