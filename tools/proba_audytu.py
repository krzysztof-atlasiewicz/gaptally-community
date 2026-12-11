# SPDX-License-Identifier: AGPL-3.0-only
"""Próba generalna audytu na maszynie w profilu „węzeł” (0.16): cała ścieżka na celu spoza laboratorium.

Uruchomienie na maszynie audytu (panel przez 127.0.0.1), po `sudo gaptally cel-dodaj <adres>`:

    GTZ_HASLO_ADMIN=<hasło> GTZ_CEL=<adres celu> python3 tools/proba_audytu.py [http://127.0.0.1:8095] [--aktywny]

Kroki: zakres celu, autoryzacja z plikiem zgody, przebieg pasywny (profil szybki), opcjonalnie aktywny (profil
szybki), podgląd alertów, przeniesienie do rejestru, raport PDF, eksport rejestru. Z `--moduly` najpierw spis celu
(Rozpoznanie) i badanie dostępności próby stron ze spisu (Dostępność) z raportem i projektem deklaracji.
Korzysta z funkcji tools/e2e.py.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e  # noqa: E402

CEL = os.environ["GTZ_CEL"]
LOGIN = os.environ.get("GTZ_LOGIN", "admin")
e2e.HASLA[LOGIN] = os.environ["GTZ_HASLO_ADMIN"]
AKTYWNY = "--aktywny" in sys.argv
MODULY = "--moduly" in sys.argv      # 1.0.0-rc7: także Rozpoznanie (Harvester) i Dostępność (WCAG)
ZGODA = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n"
         b"trailer<</Root 1 0 R>>\n%%EOF\n")


def przebieg(s, plan, aid):
    dod = {"potwierdzam_aktywny": "1"} if plan == "aktywny" else {}
    _, t = s.post("/skan/start", plan=plan, autoryzacja=aid, potwierdzam="1", profil="szybki", **dod)
    e2e.sprawdz(any("uruchomiony" in k[1] for k in e2e.komunikaty(t)), "start przebiegu %s: %s" % (plan, e2e.komunikaty(t)))
    t0 = time.time()
    e2e.czekaj_na_koniec(s, 3600)
    pid, ocena, kod, opis, _ = e2e.ostatni_przebieg(s)
    e2e.zapisz("     przebieg %d: %.1f min, kod %s, ocena %s: %s" % (pid, (time.time() - t0) / 60, kod, ocena, opis))
    e2e.sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia"), "przebieg %s technicznie zakończony (kod %s)" % (plan, kod))


def _czekaj(s, strona, napis, limit_s=1800):
    t0 = time.time()
    while time.time() - t0 < limit_s:
        time.sleep(3)
        _, t = s.get(strona)
        if napis not in t:
            return t
    return t


def moduly(s, aid):
    _, t = s.get("/rozpoznanie")
    e2e.sprawdz("Uruchom spis" in t, "Rozpoznanie: moduł Harvester zainstalowany")
    nazwa = re.search(r'<select name="cel" required><option value="([^"]+)"', t).group(1)
    _, t = s.post("/rozpoznanie/start", cel=nazwa, autoryzacja=aid, max_zadan="300")
    e2e.sprawdz(any("uruchomiony" in k[1] for k in e2e.komunikaty(t)), "start spisu: %s" % e2e.komunikaty(t))
    t = _czekaj(s, "/rozpoznanie", "Trwa spis")
    m = re.search(r'<a href="/rozpoznanie/(\d+)">\d+</a></td><td>[^<]*</td><td>[^<]*</td>\s*<td>([^<]*)</td>\s*<td>([^<]*)</td>', t)
    e2e.zapisz("     spis: %s; %s" % (m and m.group(2), m and m.group(3)))
    e2e.sprawdz(m and m.group(2) in ("zakończony", "przerwany limitem") and "Żadna strona" not in m.group(3),
                "spis zakończony i pobrał strony celu")
    _, t = s.get("/dostepnosc?cel=" + nazwa)
    e2e.sprawdz("Uruchom badanie" in t, "Dostępność: moduł WCAG zainstalowany")
    import html as _h
    proba = _h.unescape(re.search(r'<textarea name="adresy"[^>]*>([^<]*)</textarea>', t).group(1)).split()
    e2e.zapisz("     próba stron ze spisu: %d" % len(proba))
    for widok in ("komputer", "telefon"):
        _, t = s.post("/dostepnosc/start", cel=nazwa, autoryzacja=aid, adresy=chr(10).join(proba), widok=widok)
        e2e.sprawdz(any("uruchomione" in k[1] for k in e2e.komunikaty(t)), "start badania dostępności (%s)" % widok)
        t = _czekaj(s, "/dostepnosc", "Trwa badanie")
        m = re.search(r'<a href="/dostepnosc/(\d+)">\d+</a></td><td>[^<]*</td><td>[^<]*</td>\s*<td>([^<]*)</td>\s*<td>([^<]*)</td>', t)
        e2e.zapisz("     badanie %s: %s; %s" % (widok, m and m.group(2), m and m.group(3)))
        e2e.sprawdz(m and m.group(2) == "zakończone", "badanie dostępności zakończone (%s)" % widok)
    _, t = s.get("/dostepnosc/%s" % m.group(1))
    e2e.sprawdz("nienaruszone (sumy SHA-256" in t, "dowody badania nienaruszone")
    for plik, poczatek in (("raport.pdf", b"%PDF"), ("deklaracja.html", b"<!DOCTYPE html>")):
        d = s.op.open(e2e.BAZA + "/dostepnosc/" + plik, timeout=300).read()
        e2e.sprawdz(d.startswith(poczatek), "%s (%d B)" % (plik, len(d)))


def main():
    e2e.zapisz("==== próba generalna audytu: %s, cel %s" % (e2e.BAZA, CEL))
    s, t = e2e.zaloguj(LOGIN)
    if "Przed dalszą pracą ustaw własne hasło" in t:   # pierwsze logowanie po gaptally utworz-admina
        nowe = e2e.HASLA[LOGIN] + "x"
        _, t = s.post("/haslo", obecne=e2e.HASLA[LOGIN], nowe=nowe, powtorz=nowe)
        e2e.sprawdz("Hasło zmienione" in t, "wymuszona zmiana hasła startowego")
        e2e.HASLA[LOGIN] = nowe
        print("NOWE_HASLO=" + nowe)
        s, t = e2e.zaloguj(LOGIN)
    _, t = s.post("/zakres", url=CEL, prefiks="", wylaczenia="")
    e2e.sprawdz("zapisany do obu planów" in t, "zakres celu zapisany: %s" % e2e.komunikaty(t))
    _, t = e2e.post_plik(s, "/autoryzacje", {"cel": CEL, "tryb": "aktywny" if AKTYWNY else "pasywny",
                                             "od": e2e.lokalnie(-5), "do": e2e.lokalnie(300),
                                             "dokument": "PROBA/%d" % int(time.time()), "zatwierdzil": "Próba generalna",
                                             "kontakt": "—"}, {"zgoda": ("zgoda-proba.pdf", ZGODA, "application/pdf")})
    e2e.sprawdz("zapisana" in t, "autoryzacja z plikiem zgody: %s" % e2e.komunikaty(t))
    _, t = s.get("/autoryzacje")
    aid = max(int(x) for x in re.findall(r'id="aut-(\d+)"', t))
    if MODULY:
        moduly(s, aid)
    przebieg(s, "pasywny", aid)
    if AKTYWNY:
        przebieg(s, "aktywny", aid)
    _, t = s.get("/raporty")
    rdzen = re.search(r'href="/raporty/([0-9-]+-\w+)">Alerty</a>', t).group(1)
    _, t = s.get("/raporty/" + rdzen)
    alerty = re.findall(r'data-l="Ryzyko"><span class="ryz (\S+)">', t)
    e2e.zapisz("     raport %s: %d alertów" % (rdzen, len(alerty)))
    e2e.sprawdz(len(alerty) > 0, "alerty w raporcie")
    _, t = s.post("/raporty/%s/do-rejestru" % rdzen, ryzyko="1")
    e2e.sprawdz(any("Dodano" in k[1] or "już" in k[1] for k in e2e.komunikaty(t)), "alerty w rejestrze: %s" % e2e.komunikaty(t))
    r = s.op.open(e2e.BAZA + "/raporty/%s/pdf" % rdzen, timeout=300)
    pdf = r.read()
    e2e.sprawdz(pdf.startswith(b"%PDF") and len(pdf) > 5000, "raport PDF (%d B)" % len(pdf))
    r = s.op.open(e2e.BAZA + "/rejestr.xlsx", timeout=120)
    e2e.sprawdz(r.status == 200 and r.read(2) == b"PK", "eksport rejestru XLSX")
    ok = sum(1 for w, _ in e2e.WYNIKI if w)
    e2e.zapisz("==== WYNIK: %d/%d kontroli OK" % (ok, len(e2e.WYNIKI)))
    sys.exit(0 if ok == len(e2e.WYNIKI) else 1)


if __name__ == "__main__":
    main()
