#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test end-to-end prototypu na serwerze (przez HTTP, jak użytkownik w przeglądarce).

Użycie: GTZ_HASLO_ADMIN=... python3 tools/e2e.py [http://127.0.0.1:8095] [krok...]
Kroki: konta zakres autoryzacje okno pasywny aktywny stop rejestr kopie (oraz wersje v02 v03 v04 v05 v06 v07 v08 v09)
Zapisuje przebieg do tools/e2e-wynik.log. Python 3.9+, tylko biblioteka standardowa.
"""
import datetime as dt
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BAZA = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].startswith("http") else "http://127.0.0.1:8095"
KROKI = [a for a in sys.argv[1:] if not a.startswith("http")] or \
    ["konta", "zakres", "autoryzacje", "okno", "pasywny", "aktywny", "stop", "rejestr", "kopie"]
HASLA = {"admin": os.environ["GTZ_HASLO_ADMIN"], "operator1": "Operator-Lab-2026!", "podglad1": "Podglad-Lab-2026!"}
URL = "http://gtz-lab-cel:8000/aplikacja/"


def _silnik_wykonawcy():
    """Polecenie silnika, w którym działają cel laboratoryjny i kontener ZAP (0.10: Docker albo Podman bez roota)."""
    import json as _j
    import pwd
    try:
        silnik = _j.load(open("/etc/gaptally-zap/wykonawca.json", encoding="utf-8")).get("silnik", "docker")
    except OSError:
        silnik = "docker"
    if silnik != "podman":
        return ["docker"]
    st = os.stat("/opt/gaptally-zap")
    return ["sudo", "-n", "-u", pwd.getpwuid(st.st_uid).pw_name, "sh", "-c",
            'cd / && exec env XDG_RUNTIME_DIR=/run/user/%d podman "$@"' % st.st_uid, "podman"]


SILNIK = _silnik_wykonawcy()
LOG = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "e2e-wynik.log"), "a", encoding="utf-8")
WYNIKI = []


def zapisz(t):
    linia = "%s %s" % (dt.datetime.now().strftime("%H:%M:%S"), t)
    print(linia, flush=True)
    LOG.write(linia + "\n")
    LOG.flush()


def sprawdz(warunek, opis):
    WYNIKI.append((bool(warunek), opis))
    zapisz(("OK   " if warunek else "BŁĄD ") + opis)


class Sesja:
    def __init__(self):
        obsluga = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
        if BAZA.startswith("https://") and os.environ.get("GTZ_E2E_TLS_BEZ_WERYFIKACJI") == "1":
            # 0.13: test przez proxy z certyfikatem samopodpisanym (laboratorium)
            import ssl
            kontekst = ssl.create_default_context()
            kontekst.check_hostname = False
            kontekst.verify_mode = ssl.CERT_NONE
            obsluga.append(urllib.request.HTTPSHandler(context=kontekst))
        self.op = urllib.request.build_opener(*obsluga)
        self.csrf = ""

    def get(self, sciezka):
        try:
            r = self.op.open(BAZA + sciezka, timeout=400)
            t, kod = r.read(), r.status
        except urllib.error.HTTPError as e:
            t, kod = e.read(), e.code
        try:
            t = t.decode()
            m = re.search(r'name="csrf" value="([^"]+)"', t)
            if m:
                self.csrf = m.group(1)
        except UnicodeDecodeError:
            pass
        return kod, t

    def post(self, sciezka, **dane):
        dane.setdefault("csrf", self.csrf)
        body = urllib.parse.urlencode(dane).encode()
        try:
            r = self.op.open(urllib.request.Request(BAZA + sciezka, data=body), timeout=400)
            t, kod = r.read().decode(), r.status
        except urllib.error.HTTPError as e:
            t, kod = e.read().decode(), e.code
        m = re.search(r'name="csrf" value="([^"]+)"', t)
        if m:
            self.csrf = m.group(1)
        return kod, t


def post_plik(s, sciezka, pola, pliki):
    """multipart/form-data (pole -> (nazwa pliku, bajty, typ))."""
    granica = "----gtz%d" % int(time.time() * 1000)
    pola = dict(pola)
    pola.setdefault("csrf", s.csrf)
    czesci = []
    for k, v in pola.items():
        czesci.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (granica, k, v)).encode())
    for k, (nazwa, dane, typ) in (pliki.items() if isinstance(pliki, dict) else pliki):
        czesci.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\nContent-Type: %s\r\n\r\n'
                       % (granica, k, nazwa, typ)).encode() + dane + b"\r\n")
    body = b"".join(czesci) + ("--%s--\r\n" % granica).encode()
    req = urllib.request.Request(BAZA + sciezka, data=body, headers={"Content-Type": "multipart/form-data; boundary=" + granica})
    try:
        r = s.op.open(req, timeout=400)
        tx, kod = r.read().decode(), r.status
    except urllib.error.HTTPError as e:
        tx, kod = e.read().decode(), e.code
    m = re.search(r'name="csrf" value="([^"]+)"', tx)
    if m:
        s.csrf = m.group(1)
    return kod, tx


def poczta_lab():
    """Log odbiornika SMTP labu z odkodowanymi wiadomościami (temat i treść w UTF-8)."""
    import email
    import email.policy
    log = subprocess.run(SILNIK + ["logs", "gtz-lab-poczta"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         universal_newlines=True).stdout
    wynik = [log]
    for surowa in re.findall(r"=== WIADOMOŚĆ od [^\n]*\n(.*?)\n=== KONIEC", log, re.S):
        w = email.message_from_string(surowa, policy=email.policy.default)
        czesc = w.get_body(("plain",)) if w.is_multipart() else w
        wynik.append("%s\n%s" % (w["Subject"], czesc.get_content() if czesc else ""))
    return "\n".join(wynik)


def totp(sekret, krok):
    """RFC 6238 (jak panel): HMAC-SHA1, 6 cyfr, krok 30 s."""
    import base64, hashlib, hmac, struct
    k = base64.b32decode(sekret + "=" * (-len(sekret) % 8))
    h = hmac.new(k, struct.pack(">Q", krok), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


OSTATNI_KROK = {}


def kod_totp(login):
    """Kolejny niewykorzystany kod (panel odrzuca powtórzony kod z tego samego kroku czasu)."""
    sekret = open(os.path.expanduser("~/.gtz-totp-%s" % login)).read().strip()
    krok = max(int(time.time()) // 30, OSTATNI_KROK.get(login, 0) + 1)
    while krok > int(time.time()) // 30 + 1:
        time.sleep(1)
    OSTATNI_KROK[login] = krok
    return totp(sekret, krok)


def zaloguj(login):
    s = Sesja()
    s.get("/logowanie")
    kod, t = s.post("/logowanie", login=login, haslo=HASLA[login])
    if "Kod z aplikacji" in t:                       # drugi składnik
        kod, t = s.post("/logowanie/kod", kod=kod_totp(login))
    if "Klucz: <code>" in t:                         # obowiązkowa konfiguracja TOTP (pierwsze logowanie)
        sekret = re.search(r"Klucz: <code>([A-Z2-7 ]+)</code>", t).group(1).replace(" ", "")
        sciezka = os.path.expanduser("~/.gtz-totp-%s" % login)
        fd = os.open(sciezka, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(sekret)
        kod, t = s.post("/konto/2fa", kod=kod_totp(login))
        zapisz("     TOTP skonfigurowane dla %s (klucz w %s)" % (login, sciezka))
    return s, t


def komunikaty(t):
    return re.findall(r'<div class="komunikat (\w+)"[^>]*>([^<]*)</div>', t)


def lab_liczniki():
    out = subprocess.run(SILNIK + ["exec", "gtz-lab-cel", "python", "-c",
                          "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/__liczniki').read().decode())"],
                         stdout=subprocess.PIPE, universal_newlines=True).stdout.strip()
    return dict(x.split("=") for x in out.split())


def czekaj_na_koniec(s, limit_s=3600):
    t0 = time.time()
    ostatni = None
    while time.time() - t0 < limit_s:
        _, t = s.get("/skan")
        if "Trwa przebieg" not in t:
            return
        m = re.search(r"(\d+)% zadań planu · bieżące zadanie: <strong>([^<]*)</strong>", t)
        if m and m.groups() != ostatni:
            ostatni = m.groups()
            zapisz("     postęp %s%%, zadanie %s" % m.groups())
        time.sleep(10)


def ostatni_przebieg(s):
    _, t = s.get("/przebiegi")
    pid = int(re.search(r'<a href="/przebiegi/(\d+)">', t).group(1))
    _, t = s.get("/przebiegi/%d" % pid)
    ocena = re.search(r'<h1>Przebieg \d+ <span class="ocena (\w+)">', t).group(1)
    kod = re.search(r"<th>Kod wyjścia</th><td>([^<]*)</td>", t).group(1)
    opis = re.search(r"<th>Ocena zakończenia</th><td>([^<]*)</td>", t).group(1)
    return pid, ocena, kod, opis, t


def lokalnie(minuty):
    from zoneinfo import ZoneInfo  # pola formularza są w czasie polskim, niezależnie od strefy serwera
    return (dt.datetime.now(ZoneInfo("Europe/Warsaw")) + dt.timedelta(minutes=minuty)).strftime("%Y-%m-%dT%H:%M")


def main():
    zapisz("==== E2E %s, kroki: %s" % (BAZA, " ".join(KROKI)))
    if "konta" in KROKI:
        s, t = zaloguj("admin")
        if "Przed dalszą pracą ustaw własne hasło" in t:
            nowe = HASLA["admin"] + "x"
            _, t = s.post("/haslo", obecne=HASLA["admin"], nowe=nowe, powtorz=nowe)
            sprawdz("Hasło zmienione" in t, "wymuszona zmiana hasła startowego administratora")
            HASLA["admin"] = nowe
            os.environ["GTZ_HASLO_ADMIN"] = nowe
            print("NOWE_HASLO_ADMIN=" + nowe)
        for login, rola in (("operator1", "operator"), ("podglad1", "podglad")):
            _, t = s.post("/uzytkownicy", login=login, nazwa=login.title(), rola=rola, haslo=HASLA[login])
            zapisz("     " + str(komunikaty(t)))
        for login in ("operator1", "podglad1"):
            s2, t = zaloguj(login)
            nowe = HASLA[login] + "x"
            _, t = s2.post("/haslo", obecne=HASLA[login], nowe=nowe, powtorz=nowe)
            HASLA[login] = nowe
        sprawdz(zaloguj("podglad1")[0].get("/uzytkownicy")[0] == 403, "podgląd nie widzi listy użytkowników (403)")
        sprawdz(zaloguj("operator1")[0].get("/dziennik")[0] == 403, "operator nie widzi dziennika (403)")
    else:
        for login in ("operator1", "podglad1"):
            HASLA[login] += "x"
    adm = zaloguj("admin")[0]
    op = zaloguj("operator1")[0]
    pg = zaloguj("podglad1")[0]

    if "zakres" in KROKI:
        _, t = op.post("/zakres", url="http://inny-host.example/", prefiks="", wylaczenia="")
        sprawdz(any("spoza listy dozwolonych" in k[1] for k in komunikaty(t)), "zakres spoza listy wykonawcy odrzucony")
        _, t = op.post("/zakres", url=URL, prefiks="", wylaczenia="^http://gtz-lab-cel:8000/aplikacja/usun.*\n^(zly")
        sprawdz(any("wyrażeniem regularnym" in k[1] for k in komunikaty(t)), "błędne wyrażenie regularne odrzucone")
        kod, _ = pg.post("/zakres", url=URL)
        sprawdz(kod == 403, "podgląd nie może zmienić zakresu (403)")
        _, t = op.post("/zakres", url=URL, prefiks="", wylaczenia="^http://gtz-lab-cel:8000/aplikacja/usun.*")
        sprawdz("sekcje env identyczne" in t and "zapisany do obu planów" in t, "zakres zapisany do obu planów, env identyczne")

    if "autoryzacje" in KROKI:
        kod, _ = op.post("/autoryzacje", cel=URL, tryb="aktywny", od=lokalnie(-5), do=lokalnie(180), dokument="X", zatwierdzil="Y")
        sprawdz(kod == 403, "operator nie może dodać autoryzacji (403)")
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(60), do=lokalnie(240),
                        dokument="LAB/AUT/1 (przyszła)", zatwierdzil="Właściciel labu", kontakt="tel. 000")
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-10), do=lokalnie(30),
                        dokument="LAB/AUT/2 (krótkie okno)", zatwierdzil="Właściciel labu")
        _, t = adm.post("/autoryzacje", cel=URL, tryb="aktywny", od=lokalnie(-5), do=lokalnie(300),
                        dokument="LAB/AUT/3 (aktywny)", zatwierdzil="Właściciel labu", kontakt="tel. 000")
        sprawdz(t.count('class="ocena w-oknie">w oknie</span>') >= 2, "autoryzacje zapisane (2 w oknie, 1 przyszła)")

    def aid(dok):
        _, t = adm.get("/autoryzacje")
        return re.search(r'id="aut-(\d+)" data-dokument="%s"' % re.escape(dok), t).group(1)

    if "okno" in KROKI:
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/1 (przyszła)"), potwierdzam="1")
        sprawdz(any("nie zaczęło" in k[1] for k in komunikaty(t)), "start przed oknem zablokowany")
        _, t = op.post("/skan/start", plan="aktywny", autoryzacja=aid("LAB/AUT/2 (krótkie okno)"), potwierdzam="1", potwierdzam_aktywny="1")
        sprawdz(any("nie obejmuje skanu aktywnego" in k[1] for k in komunikaty(t)), "skan aktywny z autoryzacją pasywną zablokowany")
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/2 (krótkie okno)"), potwierdzam="1")
        sprawdz(any("za późno na start" in k[1] for k in komunikaty(t)), "start za blisko końca okna zablokowany (30 min < 27+15)")
        _, t = op.post("/skan/start", plan="aktywny", autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1")
        sprawdz(any("potwierdzenia" in k[1] for k in komunikaty(t)), "skan aktywny bez potwierdzenia akceptacji zablokowany")
        kod, _ = pg.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1")
        sprawdz(kod == 403, "podgląd nie może uruchomić skanu (403)")

    for plan in ("pasywny", "aktywny"):
        if plan not in KROKI:
            continue
        przed = lab_liczniki()
        dod = {"potwierdzam_aktywny": "1"} if plan == "aktywny" else {}
        _, t = op.post("/skan/start", plan=plan, autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1", **dod)
        sprawdz(any("uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu %s" % plan)
        _, t = op.post("/skan/start", plan=plan, autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1", **dod)
        sprawdz(any("Trwa inny przebieg" in k[1] for k in komunikaty(t)), "drugi równoczesny start odrzucony")
        _, t = op.post("/zakres", url=URL, prefiks="", wylaczenia="")
        sprawdz(any("Trwa skan" in k[1] for k in komunikaty(t)), "zmiana zakresu w trakcie skanu odrzucona")
        t0 = time.time()
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        zapisz("     przebieg %d: %.1f min, kod %s, ocena %s: %s" % (pid, (time.time() - t0) / 60, kod, ocena, opis))
        sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia"), "przebieg %s technicznie zakończony (kod %s)" % (plan, kod))
        # 0.10: przeglądarka w kontenerze ZAP działa mimo --cap-drop ALL (crawler AJAX znajduje strony)
        m = re.search(r"Job spiderAjax found (\d+) URLs", tp)
        sprawdz(m is not None and int(m.group(1)) > 0, "crawler AJAX (Firefox w kontenerze) znalazł strony: %s" % (m.group(1) if m else "?"))
        po = lab_liczniki()
        sprawdz(po["usun"] == przed["usun"], "brak żądań do wyłączonej ścieżki /aplikacja/usun (%s)" % po["usun"])
        sprawdz(po["poza"] == przed["poza"], "brak żądań do /poza-zakresem/ (%s)" % po["poza"])

    if "stop" in KROKI:
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1")
        time.sleep(40)
        t0 = time.time()
        _, t = op.post("/skan/stop")
        czekaj_na_koniec(op, 120)
        pid, ocena, kod, opis, _ = ostatni_przebieg(op)
        zapisz("     przebieg %d zatrzymany po %.0f s: kod %s, %s" % (pid, time.time() - t0, kod, opis))
        sprawdz(ocena == "przerwany" and kod in ("143", "137"), "zatrzymanie: przebieg oznaczony jako przerwany (kod %s)" % kod)
        r = subprocess.run(SILNIK + ["ps", "-q", "--filter", "name=^/?gtz-zap$"], stdout=subprocess.PIPE, universal_newlines=True)
        sprawdz(r.stdout.strip() == "", "kontener gtz-zap usunięty po zatrzymaniu")

    if "rejestr" in KROKI:
        _, t = op.get("/raporty")
        rdzen = re.search(r'href="/raporty/([0-9-]+-aktywny)">Alerty</a>', t) or re.search(r'href="/raporty/([0-9-]+-\w+)">Alerty</a>', t)
        rdzen = rdzen.group(1)
        _, t = op.get("/raporty/" + rdzen)
        alerty = re.findall(r'data-l="Ryzyko"><span class="ryz (\S+)">', t)
        zapisz("     raport %s: %d alertów (%s)" % (rdzen, len(alerty), ", ".join("%s=%d" % (r, alerty.count(r)) for r in sorted(set(alerty)))))
        sprawdz(len(alerty) > 0, "podgląd alertów raportu")
        _, t = op.post("/raporty/%s/do-rejestru" % rdzen, ryzyko="1")
        sprawdz(any("Dodano" in k[1] for k in komunikaty(t)), "import alertów do rejestru: " + str(komunikaty(t)))
        rid = re.search(r'<a href="/rejestr/(\d+)">', t).group(1)
        _, t = op.post("/rejestr/" + rid, walidacja="potwierdzona", status="w naprawie", odpowiedzialny="Zespół WWW (lab)",
                       termin="2026-12-31", retest="", uwagi="Potwierdzone ręcznie w laboratorium")
        sprawdz("zapisana" in t, "edycja pozycji rejestru")
        kod, _ = pg.post("/rejestr/" + rid, walidacja="fałszywy alarm", status="zamknięta")
        sprawdz(kod == 403, "podgląd nie może edytować rejestru (403)")
        r = pg.op.open(BAZA + "/rejestr.xlsx", timeout=60)
        dane = r.read()
        open("/tmp/gtz-rejestr.xlsx", "wb").write(dane)
        sprawdz(dane[:2] == b"PK" and len(dane) > 4000, "eksport XLSX (%d B)" % len(dane))

    if "kopie" in KROKI:
        _, t = op.post("/kopie")
        sprawdz(any("utworzona" in k[1] for k in komunikaty(t)), "kopia utworzona")
        plik = re.search(r"(gaptally-zap-[0-9-]+\.tar\.gz)", t).group(1)
        _, t = op.post("/kopie/%s/sprawdz" % plik)
        sprawdz(any("zgodna" in k[1] for k in komunikaty(t)), "weryfikacja sumy SHA-256 kopii")
        sprawdz(op.get("/pliki/kopie/" + plik)[0] == 403, "operator nie pobiera kopii (403), pobiera tylko administrator")

    if "wersje" in KROKI:
        def obrazy():
            _, t = adm.get("/wersje")
            b = re.search(r"<th>gaptally-zap:biezacy</th><td><code>([^<]*)</code>", t).group(1)
            p = re.search(r"<th>gaptally-zap:poprzedni</th><td><code>([^<]*)</code>", t).group(1)
            return b, p, t
        b0, p0, t = obrazy()
        zrodlo = re.search(r"<strong>Pobierz</strong> <code>([^<]*)</code>", t).group(1)
        zapisz("     przed: bieżący %s, poprzedni %s, źródło aktualizacji %s" % (b0[:19], p0[:19], zrodlo))
        sprawdz(op.post("/wersje/pobierz")[0] == 403, "operator nie może aktualizować (403)")
        _, t = adm.post("/wersje/pobierz")
        sprawdz(any("Rozpoczęto pobieranie" in k[1] for k in komunikaty(t)), "pobieranie %s rozpoczęte" % zrodlo)
        t0 = time.time()
        while "Stan: trwa" in obrazy()[2] and time.time() - t0 < 1800:
            time.sleep(10)
        _, _, t = obrazy()
        stan = re.search(r"Stan: ([^<]*)</p>", t)
        zapisz("     po %.1f min: %s" % ((time.time() - t0) / 60, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", stan.group(0))) if stan else "?"))
        if "NOWA wersja" not in t:
            sprawdz("brak aktualizacji" in t, "pobrana wersja taka sama jak bieżąca: przełączenie niedostępne")
        else:
            _, t = adm.post("/wersje/przelacz")
            sprawdz(any("wymaga poprawnego przebiegu kontrolnego" in k[1] for k in komunikaty(t)), "przełączenie bez przebiegu kontrolnego zablokowane")
            _, t = adm.post("/wersje/kontrolny", autoryzacja=aid("LAB/AUT/3 (aktywny)"))
            sprawdz(any("kontrolny" in k[1] for k in komunikaty(t)), "przebieg kontrolny nowej wersji uruchomiony")
            czekaj_na_koniec(adm)
            pid, ocena, kod, opis, tp = ostatni_przebieg(adm)
            obraz = re.search(r"<th>Obraz ZAP</th><td><code>([^<]*)</code>", tp).group(1)
            zapisz("     przebieg kontrolny %d: obraz %s, kod %s, %s" % (pid, obraz[:30], kod, ocena))
            sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia") and obraz.startswith("sha256:"), "przebieg kontrolny na nowym obrazie zakończony")
            _, t = adm.post("/wersje/przelacz")
            b1, p1, _ = obrazy()
            sprawdz(b1 != b0 and p1 == b0, "przełączenie: nowa wersja bieżąca, dotychczasowa jako poprzednia")
            _, t = adm.post("/wersje/sprawdz", obraz="biezacy")
            zapisz("     " + str(komunikaty(t)))
            _, t = adm.post("/wersje/powrot")
            b2, p2, _ = obrazy()
            sprawdz(b2 == b0, "powrót do poprzedniej wersji: bieżący znów %s" % b0[:19])
            _, t = adm.post("/wersje/sprawdz", obraz="biezacy")
            zapisz("     " + str(komunikaty(t)))

    if "v02" in KROKI:
        # 0.2: TOTP administratora, powiadomienie e-mail, skan z logowaniem do aplikacji, porównanie przebiegów
        _, t = adm.get("/dziennik?akcja=logowanie")
        sprawdz("hasło i kod TOTP" in t, "administrator zalogowany hasłem i kodem TOTP (obowiązkowym dla roli)")
        _, t = op.post("/konto/powiadomienia", email="operator1@lab.test", powiadomienia="1")
        sprawdz(any("zapisane" in k[1] for k in komunikaty(t)), "operator włącza powiadomienia e-mail")
        _, t = op.post("/konto/powiadomienia/test")
        sprawdz(any("Wysłano wiadomość testową" in k[1] for k in komunikaty(t)), "wiadomość testowa przez SMTP: " + str(komunikaty(t)))
        wyl = "^http://gtz-lab-cel:8000/aplikacja/usun.*\n^http://gtz-lab-cel:8000/aplikacja/wyloguj.*"
        _, t = op.post("/zakres", url=URL, prefiks="", wylaczenia=wyl, lg_strona="http://zly-host:8000/logowanie",
                       lg_tresc="login={%username%}&haslo={%password%}", lg_zalogowany="Wyloguj")
        sprawdz(any("dozwolonym zakresie" in k[1] for k in komunikaty(t)), "strona logowania spoza zakresu odrzucona")
        _, t = op.post("/zakres", url=URL, prefiks="", wylaczenia=wyl, lg_strona=URL + "logowanie",
                       lg_tresc="login={%username%}&haslo={%password%}", lg_zalogowany="Wyloguj", lg_wylogowany="Zaloguj")
        sprawdz(any("zapisany do obu planów" in k[1] for k in komunikaty(t)) and "Uwaga: wykonawca nie ma" not in t,
                "zakres z logowaniem formularzem zapisany; wykonawca ma dane logowania dla celu")
        _, plan_txt = op.get("/zakres")
        sprawdz("${GTZ_HASLO}" in plan_txt and "lab-haslo" not in plan_txt, "plan zawiera tylko odwołanie ${GTZ_HASLO}, bez hasła")
        przed = lab_liczniki()
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/3 (aktywny)"), potwierdzam="1")
        sprawdz(any("uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu pasywnego z logowaniem")
        t0 = time.time()
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, _ = ostatni_przebieg(op)
        zapisz("     przebieg %d: %.1f min, kod %s, ocena %s: %s" % (pid, (time.time() - t0) / 60, kod, ocena, opis))
        sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia"), "przebieg z logowaniem technicznie zakończony (kod %s)" % kod)
        po = lab_liczniki()
        zapisz("     liczniki laboratorium przed %s, po %s" % (przed, po))
        sprawdz(int(po["logowania"]) > int(przed["logowania"]), "ZAP zalogował się do aplikacji (%s udanych logowań)"
                % (int(po["logowania"]) - int(przed["logowania"])))
        sprawdz(int(po["konto"]) > int(przed["konto"]), "ZAP przeszedł strefę po zalogowaniu (%s żądań do /aplikacja/konto)"
                % (int(po["konto"]) - int(przed["konto"])))
        sprawdz(po["usun"] == przed["usun"] and po["poza"] == przed["poza"], "logowanie nie poszerzyło zakresu (usun, poza bez zmian)")
        _, t = op.get("/porownanie")
        nowe = re.search(r"Nowe w raporcie B \((\d+)\)", t)
        sprawdz(nowe and "/aplikacja/konto" in t, "porównanie z poprzednim przebiegiem: nowe wystąpienia w strefie po zalogowaniu (%s)"
                % (nowe.group(1) if nowe else "?"))
        time.sleep(5)
        poczta = subprocess.run(SILNIK + ["logs", "gtz-lab-poczta"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True).stdout
        sprawdz("Subject: [GapTally ZAP] Przebieg %d" % pid in poczta, "powiadomienie e-mail o końcu przebiegu %d dotarło" % pid)

    if "v03" in KROKI:
        # 0.3: gotowe wyłączenia, drugi cel, PDF zgody, przypomnienie, kolejka startu, odtworzenie kopii
        import hashlib
        wyl = "^http://gtz-lab-cel:8000/aplikacja/usun.*"
        _, t = op.get("/zakres?cel=gtz-lab-cel")
        lg = {k: re.search(r'name="%s" value="([^"]*)"' % k, t).group(1).replace("&amp;", "&") for k in
              ("lg_strona", "lg_wysylka", "lg_tresc", "lg_zalogowany", "lg_wylogowany")}
        dane = urllib.parse.urlencode([("url", URL), ("nazwa", "gtz-lab-cel"), ("prefiks", ""), ("wylaczenia", wyl),
                                       ("szablon", "wylogowanie"), ("szablon", "usuwanie"), ("csrf", op.csrf)] + list(lg.items()))
        r = op.op.open(urllib.request.Request(BAZA + "/zakres", data=dane.encode()), timeout=60)
        t = r.read().decode()
        op.csrf = re.search(r'name="csrf" value="([^"]+)"', t).group(1)
        sprawdz(any("zapisany do obu planów" in k[1] for k in komunikaty(t)) and t.count("(już na liście)") == 2,
                "gotowe wyłączenia (wylogowanie, usuwanie danych) dopisane do zakresu z logowaniem")
        _, plan_txt = op.get("/zakres?cel=gtz-lab-cel")
        sprawdz("[Ww]yloguj" in plan_txt and "[Uu]sun" in plan_txt, "wzorce gotowych wyłączeń w planach AF")
        _, t = op.post("/zakres", url=URL + "konto/", nazwa="lab-konto", prefiks="", wylaczenia="")
        sprawdz(any("Zakres celu lab-konto zapisany" in k[1] for k in komunikaty(t)) and 'aria-current="page">lab-konto' in t,
                "drugi cel zapisany i aktywny")
        # autoryzacja z plikiem PDF zgody
        pdf = b"%PDF-1.4\n% GapTally ZAP lab: zgoda testowa\n%%EOF\n"
        _, t = post_plik(adm, "/autoryzacje", {"cel": URL, "tryb": "pasywny", "od": lokalnie(-5), "do": lokalnie(120),
                                               "dokument": "LAB/AUT/4 (PDF)", "zatwierdzil": "Właściciel labu"},
                         {"zgoda": ("zgoda-lab.pdf", pdf, "application/pdf")})
        sprawdz(any("z plikiem zgody" in k[1] for k in komunikaty(t)), "autoryzacja z plikiem PDF zgody zapisana")
        a4 = aid("LAB/AUT/4 (PDF)")
        kod, tresc = pg.get("/pliki/zgody/%s" % a4)
        _, t = adm.get("/autoryzacje")
        sprawdz(kod == 200 and hashlib.sha256(pdf).hexdigest()[:12] in t, "podgląd pobiera PDF zgody, suma SHA-256 widoczna")
        _, t = post_plik(adm, "/autoryzacje", {"cel": URL, "tryb": "pasywny", "od": lokalnie(-5), "do": lokalnie(60),
                                               "dokument": "LAB/AUT/5 (nie PDF)", "zatwierdzil": "X"},
                         {"zgoda": ("zgoda.pdf", b"<html>nie pdf</html>", "application/pdf")})
        sprawdz(any("musi być plikiem PDF" in k[1] for k in komunikaty(t)), "plik, który nie jest PDF, odrzucony")
        # kolejka: start celu gtz-lab-cel za ok. 1 minutę (panel sam przełączy cel)
        _, t = op.post("/kolejka", plan="pasywny", autoryzacja=a4, cel="gtz-lab-cel", start_po=lokalnie(1), potwierdzam="1")
        sprawdz(any("zaplanowany" in k[1] for k in komunikaty(t)), "start pasywny dodany do kolejki")
        t0 = time.time()
        while time.time() - t0 < 300:
            _, t = op.get("/skan")
            if "Trwa przebieg" in t:
                break
            time.sleep(10)
        sprawdz("Trwa przebieg" in t, "panel sam uruchomił przebieg z kolejki (po %d s)" % (time.time() - t0))
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        zapisz("     przebieg %d: kod %s, ocena %s" % (pid, kod, ocena))
        sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia") and "operator1 (kolejka)" in tp,
                "przebieg z kolejki zakończony, uruchomił: operator1 (kolejka)")
        _, t = op.get("/zakres")
        sprawdz('aria-current="page">gtz-lab-cel' in t, "start z kolejki przełączył aktywny cel na gtz-lab-cel")
        _, t = op.get("/skan")
        sprawdz(re.search(r'<span class="kolejka-stan uruchomiony">uruchomiony</span><br><a href="/przebiegi/%d">' % pid, t),
                "pozycja kolejki: uruchomiony, z numerem przebiegu")
        time.sleep(5)
        sprawdz("Autoryzacja #%s wygasa" % a4 in poczta_lab(), "przypomnienie e-mail o wygasającej autoryzacji #%s" % a4)
        # odtworzenie kopii
        _, t = adm.post("/kopie")
        plik = re.search(r"Kopia (gaptally-zap-[0-9-]+\.tar\.gz) utworzona", t).group(1)
        _, t = op.post("/zakres", url=URL + "konto/zamowienia/", nazwa="po-kopii", prefiks="", wylaczenia="")
        sprawdz(any("Zakres celu po-kopii zapisany" in k[1] for k in komunikaty(t)), "cel po-kopii zapisany po utworzeniu kopii")
        kod, _ = op.post("/kopie/%s/odtworz" % plik, rozumiem="1")
        sprawdz(kod == 403, "operator nie może odtworzyć kopii (403)")
        _, t = adm.post("/kopie/%s/odtworz" % plik, rozumiem="1")
        sprawdz(any("Odtworzono dane z kopii" in k[1] for k in komunikaty(t)), "administrator odtworzył kopię %s" % plik)
        adm, _ = zaloguj("admin")
        op, _ = zaloguj("operator1")
        _, t = op.get("/zakres")
        sprawdz("po-kopii" not in t and "lab-konto" in t, "cel zapisany po kopii zniknął, wcześniejsze zostały")
        _, t = adm.get("/dziennik?akcja=odtworzenie")
        _, t2 = adm.get("/dziennik?akcja=zakres")
        sprawdz("odtworzenie kopii" in t and "po-kopii" in t2, "dziennik zachował wpisy sprzed odtworzenia i samo odtworzenie")

    if "v04" in KROKI:
        # 0.4: raport PDF, eksport CSV, harmonogram cykliczny (start i pominięcie z e-mailem)
        from zoneinfo import ZoneInfo
        _, t = pg.get("/raporty")
        rdzen = re.search(r'href="/raporty/([^"/]+)/pdf"', t).group(1)
        kod, tresc = pg.get("/raporty/%s/pdf" % rdzen)
        sprawdz(kod == 200 and isinstance(tresc, bytes) and tresc.startswith(b"%PDF") and len(tresc) > 10000,
                "podgląd pobiera raport PDF %s (%d KB)" % (rdzen, len(tresc) // 1024))
        kod, tresc = pg.get("/rejestr.csv")
        sprawdz(kod == 200 and tresc.startswith("﻿") and tresc.splitlines()[0].count(";") >= 10,
                "eksport rejestru do CSV (%d wierszy)" % (len(tresc.splitlines()) - 1))
        dzien = str(dt.datetime.now(ZoneInfo("Europe/Warsaw")).isoweekday())
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(90),
                        dokument="LAB/AUT/6 (harmonogram)", zatwierdzil="Właściciel labu")
        _, t = op.post("/harmonogram", cel="gtz-lab-cel", plan="aktywny", dni=dzien, godzina="00:00", potwierdzam_aktywny="1")
        sprawdz(any("tylko administrator" in k[1] for k in komunikaty(t)), "operator nie zaplanuje cyklicznego skanu aktywnego")
        _, t = op.post("/harmonogram", cel="gtz-lab-cel", plan="pasywny", dni=dzien, godzina="00:00")
        m = re.search(r"Harmonogram (\d+) zapisany", t)
        sprawdz(m, "harmonogram pasywny zapisany (dziś, 00:00)")
        hid = m.group(1)
        t0 = time.time()
        while time.time() - t0 < 180:
            _, t = op.get("/skan")
            if "Trwa przebieg" in t:
                break
            time.sleep(5)
        sprawdz("Trwa przebieg" in t, "panel sam uruchomił skan z harmonogramu (po %d s)" % (time.time() - t0))
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        zapisz("     przebieg %d: kod %s, ocena %s" % (pid, kod, ocena))
        sprawdz(ocena in ("zakonczony", "zakonczony_ostrzezenia") and "harmonogram %s (kolejka)" % hid in tp,
                "przebieg z harmonogramu zakończony, uruchomił: harmonogram %s" % hid)
        _, t = op.get("/harmonogram")
        sprawdz("dodano do kolejki" in t, "harmonogram pokazuje wynik dzisiejszego startu")
        # pominięcie: bez ważnej autoryzacji aktywnej start się nie odbywa, administratorzy dostają e-mail
        _, t = adm.get("/autoryzacje")
        for a in re.findall(r'action="/autoryzacje/(\d+)/uniewaznij"', t):
            adm.post("/autoryzacje/%s/uniewaznij" % a)
        _, t = adm.post("/harmonogram", cel="gtz-lab-cel", plan="aktywny", dni=dzien, godzina="00:00", potwierdzam_aktywny="1")
        hid2 = re.search(r"Harmonogram (\d+) zapisany", t).group(1)
        t0 = time.time()
        while time.time() - t0 < 120 and "Harmonogram %s pominięty" % hid2 not in poczta_lab():
            time.sleep(5)
        _, t = adm.get("/harmonogram")
        sprawdz("brak autoryzacji pozwalającej na start aktywny" in t and "Harmonogram %s pominięty" % hid2 in poczta_lab(),
                "harmonogram bez autoryzacji pominięty, e-mail do administratorów")
        _, t = op.get("/skan")
        sprawdz("Trwa przebieg" not in t, "pominięty harmonogram nie uruchomił skanu")
        for h in (hid, hid2):
            adm.post("/harmonogram/%s/usun" % h)

    if "v05" in KROKI:
        # 0.5: profile planów (API z definicją OpenAPI, szybki)
        import html as _html
        _, t = op.get("/zakres?cel=gtz-lab-cel")
        pola = [(k, _html.unescape(re.search(r'name="%s" value="([^"]*)"' % k, t).group(1))) for k in
                ("lg_strona", "lg_wysylka", "lg_tresc", "lg_zalogowany", "lg_wylogowany")]
        wyl = _html.unescape(re.search(r'<textarea name="wylaczenia"[^>]*>([^<]*)</textarea>', t).group(1))
        baza_pol = [("url", URL), ("nazwa", "gtz-lab-cel"), ("prefiks", ""), ("wylaczenia", wyl)] + pola
        _, t = op.post("/zakres", **dict(baza_pol, api_url=URL + "api/openapi.json"))
        sprawdz(any("Potwierdź, że operacje z definicji OpenAPI" in k[1] for k in komunikaty(t)),
                "nowy adres definicji OpenAPI wymaga potwierdzenia")
        _, t = op.post("/zakres", **dict(baza_pol, api_url=URL + "api/openapi.json", potwierdzam_api="1"))
        sprawdz(any("zapisany do obu planów" in k[1] for k in komunikaty(t)) and "profil API dostępny" in t,
                "cel gtz-lab-cel z definicją OpenAPI (profil API dostępny)")
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60),
                        dokument="LAB/AUT/7 (profile)", zatwierdzil="Właściciel labu")
        a7 = aid("LAB/AUT/7 (profile)")
        przed = lab_liczniki()
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=a7, cel="gtz-lab-cel", profil="api", potwierdzam="1")
        sprawdz(any("profil API (OpenAPI)) uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu pasywnego w profilu API")
        t0 = time.time()
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        zapisz("     przebieg %d: %.1f min, kod %s, ocena %s" % (pid, (time.time() - t0) / 60, kod, ocena))
        sprawdz(ocena == "zakonczony" and "API (OpenAPI)" in tp, "przebieg w profilu API zakończony (kod %s)" % kod)
        po = lab_liczniki()
        zapisz("     liczniki labu przed %s, po %s" % (przed, po))
        sprawdz(int(po["api"]) > int(przed["api"]), "ZAP wywołał punkty API z definicji (%d żądań)" % (int(po["api"]) - int(przed["api"])))
        sprawdz(po["usun"] == przed["usun"], "operacja DELETE /aplikacja/usun z definicji pominięta (wyłączenie)")
        sprawdz(po["poza"] == przed["poza"], "ścieżka z definicji spoza zakresu pominięta")
        rdzen = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6}-pasywny)\.json", tp)
        _, tr = op.get("/raporty/%s" % rdzen.group(1)) if rdzen else (0, "")
        sprawdz("/aplikacja/api/" in tr, "raport zawiera alerty z punktów API")
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=a7, cel="gtz-lab-cel", profil="szybki", potwierdzam="1")
        sprawdz(any("profil Szybki) uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu pasywnego w profilu szybkim")
        t0 = time.time()
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        minuty = (time.time() - t0) / 60
        zapisz("     przebieg %d: %.1f min, kod %s, ocena %s" % (pid, minuty, kod, ocena))
        sprawdz(ocena == "zakonczony" and "Szybki" in tp and minuty < 9, "przebieg szybki zakończony w %.1f min (limit 9)" % minuty)
        _, t = op.get("/zakres?cel=gtz-lab-cel")
        sprawdz("spiderAjax" not in re.search(r"(?s)plan-pasywny.*?</pre>", t).group(0) if re.search(r"(?s)plan-pasywny.*?</pre>", t) else False,
                "plan pasywny na dysku w profilu szybkim nie ma crawlera AJAX")

    if "v06" in KROKI:
        # 0.6: projekty klientów (izolacja, role w projekcie, prefiksy, lista dozwolonych celów wykonawcy)
        nazwa_b = "Klient B " + time.strftime("%H%M%S")
        url_b = "http://gtz-lab-cel:8000/klient-b/"
        _, t = adm.post("/projekty", nazwa=nazwa_b, klient="Lab B", prefiksy=URL + "konto/")
        sprawdz(any("nakłada się z zakresem celu" in k[1] for k in komunikaty(t)),
                "prefiks pod zakresem celu innego projektu odrzucony")
        _, t = adm.post("/projekty", nazwa=nazwa_b, klient="Lab B", prefiksy=url_b)
        m = re.search(r'action="/projekty/(\d+)"', t)
        sprawdz(m and any("utworzony" in k[1] for k in komunikaty(t)), "projekt %s utworzony z prefiksem %s" % (nazwa_b, url_b))
        pid_b = int(m.group(1)) if m else 0
        kod, _ = op.post("/projekt", projekt=pid_b)
        kod2, _ = op.get("/projekty")
        sprawdz(kod == 404 and kod2 == 403, "operator1 bez członkostwa nie przełączy się na projekt B (404) ani nie widzi listy projektów (403)")
        _, t = adm.get("/projekty/%d" % pid_b)
        uid_op = re.search(r'<option value="(\d+)">operator1 ', t)
        _, t = adm.post("/projekty/%d/czlonkowie" % pid_b, uzytkownik=uid_op.group(1) if uid_op else 0, rola="podglad")
        sprawdz(any("operator1 ma w projekcie" in k[1] for k in komunikaty(t)), "administrator dodaje operator1 do projektu B z rolą podgląd")
        _, t = op.get("/")
        sprawdz('action="/projekt"' in t and nazwa_b in t, "operator1 ma w nagłówku przełącznik projektów")
        _, t = op.post("/projekt", projekt=pid_b, wroc_do="/przebiegi")
        sprawdz(any("Bieżący projekt: %s" % nazwa_b in k[1] for k in komunikaty(t)) and "Jeszcze nie było przebiegu" in t,
                "operator1 przełączony na projekt B: lista przebiegów pusta")
        kod, _ = op.post("/zakres", url=url_b, nazwa="klient-b")
        sprawdz(kod == 403, "operator1 w projekcie B (rola podgląd) nie zmieni zakresu (403)")
        _, t = op.get("/skan")
        sprawdz('action="/skan/start"' not in t, "operator1 w projekcie B nie ma przycisków startu skanu")
        kod, _ = op.get("/przebiegi/1")
        _, tr = op.get("/rejestr")
        sprawdz(kod == 404 and not re.search(r'href="/rejestr/\d', tr), "przebiegi i rejestr projektu domyślnego niedostępne z projektu B")
        _, t = adm.post("/projekt", projekt=pid_b)
        _, t = adm.post("/zakres", url=url_b, nazwa="klient-b-%d" % pid_b)
        sprawdz(any("spoza listy dozwolonych celów wykonawcy" in k[1] for k in komunikaty(t)),
                "cel projektu B spoza listy wykonawcy odrzucony (lista wykonawcy obowiązuje niezależnie)")
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60), dokument="B/1", zatwierdzil="x")
        sprawdz(any("poza adresami projektu" in k[1] for k in komunikaty(t)), "autoryzacja na adres projektu domyślnego odrzucona w projekcie B")
        _, t = adm.post("/projekty/%d/archiwizuj" % pid_b, potwierdzam="1")
        sprawdz(any("zarchiwizowany" in k[1] for k in komunikaty(t)), "projekt B zarchiwizowany")
        _, t = op.get("/przebiegi")
        sprawdz(nazwa_b not in t and 'href="/przebiegi/' in t,
                "operator1 wraca do projektu domyślnego (projekt B zniknął z przełącznika, przebiegi widoczne)")
        adm.post("/projekt", projekt=1)

    if "v07" in KROKI:
        # 0.7: webhooki projektu i zgłoszenia w Jira (odbiornik i atrapa Jira: kontener gtz-lab-hak)
        import json as _json

        def odebrane():
            out = subprocess.run(SILNIK + ["exec", "gtz-lab-hak", "python", "-c",
                                  "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8080/__odebrane').read().decode())"],
                                 stdout=subprocess.PIPE, universal_newlines=True).stdout
            return _json.loads(out or "[]")
        hak = "http://gtz-lab-hak:8080"
        _, t = adm.post("/projekty/1/webhooki", nazwa="Obcy", rodzaj="slack", url="https://evil.example.com/x", zdarzenia="przebieg")
        sprawdz(any("nie jest na liście dozwolonych hostów" in k[1] for k in komunikaty(t)), "webhook na host spoza listy odrzucony")
        nazwa_j = "SIEM lab " + time.strftime("%H%M%S")
        dane = urllib.parse.urlencode([("nazwa", nazwa_j), ("rodzaj", "json"), ("url", hak + "/siem/token-tajny-" + nazwa_j[-6:]),
                                       ("sekret", "sekret-podpisu-laboratorium"), ("zdarzenia", "przebieg"),
                                       ("zdarzenia", "harmonogram"), ("csrf", adm.csrf)]).encode()
        t = adm.op.open(urllib.request.Request(BAZA + "/projekty/1/webhooki", data=dane), timeout=60).read().decode()
        adm.csrf = re.search(r'name="csrf" value="([^"]+)"', t).group(1)
        sprawdz(any("Webhook %s zapisany" % nazwa_j in k[1] for k in komunikaty(t)) and "token-tajny-" not in t,
                "webhook JSON zapisany, adres ukryty na stronie")
        wid = re.search(r'<strong>%s</strong>.*?/projekty/1/webhooki/(\d+)/test' % re.escape(nazwa_j), t, re.S).group(1)
        adm.post("/projekty/1/webhooki", nazwa="Teams lab", rodzaj="teams", url=hak + "/teams", zdarzenia="przebieg")
        _, t = adm.post("/projekty/1/webhooki/%s/test" % wid)
        ost = odebrane()[-1]
        sprawdz(any("dostarczona (HTTP 200)" in k[1] for k in komunikaty(t)) and ost["cialo"].get("zdarzenie") == "test"
                and (ost["podpis"] or "").startswith("sha256="), "wiadomość testowa dotarła z podpisem HMAC")
        n0 = len(odebrane())
        _, t = adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60),
                        dokument="LAB/AUT/8 (integracje)", zatwierdzil="Właściciel labu")
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/8 (integracje)"), cel="gtz-lab-cel", profil="szybki",
                       potwierdzam="1")
        sprawdz(any("uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu szybkiego (zdarzenie dla webhooków)")
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        time.sleep(5)
        nowe = odebrane()[n0:]
        json_h = [e for e in nowe if e["sciezka"].startswith("/siem/") and e["cialo"].get("zdarzenie") == "przebieg"]
        teams_h = [e for e in nowe if e["sciezka"] == "/teams"]
        sprawdz(json_h and ("Przebieg %d" % pid) in json_h[-1]["cialo"].get("temat", ""),
                "koniec przebiegu %d wysłany do webhooka JSON" % pid)
        sprawdz(teams_h and teams_h[-1]["cialo"]["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive",
                "koniec przebiegu wysłany do Teams jako karta Adaptive Card")
        sprawdz(all("Cross Site" not in _json.dumps(e["cialo"]) and "<script" not in _json.dumps(e["cialo"]) for e in nowe),
                "webhooki bez szczegółów podatności")
        _, t = adm.post("/projekty/1/jira", url=hak, klucz="LAB", typ="Bug", uwierz="pat", token="lab-token-jira-0123", priorytet="1",
                        termin="1")
        sprawdz(any("Jira dla projektu" in k[1] for k in komunikaty(t)) and "lab-token-jira" not in t, "Jira skonfigurowana, token ukryty")
        _, t = op.get("/rejestr?ryzyko=Wysokie")
        rid = re.search(r'href="/rejestr/(\d+)"', t).group(1)
        op.post("/rejestr/%s" % rid, walidacja="potwierdzona", status="w naprawie", odpowiedzialny="Zespół WWW (lab)",
                termin="2026-12-31", retest="", uwagi="E2E 0.7")
        _, t = op.post("/rejestr/%s/jira" % rid)
        m = re.search(r"Zgłoszenie (LAB-\d+) utworzone", t)
        ost = odebrane()[-1]
        sprawdz(m and ost["sciezka"] == "/rest/api/2/issue" and ost["autoryzacja"] == "Bearer"
                and ost["cialo"]["fields"]["priority"]["name"] == "High", "zgłoszenie %s w Jira z pozycji %s (priorytet High)" % (m.group(1) if m else "?", rid))
        _, t = op.get("/rejestr/%s" % rid)
        sprawdz(m and m.group(1) in t and "Utwórz zgłoszenie" not in t, "klucz zgłoszenia przy pozycji rejestru, bez ponownego utworzenia")
        kod, t = op.get("/rejestr/jira.csv")
        sprawdz(kod == 200 and t.startswith('"Summary","Issue Type"'), "eksport CSV do importu w Jira")

    if "v08" in KROKI:
        # 0.8: logowanie SSO przez laboratoryjnego dostawcę OpenID Connect (kontener gtz-lab-idp, port 127.0.0.1:8096)
        idp = os.environ.get("GTZ_LAB_IDP_URL", "http://127.0.0.1:8096")

        def sso(osoba, decyzja="ok"):
            s = Sesja()
            kod, t = s.get("/sso/start")          # przekierowanie do formularza dostawcy
            pola = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', t))
            pola = {k: v.replace("&amp;", "&") for k, v in pola.items()}
            dane = urllib.parse.urlencode(dict(pola, osoba=osoba, decyzja=decyzja)).encode()
            try:
                odp = s.op.open(urllib.request.Request(idp + "/authorize", data=dane), timeout=60)
                kod, t = odp.status, odp.read().decode()
            except urllib.error.HTTPError as e:
                kod, t = e.code, e.read().decode()
            m = re.search(r'name="csrf" value="([^"]+)"', t)
            if m:
                s.csrf = m.group(1)
            return s, kod, t

        _, t = Sesja().get("/logowanie")
        sprawdz("Zaloguj przez Lab IdP" in t, "przycisk logowania SSO na stronie logowania")
        s1, kod, t = sso("olek.operator")
        _, t2 = s1.get("/konto/2fa")
        sprawdz(kod == 200 and "Zalogowano przez Lab IdP" in t and "Olek Operator (lab)" in t2 and "Zalogowano przez SSO" in t2,
                "logowanie SSO: operator z grupy gtz-operator, konto utworzone przy pierwszym logowaniu")
        _, t = adm.get("/uzytkownicy")
        sprawdz("olek.operator@lab.test" in t and "Lab IdP" in t, "konto SSO na liście użytkowników z identyfikatorem")
        sprawdz(s1.get("/haslo")[1].count("nie ma hasła w panelu") == 1, "konto SSO bez hasła w panelu")
        for osoba, decyzja, tekst, opis in (("jan.bezmfa", "ok", "MFA", "odmowa bez MFA u dostawcy"),
                                             ("ewa.bezgrupy", "ok", "nie ma dostępu do panelu", "odmowa bez grupy uprawniającej"),
                                             ("olek.operator", "nie", "anulowane", "odmowa u dostawcy obsłużona")):
            sx, kod, t = sso(osoba, decyzja)
            sprawdz(kod == 403 and tekst in t and "/logowanie" in sx.get("/")[1][:4000], opis)
        sa, kod, t = sso("anna.admin")
        kod2, t2 = sa.get("/uzytkownicy")
        sprawdz(kod2 == 200 and "Użytkownicy i role" in t2, "administrator przez SSO bez TOTP panelu (MFA u dostawcy)")
        kod, t = s1.post("/wyloguj")
        sprawdz("Wylogowano z panelu" in t and idp + "/logout?client_id=" in t, "wylogowanie z linkiem do wylogowania u dostawcy")
        _, t = adm.get("/dziennik?akcja=logowanie")
        sprawdz("SSO (Lab IdP)" in t and "brak mfa w amr" in t and "brak grupy uprawniającej" in t,
                "dziennik: logowania SSO i odmowy z powodem")

    if "v09" in KROKI:
        # 0.9: monitoring – strona stanu, alarm przy prawdziwej awarii wykonawcy (zatrzymanie usługi), metryki
        import json as _json

        def odebrane():
            out = subprocess.run(SILNIK + ["exec", "gtz-lab-hak", "python", "-c",
                                  "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8080/__odebrane').read().decode())"],
                                 stdout=subprocess.PIPE, universal_newlines=True).stdout
            return _json.loads(out or "[]")
        kod, t = adm.get("/stan")
        sprawdz(kod == 200 and all(n in t for n in ("Wykonawca poleceń", "Silnik kontenerów", "Miejsce na dane panelu", "Miejsce na obrazy kontenerów",
                                                     "Obraz ZAP", "Kopia zapasowa", "Praca w tle", "Baza panelu")),
                "strona stanu z kontrolami wykonawcy, silnika kontenerów, dysków, obrazu, kopii, pracy w tle i bazy")
        sprawdz('href="/stan"' in t and zaloguj("operator1")[0].get("/stan")[0] == 403, "strona stanu tylko dla administratora")
        m = re.search(r"Miejsce na obrazy kontenerów</strong></td>\s*<td[^>]*><span class=\"znak (\w+)\">(\w+)</span></td>\s*<td[^>]*>([^<]+)", t)
        zapisz("     dysk obrazów: %s" % (m.group(3) if m else "?"))
        m = re.search(r"Silnik kontenerów</strong></td>\s*<td[^>]*><span class=\"znak (\w+)\">(\w+)</span></td>\s*<td[^>]*>([^<]+)", t)
        zapisz("     silnik: %s" % (m.group(3) if m else "?"))
        nazwa = "Dyżur lab " + time.strftime("%H%M%S")
        dane = urllib.parse.urlencode([("nazwa", nazwa), ("rodzaj", "json"), ("url", "http://gtz-lab-hak:8080/dyzur"),
                                       ("sekret", "sekret-dyzuru-laboratorium"), ("zdarzenia", "monitoring"), ("csrf", adm.csrf)]).encode()
        adm.op.open(urllib.request.Request(BAZA + "/projekty/1/webhooki", data=dane), timeout=60).read()
        n0 = len(odebrane())
        subprocess.run(["sudo", "systemctl", "stop", "gaptally-wykonawca"], check=True)
        try:
            kod, t = adm.get("/stan")
            sprawdz(re.search(r"Wykonawca poleceń</strong></td>\s*<td[^>]*><span class=\"znak zle\">błąd", t) is not None
                    and "Monitoring: " in t and "Ogólnie: błąd" in t, "zatrzymany wykonawca: kontrola „błąd” i pigułka na pasku stanu")
            time.sleep(3)
            nowe = [o for o in odebrane()[n0:] if o["sciezka"] == "/dyzur"]
            sprawdz(nowe and nowe[-1]["cialo"]["zdarzenie"] == "monitoring" and "Wykonawca poleceń: błąd" in nowe[-1]["cialo"]["tresc"]
                    and (nowe[-1]["podpis"] or "").startswith("sha256="), "alarm o awarii wykonawcy dostarczony do webhooka (z podpisem)")
        finally:
            subprocess.run(["sudo", "systemctl", "start", "gaptally-wykonawca"], check=True)
        n1 = len(odebrane())
        # wykonawca w Podmanie startuje kilka sekund (odczyt stanu kontenerów): do 30 s na gotowość
        for _ in range(10):
            time.sleep(3)
            kod, t = adm.get("/stan")
            if re.search(r"Wykonawca poleceń</strong></td>\s*<td[^>]*><span class=\"znak ok\">ok", t):
                break
        time.sleep(3)
        nowe = [o for o in odebrane()[n1:] if o["sciezka"] == "/dyzur"]
        sprawdz(re.search(r"Wykonawca poleceń</strong></td>\s*<td[^>]*><span class=\"znak ok\">ok", t) is not None
                and nowe and "Wykonawca poleceń: ok (było: błąd)" in nowe[-1]["cialo"]["tresc"], "po uruchomieniu wykonawcy: stan ok i alarm o powrocie")
        _, t = adm.get("/dziennik?akcja=monitoring")
        sprawdz("monitoring: zmiana stanu" in t, "zmiany stanu w dzienniku")
        token = os.environ.get("GTZ_METRYKI_TOKEN", "")
        if token:
            try:
                r = urllib.request.urlopen(urllib.request.Request(BAZA + "/metryki", headers={"Authorization": "Bearer " + token}), timeout=30)
                tekst, kod = r.read().decode(), r.status
            except urllib.error.HTTPError as e:
                tekst, kod = "", e.code
            try:
                urllib.request.urlopen(BAZA + "/metryki", timeout=30)
                bez = 200
            except urllib.error.HTTPError as e:
                bez = e.code
            sprawdz(kod == 200 and "gtz_kontrola_stan{kontrola=\"wykonawca\"} 0" in tekst and "gtz_dysk_wolne_bajty" in tekst and bez == 401,
                    "metryki Prometheus z tokenem (bez tokenu 401)")

    if "v11" in KROKI:
        # 0.11: pomoc wbudowana, szybki start, zgłoszenia problemów z zrzutem i załącznikami (zapis na prawdziwym serwerze)
        import io as _io
        import zipfile as _zip
        oper = zaloguj("operator1")[0]
        kody = [oper.get("/pomoc/" + k)[0] for k in ("start", "zakres", "autoryzacje", "skan", "zakonczenie", "rejestr", "blokady",
                                                    "role", "konto", "wersje", "integracje", "monitoring", "zgloszenia", "slownik")]
        sprawdz(all(k == 200 for k in kody), "14 tematów pomocy dostępnych dla operatora")
        _, t = oper.get("/pomoc?q=okno")
        sprawdz('href="/pomoc/autoryzacje"' in t, "wyszukiwarka pomocy znajduje temat autoryzacji")
        _, t = oper.get("/skan")
        sprawdz('href="/pomoc/skan"' in t and 'class="zglos-fab" href="/zgloszenie?strona=/skan"' in t,
                "strona skanu: pomoc kontekstowa i pływający przycisk zgłoszenia")
        _, t = adm.get("/pomoc/start")
        sprawdz("Pierwsze uruchomienie" in t and "Wykonawca poleceń połączony" in t, "szybki start administratora z listą kontrolną")
        r = oper.op.open(BAZA + "/zgloszenie?strona=/skan", timeout=60)
        csp = r.headers.get("Content-Security-Policy", "")
        oper.csrf = re.search(r'name="csrf" value="([^"]+)"', r.read().decode()).group(1)
        r2 = oper.op.open(BAZA + "/static/zgloszenie.js", timeout=60)
        sprawdz("script-src 'self'" in csp and r2.status == 200, "formularz zgłoszenia: skrypt tylko z własnego serwera")
        png = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'
        kod, t = post_plik(oper, "/zgloszenie", {"rodzaj": "blad", "tytul": "E2E: zgłoszenie z zrzutem", "opis": "Test E2E 0.11",
                                                 "strona": "/skan", "diagnostyka": "1"},
                           [("zrzut", ("znak.svg", png, "image/svg+xml"))])
        sprawdz(kod == 400 and "Zrzut ekranu musi być obrazem" in t, "zrzut SVG odrzucony")
        png = __import__("base64").b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==")  # obraz PNG 1x1
        kod, t = post_plik(oper, "/zgloszenie", {"rodzaj": "blad", "tytul": "E2E: zgłoszenie z zrzutem", "opis": "Test E2E 0.11",
                                                 "strona": "/skan", "diagnostyka": "1"},
                           [("zrzut", ("ekran.png", png, "image/png")), ("pliki", ("zap.log", b"Job spider started\n", "text/plain"))])
        m = re.search(r"Zgłoszenie (\d+) przyjęte z 2 załącznikami", t)
        sprawdz(kod == 200 and m, "zgłoszenie z zrzutem i plikiem zapisane na serwerze")
        if m:
            zid = int(m.group(1))
            _, t = adm.get("/zgloszenia")
            sprawdz("E2E: zgłoszenie z zrzutem" in t and 'aria-label="' in t, "administrator widzi zgłoszenie na liście")
            _, t = adm.get("/zgloszenia/%d" % zid)
            ids = re.findall(r"/zgloszenia/%d/pliki/(\d+)" % zid, t)
            r = adm.op.open(BAZA + "/zgloszenia/%d/pliki/%s" % (zid, ids[0]), timeout=60)
            sprawdz(r.headers.get("Content-Type") == "image/png" and r.read() == png, "zrzut podany jako image/png, bajt w bajt")
            z = _zip.ZipFile(_io.BytesIO(adm.op.open(BAZA + "/zgloszenia/%d/paczka.zip" % zid, timeout=60).read()))
            sprawdz({"zgloszenie.json", "zalaczniki/01-ekran.png", "zalaczniki/02-zap.log"} <= set(z.namelist()), "paczka ZIP dla wsparcia")
            adm.post("/zgloszenia/%d" % zid, status="rozwiązane", notatka="E2E: obsłużone")
            _, t = oper.get("/zgloszenia/%d" % zid)
            sprawdz("E2E: obsłużone" in t and "rozwiązane" in t, "zgłaszający widzi status i notatkę administratora")
            sprawdz(zaloguj("podglad1")[0].get("/zgloszenia/%d" % zid)[0] == 404, "inna osoba nie widzi cudzego zgłoszenia")

    if "v14" in KROKI:
        # 0.14: token projektu, prawdziwy skan pasywny uruchomiony klientem CI (gaptally_ci.py), bramka progu
        import json as _j
        tutaj = os.path.dirname(os.path.abspath(__file__))
        klient_ci = next(p for p in (os.path.join(tutaj, "api", "gaptally_ci.py"), os.path.join(tutaj, "gaptally_ci.py"))
                         if os.path.exists(p))
        tokeny = {}
        for nazwa, zakres in (("E2E potok", "pasywny"), ("E2E odczyt", "odczyt")):
            _, t = adm.post("/projekty/1/tokeny", nazwa=nazwa, zakres=zakres, dni="1")
            m = re.search(r"gtz_[a-f0-9]{8}_[A-Za-z0-9_-]{43}", t)
            tokeny[zakres] = m.group(0) if m else ""
        sprawdz(all(tokeny.values()), "tokeny API utworzone (pokazane raz)")
        _, t = adm.get("/projekty/1")
        sprawdz(tokeny["pasywny"] not in t and "E2E potok" in t, "po odświeżeniu strona projektu nie pokazuje tokenu")

        def api(sciezka, token, dane=None):
            req = urllib.request.Request(BAZA + "/api/v1" + sciezka, data=_j.dumps(dane).encode() if dane else None,
                                         headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            try:
                r = urllib.request.urlopen(req, timeout=60)
                return r.status, _j.loads(r.read() or b"null")
            except urllib.error.HTTPError as e:
                return e.code, _j.loads(e.read() or b"{}")
        kod, _ = api("/projekt", "gtz_00000000_" + "A" * 43)
        sprawdz(kod == 401, "nieznany token odrzucony (401)")
        adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(180), dokument="LAB/AUT/API",
                 zatwierdzil="Właściciel labu")
        aid_api = int(aid("LAB/AUT/API"))
        kod, d = api("/przebiegi", tokeny["odczyt"], {"cel": "gtz-lab-cel", "plan": "pasywny", "autoryzacja": aid_api})
        sprawdz(kod == 403, "token tylko do odczytu nie uruchamia skanu (403)")
        kod, d = api("/przebiegi", tokeny["pasywny"], {"cel": "gtz-lab-cel", "plan": "aktywny", "autoryzacja": aid_api,
                                                       "potwierdzam_aktywny": True})
        sprawdz(kod == 403, "token pasywny nie uruchamia skanu aktywnego (403)")
        srodowisko = dict(os.environ, GAPTALLY_URL=BAZA, GAPTALLY_TOKEN=tokeny["pasywny"])
        raport = os.path.join(tutaj, "e2e-api-raport.json")
        t0 = time.time()
        w = subprocess.run([sys.executable, klient_ci, "--cel", "gtz-lab-cel", "--plan", "pasywny", "--autoryzacja", str(aid_api),
                            "--prog", "brak", "--raport", raport, "--co-s", "10", "--czekaj-min", "60"],
                           env=srodowisko, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        zapisz("     klient CI: %.1f min, kod %d; %s" % ((time.time() - t0) / 60, w.returncode,
                                                        " | ".join(w.stdout.strip().splitlines()[-4:])))
        sprawdz(w.returncode == 0, "klient CI: przebieg udany, bramka „brak” przechodzi (kod 0)")
        pid_api = int(re.search(r"Przebieg (\d+) uruchomiony", w.stdout).group(1)) if "uruchomiony" in w.stdout else 0
        sprawdz(os.path.exists(raport) and "site" in _j.load(open(raport)), "raport JSON zapisany przez klienta CI")
        kod, d = api("/przebiegi/%d/alerty?prog=niskie" % pid_api, tokeny["odczyt"])
        zapisz("     alerty przebiegu %d: %s" % (pid_api, d.get("liczby")))
        sprawdz(kod == 200 and d["udany"] and d["przechodzi"] == (d["ponad_progiem"] == 0),
                "bramka progu „niskie”: %s alertów od progu, przechodzi=%s" % (d.get("ponad_progiem"), d.get("przechodzi")))
        _, t = adm.get("/przebiegi/%d" % pid_api)
        sprawdz("api:E2E potok" in t, "przebieg zapisany jako uruchomiony przez token „api:E2E potok”")
        # rc17: raport SARIF z potoku przez gaptally_raport.py: rejestr i bramka (kod 1), ponowna wysyłka bez kopii
        klient_raport = os.path.join(os.path.dirname(klient_ci), "gaptally_raport.py")
        znak_ci = str(int(time.time()))
        sarif_ci = os.path.join(tutaj, "e2e-ci.sarif")
        with open(sarif_ci, "w") as f:
            _j.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS", "rules": [
                {"id": "e2e.ci-%s" % znak_ci, "shortDescription": {"text": "E2E CI %s" % znak_ci}}]}},
                "results": [{"ruleId": "e2e.ci-%s" % znak_ci, "level": "error", "message": {"text": "e2e"},
                             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "ci/e2e.py"}, "region": {"startLine": 7}}}]}]}]}, f)
        if os.path.exists(klient_raport):
            w1 = subprocess.run([sys.executable, klient_raport, sarif_ci, "--prog", "wysokie"], env=srodowisko,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            w2 = subprocess.run([sys.executable, klient_raport, sarif_ci, "--prog", "wysokie"], env=srodowisko,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            zapisz("     klient raportów: kod %d / %d; %s" % (w1.returncode, w2.returncode, " | ".join(w1.stdout.strip().splitlines()[-2:])))
            sprawdz(w1.returncode == 1 and "1 nowych pozycji" in w1.stdout, "raport SARIF z CI w rejestrze, bramka zatrzymuje potok (kod 1)")
            sprawdz(w2.returncode == 1 and "był już wysłany" in w2.stdout, "ponowna wysyłka tego samego raportu bez kopii")
        os.remove(sarif_ci)

        # kontrakt importu gaptally-import/1: paczka modułu przez API, zmieniona paczka odrzucona
        import hashlib
        import io
        import zipfile
        _, pr = api("/projekt", tokeny["odczyt"])

        def paczka(ust_bajty, podmien=None):
            m = {"kontrakt": "gaptally-import/1", "modul": "inny", "wersja_modulu": "e2e-%d" % int(time.time()),
                 "utworzono": dt.datetime.now(dt.timezone.utc).isoformat(), "projekt": pr["projekt"],
                 "pliki": [{"sciezka": "ustalenia.json", "rodzaj": "ustalenia", "rozmiar": len(ust_bajty),
                            "sha256": hashlib.sha256(ust_bajty).hexdigest()}]}
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("manifest.json", _j.dumps(m))
                zf.writestr("ustalenia.json", podmien if podmien is not None else ust_bajty)
            return buf.getvalue()

        def import_api(dane):
            req = urllib.request.Request(BAZA + "/api/v1/importy", data=dane,
                                         headers={"Authorization": "Bearer " + tokeny["pasywny"], "Content-Type": "application/zip"})
            try:
                r = urllib.request.urlopen(req, timeout=60)
                return r.status, _j.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, _j.loads(e.read() or b"{}")
        tytul = "E2E import %d" % int(time.time())
        ust = _j.dumps({"ustalenia": [{"id": "E2E-1", "regula": "e2e-kontrakt", "tytul": tytul, "ryzyko": "niskie",
                                       "url": URL + "e2e-import/%d" % int(time.time()), "fakt": "Ustalenie testowe E2E."}]}).encode()
        kod, d = import_api(paczka(ust, podmien=ust.replace(b"testowe E2E.", b"testowe E2E!")))   # ta sama długość
        sprawdz(kod == 422 and "SHA-256" in d.get("blad", ""), "import: paczka ze zmienionym plikiem odrzucona (422)")
        kod, d = import_api(paczka(ust))
        sprawdz(kod == 201 and d.get("nowe") == 1, "import: paczka modułu przyjęta przez API (%s)" % d)
        _, t = adm.get("/rejestr?szukaj=" + urllib.parse.quote(tytul))
        sprawdz(tytul in t and "inny e2e-" in t, "import: ustalenie w rejestrze i paczka na liście importów")
        _, t = adm.get("/projekty/1")
        for tid in re.findall(r'/projekty/1/tokeny/(\d+)/uniewaznij', t):
            adm.post("/projekty/1/tokeny/%s/uniewaznij" % tid)
        kod, d = api("/projekt", tokeny["odczyt"])
        sprawdz(kod == 401 and "unieważniony" in d.get("blad", ""), "token unieważniony przestaje działać")

    if "v15" in KROKI:
        # 1.5.0: moduł Skanery sieciowe na prawdziwych narzędziach (naabu, Nuclei) i celu laboratorium
        def czekaj_skaner(limit_s=1800):
            t0 = time.time()
            while time.time() - t0 < limit_s:
                _, t = op.get("/skanery")
                m = re.search(r'<tr><th scope="row">(\d+)</th>.*?</td>\s*<td class="drobne">.*?</td><td>([a-z_]+)</td>\s*<td class="drobne">(.*?)</td>', t, re.S)
                if m and m.group(2) != "trwa":
                    return int(m.group(1)), m.group(2), re.sub(r"<[^>]+>", " ", m.group(3))
                time.sleep(15)
            return None, "limit czasu", ""
        host = re.match(r"https?://([^:/]+)", URL).group(1)
        adm.post("/autoryzacje", cel=host, tryb="aktywny", od=lokalnie(-5), do=lokalnie(120), dokument="LAB/AUT/SKANERY", zatwierdzil="Właściciel labu")
        adm.post("/autoryzacje", cel=URL, tryb="aktywny", od=lokalnie(-5), do=lokalnie(120), dokument="LAB/AUT/NUCLEI", zatwierdzil="Właściciel labu")
        _, t = op.get("/skanery")
        sprawdz("Uruchom zadanie" in t, "strona Skanery sieciowe z obrazem modułu na serwerze")
        _, t = op.post("/skanery/uruchom", narzedzie="naabu", autoryzacja=aid("LAB/AUT/SKANERY"), cele="example.org", porty="top100")
        sprawdz(any("spoza celu autoryzacji" in k[1] for k in komunikaty(t)), "naabu poza celem autoryzacji zablokowany")
        _, t = op.post("/skanery/uruchom", narzedzie="naabu", autoryzacja=aid("LAB/AUT/SKANERY"), cele=host, porty="top1000")
        sprawdz(any("Uruchomiono zadanie" in k[1] for k in komunikaty(t)), "start naabu na celu laboratorium")
        t0 = time.time()
        nr, st, opis = czekaj_skaner()
        zapisz("     naabu: zadanie %s, %.1f min, %s: %s" % (nr, (time.time() - t0) / 60, st, opis.strip()[:200]))
        sprawdz(st == "zakonczone", "naabu zakończony i zaimportowany")
        _, t = op.get("/rejestr?szukaj=Otwarty+port")
        sprawdz("Otwarty port: 8000" in t, "otwarty port 8000 celu w rejestrze")
        _, t = op.post("/skanery/uruchom", narzedzie="nuclei", autoryzacja=aid("LAB/AUT/NUCLEI"), cele=URL)
        sprawdz(any("Uruchomiono zadanie" in k[1] for k in komunikaty(t)), "start Nuclei (bezpieczne szablony) na prefiksie celu")
        t0 = time.time()
        nr, st, opis = czekaj_skaner(3600)
        zapisz("     Nuclei: zadanie %s, %.1f min, %s: %s" % (nr, (time.time() - t0) / 60, st, opis.strip()[:200]))
        sprawdz(st in ("zakonczone", "bez_wynikow"), "Nuclei zakończony (%s)" % st)

    if "v141" in KROKI:
        # 0.14.1: skan za tokenem w nagłówku (strefa /aplikacja/tokenowe/ labu odpowiada 401 bez tokenu)
        import html as _html
        _, t = op.get("/zakres?cel=gtz-lab-cel")
        pola = [(k, _html.unescape(re.search(r'name="%s" value="([^"]*)"' % k, t).group(1))) for k in
                ("lg_strona", "lg_wysylka", "lg_tresc", "lg_zalogowany", "lg_wylogowany")]
        wyl = _html.unescape(re.search(r'<textarea name="wylaczenia"[^>]*>([^<]*)</textarea>', t).group(1))
        api_m = re.search(r'name="api_url" value="([^"]*)"', t)
        baza_pol = [("url", URL), ("nazwa", "gtz-lab-cel"), ("prefiks", ""), ("wylaczenia", wyl),
                    ("api_url", _html.unescape(api_m.group(1)) if api_m else "")]
        _, t = op.post("/zakres", **dict(baza_pol, naglowek="1"))
        sprawdz(any("zapisany do obu planów" in k[1] for k in komunikaty(t)) and "wykonawca ma token dla tego celu" in t,
                "zakres z logowaniem tokenem w nagłówku; wykonawca ma token")
        adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60),
                 dokument="LAB/AUT/TOKEN", zatwierdzil="Właściciel labu")
        przed = lab_liczniki()
        _, t = op.post("/skan/start", plan="pasywny", autoryzacja=aid("LAB/AUT/TOKEN"), cel="gtz-lab-cel", potwierdzam="1")
        sprawdz(any("uruchomiony" in k[1] for k in komunikaty(t)), "start przebiegu pasywnego z tokenem w nagłówku")
        t0 = time.time()
        czekaj_na_koniec(op)
        pid, ocena, kod, opis, tp = ostatni_przebieg(op)
        po = lab_liczniki()
        zapisz("     przebieg %d: %.1f min, kod %s, ocena %s; liczniki labu przed %s, po %s"
               % (pid, (time.time() - t0) / 60, kod, ocena, przed, po))
        sprawdz(ocena == "zakonczony", "przebieg z tokenem zakończony (kod %s)" % kod)
        sprawdz(int(po.get("token", 0)) > int(przed.get("token", 0)),
                "ZAP dotarł do stron chronionych tokenem (%d żądań z poprawnym tokenem)"
                % (int(po.get("token", 0)) - int(przed.get("token", 0))))
        rdzen = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6}-pasywny)\.json", tp)
        _, tr = op.get("/raporty/%s" % rdzen.group(1)) if rdzen else (0, "")
        sprawdz("/aplikacja/tokenowe/" in tr, "raport zawiera alerty ze stron za tokenem")
        _, t = op.post("/zakres", **dict(baza_pol, **dict(pola)))
        sprawdz(any("zapisany do obu planów" in k[1] for k in komunikaty(t)), "zakres przywrócony (logowanie formularzem)")

    if "rc5" in KROKI:
        # 1.0.0-rc5: Rozpoznanie – bierny spis celu labu modułem Harvester przez wykonawcę
        adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60), dokument="LAB/AUT/SPIS",
                 zatwierdzil="Właściciel labu")
        _, t = op.get("/rozpoznanie")
        sprawdz("Uruchom spis" in t and "LAB/AUT/SPIS" in t, "strona Rozpoznanie: moduł zainstalowany, autoryzacja do wyboru")
        wyniki_spisow = []
        for nr in (1, 2):
            przed = lab_liczniki()
            _, t = op.post("/rozpoznanie/start", cel="gtz-lab-cel", autoryzacja=aid("LAB/AUT/SPIS"), max_zadan="300")
            sprawdz(any("uruchomiony" in k[1] for k in komunikaty(t)), "start spisu %d" % nr)
            for _ in range(150):
                time.sleep(2)
                _, t = op.get("/rozpoznanie")
                if "Trwa spis" not in t:
                    break
            m = re.search(r'<a href="/rozpoznanie/(\d+)">\d+</a></td><td>gtz-lab-cel</td><td>[^<]*</td>\s*<td>([^<]*)</td>\s*<td>([^<]*)</td>', t)
            po = lab_liczniki()
            zapisz("     spis %s: %s; %s; liczniki labu przed %s, po %s" % (m and m.group(1), m and m.group(2), m and m.group(3), przed, po))
            sprawdz(m and m.group(2) == "zakończony", "spis %d zakończony" % nr)
            wyniki_spisow.append(m.group(1) if m else "0")
        _, t = op.get("/rozpoznanie/%s" % wyniki_spisow[0])
        sprawdz("Propozycja wyłączeń" in t or "Wszystkie proponowane" in t, "wynik spisu: propozycja wyłączeń")
        sprawdz("Strony (" in t and "Formularze (" in t, "wynik spisu: strony i formularze")
        _, t = op.get("/rozpoznanie/%s" % wyniki_spisow[1])
        sprawdz("Bez istotnych zmian powierzchni" in t, "drugi spis bez zmian powierzchni (różnica deterministyczna)")
        _, t = op.get("/rejestr")
        sprawdz(any(x in t for x in ("Brak nagłówka", "Formularz z hasłem", "Ciasteczko bez flag", "Serwis dostępny bez szyfrowania")),
                "zalecenia spisu w rejestrze")

    if "rc6" in KROKI:
        # 1.0.0-rc6: Dostępność – badanie stron labu modułem WCAG (Chromium + axe-core) przez wykonawcę
        import html as _html
        adm.post("/autoryzacje", cel=URL, tryb="pasywny", od=lokalnie(-5), do=lokalnie(60), dokument="LAB/AUT/WCAG",
                 zatwierdzil="Właściciel labu")
        _, t = op.get("/dostepnosc?cel=gtz-lab-cel")
        sprawdz("Uruchom badanie" in t and "LAB/AUT/WCAG" in t, "strona Dostępność: moduł zainstalowany, autoryzacja do wyboru")
        proba = _html.unescape(re.search(r'<textarea name="adresy"[^>]*>([^<]*)</textarea>', t).group(1)).split()
        sprawdz(len(proba) >= 2, "próba stron z ostatniego spisu Rozpoznania (%d adresów)" % len(proba))
        przed = lab_liczniki()
        t0 = time.time()
        _, t = op.post("/dostepnosc/start", cel="gtz-lab-cel", autoryzacja=aid("LAB/AUT/WCAG"), adresy=chr(10).join(proba), widok="komputer")
        sprawdz(any("uruchomione" in k[1] for k in komunikaty(t)), "start badania dostępności")
        for _ in range(300):
            time.sleep(3)
            _, t = op.get("/dostepnosc")
            if "Trwa badanie" not in t:
                break
        m = re.search(r'<a href="/dostepnosc/(\d+)">\d+</a></td><td>gtz-lab-cel</td><td>[^<]*</td>\s*<td>([^<]*)</td>\s*<td>([^<]*)</td>', t)
        po = lab_liczniki()
        zapisz("     badanie %s: %.1f min, %s; %s; liczniki labu przed %s, po %s"
               % (m and m.group(1), (time.time() - t0) / 60, m and m.group(2), m and m.group(3), przed, po))
        sprawdz(m and m.group(2) == "zakończone" and "błędów: 0" in m.group(3), "badanie zakończone, wszystkie strony zbadane")
        sprawdz(all(po.get(k) == przed.get(k) for k in ("usun", "poza", "konto", "logowania")),
                "przeglądarka nie wysłała formularzy ani nie wyszła poza zakres (liczniki labu bez zmian)")
        bid = m.group(1) if m else "0"
        _, t = op.get("/dostepnosc/%s" % bid)
        sprawdz("nienaruszone (sumy SHA-256" in t and "axe-core 4.14.1" in t, "wynik: dowody nienaruszone, wersja axe-core")
        kod, _ = op.get("/dostepnosc/%s/dowody/strona-001.png" % bid)
        sprawdz(kod == 200, "zrzut ekranu strony jako dowód")
        _, t = op.get("/dostepnosc")
        sprawdz("naruszone:" in t or "brak naruszeń" in t, "lista kontrolna z podpowiedziami testu")
        _, t = op.post("/dostepnosc/oceny", **{"w_2.4.2": "spelnione", "w_1.1.1": "niespelnione", "u_1.1.1": "E2E: obraz bez alt"})
        sprawdz(any("Zapisano decyzje" in k[1] for k in komunikaty(t)), "decyzje audytora zapisane")
        kod, tx = op.get("/dostepnosc/raport.pdf")
        sprawdz(kod == 200, "raport dostępności PDF")
        # 1.1.0: monitor WCAG – WCAG 2.2 w module, zadania z naruszeń, drugie badanie (retest i trend), raport okresowy
        _, t = op.get("/dostepnosc/%s" % bid)
        sprawdz("WCAG 2.2" in t, "moduł bada też regułami WCAG 2.2")
        _, t = op.post("/dostepnosc/%s/zadania" % bid)
        m_z = [k[1] for k in komunikaty(t) if "zadań w rejestrze" in k[1]]
        sprawdz(bool(m_z), "zadania w rejestrze z naruszeń (%s)" % (m_z[0] if m_z else "brak"))
        _, t = op.post("/dostepnosc/start", cel="gtz-lab-cel", autoryzacja=aid("LAB/AUT/WCAG"), adresy=chr(10).join(proba), widok="komputer")
        for _ in range(300):
            time.sleep(3)
            _, t = op.get("/dostepnosc")
            if "Trwa badanie" not in t:
                break
        m2 = re.search(r'<a href="/dostepnosc/(\d+)">\d+</a></td><td>gtz-lab-cel</td>', t)
        _, t2 = op.get("/dostepnosc/%s" % (m2.group(1) if m2 else "0"))
        sprawdz(m2 and m2.group(1) != bid and ("nowe 0, ustąpione 0, powracające 0" in t2),
                "drugie badanie tych samych stron: trend bez zmian (nowe 0, ustąpione 0)")
        _, tcsv = op.get("/rejestr.csv")
        wiersze_wcag = [w for w in tcsv.splitlines() if "wcag:" in w]
        sprawdz((wiersze_wcag or (m_z and "Utworzono 0" in m_z[0])) and not [w for w in wiersze_wcag if "nie wykryto ponownie" in w],
                "retest: %d zadań WCAG, żadne nie oznaczone jako naprawione bez zmiany stron" % len(wiersze_wcag))
        kod, tx = op.get("/dostepnosc/raport-okresowy.pdf")
        sprawdz(kod == 200, "raport okresowy monitoringu PDF")

    if "v11" in KROKI:
        # 1.1: rejestr napraw – raport ZAP spoza panelu (JSON i XML), dowód naprawy, terminy, czas pracy
        import json as _j
        znak = "%d" % (int(time.time()) % 1000000)   # kolejne przebiegi E2E na tej samej bazie: własna pozycja
        m = None
        for nr in range(1, 30):                        # 1.0.1: lista raportów jest stronicowana
            _, t = op.get("/raporty?strona=%d" % nr)
            m = re.search(r'href="/pliki/raporty/(\d{4}-\d{2}-\d{2}-\d{6}-(?:pasywny|aktywny))\.json"', t)
            if m or 'rel="next"' not in t:
                break
        sprawdz(m is not None, "raport JSON ze skanu panelu do ponownego użycia")
        dok = _j.loads(op.op.open(BAZA + "/pliki/raporty/%s.json" % m.group(1), timeout=60).read())
        dok["@generated"] = "Thu, 31 Dec 2026 10:%02d:00" % (int(time.time()) % 60)
        surowy = _j.dumps(dok).encode()
        kod, t = post_plik(pg, "/raporty/import", {"do_rejestru": "1", "ryzyko": "0"}, {"plik": ("zap-ci.json", surowy, "application/json")})
        sprawdz(kod == 403, "podgląd nie importuje raportów (403)")
        _, t = post_plik(op, "/raporty/import", {"do_rejestru": "1", "ryzyko": "0"}, {"plik": ("zap-ci.json", surowy, "application/json")})
        sprawdz(any("Zaimportowano raport zap-ci.json (ZAP " in k[1] for k in komunikaty(t)), "import raportu JSON spoza panelu: " + str(komunikaty(t))[:200])
        _, t = post_plik(op, "/raporty/import", {}, {"plik": ("zap-ci.json", surowy, "application/json")})
        sprawdz(any("już zaimportowany" in k[1] for k in komunikaty(t)), "ten sam raport drugi raz odrzucony")
        xml = ('<?xml version="1.0"?><OWASPZAPReport version="2.17.0" generated="Thu, 31 Dec 2026 11:00:00">'
               '<site name="%s" host="gtz-lab-cel" port="8000" ssl="false"><alerts><alertitem><pluginid>99%03d</pluginid>'
               '<alert>E2E alert z raportu XML %s</alert><riskcode>2</riskcode><confidence>2</confidence><desc>opis</desc>'
               '<instances><instance><uri>%sxml-e2e</uri><method>GET</method><param>p</param></instance></instances>'
               '<solution>napraw</solution><cweid>16</cweid></alertitem></alerts></site></OWASPZAPReport>'
               % (URL.rstrip("/"), int(time.time()) % 1000, znak, URL)).encode()
        _, t = post_plik(op, "/raporty/import", {"do_rejestru": "1", "ryzyko": "0"}, {"plik": ("zap.xml", xml, "application/xml")})
        sprawdz(any("(ZAP 2.17.0, 1 alertów" in k[1] for k in komunikaty(t)), "import raportu XML spoza panelu: " + str(komunikaty(t))[:200])
        # rc16: SARIF (np. Semgrep w CI) i Nuclei JSONL trafiają do rejestru z przedrostkiem narzędzia
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS", "semanticVersion": "1.99.0", "rules": [
            {"id": "e2e.sql-%s" % znak, "shortDescription": {"text": "E2E SARIF %s" % znak}, "properties": {"tags": ["CWE-89: SQL Injection"]}}]}},
            "results": [{"ruleId": "e2e.sql-%s" % znak, "level": "error", "message": {"text": "zapytanie sklejane z danych"},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}]}]}]}
        _, t = post_plik(op, "/raporty/import", {"do_rejestru": "1", "ryzyko": "0"}, {"plik": ("semgrep.sarif", json.dumps(sarif).encode(), "application/json")})
        sprawdz(any("(Semgrep OSS 1.99.0, 1 alertów" in k[1] for k in komunikaty(t)), "import SARIF: " + str(komunikaty(t))[:200])
        nuclei = json.dumps({"template-id": "e2e-%s" % znak, "info": {"name": "E2E Nuclei %s" % znak, "severity": "medium"},
                             "host": URL.rstrip("/"), "matched-at": URL + "nuclei-e2e", "timestamp": "2026-12-31T12:00:00Z"})
        _, t = post_plik(op, "/raporty/import", {"do_rejestru": "1", "ryzyko": "0"}, {"plik": ("nuclei.jsonl", (nuclei + "\n").encode(), "application/json")})
        sprawdz(any("(Nuclei, 1 alertów" in k[1] for k in komunikaty(t)), "import Nuclei JSONL: " + str(komunikaty(t))[:200])
        _, t = op.get("/rejestr?szukaj=E2E+SARIF+" + znak)
        sprawdz("app/db.py:42" in t, "pozycja SARIF w rejestrze (plik:linia)")
        # rc18: raport stanu obsługi podatności (KSC/NIS2): strona i PDF
        _, t = op.get("/raport-ksc")
        sprawdz("Stan obsługi podatności" in t and "Trend miesięczny" in t, "strona raportu stanu podatności")
        pdf_ksc = op.op.open(BAZA + "/raport-ksc.pdf", timeout=120).read()
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "e2e-raport-ksc.pdf"), "wb") as f:
            f.write(pdf_ksc)
        sprawdz(pdf_ksc[:4] == b"%PDF" and len(pdf_ksc) > 5000, "PDF stanu podatności (%d B)" % len(pdf_ksc))
        # rc19: zestawienie wszystkich projektów dostępnych dla konta
        _, t = op.get("/organizacja")
        sprawdz("Stan napraw we wszystkich projektach" in t and "Razem" in t, "zestawienie wszystkich projektów")
        # rc20: rejestr szkoleń z dowodem, widoczny w raporcie stanu podatności
        osoba = "E2E Szkolony %s" % znak
        _, t = post_plik(op, "/szkolenia", {"osoba": osoba, "grupa": "kierownictwo", "rodzaj": "nis2-kierownictwo",
                                             "data": dt.date.today().isoformat(), "prowadzacy": "E2E"},
                         {"dowod_plik": ("lista-obecnosci.txt", b"Lista obecnosci E2E\n", "text/plain")})
        _, t = op.get("/szkolenia")
        sprawdz(osoba in t and "lista-obecnosci.txt" in t, "szkolenie z dowodem w rejestrze szkoleń")
        _, t = op.get("/raport-ksc")
        sprawdz("Kierownictwo z ważnym szkoleniem" in t, "szkolenia w raporcie stanu podatności")
        # rc21: lekcje powiązane z wynikami
        _, t = op.get("/lekcje")
        _, t2 = op.get("/lekcje/xss")
        sprawdz("SQL Injection" in t and "Pytanie kontrolne" in t2, "lekcje bezpiecznego programowania")
        _, t = post_plik(op, "/raporty/import", {}, {"plik": ("zly.xml", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><OWASPZAPReport>&e;</OWASPZAPReport>', "application/xml")})
        sprawdz(any("encji" in k[1] for k in komunikaty(t)), "XML z encją zewnętrzną odrzucony")
        _, t = op.get("/rejestr?szukaj=E2E+alert+z+raportu+XML+" + znak)
        rid = re.search(r'<a href="/rejestr/(\d+)">', t).group(1)
        _, t = op.post("/rejestr/" + rid, walidacja="potwierdzona", status="naprawiona", odpowiedzialny="Zespół WWW (lab)")
        sprawdz(any("wymaga dowodu naprawy" in k[1] for k in komunikaty(t)), "zamknięcie bez dowodu odrzucone")
        _, t = post_plik(op, "/rejestr/" + rid, {"walidacja": "potwierdzona", "status": "naprawiona", "odpowiedzialny": "Zespół WWW (lab)",
                                                 "dowod_naprawy": "Poprawka konfiguracji E2E, sprawdzone ręcznie", "czas_dodaj": "15",
                                                 "dowod_zatwierdzil": "Kierownik IT (lab)", "dowod_zakres": "retest ręczny adresu",
                                                 "dowod_data": time.strftime("%Y-%m-%d"), "pokrycie_reczne": "1"},
                         {"dowod_plik": ("dowod.txt", b"log poprawki E2E\n", "text/plain")})
        sprawdz(any("zapisana" in k[1] for k in komunikaty(t)), "zamknięcie z dowodem i czasem pracy")
        kod, _ = pg.get("/rejestr/%s/dowod" % rid)
        sprawdz(kod == 200, "pobranie pliku dowodu (podgląd)")
        _, t = op.post("/rejestr/" + rid, walidacja="potwierdzona", status="zaakceptowana", odpowiedzialny="Zespół WWW (lab)")
        sprawdz(any("wymaga uzasadnienia" in k[1] for k in komunikaty(t)), "akceptacja ryzyka bez uzasadnienia odrzucona")
        kod, _ = op.get("/eksport-danych.zip")
        sprawdz(kod == 403, "pełny eksport tylko dla administratora")
        r = adm.op.open(BAZA + "/eksport-danych.zip", timeout=120).read()
        sprawdz(r[:2] == b"PK" and b"manifest.json" in r, "pełny eksport danych projektu (ZIP z manifestem)")
        _, t = op.get("/rejestr?status=otwarta")
        m2 = re.search(r'<a href="/rejestr/(\d+)">', t)
        if m2:
            op.post("/rejestr/" + m2.group(1), walidacja="potwierdzona", status="otwarta", odpowiedzialny="Zespół WWW (lab)", termin="2026-01-01")
        _, t = op.get("/rejestr?po_terminie=1")
        sprawdz("po terminie: 2026-01-01" in t, "filtr pozycji po terminie")
        _, t = pg.get("/rejestr-czas")
        sprawdz("Czas pracy i zamknięcia" in t and re.search(r"\d+ min", t) is not None, "zestawienie czasu pracy")
        r = pg.op.open(BAZA + "/rejestr.xlsx", timeout=60)
        sprawdz(r.read()[:2] == b"PK", "eksport XLSX z kolumnami dowodu i czasu")

    _, t = adm.get("/dziennik")
    zapisz("     dziennik: %d wpisów, odmów: %d" % (t.count("<tr"), t.count('class="odmowa"')))
    ok = sum(1 for w in WYNIKI if w[0])
    zapisz("==== WYNIK: %d/%d kontroli OK" % (ok, len(WYNIKI)))
    sys.exit(0 if ok == len(WYNIKI) else 1)


if __name__ == "__main__":
    main()
