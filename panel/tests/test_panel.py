# SPDX-License-Identifier: AGPL-3.0-only
"""Testy panelu: walidacja zakresu, okno autoryzacji, ocena zakończenia, uprawnienia ról, CSRF,
start skanu z atrapą wykonawcy, rejestr i eksport XLSX. Uruchamianie: pytest -q (w obrazie panelu)."""
import datetime as dt
import io
import json
import os
import re
import socketserver
import sys
import tempfile
import threading
import time

import pytest
import yaml

TMP = tempfile.mkdtemp()
os.environ["GTZ_DANE"] = TMP
os.environ["GTZ_GNIAZDO"] = os.path.join(TMP, "w.sock")
os.environ["GTZ_2FA"] = "brak"  # testy TOTP włączają politykę same (monkeypatch)
os.environ["GTZ_TLO"] = "0"  # bez wątku w tle; testy wołają kolejka_krok i przypomnienia same

from fastapi.testclient import TestClient  # noqa: E402

from app import plany, uslugi  # noqa: E402
from app.bezpieczenstwo import hash_hasla  # noqa: E402
from app.db import baza  # noqa: E402
from app.main import app  # noqa: E402
from app import moduly as _moduly  # noqa: E402

MODULY = {m.id for m in _moduly.AKTYWNE}  # wydanie Community: pusty zbiór


def wymaga(*ids):
    """Test modułu: pomijany, gdy modułu nie ma w instalacji (rdzeń Community bez repozytorium gaptally-moduly)."""
    return pytest.mark.skipif(not set(ids) <= MODULY, reason="brak modułu: %s" % ", ".join(ids))

for _p in ("..", "../.."):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), _p, "wykonawca"))

URL = "http://gtz-lab-cel:8000/aplikacja/"


# ------------------------------------------------------------------ atrapa wykonawcy
WYWOLANIA = []
STAN = {"skan": None, "aktualizacja": None, "obrazy": {"biezacy": "sha256:aa", "poprzedni": None},
        "dozwolone_cele": [URL], "max_minut": {"pasywny": 30, "aktywny": 95}}


ZDROWIE = {"wersja_wykonawcy": "1.5.2", "dziala_s": 3600, "docker": {"ok": True, "wersja": "27.0", "blad": None},
           "dysk_dane": {"sciezka": "/opt", "razem": 100 * 1024 ** 3, "wolne": 50 * 1024 ** 3},
           "dysk_docker": {"sciezka": "/var/lib/docker", "razem": 100 * 1024 ** 3, "wolne": 50 * 1024 ** 3},
           "pamiec": {"razem": 12 * 1024 ** 3, "dostepna": 6 * 1024 ** 3}, "obciazenie": [0.1, 0.1, 0.1],
           "obrazy": {"biezacy": "sha256:" + "a" * 64, "poprzedni": None}}


class Atrapa(socketserver.StreamRequestHandler):
    def handle(self):
        z = json.loads(self.rfile.readline())
        WYWOLANIA.append(z)
        p, par = z["polecenie"], z["parametry"]
        if p == "stan":
            w = STAN
        elif p == "zdrowie":
            w = ZDROWIE
        elif p == "skan_start":
            STAN["skan"] = {"przebieg": par["przebieg"], "plan": par["plan"], "status": "trwa", "start": "2026-01-01T00:00:00+00:00",
                            "stop_o": par["stop_o"], "cel": [URL], "obraz_id": "sha256:aa"}
            w = {"uruchomiono": True, "stop_o": par["stop_o"]}
        elif p == "wcag_start":
            STAN["wcag"] = {"badanie": par["badanie"], "cel": par["cel"], "status": "trwa", "start": "2026-01-01T00:00:00+00:00",
                            "stop_o": par["stop_o"], "kod": None, "pliki": [], "stron": len(par["adresy"])}
            w = {"uruchomiono": True, "stop_o": par["stop_o"]}
        elif p == "narzedzia_start":
            STAN["narzedzia"] = {"zadanie": par["zadanie"], "narzedzie": par["narzedzie"], "status": "trwa", "start": "2026-01-01T00:00:00+00:00",
                                 "stop_o": par["stop_o"], "kod": None, "pliki": []}
            w = {"uruchomiono": True, "stop_o": par["stop_o"]}
        elif p == "spis_start":
            STAN["spis"] = {"spis": par["spis"], "cel": par["cel"], "status": "trwa", "start": "2026-01-01T00:00:00+00:00",
                            "stop_o": par["stop_o"], "kod": None, "pliki": []}
            w = {"uruchomiono": True, "stop_o": par["stop_o"]}
        else:
            w = {}
        self.wfile.write((json.dumps({"ok": True, "wynik": w}) + "\n").encode())


serwer = socketserver.ThreadingUnixStreamServer(os.environ["GTZ_GNIAZDO"], Atrapa)
threading.Thread(target=serwer.serve_forever, daemon=True).start()

HASLO = "Test-Haslo-123!"
with baza() as con:
    for login, rola in (("admin", "administrator"), ("oper", "operator"), ("widz", "podglad")):
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES (?,?,?,?,0,?)",
                    (login, login.title(), rola, hash_hasla(HASLO), "2026-01-01T00:00:00+00:00"))
    # 0.6: konta operatora i podglądu pracują w projekcie domyślnym (jak po migracji istniejącej instalacji)
    for r in con.execute("SELECT id, rola FROM uzytkownicy WHERE rola != 'administrator'").fetchall():
        con.execute("INSERT INTO czlonkowie (projekt_id, uzytkownik_id, rola, dodal, dodano) VALUES (1,?,?,?,?)",
                    (r["id"], r["rola"], "test", "2026-01-01T00:00:00+00:00"))


def klient(login):
    c = TestClient(app)
    r = c.get("/logowanie")
    csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    r = c.post("/logowanie", data={"login": login, "haslo": HASLO, "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    c.csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
    return c


# ------------------------------------------------------------------ zakres
def test_walidacja_i_zapis_obu_planow():
    z = plany.waliduj(URL, "", "^http://gtz-lab-cel:8000/aplikacja/usun.*")
    assert z["include"] == r"^http://gtz-lab-cel:8000/aplikacja/.*"
    assert z["straz"] == r"^(?!http://gtz-lab-cel:8000/aplikacja/).*"
    sumy = plany.zapisz(z)
    stan = plany.odczytaj()
    assert stan["zgodne"] and stan["pliki"]["pasywny"]["sha"] == sumy["pasywny"]
    for p in plany.PLANY:
        dok = yaml.safe_load(stan["pliki"][p]["tekst"])
        k = dok["env"]["contexts"][0]
        assert k["excludePaths"][-1] == z["straz"]
        assert all(j["type"] != "script" for j in dok["jobs"])
        assert all(j["parameters"].get("context", "zakres") == "zakres" for j in dok["jobs"])
    assert any(j["type"] == "activeScan" for j in yaml.safe_load(stan["pliki"]["aktywny"]["tekst"])["jobs"])
    assert not any(j["type"] == "activeScan" for j in yaml.safe_load(stan["pliki"]["pasywny"]["tekst"])["jobs"])


@pytest.mark.parametrize("url,prefiks,wyl", [
    ("ftp://x/", "", ""), ("http://x/a", "", ""), ("http://x/?a=1", "", ""), ("http://x y/", "", ""),
    ("http://x/a/", "http://x/b/", ""), (URL, "", "aplikacja/usun"), (URL, "", "^(nawias"),
    (URL, "", "^http://gtz-lab-cel:8000/.*"), ("http://x/'/", "", ""),
])
def test_walidacja_odrzuca(url, prefiks, wyl):
    with pytest.raises(plany.BladZakresu):
        plany.waliduj(url, prefiks, wyl)


def test_wykonawca_sprawdza_plan(tmp_path):
    import wykonawca as w
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL]})
    z = plany.waliduj(URL, "", "")
    (tmp_path / "konfig" / "plan-aktywny.yaml").write_text(plany.zbuduj("aktywny", z), encoding="utf-8")
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(plany.zbuduj("pasywny", z), encoding="utf-8")
    assert w.sprawdz_plan("aktywny") == ([URL], None)
    assert w.sprawdz_plan("pasywny") == ([URL], None)
    zly = plany.waliduj("http://inny-host:8000/", "", "")
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(plany.zbuduj("pasywny", zly), encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("pasywny")
    tekst = plany.zbuduj("pasywny", z).replace("        - '^(?!", "        - '^(?!XX")
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(tekst, encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("pasywny")
    tekst = plany.zbuduj("pasywny", z) + "  - type: script\n    parameters: {}\n"
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(tekst, encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("pasywny")


@pytest.mark.parametrize("stare,nowe", [
    # alternatywa w includePaths poszerzałaby zakres na dowolny host
    (".*'\n      excludePaths:", "|.*'\n      excludePaths:"),
    # straż z dodatkowym warunkiem po (?!...) nie wyłącza wszystkiego spoza celu
    ("/).*'\n", "/)XYZ.*'\n"),
    ("/).*'\n", "/|x).*'\n"),
    # spider z własnym adresem startowym, raport poza katalogiem raportów, ścieżka w nazwie pliku
    ("      maxDepth: 5\n", "      maxDepth: 5\n      url: 'http://inny-host/'\n"),
    ('reportDir: "/zap/wrk/raporty"', 'reportDir: "/zap/wrk/konfig"'),
    ('-pasywny"\n', '/../../x"\n'),
    # crawler AJAX poza zakresem, skan pasywny całego ruchu
    ("inScopeOnly: true", "inScopeOnly: false"),
    ("scanOnlyInScope: true", "scanOnlyInScope: false"),
    # nieznane klucze zadania, kontekstu, env i dokumentu
    ("  - type: passiveScan-wait\n", "  - type: passiveScan-wait\n    alwaysRun: true\n"),
    ("      urls:\n", "      technology:\n        exclude: []\n      urls:\n"),
    ("  parameters:\n    failOnError", "  vars:\n    a: b\n  parameters:\n    failOnError"),
    ("jobs:\n", "inne: 1\njobs:\n"),
    ("    failOnError: true", "    failOnError: 'tak'"),
    ("maxDuration: 10", "maxDuration: true"),
    ('context: "zakres"', 'context: "inny"'),
])
def test_wykonawca_odrzuca_spreparowany_plan(tmp_path, stare, nowe):
    import wykonawca as w
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL]})
    dobry = plany.zbuduj("pasywny", plany.waliduj(URL, "", ""))
    plik = tmp_path / "konfig" / "plan-pasywny.yaml"
    plik.write_text(dobry, encoding="utf-8")
    assert w.sprawdz_plan("pasywny") == ([URL], None)
    assert stare in dobry, stare
    plik.write_text(dobry.replace(stare, nowe, 1), encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("pasywny")


def test_wykonawca_kontrola_logowania_i_polityki(tmp_path):
    import wykonawca as w
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL]})
    assert w.literal_wzorca(w.esc_url(URL)) == URL and w.literal_wzorca("a|b") is None and w.literal_wzorca("a\\") is None
    z = plany.waliduj(URL, "", "")
    z["logowanie"] = plany.waliduj_logowanie(z, URL + "logowanie", URL + "logowanie", "u={%username%}&p={%password%}",
                                             "Wyloguj", "")
    dobry = plany.zbuduj("aktywny", z)
    plik = tmp_path / "konfig" / "plan-aktywny.yaml"
    plik.write_text(dobry, encoding="utf-8")
    assert w.sprawdz_plan("aktywny") == ([URL], URL)
    for stare, nowe in (('method: "response"', 'method: "poll"\n          pollUrl: \'http://inny-host/\''),
                        ('method: "cookie"', 'method: "headers"'),
                        ("        - id: 90034\n", "        - id: 90034\n          script: x\n"),
                        ("    policyDefinition:\n", "    policyDefinition:\n      defaultStrength: insane\n"),
                        ('threshold: "off"', 'threshold: "wszystko"')):
        assert stare in dobry, stare
        plik.write_text(dobry.replace(stare, nowe, 1), encoding="utf-8")
        with pytest.raises(w.Odmowa):
            w.sprawdz_plan("aktywny")


# ------------------------------------------------------------------ okno autoryzacji
def _a(tryb="aktywny", od=-60, do=240, cel=URL, uniew=None):
    t = dt.datetime(2026, 12, 8, 12, 0, tzinfo=dt.timezone.utc)
    return {"tryb": tryb, "cel": cel, "uniewazniona": uniew, "od": (t + dt.timedelta(minutes=od)).isoformat(),
            "do": (t + dt.timedelta(minutes=do)).isoformat()}, t


def test_okno_autoryzacji():
    a, t = _a()
    zg, _, stop = uslugi.ocena_autoryzacji(a, "aktywny", URL, t)
    assert zg and stop == dt.datetime.fromisoformat(a["do"])
    a, t = _a(tryb="pasywny")
    assert not uslugi.ocena_autoryzacji(a, "aktywny", URL, t)[0]
    assert uslugi.ocena_autoryzacji(a, "pasywny", URL, t)[0]
    a, t = _a(od=10)
    assert "nie zaczęło" in uslugi.ocena_autoryzacji(a, "pasywny", URL, t)[1]
    a, t = _a(do=100)  # 100 < 92 + 15
    assert "za późno" in uslugi.ocena_autoryzacji(a, "aktywny", URL, t)[1]
    assert uslugi.ocena_autoryzacji(a, "pasywny", URL, t)[0]  # 100 >= 27 + 15
    a, t = _a(cel="http://gtz-lab-cel:8000/aplikacja/podkatalog/")
    assert "wykracza" in uslugi.ocena_autoryzacji(a, "pasywny", URL, t)[1]
    a, t = _a(uniew="2026-01-01")
    assert not uslugi.ocena_autoryzacji(a, "pasywny", URL, t)[0]


# ------------------------------------------------------------------ ocena zakończenia
LOG_OK = "\n".join("Job %s started\nJob %s finished" % (j, j) for j in uslugi.ZADANIA["pasywny"]) + "\nAutomation plan succeeded!"
PLIKI = ["2026-12-08-120000-pasywny.html", "2026-12-08-120000-pasywny.json"]


def test_ocena_zakonczenia():
    assert uslugi.ocen_zakonczenie("pasywny", 0, LOG_OK, PLIKI)[0] == "zakonczony"
    assert uslugi.ocen_zakonczenie("pasywny", 2, LOG_OK, PLIKI)[0] == "zakonczony_ostrzezenia"
    assert uslugi.ocen_zakonczenie("pasywny", 2, LOG_OK + "\nUnrecognised parameter", PLIKI)[0] == "nieudany"
    assert uslugi.ocen_zakonczenie("pasywny", 0, LOG_OK, PLIKI[:1])[0] == "nieudany"
    assert uslugi.ocen_zakonczenie("pasywny", 0, "Job spider started", PLIKI)[0] == "nieudany"
    assert uslugi.ocen_zakonczenie("pasywny", 143, LOG_OK, [])[0] == "przerwany"
    assert uslugi.ocen_zakonczenie("pasywny", 125, "", [])[0] == "nieuruchomiony"
    assert "nieosiągalny" in uslugi.ocen_zakonczenie("pasywny", 1, "failed to access URL", [])[1]
    # 0.11: crawler AJAX z 0 adresów przy działającym klasycznym = przeglądarka nie wystartowała, mimo kodu 0
    zly = LOG_OK + "\nJob spider found 12 URLs\nJob spiderAjax found 0 URLs"
    assert uslugi.ocen_zakonczenie("pasywny", 0, zly, PLIKI)[0] == "nieudany"
    assert uslugi.ocen_zakonczenie("pasywny", 0, LOG_OK + "\nJob spider found 0 URLs\nJob spiderAjax found 0 URLs", PLIKI)[0] == "zakonczony_ostrzezenia"
    assert uslugi.ocen_zakonczenie("pasywny", 0, LOG_OK + "\nJob spider found 12 URLs\nJob spiderAjax found 14 URLs", PLIKI)[0] == "zakonczony"


# ------------------------------------------------------------------ www: role, CSRF, przepływ
def test_bez_logowania_przekierowanie():
    r = TestClient(app).get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/logowanie"


def test_blokada_po_nieudanych():
    c = TestClient(app)
    with baza() as con:
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES ('ofiara','O','podglad',?,0,'x')",
                    (hash_hasla(HASLO),))
    for _ in range(5):
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie").text).group(1)
        c.post("/logowanie", data={"login": "ofiara", "haslo": "zle", "csrf": csrf})
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie").text).group(1)
    r = c.post("/logowanie", data={"login": "ofiara", "haslo": HASLO, "csrf": csrf})
    assert "zablokowane" in r.text


def test_role_i_csrf():
    widz, oper = klient("widz"), klient("oper")
    assert widz.post("/zakres", data={"url": URL, "csrf": widz.csrf}).status_code == 403
    assert oper.post("/zakres", data={"url": URL, "csrf": "zly"}).status_code == 400
    assert oper.get("/uzytkownicy").status_code == 403
    assert oper.post("/autoryzacje", data={"cel": URL, "tryb": "aktywny", "od": "2026-01-01T10:00", "do": "2026-01-01T12:00",
                                           "dokument": "x", "zatwierdzil": "y", "csrf": oper.csrf}).status_code == 403
    assert widz.get("/rejestr.xlsx").status_code == 200
    with baza() as con:
        odm = con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='odmowa dostępu'").fetchone()[0]
    assert odm >= 3


def test_przeplyw_skanu_rejestr_xlsx():
    admin, oper = klient("admin"), klient("oper")
    r = oper.post("/zakres", data={"url": URL, "prefiks": "", "wylaczenia": "^http://gtz-lab-cel:8000/aplikacja/usun.*",
                                   "csrf": oper.csrf})
    assert "Zakres zapisany" in oper.get("/zakres").text or r.status_code == 200
    # bez autoryzacji start zablokowany
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": 0, "potwierdzam": "1", "csrf": oper.csrf})
    assert "Wybierz autoryzację" in r.text
    # autoryzacja przyszła -> odmowa
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz + dt.timedelta(hours=1)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "AUT/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": 1, "potwierdzam": "1", "csrf": oper.csrf})
    assert "nie zaczęło" in r.text
    # ważna autoryzacja pasywna: aktywny odrzucony, pasywny startuje
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=2)).strftime(fmt), "dokument": "AUT/2",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    r = oper.post("/skan/start", data={"plan": "aktywny", "autoryzacja": 2, "potwierdzam": "1", "potwierdzam_aktywny": "1",
                                       "csrf": oper.csrf})
    assert "nie obejmuje skanu aktywnego" in r.text
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": 2, "potwierdzam": "1", "csrf": oper.csrf})
    assert "uruchomiony" in r.text
    start = [w for w in WYWOLANIA if w["polecenie"] == "skan_start"][-1]["parametry"]
    assert start["plan"] == "pasywny" and start["obraz"] == "biezacy"
    assert dt.datetime.fromisoformat(start["stop_o"]) > dt.datetime.now(dt.timezone.utc)
    # zakończenie: atrapa raportu + wynik wykonawcy
    os.makedirs(uslugi.RAPORTY, exist_ok=True)
    rdzen = "2026-12-08-120000-pasywny"
    raport = {"@version": "2.17.1", "@generated": "x", "site": [{"@name": "http://gtz-lab-cel:8000", "alerts": [
        {"pluginid": "40012", "alert": "Cross Site Scripting (Reflected)", "riskcode": "3", "confidence": "2", "cweid": "79",
         "desc": "<p>XSS</p>", "solution": "<p>Koduj</p>", "count": "1",
         "instances": [{"uri": URL + "szukaj?q=x", "method": "GET", "param": "q", "evidence": "=<script>"}]},
        {"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2", "confidence": "3", "cweid": "693",
         "desc": "csp", "solution": "ustaw", "count": "1", "instances": [{"uri": URL, "method": "GET", "param": "", "evidence": ""}]}]}]}
    with open(os.path.join(uslugi.RAPORTY, rdzen + ".json"), "w") as f:
        json.dump(raport, f)
    open(os.path.join(uslugi.RAPORTY, rdzen + ".html"), "w").write("<html></html>")
    pid = start["przebieg"]
    os.makedirs(uslugi.PRZEBIEGI, exist_ok=True)
    open(os.path.join(uslugi.PRZEBIEGI, "%d.log" % pid), "w").write(LOG_OK)
    STAN["skan"].update({"status": "zakonczony", "kod": 0, "koniec": "2026-12-08T12:05:00+00:00",
                         "nowe_pliki": [rdzen + ".html", rdzen + ".json"]})
    r = oper.get("/przebiegi/%d" % pid)
    assert "zakonczony" in r.text and "Kod 0" in r.text
    r = oper.get("/raporty/" + rdzen)
    assert "Cross-Site Scripting (odbity)" in r.text and "Reguła ZAP 40012: Cross Site Scripting (Reflected)" in r.text
    r = oper.post("/raporty/%s/do-rejestru" % rdzen, data={"ryzyko": 1, "csrf": oper.csrf})
    assert "Dodano 2" in r.text
    r = oper.post("/raporty/%s/do-rejestru" % rdzen, data={"ryzyko": 1, "csrf": oper.csrf})
    assert "pominięto 2" in r.text
    r = oper.post("/rejestr/1", data={"walidacja": "potwierdzona", "status": "w naprawie", "odpowiedzialny": "Zespół WWW",
                                      "termin": "2026-12-31", "retest": "", "uwagi": "=HYPERLINK(\"x\")", "csrf": oper.csrf})
    assert "zapisana" in r.text
    x = oper.get("/rejestr.xlsx")
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(x.content))
    assert wb.sheetnames == ["Rejestr", "Przebiegi", "Instrukcja"]
    wiersze = list(wb["Rejestr"].values)
    assert len(wiersze) == 3 and "potwierdzona" in wiersze[1]
    assert all(not (isinstance(v, str) and v.startswith("=")) for w in wiersze for v in w)
    # kopia
    r = oper.post("/kopie", data={"csrf": oper.csrf})
    assert "utworzona" in r.text
    with baza() as con:
        akcje = {w[0] for w in con.execute("SELECT akcja FROM dziennik")}
    assert {"logowanie", "zakres zapisany", "autoryzacja dodana", "start skanu", "start skanu odrzucony",
            "przebieg zakończony", "import do rejestru", "zmiana w rejestrze", "eksport rejestru XLSX", "kopia utworzona"} <= akcje


# ------------------------------------------------------------------ układ stron (ergonomia)
STRONY = ["/", "/skan", "/zakres", "/autoryzacje", "/przebiegi", "/raporty", "/rejestr", "/rejestr?walidacja=do+oceny",
          "/wersje", "/kopie", "/haslo", "/harmonogram"]


@pytest.mark.parametrize("login", ["admin", "oper", "widz"])
def test_kazda_strona_renderuje_sie_z_menu_i_stanem(login):
    c = klient(login)
    for s in STRONY + (["/uzytkownicy", "/dziennik", "/projekty", "/projekty/1"] if login == "admin" else []):
        r = c.get(s)
        assert r.status_code == 200, s
        assert 'class="pomin" href="#tresc"' in r.text, s          # link „Przejdź do treści”
        assert 'class="pasek-stanu"' in r.text, s                  # stan skanera na każdej stronie
        sciezka = re.sub(r"^(/projekty)/\d+$", r"\1", s.split("?")[0])   # podstrona: zaznaczona pozycja menu
        assert ('href="%s" aria-current="page"' % sciezka) in r.text or sciezka == "/haslo", s
    if login != "admin":
        assert c.get("/uzytkownicy").status_code == 403
        assert c.get("/projekty").status_code == 403
        assert 'href="/dziennik"' not in c.get("/").text


def test_pulpit_trasa_i_nastepny_krok():
    c = klient("admin")
    t = c.get("/").text
    assert t.count('<span class="st-nr"') == 5
    assert "Następny krok" in t


def test_formularz_autoryzacji_ma_podpowiedzi():
    c = klient("admin")
    t = c.get("/autoryzacje").text
    assert re.search(r'name="od" required value="\d{4}-\d\d-\d\dT\d\d:\d\d"', t)
    assert re.search(r'name="do" required value="\d{4}-\d\d-\d\dT\d\d:\d\d"', t)


def test_wzgledny_czas():
    from app.czas import teraz_utc, wzgledny
    assert wzgledny((teraz_utc() + dt.timedelta(minutes=135, seconds=20)).isoformat()) == "za 2 h 15 min"
    assert wzgledny((teraz_utc() - dt.timedelta(minutes=5, seconds=10)).isoformat()) == "5 min temu"


# ------------------------------------------------------------------ 0.2: porównanie przebiegów i retest
def _raport(rdzen, alerty):
    dok = {"@version": "2.17.1", "@generated": "x", "site": [{"@name": "http://gtz-lab-cel:8000", "alerts": alerty}]}
    with open(os.path.join(uslugi.RAPORTY, rdzen + ".json"), "w") as f:
        json.dump(dok, f)


XSS = {"pluginid": "40012", "alert": "Cross Site Scripting (Reflected)", "riskcode": "3", "confidence": "2", "cweid": "79",
       "desc": "x", "solution": "y", "count": "1",
       "instances": [{"uri": URL + "szukaj?q=x", "method": "GET", "param": "q", "evidence": ""}]}
CSP = {"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2", "confidence": "3", "cweid": "693",
       "desc": "csp", "solution": "ustaw", "count": "1", "instances": [{"uri": URL, "method": "GET", "param": "", "evidence": ""}]}


def test_porownanie_i_retest():
    oper, widz = klient("oper"), klient("widz")
    a = "2026-12-08-120000-pasywny"            # z testu przepływu: XSS + CSP, oba w rejestrze
    _raport("2026-12-08-130000-pasywny", [CSP])
    _raport("2026-12-08-140000-pasywny", [CSP, XSS])
    _raport("2026-12-08-150000-aktywny", [CSP])
    t = widz.get("/porownanie?a=%s&b=2026-12-08-130000-pasywny" % a).text
    assert "Nieobecne w raporcie B (kandydaci na naprawione) (1)" in t and "Bez zmian (1)" in t
    assert "Zapisz retest" not in t                      # podgląd nie zapisuje retestu
    assert widz.post("/porownanie/retest", data={"a": a, "b": "2026-12-08-130000-pasywny", "csrf": widz.csrf}).status_code == 403
    r = oper.post("/porownanie/retest", data={"a": a, "b": "2026-12-08-130000-pasywny", "csrf": oper.csrf})
    assert "1 pozycji nie wykryto ponownie" in r.text
    with baza() as con:
        x = con.execute("SELECT status, retest, uwagi, zamknieto FROM rejestr WHERE plugin_id='40012'").fetchone()
    # rc14: retest nie zamyka pozycji – status pośredni, zamknięcie z dowodem robi człowiek
    assert x["status"] == "nie wykryto ponownie" and x["retest"] and "Retest" in x["uwagi"] and x["zamknieto"] is None
    r = oper.post("/porownanie/retest", data={"a": "2026-12-08-130000-pasywny", "b": "2026-12-08-140000-pasywny",
                                               "csrf": oper.csrf})
    assert "1 otwarto ponownie" in r.text
    # raport pasywny po aktywnym nie może służyć do retestu (słabszy plan)
    assert uslugi.porownaj("2026-12-08-130000-pasywny", "2026-12-08-150000-aktywny")["retest_mozliwy"] is True
    _raport("2026-12-08-160000-pasywny", [CSP])
    assert uslugi.porownaj("2026-12-08-150000-aktywny", "2026-12-08-160000-pasywny")["retest_mozliwy"] is False
    r = oper.post("/porownanie/retest", data={"a": "2026-12-08-140000-pasywny", "b": a, "csrf": oper.csrf})
    assert "Retest wymaga" in r.text                     # B wcześniejszy niż A
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='retest w rejestrze'").fetchone()[0] == 2


# ------------------------------------------------------------------ 0.2: TOTP
def test_totp_wektor_rfc6238():
    from app import dwuskladnik
    sekret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # "12345678901234567890"
    assert dwuskladnik.kod(sekret, 59 // 30) == "287082"            # RFC 6238, T=59 s, ostatnie 6 cyfr
    assert dwuskladnik.kod(sekret, 1111111109 // 30) == "081804"


def test_totp_logowanie(monkeypatch):
    from app import dwuskladnik
    monkeypatch.setattr(dwuskladnik, "POLITYKA", "administrator")
    with baza() as con:
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES ('adm2','Adm2','administrator',?,0,?)",
                    (hash_hasla(HASLO), "2026-01-01T00:00:00+00:00"))
    c = TestClient(app)
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie").text).group(1)
    c.post("/logowanie", data={"login": "adm2", "haslo": HASLO, "csrf": csrf})
    r = c.get("/rejestr", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/konto/2fa"     # obowiązkowa konfiguracja
    t = c.get("/konto/2fa").text
    assert 'src="data:image/svg+xml;base64,' in t                            # kod QR jako obraz data:
    sekret = re.search(r"Klucz: <code>([A-Z2-7 ]+)</code>", t).group(1).replace(" ", "")
    csrf = re.search(r'name="csrf" value="([^"]+)"', t).group(1)
    r = c.post("/konto/2fa", data={"kod": "000000" if dwuskladnik.kod(sekret) != "000000" else "111111", "csrf": csrf})
    assert "Kod nie pasuje" in r.text
    uzyty = dwuskladnik.kod(sekret)
    r = c.post("/konto/2fa", data={"kod": uzyty, "csrf": csrf})
    assert "dwuskładnikowe włączone" in r.text
    assert c.get("/rejestr").status_code == 200
    # ponowne logowanie: hasło, potem kod; ten sam kod nie przejdzie drugi raz
    c.post("/wyloguj", data={"csrf": csrf})
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie").text).group(1)
    r = c.post("/logowanie", data={"login": "adm2", "haslo": HASLO, "csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/logowanie/kod"
    assert c.get("/", follow_redirects=False).status_code == 303              # bez kodu nie ma sesji
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie/kod").text).group(1)
    r = c.post("/logowanie/kod", data={"kod": uzyty, "csrf": csrf})   # ten sam kod (nie zależy od granicy 30 s)
    assert "Niepoprawny kod" in r.text                                        # kod już użyty przy włączaniu
    k_nast = dwuskladnik.kod(sekret, int(__import__("time").time()) // 30 + 1)
    r = c.post("/logowanie/kod", data={"kod": k_nast, "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert c.get("/rejestr").status_code == 200
    # administrator nie może wyłączyć obowiązkowego TOTP; reset robi inny administrator
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
    assert "obowiązkowe" in c.post("/konto/2fa/wylacz", data={"kod": "123456", "csrf": csrf}).text
    monkeypatch.setattr(dwuskladnik, "POLITYKA", "brak")   # konto testowe "admin" nie ma TOTP
    admin = klient("admin")
    with baza() as con:
        uid = con.execute("SELECT id FROM uzytkownicy WHERE login='adm2'").fetchone()[0]
    admin.post("/uzytkownicy/%d" % uid, data={"rola": "administrator", "aktywny": "1", "reset_2fa": "1", "csrf": admin.csrf})
    with baza() as con:
        assert con.execute("SELECT totp_sekret FROM uzytkownicy WHERE id=?", (uid,)).fetchone()[0] is None


# ------------------------------------------------------------------ 0.2: skan z logowaniem
def test_logowanie_w_planie_i_kontrola_wykonawcy(tmp_path):
    import wykonawca as w
    z = plany.waliduj(URL, "", "^http://gtz-lab-cel:8000/aplikacja/wyloguj.*")
    with pytest.raises(plany.BladZakresu):
        plany.waliduj_logowanie(z, "http://inny:8000/logowanie", "", "login={%username%}&haslo={%password%}", "Wyloguj", "")
    with pytest.raises(plany.BladZakresu):
        plany.waliduj_logowanie(z, URL + "logowanie", "", "login=tester&haslo=x", "Wyloguj", "")
    with pytest.raises(plany.BladZakresu):
        plany.waliduj_logowanie(z, URL + "logowanie", "", "login={%username%}&haslo={%password%}", "", "")
    with pytest.raises(plany.BladZakresu):
        plany.waliduj_logowanie(z, URL + "logowanie", "", "a={%username%}&b={%password%}&c=${GTZ_HASLO}", "Wyloguj", "")
    assert plany.waliduj_logowanie(z, "", "", "", "", "") is None
    z["logowanie"] = plany.waliduj_logowanie(z, URL + "logowanie", "", "login={%username%}&haslo={%password%}", "Wyloguj", "")
    tekst = plany.zbuduj("aktywny", z)
    dok = yaml.safe_load(tekst)
    k = dok["env"]["contexts"][0]
    assert k["authentication"]["method"] == "form" and k["users"][0]["credentials"]["password"] == "${GTZ_HASLO}"
    assert all(j["parameters"].get("user") == "gtz" for j in dok["jobs"] if j["type"] in ("spider", "spiderAjax", "activeScan"))
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL], "poswiadczenia": str(tmp_path / "p.json")})
    (tmp_path / "konfig" / "plan-aktywny.yaml").write_text(tekst, encoding="utf-8")
    assert w.sprawdz_plan("aktywny") == ([URL], URL)
    # panel nie może wyprowadzić hasła, np. do tytułu raportu, ani zmienić adresu logowania na obcy
    (tmp_path / "konfig" / "plan-aktywny.yaml").write_text(
        tekst.replace('reportTitle: "', 'reportTitle: "${GTZ_HASLO} '), encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("aktywny")
    (tmp_path / "konfig" / "plan-aktywny.yaml").write_text(
        tekst.replace("loginRequestUrl: '" + URL, "loginRequestUrl: 'http://zly:80/"), encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.sprawdz_plan("aktywny")
    (tmp_path / "p.json").write_text(json.dumps({URL: {"login": "tester", "haslo": "x"}, "http://obcy/": {"login": "a", "haslo": "b"}}))
    assert list(w.poswiadczenia()) == [URL]


# ------------------------------------------------------------------ 0.2: powiadomienia e-mail
def test_powiadomienie_email(monkeypatch):
    wyslane = []

    class AtrapaSMTP:
        def __init__(self, host, port, timeout=None):
            wyslane.append(("polaczenie", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            wyslane.append(("starttls",))

        def login(self, u, p):
            wyslane.append(("login", u))

        def send_message(self, m):
            wyslane.append(("wiadomosc", m["To"], m["Subject"], m.get_content()))

    monkeypatch.setattr(uslugi.smtplib, "SMTP", AtrapaSMTP)
    monkeypatch.setattr(uslugi, "SMTP_HOST", "poczta.lab")
    with baza() as con:
        pid = con.execute("SELECT id FROM przebiegi WHERE status='zakonczony' ORDER BY id LIMIT 1").fetchone()[0]
        con.execute("UPDATE uzytkownicy SET email='oper@lab.test', powiadomienia=1 WHERE login='oper'")
    temat, tresc = uslugi.tresc_powiadomienia(pid)
    assert "Przebieg %d" % pid in temat and "Wysokie 1" in tresc and "szukaj?q" not in tresc   # bez szczegółów
    uslugi.wyslij_email(uslugi.odbiorcy(), temat, tresc)
    assert ("starttls",) in wyslane and any(w[0] == "wiadomosc" and w[1] == "oper@lab.test" for w in wyslane)
    oper = klient("oper")
    t = oper.get("/konto/2fa").text
    assert "Wyślij wiadomość testową" in t
    r = oper.post("/konto/powiadomienia", data={"email": "zly-adres", "powiadomienia": "1", "csrf": oper.csrf})
    assert "Niepoprawny adres" in r.text


# ------------------------------------------------------------------ 0.3: gotowe wyłączenia, cele, kolejka, zgody, przypomnienia, odtworzenie
def test_gotowe_wylaczenia():
    z = plany.waliduj(URL, "", "", ["wylogowanie", "usuwanie", "nieznany"])
    assert len(z["wylaczenia"]) == 2
    for adres, wykluczony in ((URL + "wyloguj", True), (URL + "Logout", True), (URL + "usun?id=1", True),
                              (URL + "konto", False), (URL, False)):
        assert any(re.match(w, adres) for w in z["wylaczenia"]) == wykluczony, adres
    # wzorzec, który wyklucza stronę logowania, jest odrzucany przy zapisie logowania
    z = plany.waliduj(URL, "", "", ["haslo"])
    with pytest.raises(plany.BladZakresu, match="wyłączona"):
        plany.waliduj_logowanie(z, URL + "reset-logowanie", "", "u={%username%}&p={%password%}", "Wyloguj", "")
    with pytest.raises(plany.BladZakresu):
        plany.nazwa_celu("x", URL)
    assert plany.nazwa_celu("", URL) == "gtz-lab-cel"


def test_kilka_celow_i_przelaczanie():
    from app import main
    STAN["skan"] = None
    oper = klient("oper")
    r = oper.post("/zakres", data={"url": URL + "sklep/", "nazwa": "sklep", "wylaczenia": "", "szablon": ["wylogowanie"],
                                   "csrf": oper.csrf})
    assert "Zakres celu sklep zapisany" in r.text
    assert [c["nazwa"] for c in main.cele()] == ["gtz-lab-cel", "sklep"]
    assert main.aktywny_zakres()["nazwa"] == "sklep"
    assert URL + "sklep/" in plany.odczytaj()["pliki"]["pasywny"]["tekst"]
    r = oper.post("/zakres", data={"url": URL, "nazwa": "kopia-celu", "csrf": oper.csrf})
    assert "ma już cel gtz-lab-cel" in r.text
    t = oper.get("/skan?cel=gtz-lab-cel").text
    assert "Start zapisze najpierw plany celu gtz-lab-cel" in t and 'name="cel" value="gtz-lab-cel"' in t
    nowy = main._przelacz_cel("gtz-lab-cel", "oper")
    assert main.aktywny_zakres()["id"] == nowy["id"] and main.aktywny_zakres()["nazwa"] == "gtz-lab-cel"
    pl = plany.odczytaj()
    assert pl["pliki"]["pasywny"]["sha"] == nowy["sha_pasywny"] and URL + "sklep/" not in pl["pliki"]["pasywny"]["tekst"]
    assert main._przelacz_cel("gtz-lab-cel", "oper")["id"] == nowy["id"]          # już aktywny: bez nowej wersji


def test_kolejka_startow():
    from app import main
    STAN["skan"] = None
    admin, oper = klient("admin"), klient("oper")
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "KOL/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid = con.execute("SELECT id FROM autoryzacje WHERE dokument='KOL/1'").fetchone()[0]
    r = oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid, "cel": "sklep", "start_po": "",
                                    "potwierdzam": "1", "csrf": oper.csrf})
    assert "zaplanowany" in r.text
    r = oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid, "cel": "sklep", "potwierdzam": "1",
                                    "start_po": (teraz + dt.timedelta(hours=5)).strftime(fmt), "csrf": oper.csrf})
    assert "nie byłby możliwy" in r.text
    r = oper.post("/kolejka", data={"plan": "aktywny", "autoryzacja": aid, "cel": "sklep", "potwierdzam": "1",
                                    "potwierdzam_aktywny": "1", "csrf": oper.csrf})
    assert "nie obejmuje skanu aktywnego" in r.text
    pid = main.kolejka_krok()
    assert pid
    start = [w for w in WYWOLANIA if w["polecenie"] == "skan_start"][-1]["parametry"]
    assert start["przebieg"] == pid
    with baza() as con:
        k = con.execute("SELECT * FROM kolejka ORDER BY id DESC LIMIT 1").fetchone()
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
    assert k["status"] == "uruchomiony" and k["przebieg_id"] == pid and p["uruchomil"] == "oper (kolejka)"
    assert main.aktywny_zakres()["nazwa"] == "sklep"
    # skaner zajęty: następna pozycja czeka
    oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid, "cel": "sklep", "potwierdzam": "1", "csrf": oper.csrf})
    assert main.kolejka_krok() is None
    with baza() as con:
        assert con.execute("SELECT status FROM kolejka ORDER BY id DESC LIMIT 1").fetchone()[0] == "oczekuje"
    # skaner wolny, ale autoryzacja unieważniona: pozycja odrzucona z powodem
    STAN["skan"] = None
    admin.post("/autoryzacje/%d/uniewaznij" % aid, data={"csrf": admin.csrf})
    assert main.kolejka_krok() is None
    with baza() as con:
        k = con.execute("SELECT * FROM kolejka ORDER BY id DESC LIMIT 1").fetchone()
    assert k["status"] == "odrzucony" and "unieważniona" in k["powod"]
    # anulowanie
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz + dt.timedelta(hours=1)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=4)).strftime(fmt), "dokument": "KOL/2",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid2 = con.execute("SELECT id FROM autoryzacje WHERE dokument='KOL/2'").fetchone()[0]
    r = oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid2, "cel": "gtz-lab-cel", "potwierdzam": "1", "csrf": oper.csrf})
    assert "zaplanowany" in r.text
    assert main.kolejka_krok() is None                                             # okno jeszcze się nie zaczęło
    with baza() as con:
        kid = con.execute("SELECT id FROM kolejka WHERE status='oczekuje'").fetchone()[0]
    assert "Kolejka startów" in oper.get("/skan").text
    assert klient("widz").post("/kolejka/%d/anuluj" % kid, data={"csrf": "x"}).status_code in (400, 403)
    r = oper.post("/kolejka/%d/anuluj" % kid, data={"csrf": oper.csrf})
    assert "anulowana" in r.text
    STAN["skan"] = None


PDF = b"%PDF-1.4\n% zgoda testowa\n%%EOF\n"


def test_zgoda_pdf():
    admin, widz = klient("admin"), klient("widz")
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    dane = {"cel": URL, "tryb": "pasywny", "od": teraz.strftime(fmt), "do": (teraz + dt.timedelta(hours=2)).strftime(fmt),
            "zatwierdzil": "Właściciel", "csrf": admin.csrf}
    r = admin.post("/autoryzacje", data=dict(dane, dokument="PDF/1"), files={"zgoda": ("zgoda.pdf", PDF, "application/pdf")})
    assert "z plikiem zgody" in r.text
    r = admin.post("/autoryzacje", data=dict(dane, dokument="PDF/2"), files={"zgoda": ("zgoda.pdf", b"<html>", "application/pdf")})
    assert "musi być plikiem PDF" in r.text
    r = admin.post("/autoryzacje", data=dict(dane, dokument="PDF/3"), files={"zgoda": ("", b"", "application/octet-stream")})
    assert "zapisana." in r.text
    with baza() as con:
        a1 = con.execute("SELECT * FROM autoryzacje WHERE dokument='PDF/1'").fetchone()
        a3 = con.execute("SELECT * FROM autoryzacje WHERE dokument='PDF/3'").fetchone()
        assert con.execute("SELECT COUNT(*) FROM autoryzacje WHERE dokument='PDF/2'").fetchone()[0] == 0
    import hashlib
    assert a1["zalacznik_sha"] == hashlib.sha256(PDF).hexdigest() and a3["zalacznik_sha"] is None
    p = widz.get("/pliki/zgody/%d" % a1["id"])
    assert p.status_code == 200 and p.content == PDF and "attachment" in p.headers["content-disposition"]
    assert widz.get("/pliki/zgody/%d" % a3["id"]).status_code == 404
    assert widz.post("/autoryzacje/%d/zgoda" % a3["id"], data={"csrf": widz.csrf},
                     files={"zgoda": ("z.pdf", PDF, "application/pdf")}).status_code == 403
    r = admin.post("/autoryzacje/%d/zgoda" % a3["id"], data={"csrf": admin.csrf}, files={"zgoda": ("z.pdf", PDF + b"x", "application/pdf")})
    assert "dołączony" in r.text
    r = admin.post("/autoryzacje/%d/zgoda" % a3["id"], data={"csrf": admin.csrf}, files={"zgoda": ("z.pdf", PDF, "application/pdf")})
    assert "nie można podmienić" in r.text
    assert "PDF zgody" in widz.get("/autoryzacje").text


def test_przypomnienia_o_wygasaniu(monkeypatch):
    monkeypatch.setenv("GTZ_POWIADOMIENIA_PELNE", "1")   # rc14: pełna treść tylko po włączeniu
    wyslane = []
    monkeypatch.setattr(uslugi, "SMTP_HOST", "poczta.lab")
    monkeypatch.setattr(uslugi, "wyslij_email", lambda do, temat, tresc: wyslane.append((do, temat, tresc)))
    teraz = dt.datetime.now(dt.timezone.utc)
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET email='oper@lab.test', powiadomienia=1 WHERE login='oper'")
        aid = con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono) VALUES (?,?,?,?,?,?,?,?)",
                          (URL, "pasywny", teraz.isoformat(), (teraz + dt.timedelta(hours=2)).isoformat(), "WYG/1", "W", "admin",
                           teraz.isoformat())).lastrowid
        dalek = con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono) VALUES (?,?,?,?,?,?,?,?)",
                            (URL, "pasywny", teraz.isoformat(), (teraz + dt.timedelta(days=3)).isoformat(), "WYG/2", "W", "admin",
                             teraz.isoformat())).lastrowid
    ids = uslugi.przypomnienia()
    assert aid in ids and dalek not in ids
    w = next(w for w in wyslane if "#%d" % aid in w[1])
    assert w[0] == ["oper@lab.test"] and "wygasa" in w[1] and "WYG/1" in w[2]
    assert uslugi.przypomnienia() == []                                            # jedno przypomnienie na autoryzację
    with baza() as con:
        assert con.execute("SELECT przypomniano FROM autoryzacje WHERE id=?", (aid,)).fetchone()[0]


def test_odtworzenie_kopii():
    import tarfile as tf
    STAN["skan"] = None
    k = uslugi.utworz_kopie("test")
    with baza() as con:
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, utworzono) VALUES ('pozniej','P','podglad','x','2026-01-01')")
    from app.bezpieczenstwo import zapisz_dziennik
    zapisz_dziennik(None, "znacznik po kopii", "test", uzytkownik="test")
    widz, oper, admin = klient("widz"), klient("oper"), klient("admin")
    assert oper.post("/kopie/%s/odtworz" % k["plik"], data={"rozumiem": "1", "csrf": oper.csrf}).status_code == 403
    r = admin.post("/kopie/%s/odtworz" % k["plik"], data={"csrf": admin.csrf})
    assert "Zaznacz potwierdzenie" in r.text
    # uszkodzona suma: odmowa
    sciezka = os.path.join(uslugi.KOPIE, k["plik"])
    sha = open(sciezka + ".sha256").read()
    open(sciezka + ".sha256", "w").write("0" * 64 + "  " + k["plik"] + "\n")
    r = admin.post("/kopie/%s/odtworz" % k["plik"], data={"rozumiem": "1", "csrf": admin.csrf})
    assert "niezgodna" in r.text
    open(sciezka + ".sha256", "w").write(sha)
    r = admin.post("/kopie/%s/odtworz" % k["plik"], data={"rozumiem": "1", "csrf": admin.csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/logowanie"
    assert "Odtworzono dane z kopii" in admin.get("/logowanie").text
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM uzytkownicy WHERE login='pozniej'").fetchone()[0] == 0
        akcje = [w[0] for w in con.execute("SELECT akcja FROM dziennik ORDER BY id")]
        kopie = [w[0] for w in con.execute("SELECT wykonal FROM kopie")]
    assert "znacznik po kopii" in akcje and akcje[-1] == "odtworzenie kopii"      # dziennik bez strat
    assert "admin (przed odtworzeniem)" in kopie                                    # kopia bezpieczeństwa na liście
    assert widz.get("/").status_code == 200                                         # inne sesje działają (konta z kopii)
    # elementy spoza kopii (dowiązanie, ścieżka z ..) są odrzucane
    for nazwa, typ in (("../poza", tf.REGTYPE), ("raporty/link", tf.SYMTYPE), ("inne/plik", tf.REGTYPE)):
        ti = tf.TarInfo(nazwa)
        ti.type = typ
        assert not uslugi._bezpieczny_czlon(ti), nazwa
    ti = tf.TarInfo("raporty/x.json")
    assert uslugi._bezpieczny_czlon(ti)


# ------------------------------------------------------------------ 0.4: raport PDF, CSV, harmonogram
def test_raport_pdf_i_csv():
    from app import raport_pdf
    widz = klient("widz")
    rdzen = "2026-12-08-120000-pasywny"
    d = raport_pdf.dane_raportu(rdzen)
    assert d["najwyzsze"] == "Wysokie" and d["licz"]["Wysokie"] == 1 and d["licz"]["Średnie"] == 1
    # 0.14: polskie opisy reguł (XSS 40012, CSP 10038), oryginalna nazwa ZAP zachowana
    assert d["rap"]["przetlumaczone"] == 2
    xss = next(a for a in d["rap"]["alerty"] if a["plugin_id"] == "40012")
    assert xss["nazwa"] == "Cross-Site Scripting (odbity)" and xss["nazwa_zap"] == "Cross Site Scripting (Reflected)"
    assert "Koduj dane wyjściowe" in xss["rozwiazanie"]
    assert "Brak nagłówka Content-Security-Policy" in widz.get("/raporty/%s" % rdzen).text
    from app import opisy_pl
    assert len(opisy_pl.OPISY) >= 40 and all(len(v) == 3 and all(v) for v in opisy_pl.OPISY.values())
    r = widz.get("/raporty/%s/pdf" % rdzen)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-") and len(r.content) > 8000
    assert len(re.findall(rb"/Type\s*/Page\b", r.content)) >= 3
    assert "attachment" in r.headers["content-disposition"]
    assert widz.get("/raporty/2026-01-01-000000-aktywny/pdf").status_code == 404
    assert widz.get("/raporty/..%2Fpanel/pdf").status_code == 404
    assert raport_pdf.t("a\x00b’c\U0001F600") == "ab'c?"
    c = widz.get("/rejestr.csv")
    assert c.status_code == 200 and c.content.startswith(b"\xef\xbb\xbf")
    tekst = c.content.decode("utf-8-sig")
    assert tekst.splitlines()[0].startswith("ID;Wykryto;Przebieg")
    assert "'=HYPERLINK" in tekst and ";=HYPERLINK" not in tekst
    with baza() as con:
        akcje = {w[0] for w in con.execute("SELECT akcja FROM dziennik")}
    assert {"raport PDF", "eksport rejestru CSV"} <= akcje


def test_harmonogram():
    from app import main
    STAN["skan"] = None
    admin, oper, widz = klient("admin"), klient("oper"), klient("widz")
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "HARM/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    dzis = str(teraz.isoweekday())
    assert widz.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "dni": [dzis], "godzina": "00:00",
                                           "csrf": widz.csrf}).status_code == 403
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "aktywny", "dni": [dzis], "godzina": "00:00", "csrf": oper.csrf})
    assert "tylko administrator" in r.text
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "dni": [], "godzina": "00:00", "csrf": oper.csrf})
    assert "co najmniej jeden dzień" in r.text
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "dni": [dzis], "godzina": "25:00", "csrf": oper.csrf})
    assert "GG:MM" in r.text
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "dni": [dzis], "godzina": "00:00", "csrf": oper.csrf})
    assert "zapisany" in r.text
    r = admin.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "aktywny", "dni": [dzis], "godzina": "00:00",
                                         "potwierdzam_aktywny": "1", "csrf": admin.csrf})
    assert "zapisany" in r.text
    jutro = str(teraz.isoweekday() % 7 + 1)
    oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "dni": [jutro], "godzina": "00:00", "csrf": oper.csrf})
    nowe = main.harmonogram_krok()
    assert len(nowe) == 1                                                          # pasywny: jest autoryzacja; aktywny: brak
    with baza() as con:
        k = con.execute("SELECT * FROM kolejka WHERE id=?", (nowe[0],)).fetchone()
        hs = con.execute("SELECT * FROM harmonogram ORDER BY id").fetchall()
    assert k["utworzyl"].startswith("harmonogram ") and k["status"] == "oczekuje" and k["cel"] == "gtz-lab-cel"
    assert "dodano do kolejki" in hs[0]["wynik"] and "brak autoryzacji" in hs[1]["wynik"] and hs[2]["wynik"] is None
    assert main.harmonogram_krok() == []                                           # dzień już obsłużony
    t = oper.get("/harmonogram").text
    assert "dodano do kolejki" in t and "brak autoryzacji" in t
    r = oper.post("/harmonogram/%d/wylacz" % hs[1]["id"], data={"csrf": oper.csrf})
    assert "tylko administrator" in r.text
    r = oper.post("/harmonogram/%d/wylacz" % hs[0]["id"], data={"csrf": oper.csrf})
    assert "wyłączony" in r.text
    r = admin.post("/harmonogram/%d/usun" % hs[1]["id"], data={"csrf": admin.csrf})
    assert "usunięty" in r.text
    oper.post("/kolejka/%d/anuluj" % nowe[0], data={"csrf": oper.csrf})


# ------------------------------------------------------------------ 0.5: profile planów
def test_profile_planow_i_kontrola_wykonawcy(tmp_path):
    import wykonawca as w
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL]})
    z = plany.waliduj(URL, "", "^http://gtz-lab-cel:8000/aplikacja/usun.*")
    z["api_url"] = plany.waliduj_api(z, URL + "api/openapi.json")
    z["wlasny"] = plany.waliduj_wlasny(dict(plany.WLASNY_DOMYSLNY, spider="1", ajax="1"))
    for profil in plany.PROFILE:
        teksty = {p: plany.zbuduj(p, z, profil) for p in plany.PLANY}
        envy = [yaml.safe_load(t)["env"] for t in teksty.values()]
        assert envy[0] == envy[1]                                          # zakres identyczny w każdym profilu
        for p, t in teksty.items():
            (tmp_path / "konfig" / ("plan-%s.yaml" % p)).write_text(t, encoding="utf-8")
            assert w.sprawdz_plan(p) == ([URL], None)
            zad = plany.zadania(t)
            assert ("activeScan" in zad) == (p == "aktywny")
            assert plany.maks_minut(p, profil) <= {"pasywny": 30, "aktywny": 95}[p]
        zp = plany.zadania(teksty["pasywny"])
        if profil == "szybki":
            assert "spiderAjax" not in zp and "spider" in zp
        if profil == "api":
            assert "openapi" in zp and "spider" not in zp
            job = next(j for j in yaml.safe_load(teksty["aktywny"])["jobs"] if j["type"] == "openapi")
            assert job["parameters"] == {"apiUrl": URL + "api/openapi.json", "targetUrl": "http://gtz-lab-cel:8000",
                                         "context": "zakres"}
    assert plany.maks_minut("pasywny", "szybki") < plany.maks_minut("pasywny") and plany.maks_minut("aktywny", "nieznany") == 92
    with pytest.raises(plany.BladZakresu):
        plany.zbuduj("pasywny", dict(z, api_url=None), "api")
    # wykonawca odrzuca zadanie openapi z plikiem lokalnym, obcą definicją, obcym hostem i innym kontekstem
    dobry = plany.zbuduj("pasywny", z, "api")
    for stare, nowe in (("      context: \"zakres\"\n  - type: passiveScan-wait", "      context: \"zakres\"\n      apiFile: /etc/passwd\n  - type: passiveScan-wait"),
                        ("apiUrl: '" + URL, "apiUrl: 'http://inny-host:8000/"),
                        ("targetUrl: 'http://gtz-lab-cel:8000'", "targetUrl: 'http://inny-host:8000'"),
                        ("targetUrl: 'http://gtz-lab-cel:8000'", "targetUrl: ''"),
                        ("      context: \"zakres\"\n  - type: passiveScan-wait", "      context: \"inny\"\n  - type: passiveScan-wait")):
        assert stare in dobry, stare
        (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(dobry.replace(stare, nowe, 1), encoding="utf-8")
        with pytest.raises(w.Odmowa):
            w.sprawdz_plan("pasywny")


@pytest.mark.parametrize("api", ["http://gtz-lab-cel:8000/inne/openapi.json", URL + "usun/openapi.json",
                                 URL + "api/open api.json", URL + "api/${X}.json", "ftp://gtz-lab-cel/aplikacja/x"])
def test_adres_definicji_api_odrzucony(api):
    z = plany.waliduj(URL, "", "^http://gtz-lab-cel:8000/aplikacja/usun.*")
    with pytest.raises(plany.BladZakresu):
        plany.waliduj_api(z, api)


def test_profile_w_panelu_skan_kolejka_harmonogram():
    from app import main
    STAN["skan"] = None
    admin, oper = klient("admin"), klient("oper")
    dane = {"url": URL, "nazwa": "gtz-lab-cel", "prefiks": "", "wylaczenia": "^http://gtz-lab-cel:8000/aplikacja/usun.*",
            "api_url": URL + "api/openapi.json", "csrf": oper.csrf}
    r = oper.post("/zakres", data=dane)
    assert "Potwierdź, że operacje z definicji OpenAPI" in r.text
    r = oper.post("/zakres", data=dict(dane, potwierdzam_api="1"))
    assert "zapisany do obu planów" in r.text and "profil API dostępny" in r.text
    r = oper.post("/zakres", data=dane)                                     # ten sam adres: bez ponownego potwierdzenia
    assert "zapisany do obu planów" in r.text
    t = oper.get("/skan?cel=gtz-lab-cel&profil=api").text
    assert 'aria-current="true">API (OpenAPI)' in t and 'name="profil" value="api"' in t and "pasywny 10 min" in t
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    # okno 30 min: profil standardowy (27 + 15) się nie mieści, szybki (9 + 15) i API (10 + 15) tak
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(minutes=30)).strftime(fmt), "dokument": "PROF/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid = con.execute("SELECT id FROM autoryzacje WHERE dokument='PROF/1'").fetchone()[0]
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "profil": "standardowy",
                                       "potwierdzam": "1", "csrf": oper.csrf})
    assert "za późno na start" in r.text
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "profil": "api",
                                       "potwierdzam": "1", "csrf": oper.csrf})
    assert "profil API (OpenAPI)) uruchomiony" in r.text
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi ORDER BY id DESC LIMIT 1").fetchone()
    assert p["profil"] == "api" and "openapi" in json.loads(p["zadania"])
    assert main.aktywny_zakres()["profil"] == "api"
    assert "openapi" in plany.odczytaj()["pliki"]["pasywny"]["tekst"]
    assert "API (OpenAPI)" in oper.get("/przebiegi/%d" % p["id"]).text
    # postęp i ocena liczone z zadań tego przebiegu
    log = "\n".join("Job %s started\nJob %s finished" % (j, j) for j in json.loads(p["zadania"]))
    assert uslugi.postep("pasywny", log, uslugi.zadania_przebiegu(p))["kompletne"]
    assert not uslugi.postep("pasywny", log)["kompletne"]
    STAN["skan"] = None
    # kolejka z profilem szybkim (pozycje z wcześniejszych testów harmonogramu odkładamy)
    with baza() as con:
        con.execute("UPDATE kolejka SET status='anulowany' WHERE status='oczekuje'")
    r = oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "profil": "szybki",
                                    "potwierdzam": "1", "csrf": oper.csrf})
    assert "zaplanowany" in r.text
    pid = main.kolejka_krok()
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi WHERE id=?", (pid,)).fetchone()
    assert p["profil"] == "szybki" and "spiderAjax" not in json.loads(p["zadania"])
    STAN["skan"] = None
    # harmonogram z profilem API; po usunięciu adresu definicji pominięty z powodem
    dzis = str(dt.datetime.now(uslugi.STREFA).isoweekday())
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "profil": "api", "dni": [dzis],
                                        "godzina": "00:00", "csrf": oper.csrf})
    assert "profil API (OpenAPI)" in r.text
    hid = int(re.search(r"Harmonogram (\d+) zapisany", r.text).group(1))
    r = oper.post("/zakres", data=dict(dane, api_url=""))
    assert "zapisany do obu planów" in r.text and main.aktywny_zakres()["profil"] == "standardowy"
    main.harmonogram_krok()
    with baza() as con:
        h = con.execute("SELECT * FROM harmonogram WHERE id=?", (hid,)).fetchone()
    assert "nie ma już adresu definicji OpenAPI" in h["wynik"]
    r = oper.post("/harmonogram", data={"cel": "gtz-lab-cel", "plan": "pasywny", "profil": "api", "dni": [dzis],
                                        "godzina": "00:00", "csrf": oper.csrf})
    assert "wymaga adresu definicji OpenAPI" in r.text
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "profil": "api",
                                       "potwierdzam": "1", "csrf": oper.csrf})
    assert "wymaga adresu definicji OpenAPI" in r.text
    STAN["skan"] = None


# ------------------------------------------------------------------ 0.6: projekty klientów
def test_migracja_do_projektu_domyslnego(tmp_path, monkeypatch):
    """Baza sprzed 0.6: dane trafiają do projektu nr 1, operator i podgląd zostają jego członkami."""
    import sqlite3
    from app import db
    sciezka = str(tmp_path / "stara.db")
    con = sqlite3.connect(sciezka)
    con.executescript(db.SCHEMAT)
    for login, rola in (("a", "administrator"), ("o", "operator"), ("w", "podglad")):
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, utworzono) VALUES (?,?,?,?,?)", (login, login, rola, "x", "t"))
    con.execute("INSERT INTO zakresy (url, prefiks, wylaczenia, zapisal, zapisano) VALUES (?,?,?,?,?)", (URL, URL, "[]", "o", "t"))
    con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono) VALUES (?,?,?,?,?,?,?,?)",
                (URL, "pasywny", "t", "t", "d", "z", "a", "t"))
    con.execute("INSERT INTO przebiegi (plan, uruchomil, start) VALUES ('pasywny','o','t')")
    con.commit()
    con.close()
    monkeypatch.setattr(db, "SCIEZKA", sciezka)
    db.inicjuj()
    db.inicjuj()                                        # migracja jest powtarzalna
    with db.baza() as c:
        assert [tuple(r) for r in c.execute("SELECT id, nazwa FROM projekty")] == [(1, "Projekt domyślny")]
        assert {(r[0], r[1]) for r in c.execute("SELECT k.login, c.rola FROM czlonkowie c JOIN uzytkownicy k "
                                                "ON k.id=c.uzytkownik_id")} == {("o", "operator"), ("w", "podglad")}
        for t in ("zakresy", "autoryzacje", "przebiegi"):
            assert c.execute("SELECT COUNT(*) FROM %s WHERE projekt_id IS NOT 1" % t).fetchone()[0] == 0, t


# ------------------------------------------------------------------ 0.12: kontrola po instalacji
def test_zdrowie_z_wykonawca(monkeypatch):
    from app import main
    k = TestClient(app)
    assert k.get("/zdrowie").text == "ok"
    assert k.get("/zdrowie?wykonawca=1").text == "ok"           # atrapa wykonawcy odpowiada

    def brak(*a, **kw):
        raise main.BladWykonawcy("brak")
    monkeypatch.setattr(main, "wywolaj", brak)
    r = k.get("/zdrowie?wykonawca=1")
    assert r.status_code == 503 and "wykonawc" in r.text
    assert k.get("/zdrowie").text == "ok"                       # zwykła kontrola kontenera bez wykonawcy


# ------------------------------------------------------------------ 0.12: wersja schematu bazy
def test_wersja_schematu_od_bazy_0_2(tmp_path, monkeypatch):
    """Baza z 0.2 (bez numeru schematu): kopia przed migracją, dane zostają, numer schematu ustawiony."""
    import sqlite3
    from app import db
    sciezka = str(tmp_path / "panel.db")
    con = sqlite3.connect(sciezka)
    con.executescript(db.SCHEMAT)
    con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, utworzono) VALUES ('adm','Adm','administrator','x','t')")
    con.execute("INSERT INTO dziennik (czas, akcja) VALUES ('t','logowanie')")
    con.commit()
    con.close()
    monkeypatch.setattr(db, "SCIEZKA", sciezka)
    monkeypatch.setattr(db, "DANE", str(tmp_path))
    assert db.inicjuj() == db.WERSJA_SCHEMATU
    kopie = os.listdir(tmp_path / "kopie")
    assert len(kopie) == 1 and kopie[0].startswith("panel-przed-migracja-0-%d-" % db.WERSJA_SCHEMATU)
    stara = sqlite3.connect(str(tmp_path / "kopie" / kopie[0]))
    assert stara.execute("SELECT COUNT(*) FROM dziennik").fetchone()[0] == 1   # kopia ma stan sprzed migracji
    stara.close()
    with db.baza() as c:
        assert db.wersja_schematu(c) == db.WERSJA_SCHEMATU
        assert c.execute("SELECT login FROM uzytkownicy").fetchone()[0] == "adm"
        assert "przewodnik_ukryty" in {r[1] for r in c.execute("PRAGMA table_info(uzytkownicy)")}
    db.inicjuj()                                        # bieżący schemat: bez kolejnej kopii
    assert len(os.listdir(tmp_path / "kopie")) == 1


def test_nowa_baza_bez_kopii_i_nowszy_schemat(tmp_path, monkeypatch):
    import sqlite3
    from app import db
    sciezka = str(tmp_path / "panel.db")
    monkeypatch.setattr(db, "SCIEZKA", sciezka)
    monkeypatch.setattr(db, "DANE", str(tmp_path))
    db.inicjuj()
    assert not (tmp_path / "kopie").exists()           # pusta instalacja nie potrzebuje kopii
    con = sqlite3.connect(sciezka)
    con.execute("PRAGMA user_version=%d" % (db.WERSJA_SCHEMATU + 1))
    con.commit()
    con.close()
    with pytest.raises(db.BladSchematu, match="nowszą"):
        db.inicjuj()


def test_prefiksy_projektow():
    from app import projekty
    with pytest.raises(ValueError):
        projekty.waliduj_prefiksy(None, "gtz-lab-cel/konto/")
    with pytest.raises(ValueError):
        projekty.waliduj_prefiksy(None, "http://gtz-lab-cel:8000/konto")      # bez ukośnika na końcu
    assert projekty.waliduj_prefiksy(None, "\n http://gtz-lab-cel:8000/konto/ \n") == ["http://gtz-lab-cel:8000/konto/"]


def test_izolacja_projektow():
    from app import main
    STAN["skan"] = None
    URL_B = "http://gtz-lab-cel:8000/konto/"
    STAN["dozwolone_cele"] = [URL, URL_B]
    admin, oper = klient("admin"), klient("oper")
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    okno = {"tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
            "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "zatwierdzil": "Klient B"}
    # projekt B z prefiksem; konto operb (operator) i widzb (podgląd, dodane jako operator -> obowiązuje podgląd)
    r = admin.post("/projekty", data={"nazwa": "Klient B", "klient": "Sklep B", "prefiksy": URL_B, "csrf": admin.csrf})
    assert "Projekt Klient B utworzony" in r.text
    pid = int(re.search(r"/projekty/(\d+)", str(r.url)).group(1))
    r = admin.post("/projekty", data={"nazwa": "Klient C", "prefiksy": URL_B + "panel/", "csrf": admin.csrf})
    assert "nakłada się" in r.text
    r = admin.post("/projekty", data={"nazwa": "Klient D", "prefiksy": URL + "konto/", "csrf": admin.csrf})
    assert "nakłada się z zakresem celu gtz-lab-cel" in r.text
    with baza() as con:
        for login, rola in (("operb", "operator"), ("widzb", "podglad")):
            con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono, email, powiadomienia) "
                        "VALUES (?,?,?,?,0,?,?,1)", (login, login, rola, hash_hasla(HASLO), "2026-01-01T00:00:00+00:00",
                                                    login + "@example.com"))
        ids = {r["login"]: r["id"] for r in con.execute("SELECT id, login FROM uzytkownicy")}
        con.execute("UPDATE uzytkownicy SET email='oper@example.com', powiadomienia=1 WHERE login='oper'")
    admin.post("/projekty/%d/czlonkowie" % pid, data={"uzytkownik": ids["operb"], "rola": "operator", "csrf": admin.csrf})
    r = admin.post("/projekty/%d/czlonkowie" % pid, data={"uzytkownik": ids["widzb"], "rola": "operator", "csrf": admin.csrf})
    assert "w praktyce obowiązuje podgląd" in r.text
    operb, widzb = klient("operb"), klient("widzb")
    assert "Klient B" in operb.get("/").text and widzb.post("/zakres", data={"url": URL_B, "csrf": widzb.csrf}).status_code == 403
    # cel B: adres projektu A odrzucony, adres B przyjęty; nazwa celu z projektu A zajęta
    r = operb.post("/zakres", data={"url": URL, "nazwa": "b-zly", "csrf": operb.csrf})
    assert "poza adresami projektu Klient B" in r.text
    r = operb.post("/zakres", data={"url": URL_B, "nazwa": "gtz-lab-cel", "csrf": operb.csrf})
    assert "zajęta w innym projekcie" in r.text
    r = operb.post("/zakres", data={"url": URL_B, "nazwa": "klient-b", "csrf": operb.csrf})
    assert "Zakres celu klient-b zapisany" in r.text
    # autoryzacje: administrator w projekcie A nie wpisze adresu B; w projekcie B wpisze
    r = admin.post("/autoryzacje", data=dict(okno, cel=URL_B, dokument="B/X", csrf=admin.csrf))
    assert "należy do innego projektu" in r.text
    r = admin.post("/projekt", data={"projekt": pid, "wroc_do": "/autoryzacje/5", "csrf": admin.csrf})
    assert str(r.url).endswith("/autoryzacje") and "Bieżący projekt: Klient B" in r.text
    r = admin.post("/autoryzacje", data=dict(okno, cel=URL, dokument="B/Y", csrf=admin.csrf))
    assert "poza adresami projektu" in r.text
    r = admin.post("/autoryzacje", data=dict(okno, cel=URL_B, dokument="B/1", csrf=admin.csrf))
    assert "zapisana" in r.text
    with baza() as con:
        aid_b = con.execute("SELECT id FROM autoryzacje WHERE dokument='B/1'").fetchone()[0]
        aid_a = con.execute("SELECT id FROM autoryzacje WHERE projekt_id=1 ORDER BY id LIMIT 1").fetchone()[0]
        pb_a = con.execute("SELECT id FROM przebiegi WHERE projekt_id=1 ORDER BY id LIMIT 1").fetchone()[0]
        rej_a = con.execute("SELECT id FROM rejestr WHERE projekt_id=1 ORDER BY id LIMIT 1").fetchone()[0]
    rap_a = next(g["rdzen"] for g in uslugi.lista_raportow(1) if "json" in g["pliki"])
    # operator B nie widzi niczego z projektu A
    t = operb.get("/autoryzacje").text
    assert "B/1" in t and "AUT/2" not in t
    assert "gtz-lab-cel</a>" not in operb.get("/skan").text and "klient-b" in operb.get("/skan").text
    for s in ("/przebiegi/%d" % pb_a, "/raporty/" + rap_a, "/raporty/%s/pdf" % rap_a, "/pliki/raporty/%s.json" % rap_a,
              "/rejestr/%d" % rej_a, "/pliki/zgody/%d" % aid_a):
        assert operb.get(s).status_code == 404, s
    assert "Cross Site Scripting" not in operb.get("/rejestr.csv").text
    assert not re.search(r'href="/rejestr/\d', operb.get("/rejestr").text)
    assert operb.post("/rejestr/%d" % rej_a, data={"walidacja": "potwierdzona", "status": "otwarta",
                                                   "csrf": operb.csrf}).status_code == 404
    assert rap_a not in operb.get("/porownanie").text
    # i odwrotnie: operator A nie przełączy się na B, nie uruchomi celu B ani autoryzacji B
    assert oper.post("/projekt", data={"projekt": pid, "csrf": oper.csrf}).status_code == 404
    assert "klient-b" not in oper.get("/skan").text
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid_b, "cel": "klient-b", "potwierdzam": "1",
                                       "csrf": oper.csrf})
    assert "Wybierz cel z bieżącego projektu" in r.text
    r = oper.post("/kolejka", data={"plan": "pasywny", "autoryzacja": aid_b, "cel": "gtz-lab-cel", "potwierdzam": "1",
                                    "csrf": oper.csrf})
    assert "Wybierz autoryzację" in r.text
    with pytest.raises(ValueError, match="innego projektu niż cel"):
        main.uruchom("oper", "pasywny", aid_b, cel="gtz-lab-cel")
    # przebieg B: zapisany w projekcie B; operator A widzi tylko, że skaner jest zajęty, i nie może go zatrzymać
    r = operb.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid_b, "cel": "klient-b", "profil": "szybki",
                                        "potwierdzam": "1", "csrf": operb.csrf})
    assert "uruchomiony" in r.text
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi ORDER BY id DESC LIMIT 1").fetchone()
    assert p["projekt_id"] == pid and p["cel"] == URL_B
    t = oper.get("/skan").text
    assert "zajęty przez przebieg innego projektu" in t and "Postęp przebiegu" not in t and "przebieg %d" % p["id"] not in t
    assert "Skaner zajęty przez inny projekt" in oper.get("/").text
    r = oper.post("/skan/stop", data={"csrf": oper.csrf})
    assert "należy do innego projektu" in r.text
    assert "Postęp przebiegu %d" % p["id"] in operb.get("/skan").text
    assert operb.get("/przebiegi/%d" % p["id"]).status_code == 200 and oper.get("/przebiegi/%d" % p["id"]).status_code == 404
    STAN["skan"] = None
    # powiadomienia projektu B: administratorzy i członkowie B, bez operatora A
    odb = uslugi.odbiorcy(pid)
    assert "operb@example.com" in odb and "widzb@example.com" in odb and "oper@example.com" not in odb
    # prefiksy nie mogą wykluczyć celu, którego projekt używa
    r = admin.post("/projekty/%d" % pid, data={"klient": "Sklep B", "prefiksy": "http://gtz-lab-cel:8000/inne/", "csrf": admin.csrf})
    assert "nie obejmują adresów" in r.text
    # archiwizacja: B znika z przełącznika, operb zostaje bez projektu (tylko odczyt, puste listy)
    r = admin.post("/projekty/1/archiwizuj", data={"potwierdzam": "1", "csrf": admin.csrf})
    assert "domyślnego nie można" in r.text
    r = admin.post("/projekty/%d/archiwizuj" % pid, data={"potwierdzam": "1", "csrf": admin.csrf})
    assert "Trwa przebieg tego projektu" in r.text                       # przebieg B jeszcze w bazie jako trwający
    with baza() as con:
        con.execute("UPDATE przebiegi SET status='zakonczony', ocena='przerwany' WHERE id=?", (p["id"],))
    r = admin.post("/projekty/%d/archiwizuj" % pid, data={"potwierdzam": "1", "csrf": admin.csrf})
    assert "zarchiwizowany" in r.text
    assert operb.get("/").status_code == 200 and "klient-b" not in operb.get("/skan").text
    assert operb.post("/zakres", data={"url": URL_B, "csrf": operb.csrf}).status_code == 403
    assert "Projekt domyślny" in admin.get("/").text
    with baza() as con:
        akcje = {w[0] for w in con.execute("SELECT akcja FROM dziennik")}
    assert {"projekt utworzony", "członek projektu dodany", "przełączenie projektu", "projekt zarchiwizowany"} <= akcje
    STAN["dozwolone_cele"] = [URL]


# ------------------------------------------------------------------ 0.7: webhooki i Jira
def _hak():
    """Laboratoryjny odbiornik webhooków i atrapa Jira (lab/hak.py) na losowym porcie localhost."""
    for _p in ("..", "../.."):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), _p, "lab"))
    import hak
    from http.server import ThreadingHTTPServer
    s = ThreadingHTTPServer(("127.0.0.1", 0), hak.Obsluga)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return hak, "http://127.0.0.1:%d" % s.server_address[1]


def test_adresy_integracji(monkeypatch):
    from app import integracje
    monkeypatch.delenv("GTZ_HOSTY_HTTP", raising=False)
    for zly in ("http://hooks.slack.com/x", "https://evil.example.com/x", "https://u:p@hooks.slack.com/x",
                "https://hooks.slack.com.evil.com/x", "ftp://hooks.slack.com/x", "https://127.0.0.1/x"):
        with pytest.raises(ValueError):
            integracje.waliduj_url(zly)
    assert integracje.waliduj_url("https://hooks.slack.com/services/T/B/x")
    assert integracje.waliduj_url("https://abc.webhook.office.com/webhookb2/x")
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    assert integracje.waliduj_url("http://127.0.0.1:9/x")
    assert integracje.maska("https://hooks.slack.com/services/T/B/sekretABCD") == "https://hooks.slack.com/…ABCD"
    t = integracje.tresc_webhooka("teams", "przebieg", "T", "x", "http://p/1", "P")
    assert t["type"] == "message" and t["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert integracje.tresc_webhooka("slack", "przebieg", "T", "x", "http://p/1", "P")["text"].startswith("*T*")


def test_webhooki_projektu(monkeypatch):
    import hashlib
    import hmac as _hmac
    from app import integracje
    hak, baza_url = _hak()
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    admin, oper = klient("admin"), klient("oper")
    assert oper.post("/projekty/1/webhooki", data={"nazwa": "x", "rodzaj": "slack", "url": baza_url + "/s",
                                                   "zdarzenia": ["przebieg"], "csrf": oper.csrf}).status_code == 403
    r = admin.post("/projekty/1/webhooki", data={"nazwa": "SIEM", "rodzaj": "json", "url": baza_url + "/json/tajny-token-123",
                                                 "sekret": "krotki", "zdarzenia": ["przebieg"], "csrf": admin.csrf})
    assert "wymaga sekretu" in r.text
    sekret = "sekret-podpisu-0123456789"
    r = admin.post("/projekty/1/webhooki", data={"nazwa": "SIEM", "rodzaj": "json", "url": baza_url + "/json/tajny-token-123",
                                                 "sekret": sekret, "zdarzenia": ["przebieg", "harmonogram"], "csrf": admin.csrf})
    assert "Webhook SIEM zapisany" in r.text and "tajny-token-123" not in r.text and "…-123" in r.text
    admin.post("/projekty/1/webhooki", data={"nazwa": "Teams", "rodzaj": "teams", "url": baza_url + "/teams",
                                             "zdarzenia": ["autoryzacja"], "csrf": admin.csrf})
    admin.post("/projekty/1/webhooki", data={"nazwa": "Zepsuty", "rodzaj": "slack", "url": baza_url + "/blad/x",
                                             "zdarzenia": ["przebieg"], "csrf": admin.csrf})
    with baza() as con:
        ids = {r["nazwa"]: r["id"] for r in con.execute("SELECT id, nazwa FROM webhooki")}
    r = admin.post("/projekty/1/webhooki/%d/test" % ids["SIEM"], data={"csrf": admin.csrf})
    assert "dostarczona (HTTP 200)" in r.text
    wpis = hak.ODEBRANE[-1]
    cialo = json.dumps(wpis["cialo"], ensure_ascii=False).encode()
    assert wpis["sciezka"] == "/json/tajny-token-123" and wpis["cialo"]["zdarzenie"] == "test"
    assert wpis["podpis"] == "sha256=" + _hmac.new(sekret.encode(), cialo, hashlib.sha256).hexdigest()
    r = admin.post("/projekty/1/webhooki/%d/test" % ids["Zepsuty"], data={"csrf": admin.csrf})
    assert "błąd: HTTP 500" in r.text
    # zdarzenie przebieg: tylko webhooki, które je subskrybują i są włączone
    admin.post("/projekty/1/webhooki/%d/wylacz" % ids["Zepsuty"], data={"csrf": admin.csrf})
    n = len(hak.ODEBRANE)
    wyniki = integracje.powiadom_webhooki(1, "przebieg", "Przebieg 9", "Ocena: zakończony", "http://p/9", w_tle=False)
    assert [(w, ok) for w, ok, _ in wyniki] == [(ids["SIEM"], True)] and len(hak.ODEBRANE) == n + 1
    assert integracje.powiadom_webhooki(1, "autoryzacja", "A", "B", "http://p", w_tle=False)[0][1]
    assert hak.ODEBRANE[-1]["sciezka"] == "/teams" and hak.ODEBRANE[-1]["cialo"]["type"] == "message"
    # przekierowanie nie jest wykonywane
    with baza() as con:
        con.execute("UPDATE webhooki SET url=? WHERE id=?", (baza_url + "/przekieruj/x", ids["Zepsuty"]))
        w = con.execute("SELECT * FROM webhooki WHERE id=?", (ids["Zepsuty"],)).fetchone()
    ok, opis = integracje.wyslij_webhook(w, "test", "t", "x", "http://p", "P")
    assert not ok and not any(e["sciezka"] == "/cel-przekierowania" for e in hak.ODEBRANE)
    # host spoza listy po zmianie konfiguracji serwera: odmowa bez wysyłki
    monkeypatch.delenv("GTZ_HOSTY_HTTP")
    assert integracje.powiadom_webhooki(1, "przebieg", "x", "y", "http://p", w_tle=False)[0][1] is False
    for wid in ids.values():
        admin.post("/projekty/1/webhooki/%d/usun" % wid, data={"csrf": admin.csrf})
    with baza() as con:
        akcje = {w[0] for w in con.execute("SELECT akcja FROM dziennik")}
    assert {"webhook dodany", "webhook (test)", "powiadomienie webhook", "webhook usunięty"} <= akcje


def test_jira(monkeypatch):
    hak, baza_url = _hak()
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    admin, oper, widz = klient("admin"), klient("oper"), klient("widz")
    with baza() as con:
        rid = con.execute("SELECT id FROM rejestr WHERE projekt_id=1 ORDER BY id LIMIT 1").fetchone()[0]
        con.execute("UPDATE rejestr SET walidacja='do oceny', status='otwarta', jira_klucz=NULL WHERE projekt_id=1")
        con.execute("DELETE FROM jira")
    r = admin.post("/projekty/1/jira", data={"url": baza_url, "klucz": "lab", "typ": "Bug", "uwierz": "cloud", "login": "zly",
                                             "token": "t", "csrf": admin.csrf})
    assert "podaj adres e-mail" in r.text
    r = admin.post("/projekty/1/jira", data={"url": "https://evil.example.com", "klucz": "LAB", "uwierz": "pat", "token": "t",
                                             "csrf": admin.csrf})
    assert "nie jest na liście dozwolonych hostów" in r.text
    token = "TokenJiraTestowy0123456789"
    r = admin.post("/projekty/1/jira", data={"url": baza_url, "klucz": "lab", "typ": "Bug", "uwierz": "cloud",
                                             "login": "zespol@example.com", "token": token, "priorytet": "1", "termin": "1",
                                             "csrf": admin.csrf})
    assert "Jira dla projektu Projekt domyślny zapisana (projekt LAB" in r.text and token not in r.text
    # token pustym polem zostaje bez zmian
    admin.post("/projekty/1/jira", data={"url": baza_url, "klucz": "LAB", "typ": "Bug", "uwierz": "cloud",
                                         "login": "zespol@example.com", "token": "", "priorytet": "1", "termin": "1",
                                         "csrf": admin.csrf})
    with baza() as con:
        zapisany = con.execute("SELECT token FROM jira WHERE projekt_id=1").fetchone()[0]
    assert zapisany.startswith("gtz1:") and token not in zapisany            # 0.13: token zaszyfrowany
    from app import szyfr
    assert szyfr.odszyfruj(zapisany) == token
    # tylko potwierdzone pozycje; podgląd nie tworzy zgłoszeń
    assert "Utwórz zgłoszenie w Jira" not in oper.get("/rejestr/%d" % rid).text
    r = oper.post("/rejestr/%d/jira" % rid, data={"csrf": oper.csrf})
    assert "tylko pozycje potwierdzone" in r.text
    assert widz.post("/rejestr/%d/jira" % rid, data={"csrf": widz.csrf}).status_code == 403
    with baza() as con:
        con.execute("UPDATE rejestr SET walidacja='potwierdzona', termin='2026-12-31' WHERE id=?", (rid,))
    assert "Utwórz zgłoszenie w Jira (LAB)" in oper.get("/rejestr/%d" % rid).text
    r = oper.post("/rejestr/%d/jira" % rid, data={"csrf": oper.csrf})
    m = re.search(r"Zgłoszenie (LAB-\d+) utworzone", r.text)
    assert m and m.group(1) in oper.get("/rejestr").text
    pola = hak.ODEBRANE[-1]["cialo"]["fields"]
    assert hak.ODEBRANE[-1]["autoryzacja"] == "Basic" and pola["project"]["key"] == "LAB" and pola["summary"].startswith("[ZAP] ")
    assert pola["duedate"] == "2026-12-31" and "gaptally-zap" in pola["labels"] and "/rejestr/%d" % rid in pola["description"]
    assert "ma już zgłoszenie" in oper.post("/rejestr/%d/jira" % rid, data={"csrf": oper.csrf}).text
    # zbiorczo: pozostałe potwierdzone i otwarte; CSV do importu
    with baza() as con:
        con.execute("UPDATE rejestr SET walidacja='potwierdzona' WHERE projekt_id=1 AND id != ?", (rid,))
        reszta = con.execute("SELECT COUNT(*) FROM rejestr WHERE projekt_id=1 AND jira_klucz IS NULL AND status NOT IN "
                             "('naprawiona','zamknięta','zaakceptowana')").fetchone()[0]
    c = widz.get("/rejestr/jira.csv")
    assert c.status_code == 200 and c.text.startswith('"Summary","Issue Type","Priority"') and c.text.count("[ZAP]") == reszta
    r = oper.post("/rejestr/jira", data={"csrf": oper.csrf})
    assert ("Utworzono %d zgłoszeń" % min(reszta, 50)) in r.text
    assert "Brak potwierdzonych" in oper.post("/rejestr/jira", data={"csrf": oper.csrf}).text
    # Jira odrzuca: komunikat z powodem, bez klucza
    with baza() as con:
        con.execute("UPDATE jira SET klucz='' WHERE projekt_id=1")
        con.execute("UPDATE rejestr SET jira_klucz=NULL WHERE id=?", (rid,))
    r = oper.post("/rejestr/%d/jira" % rid, data={"csrf": oper.csrf})
    assert "Jira odrzuciła zgłoszenie (HTTP 400)" in r.text
    admin.post("/projekty/1/jira/usun", data={"csrf": admin.csrf})
    assert "Utwórz zgłoszenie" not in oper.get("/rejestr/%d" % rid).text


# ------------------------------------------------------------------ 0.8: logowanie SSO (OpenID Connect)
def _idp(monkeypatch, mapowanie=True, mfa=True):
    """Laboratoryjny dostawca tożsamości (lab/idp.py) na losowym porcie i konfiguracja OIDC panelu."""
    for _p in ("..", "../.."):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), _p, "lab"))
    import idp
    from http.server import ThreadingHTTPServer
    from app import sso
    s = ThreadingHTTPServer(("127.0.0.1", 0), idp.Obsluga)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    adres = "http://127.0.0.1:%d" % s.server_address[1]
    for k, v in {"IDP_ISSUER": adres, "IDP_KLIENT": "gtz-test", "IDP_SEKRET": "sekret-testowy-0123456789",
                 "GTZ_OIDC_ISSUER": adres, "GTZ_OIDC_KLIENT": "gtz-test", "GTZ_OIDC_SEKRET": "sekret-testowy-0123456789",
                 "GTZ_OIDC_NAZWA": "Lab IdP", "GTZ_OIDC_HTTP": "1", "GTZ_OIDC_MFA": "1" if mfa else "0"}.items():
        monkeypatch.setenv(k, v)
    for k, v in (("GTZ_OIDC_ADMIN", "gtz-admin"), ("GTZ_OIDC_OPERATOR", "gtz-operator"), ("GTZ_OIDC_PODGLAD", "gtz-podglad")):
        if mapowanie:
            monkeypatch.setenv(k, v)
        else:
            monkeypatch.delenv(k, raising=False)
    sso.wyczysc_pamiec()
    return idp, adres


def _sso(c, osoba, decyzja="ok", zmien_state=False):
    """Przejście przeglądarki: /sso/start -> formularz dostawcy -> powrót do panelu."""
    import httpx
    from urllib.parse import parse_qs, urlsplit
    r = c.get("/sso/start", follow_redirects=False)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    q = {a: b[0] for a, b in parse_qs(urlsplit(loc).query).items()}
    assert q["code_challenge_method"] == "S256" and q["nonce"] and q["redirect_uri"].endswith("/sso/powrot")
    if zmien_state:
        q["state"] = "obcy-state"
    odp = httpx.post(loc.split("?")[0], data=dict(q, osoba=osoba, decyzja=decyzja), follow_redirects=False)
    assert odp.status_code == 302, odp.text
    powrot = urlsplit(odp.headers["location"])
    return c.get(powrot.path + "?" + powrot.query, follow_redirects=False)


def test_sso_mapowanie_grup(monkeypatch):
    from app import dwuskladnik
    c0 = TestClient(app)
    assert c0.get("/sso/start", follow_redirects=False).status_code == 404
    assert "Zaloguj przez" not in c0.get("/logowanie").text
    idp, adres = _idp(monkeypatch)
    monkeypatch.setattr(dwuskladnik, "POLITYKA", "administrator")
    c = TestClient(app)
    assert "Zaloguj przez Lab IdP" in c.get("/logowanie").text
    r = _sso(c, "olek.operator")
    assert r.status_code == 200 and 'http-equiv="refresh"' in r.text and "Zalogowano przez Lab IdP" in r.text
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 200 and "nie należy jeszcze do żadnego projektu" in r.text
    with baza() as con:
        k = con.execute("SELECT * FROM uzytkownicy WHERE sso_id='olek.operator@lab.test'").fetchone()
    assert k["login"] == "olek.operator" and k["rola"] == "operator" and k["haslo"] == "sso" and k["sso_podmiot"].startswith(adres + "|")
    # drugie logowanie: to samo konto; rola wraca do wynikającej z grup
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET rola='podglad' WHERE id=?", (k["id"],))
    c2 = TestClient(app)
    assert _sso(c2, "olek.operator").status_code == 200
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM uzytkownicy WHERE sso_id='olek.operator@lab.test'").fetchone()[0] == 1
        assert con.execute("SELECT rola FROM uzytkownicy WHERE id=?", (k["id"],)).fetchone()[0] == "operator"
    # konto SSO nie ma hasła w panelu
    assert "nie ma hasła w panelu" in c2.get("/haslo").text
    cz = TestClient(app)
    csrf = re.search(r'name="csrf" value="([^"]+)"', cz.get("/logowanie").text).group(1)
    assert cz.post("/logowanie", data={"login": "olek.operator", "haslo": "sso", "csrf": csrf}, follow_redirects=False).headers["location"] == "/logowanie"
    # administrator z SSO: bez wymuszania TOTP panelu (MFA zapewnia dostawca)
    ca = TestClient(app)
    assert _sso(ca, "anna.admin").status_code == 200
    assert ca.get("/uzytkownicy", follow_redirects=False).status_code == 200
    t = ca.get("/uzytkownicy").text
    assert "Lab IdP" in t and "gtz-operator" in t and "olek.operator@lab.test" in t
    # odmowy
    for osoba, decyzja, tekst in (("jan.bezmfa", "ok", "MFA"), ("ewa.bezgrupy", "ok", "nie ma dostępu do panelu"),
                                  ("olek.operator", "nie", "anulowane")):
        cx = TestClient(app)
        r = _sso(cx, osoba, decyzja)
        assert r.status_code == 403 and tekst in r.text, (osoba, r.text[:300])
        assert cx.get("/", follow_redirects=False).headers["location"] == "/logowanie"
    cx = TestClient(app)
    r = _sso(cx, "olek.operator", zmien_state=True)
    assert r.status_code == 403 and "innej karty" in r.text
    # konto wyłączone w panelu
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET aktywny=0 WHERE id=?", (k["id"],))
    r = _sso(TestClient(app), "olek.operator")
    assert r.status_code == 403 and "wyłączone" in r.text
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET aktywny=1 WHERE id=?", (k["id"],))
    # wylogowanie po SSO: strona z linkiem do wylogowania u dostawcy
    r = c2.post("/wyloguj", data={"csrf": re.search(r'name="csrf" value="([^"]+)"', c2.get("/").text).group(1)}, follow_redirects=False)
    assert r.headers["location"] == "/wylogowano"
    t = c2.get("/wylogowano").text
    assert "Wyloguj też z Lab IdP" in t and adres + "/logout?client_id=gtz-test" in t
    with baza() as con:
        akcje = [(w[0], w[1]) for w in con.execute("SELECT akcja, wynik FROM dziennik WHERE szczegoly LIKE '%SSO%' "
                                                   "OR szczegoly LIKE '%mfa%' OR szczegoly LIKE '%grupy%'")]
    assert ("logowanie", "ok") in akcje and ("logowanie", "odmowa") in akcje and ("użytkownik dodany", "ok") in akcje


@pytest.mark.parametrize("wariant", ["aud", "iss", "wygasly", "hs256", "nonce"])
def test_sso_odrzuca_zly_token(monkeypatch, wariant):
    idp, adres = _idp(monkeypatch)
    oryg = idp.token_id
    zmiana = {"aud": dict(aud="inna-aplikacja"), "iss": dict(iss="http://evil.example.com"),
              "wygasly": dict(wygasa=-3600), "hs256": dict(alg="HS256")}.get(wariant, {})
    if wariant == "nonce":
        monkeypatch.setattr(idp, "token_id", lambda k, login, nonce: oryg(k, login, "inny-nonce"))
    else:
        monkeypatch.setattr(idp, "token_id", lambda k, login, nonce: oryg(k, login, nonce, **zmiana))
    c = TestClient(app)
    r = _sso(c, "anna.admin")
    assert r.status_code == 403 and "Nie udało się potwierdzić tożsamości" in r.text
    assert c.get("/", follow_redirects=False).headers["location"] == "/logowanie"
    with baza() as con:
        opis = con.execute("SELECT szczegoly FROM dziennik WHERE akcja='logowanie' AND obiekt='SSO' ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert {"aud": "odrzucony", "iss": "odrzucony", "wygasly": "odrzucony", "hs256": "algorytm", "nonce": "nonce"}[wariant] in opis


def test_sso_bez_mapowania_i_polityka_hasel(monkeypatch):
    idp, adres = _idp(monkeypatch, mapowanie=False, mfa=False)
    r = _sso(TestClient(app), "pola.podglad")
    assert r.status_code == 403 and "Poproś administratora" in r.text
    admin = klient("admin")
    r = admin.post("/uzytkownicy", data={"login": "pola", "nazwa": "Pola", "rola": "podglad", "haslo": "",
                                         "sso_id": "Pola.Podglad@lab.test", "csrf": admin.csrf})
    assert "Logowanie przez SSO jako pola.podglad@lab.test" in r.text
    c = TestClient(app)
    assert _sso(c, "pola.podglad").status_code == 200
    with baza() as con:
        k = con.execute("SELECT * FROM uzytkownicy WHERE login='pola'").fetchone()
    assert k["sso_podmiot"] and k["rola"] == "podglad" and k["sso_ostatnio"]
    # inna tożsamość z tym samym adresem nie przejmie powiązanego konta (wiązanie po iss|sub)
    with baza() as con:
        con.execute("UPDATE uzytkownicy SET sso_podmiot='inny|podmiot' WHERE id=?", (k["id"],))
    assert _sso(TestClient(app), "pola.podglad").status_code == 403
    # zapis konta bez zmiany identyfikatora nie zmienia powiązania
    admin.post("/uzytkownicy/%d" % k["id"], data={"rola": "podglad", "aktywny": "1", "sso_id": "pola.podglad@lab.test",
                                                 "csrf": admin.csrf})
    with baza() as con:
        assert con.execute("SELECT sso_podmiot FROM uzytkownicy WHERE id=?", (k["id"],)).fetchone()[0] == "inny|podmiot"
    r = admin.post("/uzytkownicy/%d" % k["id"], data={"rola": "podglad", "aktywny": "1", "sso_id": "", "csrf": admin.csrf})
    assert "musi mieć identyfikator SSO" in r.text
    # GTZ_HASLA=administrator: hasło tylko dla administratorów
    monkeypatch.setenv("GTZ_HASLA", "administrator")
    c = TestClient(app)
    t = c.get("/logowanie").text
    assert "tylko administratorzy" in t
    csrf = re.search(r'name="csrf" value="([^"]+)"', t).group(1)
    r = c.post("/logowanie", data={"login": "oper", "haslo": HASLO, "csrf": csrf})
    assert "Logowanie hasłem jest wyłączone" in r.text
    klient("admin")



# ------------------------------------------------------------------ 0.9: monitoring
def test_wykonawca_zdrowie(tmp_path, monkeypatch):
    import wykonawca as w
    w.KONF.update({"dane": str(tmp_path), "etykieta": "gaptally-zap"})
    monkeypatch.setattr(w, "docker", lambda *a, **k: (0, "27.1|" + str(tmp_path), "") if a[0] == "info" else (0, "sha256:" + "b" * 64, ""))
    w._ZDROWIE.update(czas=0.0, wynik=None)
    z = w.zdrowie({})
    assert z["docker"] == {"ok": True, "wersja": "27.1", "blad": None, "silnik": "Docker"} and z["dysk_dane"]["wolne"] > 0
    assert z["dysk_docker"]["sciezka"] == str(tmp_path) and z["obrazy"]["biezacy"].startswith("sha256:b")
    assert "zdrowie" in w.POLECENIA and w.OBSLUGA["zdrowie"] is w.zdrowie


def test_wykonawca_podman_bez_roota(tmp_path, monkeypatch):
    """0.10: silnik podman: inny format info, identyfikator obrazu bez przedrostka, keep-id i limity kontenera ZAP."""
    import wykonawca as w
    wywolania = []

    def atrapa(*a, **k):
        wywolania.append(a)
        if a[0] == "info":
            return (0, "5.8.2|" + str(tmp_path), "") if "{{.Version.Version}}" in a[2] else (1, "", "zły format")
        if a[:2] == ("image", "inspect"):
            return 0, "c" * 64, ""
        if a[0] == "ps":
            return 0, "", ""
        return 0, "abc123", ""
    monkeypatch.setattr(w, "docker", atrapa)
    monkeypatch.setattr(w.threading, "Thread", lambda *a, **k: type("T", (), {"start": lambda self: None})())
    (tmp_path / "konfig").mkdir()
    (tmp_path / "run").mkdir()
    (tmp_path / "przebiegi").mkdir()
    w.KONF.clear()
    w.KONF.update({"dane": str(tmp_path), "etykieta": "gaptally-zap", "silnik": "podman", "dozwolone_cele": [URL],
                   "siec": "gtz-lab", "obraz_repo": "ghcr.io/zaproxy/zaproxy", "max_minut": {"pasywny": 30, "aktywny": 95}})
    w.STAN.update({"skan": None, "aktualizacja": None})
    w._ZDROWIE.update(czas=0.0, wynik=None)
    z = w.zdrowie({})
    assert z["docker"]["ok"] and z["docker"]["silnik"] == "Podman (bez roota)" and z["obrazy"]["biezacy"] == "sha256:" + "c" * 64
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(plany.zbuduj("pasywny", plany.waliduj(URL, "", "")), encoding="utf-8")
    assert w.skan_start({"plan": "pasywny", "przebieg": 7})["uruchomiono"] is True
    run = next(a for a in wywolania if a[0] == "run")
    for para in (("--userns", "keep-id:uid=1000,gid=1000"), ("--cap-drop", "ALL"), ("--cap-add", "SYS_CHROOT"),
                 ("--security-opt", "no-new-privileges"),
                 ("--memory", "4g"), ("--pids-limit", "2048")):
        assert run[run.index(para[0]) + 1] == para[1], para
    with pytest.raises(w.Odmowa):
        w.skan_start({"plan": "pasywny", "przebieg": True})              # bool to nie numer przebiegu
    w.KONF["silnik"] = "docker"
    wywolania.clear()
    w.STAN.update({"skan": None})
    w.skan_start({"plan": "pasywny", "przebieg": 8})
    assert "--userns" not in next(a for a in wywolania if a[0] == "run")


def test_monitoring_kontrole_alarm_i_metryki(monkeypatch):
    monkeypatch.setenv("GTZ_POWIADOMIENIA_PELNE", "1")   # rc14: pełna treść tylko po włączeniu
    from app import monitoring
    hak, baza_url = _hak()
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    admin, oper = klient("admin"), klient("oper")
    assert oper.get("/stan").status_code == 403
    with baza() as con:
        con.execute("DELETE FROM monitoring")
        con.execute("DELETE FROM webhooki")
    t = admin.get("/stan").text
    assert "Stan instalacji" in t and "Wykonawca poleceń" in t and "Miejsce na dane panelu" in t and "Wolne 50,0 GB" in t
    # webhook z alarmami monitoringu (domyślnie niezaznaczone przy nowym webhooku)
    assert 'value="monitoring">' in admin.get("/projekty/1").text
    admin.post("/projekty/1/webhooki", data={"nazwa": "Dyżur", "rodzaj": "json", "url": baza_url + "/dyzur",
                                             "sekret": "sekret-monitoringu-0123", "zdarzenia": ["monitoring"], "csrf": admin.csrf})
    n = len(hak.ODEBRANE)
    assert monitoring.zapisz_i_alarmuj(monitoring.kontrole("1.5.2")) == []      # bez zmian: bez alarmu
    monkeypatch.setitem(ZDROWIE, "dysk_dane", dict(ZDROWIE["dysk_dane"], wolne=int(1.5 * 1024 ** 3)))
    monkeypatch.setitem(ZDROWIE, "wersja_wykonawcy", "0.8.0")
    zmiany = monitoring.zapisz_i_alarmuj(monitoring.kontrole("1.5.2"))
    assert {(z["klucz"], z["stan"]) for z in zmiany} == {("dysk_dane", "błąd"), ("wykonawca", "uwaga")}
    for _ in range(50):
        if len(hak.ODEBRANE) > n:
            break
        time.sleep(0.1)
    ost = hak.ODEBRANE[-1]
    assert ost["sciezka"] == "/dyzur" and ost["cialo"]["zdarzenie"] == "monitoring"
    assert "Miejsce na dane panelu: błąd (było: ok)" in ost["cialo"]["tresc"] and ost["cialo"]["link"].endswith("/stan")
    # pigułka na pasku stanu tylko dla administratora
    t = admin.get("/").text
    assert 'class="pigulka blad" href="/stan">Monitoring: 1 błąd' in t
    assert "Monitoring:" not in oper.get("/").text
    # powrót do normy: alarm o zmianie na ok
    monkeypatch.setitem(ZDROWIE, "dysk_dane", dict(ZDROWIE["dysk_dane"], wolne=50 * 1024 ** 3))
    zmiany = monitoring.zapisz_i_alarmuj(monitoring.kontrole("1.5.2"))
    assert ("dysk_dane", "ok") in {(z["klucz"], z["stan"]) for z in zmiany}
    # wykonawca niedostępny
    from app.wykonawca import BladWykonawcy

    def _brak(*a, **k):
        raise BladWykonawcy("Brak połączenia z wykonawcą poleceń (test).")
    monkeypatch.setattr(monitoring, "wywolaj", _brak)
    lista = monitoring.kontrole("1.5.2")
    assert lista[0]["klucz"] == "wykonawca" and lista[0]["stan"] == "błąd" and monitoring.ogolny(lista) == "błąd"
    monkeypatch.undo()
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    # metryki: wyłączone bez tokenu, 401 bez nagłówka, format Prometheus z tokenem
    c = TestClient(app)
    assert c.get("/metryki").status_code == 404
    monkeypatch.setenv("GTZ_METRYKI_TOKEN", "token-metryk-0123456789")
    assert c.get("/metryki").status_code == 401
    assert c.get("/metryki", headers={"Authorization": "Bearer zly-token-0123456789"}).status_code == 401
    r = c.get("/metryki", headers={"Authorization": "Bearer token-metryk-0123456789"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert 'gtz_info{wersja="1.5.2"} 1' in r.text and 'gtz_kontrola_stan{kontrola="dysk_dane"} 0' in r.text
    assert "gtz_wykonawca_dostepny 1" in r.text and 'gtz_dysk_wolne_bajty{wolumen="dane"}' in r.text
    # obieg w tle: nie częściej niż GTZ_MONITORING_CO
    monkeypatch.setenv("GTZ_MONITORING_CO", "300")
    monitoring._OSTATNIO["czas"] = 0.0
    assert monitoring.krok("1.5.2", teraz=1000.0) is not None and monitoring.krok("1.5.2", teraz=1100.0) is None
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='monitoring: zmiana stanu'").fetchone()[0] >= 2
        con.execute("DELETE FROM webhooki")


# ------------------------------------------------------------------ 0.11: pomoc, szybki start, zgłoszenia
def test_pomoc_tematy_i_kontekst():
    from app import pomoc
    for login in ("admin", "oper", "widz"):
        c = klient(login)
        assert c.get("/pomoc").status_code == 200
        for k, _, _ in pomoc.TEMATY:
            r = c.get("/pomoc/" + k)
            assert r.status_code == 200, (login, k)
            assert 'aria-current="page">%s<' % pomoc.TYTULY[k] in r.text
    c = klient("oper")
    assert c.get("/pomoc/nie-ma").status_code == 404
    assert 'href="/pomoc/skan"' in c.get("/skan").text
    assert 'href="/pomoc/rejestr"' in c.get("/rejestr").text
    assert pomoc.temat_dla("/rejestr/5") == "rejestr" and pomoc.temat_dla("/nieznane") == "start"
    r = c.get("/pomoc", params={"q": "okno autoryzacji"})
    assert 'href="/pomoc/autoryzacje"' in r.text
    assert "Brak tematów" in c.get("/pomoc", params={"q": "qwertyzxcv"}).text


def test_szybki_start_i_zaproszenie_na_pulpicie():
    a, w = klient("admin"), klient("widz")
    assert "Pierwsze uruchomienie" in a.get("/pomoc/start").text
    r = w.get("/pomoc/start")
    assert "Pierwsze uruchomienie" not in r.text and "Pierwszy skan w pięciu krokach" in r.text
    assert "Nowy w panelu?" in w.get("/").text
    w.post("/pomoc/przewodnik", data={"csrf": w.csrf})
    assert "Nowy w panelu?" not in w.get("/").text
    w.post("/pomoc/przewodnik", data={"csrf": w.csrf, "pokaz": "1"})
    assert "Nowy w panelu?" in w.get("/").text


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _zglos(c, pliki=None, **pola):
    dane = {"csrf": c.csrf, "rodzaj": "blad", "tytul": "Nie działa start", "opis": "Kroki: 1. Skan 2. Start", "strona": "/skan",
            "diagnostyka": "1"}
    dane.update(pola)
    return c.post("/zgloszenie", data=dane, files=pliki or [], follow_redirects=False)


def test_zgloszenie_z_zrzutem_i_plikami():
    c = klient("oper")
    r = c.get("/zgloszenie?strona=/skan")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
    assert '<script src="/static/zgloszenie.js"' in r.text and 'value="/skan"' in r.text
    assert "script-src 'none'" in c.get("/").headers["content-security-policy"]
    assert 'class="zglos-fab" href="/zgloszenie?strona=/skan"' in c.get("/skan").text
    r = _zglos(c, [("zrzut", ("ekran.png", PNG, "image/png")), ("pliki", ("zap.log", b"Job spider started\n", "text/plain")),
                   ("pliki", ("../../etc/raport.json", b"{}", "application/json"))])
    assert r.status_code == 303, r.text[:300]
    zid = int(r.headers["location"].rsplit("/", 1)[1])
    s = c.get("/zgloszenia/%d" % zid).text
    assert "Nie działa start" in s and "ekran.png" in s and "etc_raport.json" not in s and "raport.json" in s
    with baza() as con:
        pl = con.execute("SELECT * FROM zgloszenia_pliki WHERE zgloszenie_id=? ORDER BY id", (zid,)).fetchall()
        diag = json.loads(con.execute("SELECT diagnostyka FROM zgloszenia WHERE id=?", (zid,)).fetchone()[0])
    assert [p["zrzut"] for p in pl] == [1, 0, 0] and pl[0]["typ"] == "image/png" and pl[1]["typ"] == "application/octet-stream"
    assert diag["strona"] == "/skan" and diag["wersja_panelu"] == "1.5.2" and "haslo" not in json.dumps(diag)
    obraz = c.get("/zgloszenia/%d/pliki/%d" % (zid, pl[0]["id"]))
    assert obraz.headers["content-type"] == "image/png" and obraz.headers["x-content-type-options"] == "nosniff"
    assert obraz.headers["content-disposition"].startswith("inline")
    log = c.get("/zgloszenia/%d/pliki/%d" % (zid, pl[1]["id"]))
    assert log.headers["content-type"] == "application/octet-stream" and log.headers["content-disposition"].startswith("attachment")
    # inna osoba nie widzi cudzego zgłoszenia ani plików; administrator widzi i obsługuje
    w = klient("widz")
    assert w.get("/zgloszenia/%d" % zid).status_code == 404
    assert w.get("/zgloszenia/%d/pliki/%d" % (zid, pl[0]["id"])).status_code == 404
    assert "Nie działa start" not in w.get("/zgloszenia").text
    assert c.post("/zgloszenia/%d" % zid, data={"csrf": c.csrf, "status": "rozwiązane"}).status_code == 403
    a = klient("admin")
    assert "Nie działa start" in a.get("/zgloszenia").text
    assert re.search(r'Zgłoszenia <span class="licznik" aria-label="\d+ nowych"', a.get("/").text)
    a.post("/zgloszenia/%d" % zid, data={"csrf": a.csrf, "status": "w toku", "notatka": "Sprawdzam log."})
    assert "Sprawdzam log." in c.get("/zgloszenia/%d" % zid).text
    import zipfile
    z = zipfile.ZipFile(io.BytesIO(a.get("/zgloszenia/%d/paczka.zip" % zid).content))
    assert "zgloszenie.json" in z.namelist() and "zalaczniki/01-ekran.png" in z.namelist()
    assert json.loads(z.read("zgloszenie.json"))["status"] == "w toku"
    assert c.get("/zgloszenia/%d/paczka.zip" % zid).status_code == 403


@pytest.mark.parametrize("pliki,komunikat", [
    ([("zrzut", ("x.svg", b"<svg onload=alert(1)>", "image/svg+xml"))], "Zrzut ekranu musi być obrazem"),
    ([("zrzut", ("udawany.png", b"MZ\x90\x00", "image/png"))], "Zrzut ekranu musi być obrazem"),
    ([("pliki", ("program.exe", b"MZ\x90\x00", "application/octet-stream"))], "niedozwolony typ"),
    ([("pliki", ("zgoda.pdf", b"nie pdf", "application/pdf"))], "nie jest plikiem PDF"),
    ([("pliki", ("obraz.png", b"tekst", "image/png"))], "nie jest obrazem"),
    ([("pliki", ("p%d.txt" % i, b"x", "text/plain")) for i in range(6)], "najwyżej 5"),
    ([("pliki", ("duzy.log", b"x" * (10 * 1024 * 1024 + 1), "text/plain"))], "większy niż 10 MB"),
])
def test_zgloszenie_odrzuca_zle_pliki(pliki, komunikat):
    c = klient("oper")
    with baza() as con:
        przed = con.execute("SELECT COUNT(*) FROM zgloszenia").fetchone()[0]
    r = _zglos(c, pliki)
    assert r.status_code == 400 and komunikat in r.text and 'value="Nie działa start"' in r.text
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM zgloszenia").fetchone()[0] == przed


def test_zgloszenie_walidacja_pol():
    c = klient("widz")
    assert _zglos(c, tytul="").status_code == 400
    assert _zglos(c, rodzaj="inne").status_code == 400
    r = _zglos(c, strona="https://zly.example/x")
    assert r.status_code == 303
    with baza() as con:
        assert con.execute("SELECT strona FROM zgloszenia ORDER BY id DESC LIMIT 1").fetchone()[0] is None
    assert _zglos(klient("widz"), csrf="zly").status_code == 400


# ------------------------------------------------------------------ 0.13: szyfrowanie sekretów
def test_sekrety_zaszyfrowane_w_bazie_i_rotacja(tmp_path, monkeypatch):
    from app import integracje, szyfr
    monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
    admin = klient("admin")
    admin.post("/projekty/1/webhooki", data={"nazwa": "Kanał sekretny", "rodzaj": "json",
                                             "url": "http://127.0.0.1:9/sekretny/abcd",
                                             "sekret": "sekret-podpisu-0123456789", "zdarzenia": ["przebieg"], "csrf": admin.csrf})
    with baza() as con:
        w = con.execute("SELECT * FROM webhooki WHERE nazwa='Kanał sekretny'").fetchone()
        con.execute("UPDATE uzytkownicy SET totp_sekret=? WHERE login='widz'", (szyfr.szyfruj("JBSWY3DPEHPK3PXP"),))
        # wiersz sprzed 0.13 (tekst jawny) czyta się bez zmian
        con.execute("INSERT INTO webhooki (projekt_id, nazwa, rodzaj, url, sekret, zdarzenia, utworzyl, utworzono) "
                    "VALUES (1, 'Stary', 'teams', 'https://stary.example/hak', NULL, '[]', 'x', '2026-01-01')")
    assert w["url"].startswith("gtz1:") and w["sekret"].startswith("gtz1:") and "sekretny" not in w["url"]
    assert szyfr.odszyfruj(w["url"]).endswith("/sekretny/abcd")
    assert "/…abcd" in integracje.maska(w["url"])                             # maska z odszyfrowanego adresu
    assert 'Kanał sekretny' in admin.get("/projekty/1").text and "gtz1:" not in admin.get("/projekty/1").text
    with baza() as con:
        assert szyfr.jawne(con) == 1                                        # tylko „Stary”
        assert szyfr.zaszyfruj_baze(con) == 1 and szyfr.jawne(con) == 0
    assert os.stat(szyfr.sciezka()).st_mode & 0o777 == 0o600
    # rotacja: nowy klucz na początku pliku, wszystkie sekrety przeszyfrowane, stary klucz zostaje do odczytu kopii
    przed = szyfr.klucze()[0][0]
    stary_szyfrogram = szyfr.szyfruj("z kopii sprzed rotacji")
    wynik = szyfr.rotuj()
    assert wynik["klucz"] != przed and wynik["przeszyfrowane"] >= 3 and wynik["stare_klucze"] >= 1
    with baza() as con:
        for tabela, kol in (("webhooki", "url"), ("webhooki", "sekret"), ("uzytkownicy", "totp_sekret"), ("jira", "token")):
            for (v,) in con.execute("SELECT %s FROM %s WHERE %s IS NOT NULL" % (kol, tabela, kol)):
                assert v.startswith("gtz1:%s:" % wynik["klucz"])
        assert szyfr.odszyfruj(con.execute("SELECT totp_sekret FROM uzytkownicy WHERE login='widz'").fetchone()[0]) == "JBSWY3DPEHPK3PXP"
    assert szyfr.odszyfruj(stary_szyfrogram) == "z kopii sprzed rotacji"
    # usunięcie starych kluczy: sekrety w bazie dalej czytelne, szyfrogram sprzed rotacji już nie
    szyfr.rotuj(usun_stare=True)
    assert len(szyfr.klucze()) == 1
    with pytest.raises(szyfr.BladKlucza):
        szyfr.odszyfruj(stary_szyfrogram)
    assert szyfr.odszyfruj_lub_brak(stary_szyfrogram) is None
    with baza() as con:
        w = con.execute("SELECT * FROM webhooki WHERE nazwa='Kanał sekretny'").fetchone()
        con.execute("DELETE FROM webhooki WHERE nazwa IN ('Kanał sekretny', 'Stary')")
        con.execute("UPDATE uzytkownicy SET totp_sekret=NULL WHERE login='widz'")
    assert szyfr.odszyfruj(w["sekret"]) == "sekret-podpisu-0123456789"
    # podmieniony szyfrogram nie przechodzi kontroli integralności
    zly = w["sekret"][:-6] + ("AAAAAA" if not w["sekret"].endswith("AAAAAA") else "BBBBBB")
    with pytest.raises(szyfr.BladKlucza):
        szyfr.odszyfruj(zly)
    st = admin.get("/stan").text
    assert "Klucz sekretów" in st and "sekrety w bazie zaszyfrowane" in st


def test_wersja_w_main_zgodna_z_plikiem_wersji():
    from app import main, wersja
    assert main.WERSJA == wersja.WERSJA


# ------------------------------------------------------------------ 0.13: tryb HTTPS za proxy
def test_tryb_https_ciasteczko_secure_i_hsts(tmp_path):
    """Osobny proces: tryb HTTPS ustawia się przy starcie aplikacji (zmienne GTZ_HTTPS / GTZ_PANEL_URL)."""
    import subprocess
    kod = r'''
import re
from fastapi.testclient import TestClient
from app.main import app
from app.bezpieczenstwo import hash_hasla
from app.db import baza
with baza() as con:
    con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES "
                "('adm', 'A', 'administrator', ?, 0, '2026-01-01')", (hash_hasla("Haslo-Testowe-2026!"),))
k = TestClient(app, base_url="https://panel.example")
r = k.get("/logowanie")
assert r.headers["strict-transport-security"] == "max-age=600", r.headers
csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
c = r.headers.get("set-cookie", "")
assert "secure" in c.lower() and "gtz_sesja" in c, c
r = k.post("/logowanie", data={"login": "adm", "haslo": "Haslo-Testowe-2026!", "csrf": csrf}, follow_redirects=False)
assert r.status_code == 303 and "secure" in r.headers["set-cookie"].lower()
print("ok")
'''
    env = dict(os.environ, GTZ_DANE=str(tmp_path), GTZ_GNIAZDO=str(tmp_path / "brak.sock"), GTZ_HTTPS="1", GTZ_HSTS_S="600",
               GTZ_TLO="0", GTZ_2FA="brak", PYTHONPATH=os.path.join(os.path.dirname(__file__), ".."))
    w = subprocess.run([sys.executable, "-c", kod], env=env, capture_output=True, text=True, timeout=60,
                       cwd=os.path.join(os.path.dirname(__file__), ".."))
    assert w.returncode == 0 and w.stdout.strip() == "ok", w.stderr[-2000:]
    # bez trybu HTTPS (testy w tym procesie): bez HSTS i bez Secure
    r = TestClient(app).get("/logowanie")
    assert "strict-transport-security" not in r.headers and "secure" not in r.headers.get("set-cookie", "").lower()


# ------------------------------------------------------------------ 0.13: kopie według harmonogramu i poza serwerem
def test_podpis_s3_wektor_aws():
    """Przykład „GET Object” z dokumentacji AWS Signature V4 dla S3."""
    from app.kopie_zdalne import podpis_s3
    n = podpis_s3("GET", "https://examplebucket.s3.amazonaws.com/test.txt", {"Range": "bytes=0-9"},
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "us-east-1", "AKIAIOSFODNN7EXAMPLE",
                  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", dt.datetime(2013, 5, 24, 0, 0, 0))
    assert n["authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
                                  "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
                                  "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")


def _lab_kopie(tmp_path, monkeypatch):
    import paramiko
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    monkeypatch.setenv("LAB_KATALOG", str(tmp_path / "zdalne"))
    import importlib
    import lab.kopie as lk
    importlib.reload(lk)
    os.makedirs(lk.KATALOG, exist_ok=True)
    klucz = paramiko.Ed25519Key.from_private_key(io.StringIO(_klucz_ed25519()))
    gniazdo = lk.sftp(0, klucz)
    srv = lk.s3(0)
    return lk, klucz, gniazdo.getsockname()[1], srv.server_address[1], gniazdo, srv


def _klucz_ed25519() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                      serialization.NoEncryption()).decode()


def _bez_kopii(nazwa):
    from app import kopie_zdalne
    for p in (nazwa, nazwa + ".sha256"):
        os.unlink(os.path.join(kopie_zdalne.katalog_kopii(), p))
    with baza() as con:
        con.execute("DELETE FROM kopie WHERE plik=?", (nazwa,))


def test_kopie_sftp_i_s3_wysylka_lista_pobranie(tmp_path, monkeypatch):
    from app import kopie_zdalne
    lk, klucz, port_sftp, port_s3, gniazdo, srv = _lab_kopie(tmp_path, monkeypatch)
    try:
        # SFTP: bez klucza hosta panel nie łączy się; z kluczem hosta wysyła, listuje i pobiera
        monkeypatch.setenv("GTZ_KOPIE_ZDALNE", "sftp")
        for k, v in {"GTZ_SFTP_HOST": "127.0.0.1", "GTZ_SFTP_PORT": str(port_sftp), "GTZ_SFTP_LOGIN": "kopie",
                     "GTZ_SFTP_KATALOG": "/kopie/gaptally"}.items():
            monkeypatch.setenv(k, v)
        print(kopie_zdalne.publiczny_sftp(utworz=True))
        assert oct(os.stat(kopie_zdalne.klucz_sftp_sciezka()).st_mode & 0o777) == "0o600"
        k1 = uslugi.utworz_kopie("test")
        with pytest.raises(kopie_zdalne.BladKopiiZdalnej, match="KLUCZ_HOSTA"):
            kopie_zdalne.wyslij(k1["plik"])
        monkeypatch.setenv("GTZ_SFTP_KLUCZ_HOSTA", "ssh-ed25519 " + paramiko_inny_klucz())
        with pytest.raises(kopie_zdalne.BladKopiiZdalnej, match="różni się"):
            kopie_zdalne.wyslij(k1["plik"])
        monkeypatch.setenv("GTZ_SFTP_KLUCZ_HOSTA", "[127.0.0.1]:%d %s %s" % (port_sftp, klucz.get_name(), klucz.get_base64()))
        assert "SFTP kopie@127.0.0.1" in kopie_zdalne.wyslij(k1["plik"])
        assert os.path.exists(os.path.join(lk.KATALOG, "kopie", "gaptally", k1["plik"]))
        assert k1["plik"] in kopie_zdalne.lista_zdalna()
        _bez_kopii(k1["plik"])
        w = kopie_zdalne.pobierz(k1["plik"], "test")
        assert w["sha256"] == k1["sha256"] and uslugi.sprawdz_kopie(k1["plik"])
        with pytest.raises(kopie_zdalne.BladKopiiZdalnej, match="już na serwerze"):
            kopie_zdalne.pobierz(k1["plik"], "test")
        # podmieniony plik na serwerze zdalnym: suma niezgodna, kopia odrzucona
        _bez_kopii(k1["plik"])
        with open(os.path.join(lk.KATALOG, "kopie", "gaptally", k1["plik"]), "ab") as f:
            f.write(b"x")
        with pytest.raises(kopie_zdalne.BladKopiiZdalnej, match="niezgodna"):
            kopie_zdalne.pobierz(k1["plik"], "test")
        # S3: podpis SigV4, zły sekret daje 403
        monkeypatch.setenv("GTZ_KOPIE_ZDALNE", "s3")
        monkeypatch.setenv("GTZ_HOSTY_HTTP", "127.0.0.1")
        for k, v in {"GTZ_S3_ADRES": "http://127.0.0.1:%d" % port_s3, "GTZ_S3_REGION": "eu-central-1", "GTZ_S3_KOSZYK": "kopie-gtz",
                     "GTZ_S3_PREFIKS": "gaptally/", "GTZ_S3_KLUCZ_ID": "LABKLUCZ", "GTZ_S3_SEKRET": "zly"}.items():
            monkeypatch.setenv(k, v)
        time.sleep(1.1)  # inna nazwa kopii (sekundy w nazwie)
        k2 = uslugi.utworz_kopie("test")
        with pytest.raises(kopie_zdalne.BladKopiiZdalnej, match="SignatureDoesNotMatch"):
            kopie_zdalne.wyslij(k2["plik"])
        monkeypatch.setenv("GTZ_S3_SEKRET", "lab-sekret-s3")
        assert "S3 http://127.0.0.1" in kopie_zdalne.wyslij(k2["plik"])
        assert kopie_zdalne.lista_zdalna() == [k2["plik"]]
        _bez_kopii(k2["plik"])
        assert kopie_zdalne.pobierz(k2["plik"], "test")["sha256"] == k2["sha256"]
        with baza() as con:
            r = con.execute("SELECT * FROM kopie WHERE plik=?", (k2["plik"],)).fetchone()
        assert r["zdalnie"] and "pobrana" in r["zdalnie_wynik"]
        # strony: lista kopii z kolumną „Poza serwerem”, kopie zdalne tylko dla administratora
        admin, oper = klient("admin"), klient("oper")
        t = admin.get("/kopie").text
        assert "Poza serwerem" in t and "S3 http://127.0.0.1" in t
        assert oper.get("/kopie/zdalne").status_code == 403
        assert k2["plik"] in admin.get("/kopie/zdalne").text
        time.sleep(1.1)
        k3 = uslugi.utworz_kopie("test")
        r = oper.post("/kopie/%s/wyslij" % k3["plik"], data={"csrf": oper.csrf})
        assert "wysłana" in r.text
    finally:
        gniazdo.close()
        srv.shutdown()


def paramiko_inny_klucz() -> str:
    import paramiko
    return paramiko.Ed25519Key.from_private_key(io.StringIO(_klucz_ed25519())).get_base64()


def test_kopie_harmonogram_i_retencja(monkeypatch):
    from app import kopie_zdalne
    from app.czas import STREFA
    monkeypatch.delenv("GTZ_KOPIE_ZDALNE", raising=False)
    monkeypatch.setenv("GTZ_KOPIA_GODZINA", "02:30")
    monkeypatch.setenv("GTZ_KOPIA_RETENCJA_DNI", "14")
    monkeypatch.setenv("GTZ_KOPIA_MIN", "3")
    with baza() as con:
        con.execute("DELETE FROM kopie WHERE wykonal=?", (kopie_zdalne.KTO_HARMONOGRAM,))
    dzien = dt.datetime(2031, 3, 10, 1, 0, tzinfo=STREFA)
    assert kopie_zdalne.krok(dzien.astimezone(dt.timezone.utc)) is None                     # przed godziną kopii
    assert kopie_zdalne.krok((dzien + dt.timedelta(hours=2)).astimezone(dt.timezone.utc), trwa_skan=True) is None
    # kopia automatyczna z „czasem” 2031-03-10 (czas wpisu jest bieżący, więc przesuwamy go ręcznie)
    w = kopie_zdalne.krok((dzien + dt.timedelta(hours=2)).astimezone(dt.timezone.utc))
    assert w and w["kopia"].startswith("gaptally-zap-") and w["usuniete"] == []
    with baza() as con:
        con.execute("UPDATE kopie SET czas=? WHERE plik=?", ((dzien + dt.timedelta(hours=2)).astimezone(dt.timezone.utc)
                                                             .isoformat(timespec="seconds"), w["kopia"]))
    assert kopie_zdalne.krok((dzien + dt.timedelta(hours=5)).astimezone(dt.timezone.utc)) is None   # raz dziennie
    # retencja: 5 starych kopii automatycznych (20+ dni), zostają 3 najnowsze; kopia ręczna zostaje zawsze
    stare = []
    for i in range(5):
        nazwa = "gaptally-zap-2031-02-%02d-023000.tar.gz" % (1 + i)
        for p, tresc in ((nazwa, b"x"), (nazwa + ".sha256", b"y")):
            with open(os.path.join(kopie_zdalne.katalog_kopii(), p), "wb") as f:
                f.write(tresc)
        stare.append(nazwa)
        with baza() as con:
            con.execute("INSERT INTO kopie (czas, plik, sha256, rozmiar, wykonal) VALUES (?,?,?,?,?)",
                        ("2031-02-%02dT01:30:00+00:00" % (1 + i), nazwa, "0" * 64, 1, kopie_zdalne.KTO_HARMONOGRAM))
            con.execute("INSERT INTO kopie (czas, plik, sha256, rozmiar, wykonal) VALUES (?,?,?,?,?)",
                        ("2031-01-01T01:30:00+00:00", "gaptally-zap-2031-01-01-023000.tar.gz", "0" * 64, 1, "admin"))
    usuniete = kopie_zdalne.retencja((dzien + dt.timedelta(days=1)).astimezone(dt.timezone.utc))
    assert sorted(usuniete) == stare[:3]                                  # najnowsza z dnia 10.03 i dwie z lutego zostają
    for n in stare[:3]:
        assert not os.path.exists(os.path.join(kopie_zdalne.katalog_kopii(), n))
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM kopie WHERE wykonal='admin' AND plik LIKE 'gaptally-zap-2031-01-01%'").fetchone()[0] >= 1
        con.execute("DELETE FROM kopie WHERE plik LIKE 'gaptally-zap-2031-%'")
    for n in stare[3:]:
        for p in (n, n + ".sha256"):
            os.unlink(os.path.join(kopie_zdalne.katalog_kopii(), p))


def test_cli_klucz_stan_i_pomoc(tmp_path):
    import subprocess
    env = dict(os.environ, GTZ_DANE=str(tmp_path), PYTHONPATH=os.path.join(os.path.dirname(__file__), ".."))
    katalog = os.path.join(os.path.dirname(__file__), "..")
    w = subprocess.run([sys.executable, "-m", "app.cli", "klucz-stan"], env=env, cwd=katalog, capture_output=True, text=True, timeout=60)
    assert w.returncode == 0, w.stderr
    s = json.loads(w.stdout)
    assert s["kluczy"] == 1 and s["jawne"] == 0 and s["prawa"] == "0o600"
    w = subprocess.run([sys.executable, "-m", "app.cli", "nieznane"], env=env, cwd=katalog, capture_output=True, text=True, timeout=60)
    assert w.returncode == 1 and "rotuj-klucz" in w.stderr and "kopie-pobierz" in w.stderr
    w = subprocess.run([sys.executable, "-m", "app.cli", "kopie-zdalne"], env=env, cwd=katalog, capture_output=True, text=True, timeout=60)
    assert w.returncode == 1 and "nie są skonfigurowane" in w.stderr


def test_api_tokeny_start_przebieg_bramka():
    """0.14: token projektu (tylko skrót w bazie), zakresy tokenu, start w oknie autoryzacji, bramka progu, izolacja."""
    STAN["skan"] = None
    admin = klient("admin")
    r = admin.post("/projekty/1/tokeny", data={"nazwa": "ci", "zakres": "pasywny", "dni": 30, "csrf": admin.csrf})
    token = re.search(r"gtz_[a-f0-9]{8}_[A-Za-z0-9_-]{43}", r.text).group(0)
    r = admin.post("/projekty/1/tokeny", data={"nazwa": "odczyt", "zakres": "odczyt", "dni": 30, "csrf": admin.csrf})
    t_odczyt = re.search(r"gtz_[a-f0-9]{8}_[A-Za-z0-9_-]{43}", r.text).group(0)
    assert "Brak tokenów" not in admin.get("/projekty/1").text and token not in admin.get("/projekty/1").text
    r = admin.post("/projekty/1/tokeny", data={"nazwa": "za dlugo", "zakres": "pasywny", "dni": 400, "csrf": admin.csrf})
    assert "od 1 do 365" in r.text
    with baza() as con:
        wiersze = [dict(w) for w in con.execute("SELECT * FROM api_tokeny")]
    assert len(wiersze) == 2 and not any(token in json.dumps(w) or t_odczyt in json.dumps(w) for w in wiersze)
    h, h_odczyt = {"Authorization": "Bearer " + token}, {"Authorization": "Bearer " + t_odczyt}
    c = TestClient(app)
    r = c.get("/api/v1/projekt")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer" and "brak tokenu" in r.json()["blad"]
    assert c.get("/api/v1/projekt", headers={"Authorization": "Bearer " + token[:-1] + "x"}).status_code == 401
    r = c.get("/api/v1/projekt", headers=h)
    assert r.status_code == 200 and r.json()["projekt"]["id"] == 1 and r.json()["token"]["zakres"] == "pasywny"
    assert "gtz-lab-cel" in [x["nazwa"] for x in r.json()["cele"]]
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "API/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid = con.execute("SELECT id FROM autoryzacje WHERE dokument='API/1'").fetchone()[0]
    assert aid in [a["id"] for a in c.get("/api/v1/projekt", headers=h).json()["autoryzacje"]]
    start = {"cel": "gtz-lab-cel", "plan": "pasywny", "autoryzacja": aid}
    assert c.post("/api/v1/przebiegi", json=start, headers=h_odczyt).status_code == 403
    assert c.post("/api/v1/przebiegi", json=dict(start, plan="aktywny", potwierdzam_aktywny=True), headers=h).status_code == 403
    assert c.post("/api/v1/przebiegi", json=dict(start, cel="nie-ma-takiego"), headers=h).status_code == 404
    r = c.post("/api/v1/przebiegi", json={"cel": "gtz-lab-cel"}, headers=h)
    assert r.status_code == 422 and "plan" in r.json()["blad"]
    r = c.post("/api/v1/przebiegi", json=start, headers=h)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    assert r.headers["location"] == "/api/v1/przebiegi/%d" % pid and r.json()["status"] == "trwa"
    assert [w for w in WYWOLANIA if w["polecenie"] == "skan_start"][-1]["parametry"]["przebieg"] == pid
    r = c.post("/api/v1/przebiegi", json=start, headers=h)
    assert r.status_code == 409 and "Trwa inny przebieg" in r.json()["blad"]
    assert c.get("/api/v1/przebiegi/%d" % pid, headers=h_odczyt).json()["status"] == "trwa"
    assert c.get("/api/v1/przebiegi/%d/alerty" % pid, headers=h).status_code == 409
    # koniec przebiegu z raportem: 1 wysoki, 1 średni
    rdzen = "2026-12-08-120000-pasywny"
    _raport(rdzen, [XSS, CSP])
    STAN["skan"] = None
    with baza() as con:
        con.execute("UPDATE przebiegi SET status='zakonczony', ocena='zakonczony', kod=0, pliki=? WHERE id=?",
                    (json.dumps([rdzen + ".json"]), pid))
        assert con.execute("SELECT uruchomil FROM przebiegi WHERE id=?", (pid,)).fetchone()[0] == "api:ci"
    p = c.get("/api/v1/przebiegi/%d" % pid, headers=h).json()
    assert p["udany"] and p["raport"] == rdzen
    a = c.get("/api/v1/przebiegi/%d/alerty?prog=wysokie" % pid, headers=h).json()
    assert a["ponad_progiem"] == 1 and a["przechodzi"] is False and a["liczby"]["Wysokie"] == 1
    assert c.get("/api/v1/przebiegi/%d/alerty?prog=brak" % pid, headers=h).json()["przechodzi"] is True
    assert c.get("/api/v1/przebiegi/%d/alerty?prog=zly" % pid, headers=h).status_code == 422
    r = c.get("/api/v1/przebiegi/%d/raport.json" % pid, headers=h)
    assert r.status_code == 200 and r.json()["@version"] == "2.17.1"
    assert pid in [x["id"] for x in c.get("/api/v1/przebiegi", headers=h).json()]
    assert isinstance(c.get("/api/v1/rejestr?status=otwarta", headers=h).json(), list)
    # przebieg innego projektu niewidoczny
    r = admin.post("/projekty", data={"nazwa": "API Inny", "prefiksy": "http://gtz-lab-cel:8000/api-inny/", "csrf": admin.csrf})
    inny = int(re.search(r"/projekty/(\d+)", str(r.url)).group(1))
    with baza() as con:
        obcy = con.execute("INSERT INTO przebiegi (plan, uruchomil, start, status, projekt_id) VALUES ('pasywny','x','2026-01-01',"
                           "'zakonczony',?)", (inny,)).lastrowid
    assert c.get("/api/v1/przebiegi/%d" % obcy, headers=h).status_code == 404
    # unieważnienie i wygaśnięcie
    with baza() as con:
        tid = con.execute("SELECT id FROM api_tokeny WHERE nazwa='ci'").fetchone()[0]
        con.execute("UPDATE api_tokeny SET wygasa='2020-01-01T00:00:00+00:00' WHERE nazwa='odczyt'")
    assert "wygasł" in c.get("/api/v1/projekt", headers=h_odczyt).json()["blad"]
    assert klient("oper").post("/projekty/1/tokeny/%d/uniewaznij" % tid, data={"csrf": "x"}).status_code in (400, 403)
    r = admin.post("/projekty/1/tokeny/%d/uniewaznij" % tid, data={"csrf": admin.csrf})
    assert "Token ci unieważniony" in r.text
    assert "unieważniony" in c.get("/api/v1/projekt", headers=h).json()["blad"]
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='odmowa API'").fetchone()[0] >= 4
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='token API utworzony'").fetchone()[0] == 2
    STAN["skan"] = None


def test_profil_wlasny_walidacja_plan_i_wykonawca(tmp_path):
    """0.14: profil własny w granicach, plan zbudowany ze standardowego, wykonawca egzekwuje białą listę."""
    import wykonawca as w
    d = dict(plany.WLASNY_DOMYSLNY, spider="1", ajax="", ajax_min=3, aktywny_min=20, watki=3, opoznienie_ms=50, sila="high",
             prog="low", reguly="40018 high high\n10202 off  # formularze\n\n")
    wl = plany.waliduj_wlasny(d)
    assert wl["ajax"] is False and wl["reguly"] == [{"id": 40018, "prog": "high", "sila": "high"}, {"id": 10202, "prog": "off"}]
    assert plany.minuty_wlasnego(wl) == {"pasywny": 17, "aktywny": 42}
    for zle, komunikat in ((dict(d, watki=5), "wątki na host"), (dict(d, spider="", ajax=""), "co najmniej jeden crawler"),
                           (dict(d, sila="insane"), "siła ataku"), (dict(d, reguly="90034 low"), "zawsze wyłączona"),
                           (dict(d, reguly="40018 off\n40018 low"), "dwa razy"), (dict(d, reguly="abc off"), "wierszu 1"),
                           (dict(d, reguly="\n".join("%d off" % i for i in range(1, 52))), "Najwyżej 50"),
                           (dict(d, ajax="1", ajax_min=10, spider_min=10, pasywna_min=5, aktywny_min=60), None)):
        if komunikat is None:
            assert plany.minuty_wlasnego(plany.waliduj_wlasny(zle))["aktywny"] == 92        # granica dokładnie mieści się
            continue
        with pytest.raises(plany.BladZakresu, match=komunikat):
            plany.waliduj_wlasny(zle)
    z = plany.waliduj(URL, "", "")
    z["wlasny"] = wl
    akt, pas = plany.zbuduj("aktywny", z, "wlasny"), plany.zbuduj("pasywny", z, "wlasny")
    dok = yaml.safe_load(akt)
    typy = [j["type"] for j in dok["jobs"]]
    assert "spiderAjax" not in typy and "activeScan" in typy and yaml.safe_load(pas)["env"] == dok["env"]
    skan = next(j for j in dok["jobs"] if j["type"] == "activeScan")
    assert skan["parameters"]["threadPerHost"] == 3 and skan["parameters"]["maxScanDurationInMins"] == 20
    assert skan["policyDefinition"]["defaultStrength"] == "high" and skan["policyDefinition"]["defaultThreshold"] == "low"
    assert [r["id"] for r in skan["policyDefinition"]["rules"]] == [90034, 40028, 100043, 40018, 10202]
    assert plany.zadania(akt) == ["spider", "passiveScan-wait", "activeScan", "passiveScan-wait", "report", "report"] or \
        "activeScan" in plany.zadania(akt)
    (tmp_path / "konfig").mkdir()
    w.KONF.update({"dane": str(tmp_path), "dozwolone_cele": [URL]})
    plik = tmp_path / "konfig" / "plan-aktywny.yaml"
    plik.write_text(akt, encoding="utf-8")
    assert w.sprawdz_plan("aktywny") == ([URL], None)
    for stare, nowe in (("threadPerHost: 3", "threadPerHost: 8"), ("defaultStrength: high", "defaultStrength: insane"),
                        ("defaultThreshold: low", "defaultThreshold: off"),
                        ("- id: 90034\n", "- id: 1\n"), ("- id: 10202\n", "- id: 40018\n")):
        assert stare in akt, stare
        plik.write_text(akt.replace(stare, nowe, 1), encoding="utf-8")
        with pytest.raises(w.Odmowa):
            w.sprawdz_plan("aktywny")


def test_profil_wlasny_w_panelu():
    STAN["skan"] = None
    admin, oper, widz = klient("admin"), klient("oper"), klient("widz")
    t = oper.get("/zakres?cel=gtz-lab-cel").text
    assert 'id="wlasny"' in t and "Zapisz profil własny" in t
    assert 'value="wlasny"' not in oper.get("/skan?cel=gtz-lab-cel").text            # bez ustawień profil niedostępny
    pola = {"cel": "gtz-lab-cel", "spider": "1", "spider_min": "3", "spider_glebokosc": "3", "ajax_min": "2", "pasywna_min": "2",
            "aktywny_min": "10", "regula_min": "2", "watki": "1", "opoznienie_ms": "200", "sila": "low", "prog": "high",
            "reguly": "40012 medium", "csrf": oper.csrf}
    assert widz.post("/zakres/wlasny", data=dict(pola, csrf=widz.csrf)).status_code == 403
    r = oper.post("/zakres/wlasny", data=dict(pola, watki="9"))
    assert "wątki na host: od 1 do 4" in r.text
    r = oper.post("/zakres/wlasny", data=pola)
    assert "Profil własny celu gtz-lab-cel zapisany: przebieg pasywny do 7 min, aktywny do 22 min" in r.text
    assert 'value="wlasny"' in oper.get("/skan?cel=gtz-lab-cel&profil=wlasny").text
    # zapis zakresu zachowuje ustawienia profilu własnego
    r = oper.post("/zakres", data={"url": URL, "nazwa": "gtz-lab-cel", "prefiks": "",
                                   "wylaczenia": "^http://gtz-lab-cel:8000/aplikacja/usun.*", "csrf": oper.csrf})
    assert "zapisany do obu planów" in r.text and "Usuń profil własny" in r.text
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "aktywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "WLASNY/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid = con.execute("SELECT id FROM autoryzacje WHERE dokument='WLASNY/1'").fetchone()[0]
    r = oper.post("/skan/start", data={"plan": "aktywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "profil": "wlasny",
                                       "potwierdzam": "1", "potwierdzam_aktywny": "1", "csrf": oper.csrf})
    assert "profil Własny) uruchomiony" in r.text
    tekst = plany.odczytaj()["pliki"]["aktywny"]["tekst"]
    assert "PROFIL WŁASNY" in tekst and "defaultStrength: low" in tekst and "id: 40012" in tekst
    with baza() as con:
        p = con.execute("SELECT * FROM przebiegi ORDER BY id DESC LIMIT 1").fetchone()
    assert p["profil"] == "wlasny" and "spiderAjax" not in json.loads(p["zadania"])
    STAN["skan"] = None
    r = oper.post("/zakres/wlasny", data={"cel": "gtz-lab-cel", "akcja": "usun", "csrf": oper.csrf})
    assert "Profil własny celu gtz-lab-cel usunięty" in r.text
    assert 'value="wlasny"' not in oper.get("/skan?cel=gtz-lab-cel").text
    STAN["skan"] = None


def test_logowanie_tokenem_w_naglowku(tmp_path, monkeypatch):
    """0.14: token w nagłówku zna tylko wykonawca; trafia do kontenera ZAP przez plik zmiennych, tylko do hosta celu."""
    import wykonawca as w
    env = {}

    def atrapa(*a, **k):
        if a[0] == "run" and "--env-file" in a:
            env["tresc"] = open(a[a.index("--env-file") + 1], encoding="utf-8").read()
        if a[:2] == ("image", "inspect"):
            return 0, "c" * 64, ""
        if a[0] == "ps":
            return 0, "", ""
        return 0, "abc123", ""
    monkeypatch.setattr(w, "docker", atrapa)
    monkeypatch.setattr(w.threading, "Thread", lambda *a, **k: type("T", (), {"start": lambda self: None})())
    for d in ("konfig", "run", "przebiegi"):
        (tmp_path / d).mkdir()
    posw = tmp_path / "poswiadczenia.json"
    posw.write_text(json.dumps({URL: {"naglowek": "X-API-Key", "wartosc": "tajny-123"},
                                "http://inny-host/": {"wartosc": "obcy"},
                                "http://gtz-lab-cel:8000/zly/": {"naglowek": "Zły nagłówek", "wartosc": "x"}}), encoding="utf-8")
    w.KONF.clear()
    w.KONF.update({"dane": str(tmp_path), "etykieta": "gaptally-zap", "silnik": "docker", "dozwolone_cele": [URL],
                   "siec": "gtz-lab", "obraz_repo": "ghcr.io/zaproxy/zaproxy", "max_minut": {"pasywny": 30, "aktywny": 95},
                   "poswiadczenia": str(posw)})
    w.STAN.update({"skan": None, "aktualizacja": None})
    assert w.tokeny_naglowka() == {URL: {"naglowek": "X-API-Key", "wartosc": "tajny-123"}} and w.poswiadczenia() == {}
    s = w.stan({})
    assert s["naglowek_cele"] == [URL] and "tajny" not in json.dumps(s)
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(plany.zbuduj("pasywny", plany.waliduj(URL, "", "")), encoding="utf-8")
    with pytest.raises(w.Odmowa):
        w.skan_start({"plan": "pasywny", "przebieg": 9, "naglowek": "tak"})
    assert w.skan_start({"plan": "pasywny", "przebieg": 9, "naglowek": True})["uruchomiono"] is True
    assert env["tresc"] == "ZAP_AUTH_HEADER=X-API-Key\nZAP_AUTH_HEADER_VALUE=tajny-123\nZAP_AUTH_HEADER_SITE=gtz-lab-cel\n"
    w.STAN.update({"skan": None})
    env.clear()
    w.skan_start({"plan": "pasywny", "przebieg": 10})                    # bez flagi: bez tokenu
    assert "tresc" not in env
    w.STAN.update({"skan": None})
    posw.write_text("{}", encoding="utf-8")
    with pytest.raises(w.Odmowa, match="brak tokenu nagłówka"):
        w.skan_start({"plan": "pasywny", "przebieg": 11, "naglowek": True})
    monkeypatch.undo()                                                     # TestClient potrzebuje prawdziwych wątków
    # panel: znacznik przy celu, przekazanie flagi do wykonawcy, wykluczenie z logowaniem formularzem
    STAN["skan"] = None
    STAN["naglowek_cele"] = [URL]
    admin, oper = klient("admin"), klient("oper")
    dane = {"url": URL, "nazwa": "gtz-lab-cel", "prefiks": "", "wylaczenia": "^http://gtz-lab-cel:8000/aplikacja/usun.*",
            "naglowek": "1", "csrf": oper.csrf}
    r = oper.post("/zakres", data=dict(dane, lg_strona=URL + "logowanie", lg_tresc="u={%username%}&p={%password%}",
                                       lg_zalogowany="Wyloguj"))
    assert "formularz albo token w nagłówku" in r.text
    r = oper.post("/zakres", data=dane)
    assert "zapisany do obu planów" in r.text and "wykonawca ma token dla tego celu" in r.text and "tokenu nagłówka" not in r.text
    teraz = dt.datetime.now(uslugi.STREFA)
    fmt = "%Y-%m-%dT%H:%M"
    admin.post("/autoryzacje", data={"cel": URL, "tryb": "pasywny", "od": (teraz - dt.timedelta(minutes=5)).strftime(fmt),
                                     "do": (teraz + dt.timedelta(hours=3)).strftime(fmt), "dokument": "NAGL/1",
                                     "zatwierdzil": "Właściciel", "csrf": admin.csrf})
    with baza() as con:
        aid = con.execute("SELECT id FROM autoryzacje WHERE dokument='NAGL/1'").fetchone()[0]
    r = oper.post("/skan/start", data={"plan": "pasywny", "autoryzacja": aid, "cel": "gtz-lab-cel", "potwierdzam": "1",
                                       "csrf": oper.csrf})
    assert "uruchomiony" in r.text
    assert [x for x in WYWOLANIA if x["polecenie"] == "skan_start"][-1]["parametry"]["naglowek"] is True
    STAN["skan"] = None
    r = oper.post("/zakres", data=dict(dane, naglowek=""))                   # wyłączenie: start bez flagi
    with baza() as con:
        assert con.execute("SELECT naglowek FROM zakresy ORDER BY id DESC LIMIT 1").fetchone()[0] == 0
    del STAN["naglowek_cele"]
    STAN["skan"] = None


# ------------------------------------------------------------------ 0.14: ergonomia
def test_ergonomia_daty_stronicowanie_odswiezanie_sciezki():
    from app import czas
    rok = czas.teraz_utc().year
    assert czas.krotki("%d-12-08T12:00:00+00:00" % rok) == "8 gru, 13:00"
    assert czas.krotki("2020-07-01T10:05:00+00:00") == "1 lip 2020, 12:05"
    assert czas.krotki(None) == "—"
    # wyłączenia jako ścieżki
    z = plany.waliduj(URL, "", "/aplikacja/wyloguj\n/aplikacja/usun*/potwierdz\n^http://gtz-lab-cel:8000/x.*")
    assert z["wylaczenia"][0] == r"^http://gtz-lab-cel:8000/aplikacja/wyloguj.*"
    assert re.match(z["wylaczenia"][1], URL + "usun/7/potwierdz?t=1")
    assert not re.match(z["wylaczenia"][1], URL + "konto")
    with pytest.raises(plany.BladZakresu, match="wyklucza adres startowy"):
        plany.waliduj(URL, "", "/aplikacja/")
    with pytest.raises(plany.BladZakresu, match="spację"):
        plany.waliduj(URL, "", "/a b")
    # stronicowanie dziennika
    with baza() as con:
        for i in range(230):
            con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, wynik) VALUES (?,?,?,?)",
                        ("2026-01-01T00:00:00+00:00", "test", "wpis stronicowania %d" % i, "ok"))
    # 1.0.3: dziennik po 50 wpisów na stronę
    c = klient("admin")
    t = c.get("/dziennik?akcja=stronicowania").text
    assert "Strona 1 z 5 (230 pozycji)" in t and "strona=2" in t and "akcja=stronicowania" in t
    assert "wpis stronicowania 229" in t and "wpis stronicowania 129" not in t
    t = c.get("/dziennik?akcja=stronicowania&strona=5").text
    assert "Strona 5 z 5" in t and "wpis stronicowania 0<" in t and "Starsze" not in t
    assert c.get("/dziennik?strona=abc").status_code == 200
    assert '<time datetime="2026-01-01T00:00:00+00:00"' in t
    # wstrzymanie samoczynnego odświeżania
    poprz = STAN["skan"]
    STAN["skan"] = {"przebieg": 999999, "plan": "pasywny", "status": "trwa", "start": "2026-01-01T00:00:00+00:00",
                    "stop_o": "2026-01-01T01:00:00+00:00", "cel": [URL], "obraz_id": "sha256:aa"}
    try:
        t = c.get("/").text
        assert 'http-equiv="refresh"' in t and "Wstrzymaj odświeżanie" in t
        t = c.get("/?odswiez=0").text
        assert 'http-equiv="refresh"' not in t and "Wznów odświeżanie" in t
    finally:
        STAN["skan"] = poprz


# ------------------------------------------------------------------ 0.14: kontrakt importu gaptally-import/1
def test_kontrakt_importu():
    import hashlib
    import zipfile
    from app import api_tokeny, importy
    with baza() as con:
        nazwa1 = con.execute("SELECT nazwa FROM projekty WHERE id=1").fetchone()[0]
    manifest = {"kontrakt": importy.KONTRAKT, "modul": "harvester", "wersja_modulu": "1.1.0-test",
                "utworzono": "2027-06-01T10:00:00+02:00", "projekt": {"id": 1, "nazwa": nazwa1}}
    ust = {"ustalenia": [
        {"id": "H-1", "regula": "naglowki-bezpieczenstwa", "tytul": "Brak nagłówka CSP (import)", "ryzyko": "srednie",
         "url": URL + "import/csp", "fakt": "Brak nagłówka Content-Security-Policy.", "wniosek": "Skrypty bez ograniczeń.",
         "dowod_plik": "dowody/n1.txt", "cwe": 693},
        {"id": "H-2", "regula": "pliki-publiczne", "tytul": "Publiczny plik kopii (import)", "ryzyko": "wysokie",
         "url": URL + "import/backup.zip", "decyzja": {"wynik": "potwierdzone", "kto": "Audytor", "kiedy": "2027-06-01T12:00:00Z"}}]}
    pliki = {"ustalenia.json": ("ustalenia", json.dumps(ust).encode()), "dowody/n1.txt": ("dowod", b"HTTP/1.1 200 OK\r\n"),
             "spis.json": ("spis", b'{"zasoby": []}')}
    dobra = importy.zbuduj_paczke(manifest, pliki)

    def przepakuj(paczka, zmien=None, dodaj=None, manifest_nowy=None):
        src, buf = zipfile.ZipFile(io.BytesIO(paczka)), io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for n in src.namelist():
                b = src.read(n)
                if n == "manifest.json" and manifest_nowy is not None:
                    b = json.dumps(manifest_nowy).encode()
                if zmien and n in zmien:
                    b = zmien[n]
                zf.writestr(n, b)
            for n, b in (dodaj or {}).items():
                zf.writestr(n, b)
        return buf.getvalue()

    # zmieniony plik po utworzeniu paczki
    zm = przepakuj(dobra, zmien={"dowody/n1.txt": b"HTTP/1.1 200 0K\r\n"})
    with pytest.raises(importy.BladImportu, match="SHA-256 pliku dowody/n1.txt"):
        importy.sprawdz_paczke(zm, 1)
    # paczka innego projektu (numer albo nazwa)
    inna = importy.zbuduj_paczke(dict(manifest, projekt={"id": 2, "nazwa": "Klient B"}), pliki)
    with pytest.raises(importy.BladImportu, match="innego projektu"):
        importy.sprawdz_paczke(inna, 1)
    with pytest.raises(importy.BladImportu, match="innego projektu"):
        importy.sprawdz_paczke(importy.zbuduj_paczke(dict(manifest, projekt={"id": 1, "nazwa": "Podróbka"}), pliki), 1)
    # plik spoza manifestu, brak pliku, zła wersja kontraktu, ścieżka z ucieczką, adres innego projektu
    with pytest.raises(importy.BladImportu, match="nie ma go w manifeście"):
        importy.sprawdz_paczke(przepakuj(dobra, dodaj={"ukryty.sh": b"#!/bin/sh"}), 1)
    m2 = json.loads(zipfile.ZipFile(io.BytesIO(dobra)).read("manifest.json"))
    m2["pliki"].append({"sciezka": "brak.json", "rodzaj": "spis", "rozmiar": 1, "sha256": "0" * 64})
    with pytest.raises(importy.BladImportu, match="nie istnieje w paczce"):
        importy.sprawdz_paczke(przepakuj(dobra, manifest_nowy=m2), 1)
    with pytest.raises(importy.BladImportu, match="wersja kontraktu"):
        importy.sprawdz_paczke(importy.zbuduj_paczke(dict(manifest, kontrakt="gaptally-import/9"), pliki), 1)
    with pytest.raises(importy.BladImportu, match="Niedozwolona nazwa"):
        importy.sprawdz_paczke(przepakuj(dobra, dodaj={"../poza.txt": b"x"}), 1)
    with pytest.raises(importy.BladImportu, match="Plik nie jest archiwum"):
        importy.sprawdz_paczke(b"to nie zip", 1)
    obcy = {"ustalenia": [dict(ust["ustalenia"][1], url="http://gtz-lab-cel:8000/api-inny/x")]}
    with pytest.raises(importy.BladImportu, match="innego projektu"):
        importy.sprawdz_paczke(importy.zbuduj_paczke(manifest, {"u.json": ("ustalenia", json.dumps(obcy).encode())}), 1)
    zle = {"ustalenia": [dict(ust["ustalenia"][1], ryzyko="krytyczne")]}
    with pytest.raises(importy.BladImportu, match="ustalenie 1: pole „ryzyko”"):
        importy.sprawdz_paczke(importy.zbuduj_paczke(manifest, {"u.json": ("ustalenia", json.dumps(zle).encode())}), 1)

    # panel: odrzucenie ze wpisem w dzienniku, poprawny import, ponowny import tej samej paczki odrzucony
    oper, widz = klient("oper"), klient("widz")
    r = oper.post("/rejestr/import", data={"csrf": oper.csrf}, files={"paczka": ("zmieniona.zip", zm, "application/zip")})
    assert "Paczka odrzucona" in r.text and "SHA-256" in r.text
    assert widz.post("/rejestr/import", data={"csrf": widz.csrf},
                     files={"paczka": ("p.zip", dobra, "application/zip")}).status_code == 403
    r = oper.post("/rejestr/import", data={"csrf": oper.csrf}, files={"paczka": ("harvester.zip", dobra, "application/zip")})
    assert "Zaimportowano paczkę modułu harvester 1.1.0-test: 2 nowych pozycji" in r.text
    t = oper.get("/rejestr").text
    assert "Brak nagłówka CSP (import)" in t and hashlib.sha256(dobra).hexdigest()[:16] in t
    with baza() as con:
        r1 = con.execute("SELECT * FROM rejestr WHERE plugin_id='harvester:naglowki-bezpieczenstwa'").fetchone()
        r2 = con.execute("SELECT * FROM rejestr WHERE plugin_id='harvester:pliki-publiczne'").fetchone()
        dz = [d["akcja"] for d in con.execute("SELECT akcja FROM dziennik WHERE akcja LIKE 'import paczki%'")]
    assert r1["walidacja"] == "do oceny" and "Fakt: Brak nagłówka" in r1["opis"] and "Wniosek:" in r1["opis"]
    assert "[plik dowodu: dowody/n1.txt]" in r1["dowod"] and r1["ryzyko"] == "Średnie" and r1["projekt_id"] == 1
    assert r2["walidacja"] == "potwierdzona" and "Audytor" in r2["uwagi"] and r2["import_id"] == r1["import_id"]
    assert "import paczki odrzucony" in dz and "import paczki" in dz
    assert os.path.exists(os.path.join(importy.KATALOG, hashlib.sha256(dobra).hexdigest() + ".zip"))
    r = oper.post("/rejestr/import", data={"csrf": oper.csrf}, files={"paczka": ("harvester.zip", dobra, "application/zip")})
    assert "została już zaimportowana" in r.text

    # API: zakres odczytu za mały, zakres pasywny przyjmuje paczkę (nowa paczka, pozycje już w rejestrze są pomijane)
    c = TestClient(app)
    _, tok_o = api_tokeny.utworz(1, "Import odczyt", "odczyt", 30, "test")
    _, tok_p = api_tokeny.utworz(1, "Import modul", "pasywny", 30, "test")
    druga = importy.zbuduj_paczke(dict(manifest, wersja_modulu="1.1.1-test"), pliki)
    h = {"Content-Type": "application/zip"}
    assert c.post("/api/v1/importy", content=druga, headers=dict(h, Authorization="Bearer " + tok_o)).status_code == 403
    r = c.post("/api/v1/importy", content=druga, headers=dict(h, Authorization="Bearer " + tok_p))
    assert r.status_code == 201 and r.json()["nowe"] == 0 and r.json()["pominiete"] == 2
    r = c.post("/api/v1/importy", content=zm, headers=dict(h, Authorization="Bearer " + tok_p))
    assert r.status_code == 422 and "SHA-256" in r.json()["blad"]
    # strona pomocy
    assert "gaptally-import/1" in oper.get("/pomoc/import").text


# ------------------------------------------------------------------ 0.14.1: blokada wspólna, wpis z dwoma sposobami logowania
def test_blokada_wspolna_i_wpis_obu_logowan(tmp_path, monkeypatch):
    import fcntl
    import wykonawca as w
    monkeypatch.setattr(w, "docker", lambda *a, **k: (0, "c" * 64, "") if a[:2] == ("image", "inspect")
                        else ((0, "", "") if a[0] == "ps" else (0, "abc123", "")))
    monkeypatch.setattr(w.threading, "Thread", lambda *a, **k: type("T", (), {"start": lambda self: None})())
    for d in ("konfig", "run", "przebiegi", "raporty"):
        (tmp_path / d).mkdir()
    blok = tmp_path / "ciezkie.lock"
    blok.write_text("")
    posw = tmp_path / "p.json"
    posw.write_text(json.dumps({URL: {"login": "tester", "haslo": "h", "naglowek": "Authorization", "wartosc": "Bearer t"}}))
    w.KONF.clear()
    w.KONF.update({"dane": str(tmp_path), "etykieta": "gaptally-zap", "silnik": "docker", "dozwolone_cele": [URL],
                   "siec": "gtz-lab", "obraz_repo": "ghcr.io/zaproxy/zaproxy", "max_minut": {"pasywny": 30, "aktywny": 95},
                   "poswiadczenia": str(posw), "blokada_wspolna": str(blok)})
    w.STAN.update({"skan": None, "aktualizacja": None})
    w.WSPOLNA["fd"] = None
    # jeden wpis, oba sposoby: każdy wybór zakresu widzi swoją część
    assert w.poswiadczenia()[URL]["login"] == "tester" and w.tokeny_naglowka()[URL]["wartosc"] == "Bearer t"
    assert w.stan({})["blokada_wspolna"] == str(blok)
    (tmp_path / "konfig" / "plan-pasywny.yaml").write_text(plany.zbuduj("pasywny", plany.waliduj(URL, "", "")), encoding="utf-8")
    # inne zadanie trzyma blokadę: start odrzucony, stan bez przebiegu
    inny = open(blok, "rb")
    fcntl.flock(inny, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with pytest.raises(w.Odmowa, match="inne ciężkie zadanie"):
        w.skan_start({"plan": "pasywny", "przebieg": 21})
    assert w.STAN["skan"] is None and w.WSPOLNA["fd"] is None
    inny.close()
    # wolna: skan startuje i trzyma blokadę do końca przebiegu
    assert w.skan_start({"plan": "pasywny", "przebieg": 22})["uruchomiono"] is True
    assert w.WSPOLNA["fd"] is not None
    drugi = open(blok, "rb")
    with pytest.raises(BlockingIOError):
        fcntl.flock(drugi, fcntl.LOCK_EX | fcntl.LOCK_NB)
    monkeypatch.setattr(w.subprocess, "Popen", lambda *a, **k: type("P", (), {
        "poll": lambda self: 0, "wait": lambda self, timeout=None: 0,
        "stdout": io.StringIO("0\n"), "kill": lambda self: None})())
    w._nadzor(22, str(tmp_path / "przebiegi" / "22.log"), w.teraz() + dt.timedelta(hours=1))
    assert w.WSPOLNA["fd"] is None and w.STAN["skan"]["status"] == "zakonczony"
    fcntl.flock(drugi, fcntl.LOCK_EX | fcntl.LOCK_NB)                   # po przebiegu blokada wolna
    drugi.close()
    # brak pliku blokady (inny system nie działa): skan bez blokady, bez błędu
    w.STAN.update({"skan": None})
    w.KONF["blokada_wspolna"] = str(tmp_path / "nie-ma.lock")
    assert w.skan_start({"plan": "pasywny", "przebieg": 23})["uruchomiono"] is True and w.WSPOLNA["fd"] is None
    w.STAN.update({"skan": None})
    w.KONF.pop("blokada_wspolna")
    from app import opisy_pl
    assert "10104" in opisy_pl.OPISY


# ------------------------------------------------------------------ 0.15: poprawki z przeglądu bezpieczeństwa
def test_przeglad_bezpieczenstwa_015():
    from app import api_tokeny, bezpieczenstwo, importy
    import app.main as m
    c = TestClient(app)
    # limit rozmiaru żądania (nagłówek Content-Length) przed jakąkolwiek obsługą
    assert c.post("/logowanie", content=b"x", headers={"Content-Length": str(m.MAKS_ZADANIE + 1)}).status_code == 413
    # import przez API: treść ponad limit paczki odrzucona strumieniowo (413), bez zapisu do rejestru
    _, tok = api_tokeny.utworz(1, "Limit", "pasywny", 30, "test")
    r = c.post("/api/v1/importy", content=b"0" * (importy.MAKS_PACZKA + 1),
               headers={"Authorization": "Bearer " + tok, "Content-Type": "application/zip"})
    assert r.status_code == 413
    # odmowa logowania nieznanego loginu sprawdza hasło względem stałego skrótu (bez liczenia nowego)
    wywolania = []
    org = bezpieczenstwo.hash_hasla
    bezpieczenstwo.hash_hasla = lambda h: wywolania.append(h) or org(h)
    try:
        assert bezpieczenstwo.zaloguj(None, "nie-ma-takiego", "cokolwiek") == "Niepoprawny login lub hasło."
    finally:
        bezpieczenstwo.hash_hasla = org
    assert wywolania == []


def test_kazda_strona_ma_temat_pomocy():
    # 0.15 (1.0 RC): każda strona HTML prowadzi do istniejącego tematu pomocy, a każdy temat jest osiągalny
    from fastapi.responses import HTMLResponse
    from app import pomoc
    def klasa(r):  # nowsze FastAPI opakowują response_class w DefaultPlaceholder (atrybut value)
        k = getattr(r, "response_class", None)
        return getattr(k, "value", k)
    def trasy(lista):  # FastAPI 0.16x trzyma dołączone routery jako _IncludedRouter (original_router.routes)
        for r in lista:
            pod = getattr(r, "original_router", None)
            if pod is not None:
                yield from trasy(pod.routes)
            else:
                yield r
    sciezki = [r.path for r in trasy(app.routes) if getattr(r, "methods", None) and "GET" in r.methods and klasa(r) is HTMLResponse]
    assert len(sciezki) > 25
    tematy = {k for k, _, _ in pomoc.TEMATY}
    uzyte = set()
    for s in sciezki:
        t = pomoc.temat_dla(s.replace("{", "").replace("}", ""))
        assert t in tematy, s
        assert os.path.exists(os.path.join(pomoc.KATALOG, t + ".html"))
        # tylko pulpit i spis pomocy dostają ogólny „Szybki start”
        assert t != "start" or s in ("/", "/pomoc", "/pomoc/{temat}", "/start"), s
        uzyte.add(t)
    # tematy bez własnej strony są podlinkowane z treści stron
    katalog = os.path.dirname(pomoc.KATALOG)
    szablony = " ".join(open(os.path.join(katalog, n), encoding="utf-8").read() for n in os.listdir(katalog) if n.endswith(".html"))
    for t in tematy - uzyte - {"slownik"}:
        assert "/pomoc/%s" % t in szablony, t
    # słownictwo: „przebieg” to jedno uruchomienie, przycisk zatrzymania mówi o przebiegu
    c = klient("admin")
    assert "<dt>Skan</dt>" in c.get("/pomoc/slownik").text


# ------------------------------------------------------------------ 0.16: podsumowanie dla konsoli globalnej
def test_podsumowanie_konsoli(monkeypatch):
    import hashlib
    import hmac
    from app import integracje, podsumowanie
    with baza() as con:
        con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, dowod, projekt_id) "
                    "VALUES ('2026-12-09T00:00:00+00:00', 'cel', 'Konsola XSS', 'k-1', 'Wysokie', ?, 'GET', 'q', 'tajny-dowod', 1)",
                    (URL + "konsola?q=1",))
    adm, oper = klient("admin"), klient("oper")
    # domyślnie brak wysyłki; podgląd treści bez adresów, parametrów i dowodów
    assert 'value="brak" selected' in adm.get("/projekty/1").text
    r = adm.get("/projekty/1/podsumowanie.json?poziom=ustalenia")
    d = r.json()
    assert d["kontrakt"] == "gaptally-podsumowanie/1" and d["rejestr"]["otwarte"]["Wysokie"] >= 1
    assert any(u["nazwa"] == "Konsola XSS" for u in d["ustalenia"])
    assert "tajny-dowod" not in r.text and "konsola?q=1" not in r.text
    assert "ustalenia" not in adm.get("/projekty/1/podsumowanie.json?poziom=stan").json()
    assert oper.get("/projekty/1/podsumowanie.json").status_code == 403
    # wysyłka: wyłączona bez konfiguracji serwera, potem z poziomem „brak” odmowa, potem podpisana treść
    assert "wyłączona na tym serwerze" in adm.post("/projekty/1/konsola/wyslij", data={"csrf": adm.csrf}).text
    monkeypatch.setenv("GTZ_KONSOLA_URL", "https://konsola.example.pl/api/podsumowanie")
    monkeypatch.setenv("GTZ_KONSOLA_TOKEN", "t" * 40)
    monkeypatch.setenv("GTZ_HOSTY_DODATKOWE", "konsola.example.pl")
    wyslane = []
    monkeypatch.setattr(integracje, "_post", lambda url, dane, nagl: wyslane.append((url, dane, nagl)) or (202, b""))
    with pytest.raises(ValueError, match="brak"):
        podsumowanie.wyslij(1, "brak")
    assert adm.post("/projekty/1/konsola", data={"csrf": adm.csrf, "poziom": "zly"}).status_code == 400
    adm.post("/projekty/1/konsola", data={"csrf": adm.csrf, "poziom": "stan"})
    t = adm.get("/projekty/1").text
    assert 'value="stan" selected' in t and "Wyślij teraz" in t
    assert "Konsola przyjęła podsumowanie" in adm.post("/projekty/1/konsola/wyslij", data={"csrf": adm.csrf}).text
    url, dane, nagl = wyslane[-1]
    assert url.startswith("https://konsola.example.pl/") and json.loads(dane)["poziom"] == "stan"
    assert nagl["X-Gaptally-Podpis"] == "sha256=" + hmac.new(b"t" * 40, dane, hashlib.sha256).hexdigest()
    with baza() as con:
        assert con.execute("SELECT konsola_wyslano FROM projekty WHERE id=1").fetchone()[0]
        con.execute("UPDATE projekty SET konsola='brak' WHERE id=1")
        con.execute("DELETE FROM rejestr WHERE plugin_id='k-1'")


# ------------------------------------------------------------------ 0.17: kreator pierwszego uruchomienia
def test_kreator_pierwszego_uruchomienia(monkeypatch):
    adm, oper = klient("admin"), klient("oper")
    assert oper.get("/start").status_code == 403
    # pusta lista celów wykonawcy: krok „cele” do zrobienia, z poleceniem dla administratora serwera
    monkeypatch.setitem(STAN, "dozwolone_cele", [])
    t = adm.get("/start").text
    assert "Kreator pierwszego uruchomienia" in t and "sudo gaptally cel-dodaj" in t
    assert 'id="krok-cele"' in t and "z 7 kroków gotowych" in t
    # sesja pamięta kreator: na innych stronach pasek powrotu, na pulpicie baner postępu
    assert "Wróć do kreatora" in adm.get("/zakres").text
    # 1.0.2: baza testowa ma już przebieg i pozycje rejestru, więc pulpit nie przypomina o kreatorze (strona /start działa)
    assert "Otwórz kreator" not in adm.get("/").text and "Otwórz kreator" not in oper.get("/").text
    monkeypatch.setitem(STAN, "dozwolone_cele", [URL])
    t = adm.get("/start").text
    assert "sudo gaptally cel-dodaj" not in t and URL in t
    # zamknięcie: pasek znika
    adm.post("/start/zamknij", data={"csrf": adm.csrf})
    assert "Wróć do kreatora" not in adm.get("/zakres").text


def test_sesja_przezywa_cofniecie_zegara(monkeypatch):
    """0.17: ciasteczko podpisane „w przyszłości” (zegar cofnięty o kilka sekund) nie gubi sesji."""
    import time as _t
    c = klient("admin")
    prawdziwy = _t.time
    monkeypatch.setattr(_t, "time", lambda: prawdziwy() - 5)
    r = c.post("/start/zamknij", data={"csrf": c.csrf}, follow_redirects=False)
    assert r.status_code == 303, r.text[:200]
    monkeypatch.setattr(_t, "time", lambda: prawdziwy() - 3600)
    assert c.get("/", follow_redirects=False).status_code in (302, 303, 307)


# ------------------------------------------------------------------ 1.0.0-rc3: raport końcowy z audytu
def test_raport_koncowy_pdf_docx():
    import zipfile
    from app.czas import teraz_iso
    adm, oper, widz = klient("admin"), klient("oper"), klient("widz")
    with baza() as con:
        pid = 1  # projekt domyślny (bieżący projekt kont testowych)
        con.execute("DELETE FROM rejestr WHERE plugin_id IN ('rk1','rk2','rk3') OR plugin_id='10020'")
        for i, (plug, ryz, wal, st) in enumerate((("10020", "Średnie", "potwierdzona", "otwarta"),
                                                   ("10020", "Średnie", "potwierdzona", "naprawiona"),
                                                   ("rk2", "Wysokie", "do oceny", "otwarta"),
                                                   ("rk3", "Niskie", "fałszywy alarm", "otwarta"))):
            con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, opis, rozwiazanie, "
                        "walidacja, status, projekt_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (teraz_iso(), URL, "Alert %s" % plug, plug, ryz, URL + "s%d" % i, "GET", "", "opis", "napraw", wal, st, pid))
    t = oper.get("/raport-koncowy").text
    assert "Raport końcowy z audytu" in t and "Zapisz ustawienia" in t
    assert "Zapisz ustawienia" not in widz.get("/raport-koncowy").text
    assert widz.post("/raport-koncowy", data={"tytul": "x", "csrf": widz.csrf}).status_code == 403
    r = oper.post("/raport-koncowy", data={"tytul": "Raport z audytu Gmina Przykładowa", "wnioski": "Wniosek pierwszy.\n\nWniosek drugi.",
                                           "do_oceny": "1", "csrf": oper.csrf}, follow_redirects=False)
    assert r.status_code == 303
    from app import raport_koncowy
    d = raport_koncowy.dane(pid)
    nazwy = {u["nazwa"]: u for u in d["ustalenia"]}
    assert "Alert rk3" not in nazwy and d["falszywe"] >= 1                       # fałszywy alarm tylko policzony
    nag = next(u for u in d["ustalenia"] if u["plugin_id"] == "10020")
    assert len(nag["wystapienia"]) == 2 and nag["otwarte"] == 1 and nag["naprawione"] == 1 and nag["stan"] == "naprawione częściowo"
    assert d["ustalenia"][0]["ryzyko"] == "Wysokie" and d["ustalenia"][0]["niezweryfikowane"] == 1
    assert all(u["plugin_id"] != "rk2" for u in raport_koncowy.dane(pid, do_oceny=False)["ustalenia"])
    p = widz.get("/raport-koncowy.pdf")
    assert p.status_code == 200 and p.content[:5] == b"%PDF-" and "raport-koncowy-" in p.headers["content-disposition"]
    x = widz.get("/raport-koncowy.docx")
    assert x.status_code == 200
    xml = zipfile.ZipFile(io.BytesIO(x.content)).read("word/document.xml").decode()
    assert "Raport z audytu Gmina Przykładowa" in xml and "Wniosek drugi." in xml and "Alert rk3" not in xml and "U-01" in xml
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja LIKE 'raport końcowy%'").fetchone()[0] >= 3
        con.execute("DELETE FROM rejestr WHERE plugin_id IN ('rk2','rk3','10020') AND opis='opis'")


# ------------------------------------------------------------------ 1.0.0-rc4: zgoda generowana z panelu
def test_zgoda_z_panelu(monkeypatch):
    import zipfile
    adm, oper, widz = klient("admin"), klient("oper"), klient("widz")
    assert widz.get("/zgoda").status_code == 403
    t = oper.get("/zgoda").text
    assert "Zgoda na skanowanie" in t and "Zapisz dane dokumentu" in t
    cele = re.findall(r'name="cele" value="([^"]+)"', t)
    assert cele, "brak celów z zakresów projektu"
    r = oper.post("/zgoda", data={"cele": cele, "numer": "OP-2027-01", "zam_nazwa": "Gmina Testowa", "zam_rep": "Jan Kowalski, sekretarz",
                                  "pasywny": "1", "pasywny_od": "2027-01-10T08:00", "pasywny_do": "2027-01-10T16:00",
                                  "aktywny": "1", "aktywny_od": "2027-01-11T18:00", "aktywny_do": "2027-01-11T22:00",
                                  "zatw_imie": "Anna Nowak", "adm_tel": "600100200", "maszyna_internet": "brak",
                                  "srodowisko": "produkcyjne", "csrf": oper.csrf}, follow_redirects=False)
    assert r.status_code == 303
    from app import zgoda
    d = zgoda.dane(1, dozwolone=[])
    assert d["numer"] == "OP-2027-01" and d["aktywny"] and d["cele_zgody"]
    assert d["brak_u_wykonawcy"] == d["cele_zgody"]                     # pusta lista wykonawcy: wszystkie cele do dopisania
    assert zgoda.dane(1, dozwolone=[URL])["brak_u_wykonawcy"] == [] or not URL
    p = oper.get("/zgoda.pdf")
    assert p.status_code == 200 and p.content[:5] == b"%PDF-"
    xml = zipfile.ZipFile(io.BytesIO(oper.get("/zgoda.docx").content)).read("word/document.xml").decode()
    assert "OP-2027-01" in xml and "Gmina Testowa" in xml and "2027-01-11 18:00" in xml and "………………" in xml
    # autoryzacja z danymi zgody: formularz wypełniony z adresu
    t = adm.get("/zgoda").text
    m = re.search(r'href="(/autoryzacje\?[^"]+)"', t)
    assert m, "brak przycisku autoryzacji z tej zgody"
    import html as _h
    f = adm.get(_h.unescape(m.group(1))).text
    assert 'value="OP-2027-01"' in f and 'value="Anna Nowak"' in f and 'value="2027-01-11T18:00"' in f
    assert '<option value="aktywny" selected' in f
    assert "Utwórz autoryzację z tej zgody" not in oper.get("/zgoda").text   # tylko administrator wpisuje autoryzacje


# ------------------------------------------------------------------ 1.0.0-rc5: Rozpoznanie (moduł Harvester)
def _spis_harvestera(sid, strony, zalecenia, projekt_nazwa, statystyki=None):
    """Wynik spisu w formacie harvester/1 i paczka gaptally-import/1, jak je zapisuje kontener Harvestera."""
    import hashlib as _h
    from app import importy
    enc = [{"id": "e-" + _h.sha256(u.encode()).hexdigest()[:16], "typ": "strona", "klucz": u, "atrybuty": {"status": 200, "tytul": "T"}}
           for u in strony]
    enc.append({"id": "e-form", "typ": "formularz", "klucz": "POST " + URL + "logowanie", "atrybuty": {"pola": 2, "haslo": True}})
    dow = [{"id": "d-1", "rodzaj": "odpowiedz_http", "url": URL, "metoda": "GET", "status": 200, "pobrano": "2027-01-10T08:00:00Z"}]
    tw = [{"id": "t-" + r, "klasa": "zalecenie", "temat": enc[0]["id"], "opis": "Opis " + r, "dowody": ["d-1"], "pewnosc": None, "regula": r}
          for r in zalecenia]
    spis = {"schemat": "harvester/1", "id": "x%d" % sid, "narzedzie": "gaptally-harvester 0.1.0", "zadanie": {"origin": URL, "wylaczenia": []},
            "rozpoczeto": "2027-01-10T08:00:00Z", "zakonczono": "2027-01-10T08:05:00Z", "stan": "zakonczony",
            "statystyki": statystyki or {"zadania": 12, "strony": len(strony)}, "dowody": dow, "encje": enc, "relacje": [], "twierdzenia": tw}
    ust = {"ustalenia": [{"id": "H-%d" % i, "regula": r, "tytul": "Zalecenie " + r, "ryzyko": "niskie", "url": URL, "metoda": "GET",
                          "fakt": "Opis " + r} for i, r in enumerate(zalecenia, 1)]}
    prop = {"origin": URL.rstrip("/"), "strony": strony, "liczba_stron": len(strony),
            "wylaczenia": [{"sciezka": "/aplikacja/logowanie", "powody": ["formularz z hasłem (logowanie)"]}], "hosty_zewnetrzne": []}
    manifest = {"kontrakt": importy.KONTRAKT, "modul": "harvester", "wersja_modulu": "0.1.0", "utworzono": "2027-01-10T08:05:00+00:00",
                "projekt": {"id": 1, "nazwa": projekt_nazwa}}
    paczka = importy.zbuduj_paczke(manifest, {"ustalenia.json": ("ustalenia", json.dumps(ust).encode()),
                                              "spis.json": ("spis", json.dumps(spis).encode()),
                                              "propozycja-zakresu.json": ("spis", json.dumps(prop).encode())})
    kat = os.path.join(TMP, "spisy")
    os.makedirs(kat, exist_ok=True)
    with open(os.path.join(kat, "spis-%d.json" % sid), "w", encoding="utf-8") as f:
        json.dump(spis, f)
    with open(os.path.join(kat, "spis-%d.zip" % sid), "wb") as f:
        f.write(paczka)


@wymaga("rozpoznanie")
def test_rozpoznanie_spis_harvestera():
    import datetime as _dt
    adm, oper, widz = klient("admin"), klient("oper"), klient("widz")
    teraz = _dt.datetime.now(_dt.timezone.utc)
    STAN["skan"] = None
    oper.get("/zakres")
    oper.post("/zakres", data={"url": URL, "nazwa": "cel-rozpoznania", "csrf": oper.csrf})
    with baza() as con:
        aid = con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) "
                          "VALUES (?,?,?,?,?,?,?,?,1)", (URL, "pasywny", (teraz - _dt.timedelta(hours=1)).isoformat(),
                                                        (teraz + _dt.timedelta(hours=6)).isoformat(), "SPIS-1", "Anna", "admin",
                                                        teraz.isoformat())).lastrowid
        nazwa = con.execute("SELECT nazwa FROM projekty WHERE id=1").fetchone()[0]
        # cel z adresem URL w projekcie 1 (zapisany wyżej albo przez wcześniejsze testy)
        cel = con.execute("SELECT nazwa FROM zakresy WHERE prefiks=? AND projekt_id=1 ORDER BY id DESC LIMIT 1", (URL,)).fetchone()[0]
    STAN.pop("spis_obraz", None)
    assert "nie jest zainstalowany" in oper.get("/rozpoznanie").text
    STAN["spis_obraz"] = "sha256:" + "b" * 64
    STAN["skan"] = None
    t = oper.get("/rozpoznanie").text
    assert "Uruchom spis" in t and "SPIS-1" in t
    assert widz.post("/rozpoznanie/start", data={"cel": cel, "autoryzacja": aid, "csrf": widz.csrf}).status_code == 403
    r = oper.post("/rozpoznanie/start", data={"cel": cel, "autoryzacja": aid, "csrf": oper.csrf}, follow_redirects=False)
    assert r.status_code == 303
    zad = [w for w in WYWOLANIA if w["polecenie"] == "spis_start"][-1]["parametry"]
    sid = zad["spis"]
    assert zad["cel"] == URL and zad["projekt_nazwa"] == nazwa and zad["autoryzacja"] == "SPIS-1"
    assert all(w.startswith("/") for w in zad["wylaczenia"])
    assert "Trwa spis" in oper.get("/rozpoznanie").text
    # koniec spisu: wynik i paczka w dane/spisy, panel przenosi je do bazy i rejestru
    _spis_harvestera(sid, [URL, URL + "a"], ["csp", "hsts"], nazwa)
    STAN["spis"].update({"status": "zakonczony", "kod": 0, "koniec": teraz.isoformat()})
    t = oper.get("/rozpoznanie").text
    assert "Zaleceń: 2, nowych w rejestrze: 2" in t
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM rejestr WHERE plugin_id LIKE 'harvester:%' AND url=?", (URL,)).fetchone()[0] >= 2
    w = oper.get("/rozpoznanie/%d" % sid).text
    assert "Propozycja wyłączeń" in w and "/aplikacja/logowanie" in w and "Zalecenia (2)" in w
    assert oper.get("/rozpoznanie/%d/spis.json" % sid).status_code == 200
    # drugi spis tego celu: nowa strona i nowe zalecenie = powód retestu
    STAN["spis"] = None
    oper.post("/rozpoznanie/start", data={"cel": cel, "autoryzacja": aid, "csrf": oper.csrf})
    sid2 = [w for w in WYWOLANIA if w["polecenie"] == "spis_start"][-1]["parametry"]["spis"]
    _spis_harvestera(sid2, [URL, URL + "a", URL + "nowa"], ["csp", "hsts", "nosniff"], nazwa)
    STAN["spis"].update({"status": "zakonczony", "kod": 0, "koniec": teraz.isoformat()})
    w = oper.get("/rozpoznanie/%d" % sid2).text
    assert "zalecany ponowny skan" in w and URL + "nowa" in w
    # dopisanie wyłączenia z propozycji do zakresu
    with baza() as con:
        przed = con.execute("SELECT COUNT(*) FROM zakresy WHERE nazwa=?", (cel,)).fetchone()[0]
    oper.post("/rozpoznanie/%d/wylaczenia" % sid2, data={"sciezka": ["/aplikacja/logowanie"], "csrf": oper.csrf})
    with baza() as con:
        z = con.execute("SELECT * FROM zakresy WHERE nazwa=? ORDER BY id DESC LIMIT 1", (cel,)).fetchone()
        assert con.execute("SELECT COUNT(*) FROM zakresy WHERE nazwa=?", (cel,)).fetchone()[0] == przed + 1
    assert any("logowanie" in x for x in json.loads(z["wylaczenia"]))
    assert "Wszystkie proponowane ścieżki są już wyłączone" in oper.get("/rozpoznanie/%d" % sid2).text
    STAN["spis"] = None
    # spis bez żadnej strony, bo adres celu w sieci prywatnej: opis mówi, co zrobić
    oper.post("/rozpoznanie/start", data={"cel": cel, "autoryzacja": aid, "csrf": oper.csrf})
    sid3 = [w for w in WYWOLANIA if w["polecenie"] == "spis_start"][-1]["parametry"]["spis"]
    _spis_harvestera(sid3, [], [], nazwa, statystyki={"zadania": 0, "strony": 0, "adres_odrzucony": 1})
    STAN["spis"].update({"status": "zakonczony", "kod": 0, "koniec": teraz.isoformat()})
    assert "gaptally spis-siec-dodaj" in oper.get("/rozpoznanie").text
    STAN["spis"] = None


@wymaga("rozpoznanie")
def test_wylaczenia_jako_sciezki():
    from app.rozpoznanie import sciezki_wylaczen
    assert sciezki_wylaczen(URL, ["^http://gtz-lab-cel:8000/aplikacja/usun.*","^http://gtz-lab-cel:8000/(a|b).*",
                                  "^http://inny:8000/x.*"]) == ["/aplikacja/usun"]


def _badanie_wcag(bid, adresy):
    """Wynik modułu gaptally-wcag (wynik.json, dowody, MANIFEST.sha256), jak go zapisuje kontener."""
    import hashlib as _h
    kat = os.path.join(TMP, "dostepnosc", "badanie-%d" % bid)
    os.makedirs(os.path.join(kat, "dowody"), exist_ok=True)
    import struct, zlib

    def _png(w=4, h=2):
        surowe = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
        kaw = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)  # noqa: E731
        return (b"\x89PNG\r\n\x1a\n" + kaw(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + kaw(b"IDAT", zlib.compress(surowe))
                + kaw(b"IEND", b""))
    strony = []
    for nr, a in enumerate(adresy, 1):
        with open(os.path.join(kat, "dowody", "strona-%03d-e01.png" % nr), "wb") as f:
            f.write(_png())
        for ext, dane in (("png", _png()),("html", b"<html><script>alert(1)</script></html>")):
            with open(os.path.join(kat, "dowody", "strona-%03d.%s" % (nr, ext)), "wb") as f:
                f.write(dane)
        strony.append({"nr": nr, "url": a, "status": 200, "tytul": "Strona %d" % nr, "jezyk": None,
                       "naruszenia": [{"id": "image-alt", "impact": "critical", "help": "Obrazy muszą mieć tekst alternatywny",
                                       "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/image-alt", "kryteria": ["1.1.1"], "liczba": 2,
                                       "nodes": [{"target": ["img"], "html": "<img src=x>", "podsumowanie": "",
                                                  "zrzut": "dowody/strona-%03d-e01.png" % nr}]},
                                      {"id": "html-has-lang", "impact": "serious", "help": "Element html musi mieć atrybut lang",
                                       "helpUrl": "javascript:alert(1)", "kryteria": ["3.1.1"], "liczba": 1,
                                       "nodes": []}],
                       "do_sprawdzenia": [{"id": "color-contrast", "kryteria": ["1.4.3"], "liczba": 1, "nodes": []}], "reguly_spelnione": 20,
                       "dowody": ["dowody/strona-%03d.png" % nr, "dowody/strona-%03d.html" % nr]})
    w = {"schemat": "gaptally-wcag/1", "narzedzie": "gaptally-wcag 0.1.0", "axe_core": "4.14.1", "przegladarka": "chromium (Playwright)",
         "standard": "WCAG 2.1 A i AA", "prefiks": URL, "widok": "komputer", "zakonczono": "2027-01-10T08:00:00Z", "strony": strony,
         "zablokowane_zadania": [{"strona": adresy[0], "metoda": "POST", "url": URL + "api", "powod": "metoda"}]}
    with open(os.path.join(kat, "wynik.json"), "w", encoding="utf-8") as f:
        json.dump(w, f)
    linie = []
    for d, _, pliki in os.walk(kat):
        for n in pliki:
            if n != "MANIFEST.sha256":
                pp = os.path.join(d, n)
                linie.append("%s  %s" % (_h.sha256(open(pp, "rb").read()).hexdigest(), os.path.relpath(pp, kat).replace(os.sep, "/")))
    with open(os.path.join(kat, "MANIFEST.sha256"), "w") as f:
        f.write("\n".join(linie) + "\n")
    return kat


@wymaga("dostepnosc")
def test_dostepnosc_badanie_i_lista_kontrolna():
    import datetime as _dt
    adm, oper, widz = klient("admin"), klient("oper"), klient("widz")
    teraz = _dt.datetime.now(_dt.timezone.utc)
    STAN["skan"] = None
    STAN["spis"] = None
    oper.get("/zakres")
    oper.post("/zakres", data={"url": URL, "nazwa": "cel-dostepnosci", "csrf": oper.csrf})
    with baza() as con:
        aid = con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) "
                          "VALUES (?,?,?,?,?,?,?,?,1)", (URL, "pasywny", (teraz - _dt.timedelta(hours=1)).isoformat(),
                                                        (teraz + _dt.timedelta(hours=6)).isoformat(), "WCAG-1", "Anna", "admin",
                                                        teraz.isoformat())).lastrowid
        cel = con.execute("SELECT nazwa FROM zakresy WHERE prefiks=? AND projekt_id=1 ORDER BY id DESC LIMIT 1", (URL,)).fetchone()[0]
    STAN.pop("wcag_obraz", None)
    assert "Moduł WCAG nie jest zainstalowany" in oper.get("/dostepnosc").text
    STAN["wcag_obraz"] = "sha256:" + "c" * 64
    t = oper.get("/dostepnosc?cel=%s" % cel).text
    assert "Uruchom badanie" in t and "WCAG-1" in t and "1.4.3 Kontrast (minimalny)" in t
    # adres spoza prefiksu celu: odmowa panelu, wykonawca nie dostaje polecenia
    przed = len(WYWOLANIA)
    t = oper.post("/dostepnosc/start", data={"cel": cel, "autoryzacja": aid, "adresy": "http://inny.example/", "csrf": oper.csrf}).text
    assert "spoza prefiksu" in t and not [w for w in WYWOLANIA[przed:] if w["polecenie"] == "wcag_start"]
    assert widz.post("/dostepnosc/start", data={"cel": cel, "autoryzacja": aid, "adresy": URL, "csrf": widz.csrf}).status_code == 403
    adresy = [URL, URL + "kontakt"]
    r = oper.post("/dostepnosc/start", data={"cel": cel, "autoryzacja": aid, "adresy": "\n".join(adresy), "widok": "telefon",
                                             "csrf": oper.csrf}, follow_redirects=False)
    assert r.status_code == 303
    zad = [w for w in WYWOLANIA if w["polecenie"] == "wcag_start"][-1]["parametry"]
    bid = zad["badanie"]
    assert zad["adresy"] == adresy and zad["cel"] == URL and zad["widok"] == "telefon"
    assert "Trwa badanie" in oper.get("/dostepnosc").text
    kat = _badanie_wcag(bid, adresy)
    STAN["wcag"].update({"status": "zakonczony", "kod": 0, "koniec": teraz.isoformat()})
    t = oper.get("/dostepnosc").text
    assert "Stron: 2 (błędów: 0)" in t and "naruszone: image-alt" in t and "do sprawdzenia: color-contrast" in t
    w = oper.get("/dostepnosc/%d" % bid).text
    assert "nienaruszone" in w and "image-alt" in w and "axe-core 4.14.1" in w
    assert "javascript:" not in w and 'href="https://dequeuniversity.com/rules/axe/4.14/image-alt"' in w   # odnośnik z wyniku modułu tylko do dokumentacji axe
    assert 'src="/dostepnosc/%d/dowody/strona-001-e01.png"' % bid in w
    assert oper.get("/dostepnosc/%d/dowody/strona-001-e01.png" % bid).headers["content-type"] == "image/png"
    assert "Jak sprawdzić" in oper.get("/dostepnosc").text
    d = oper.get("/dostepnosc/%d/dowody/strona-001.html" % bid)
    assert d.headers["content-type"].startswith("text/plain") and "attachment" in d.headers.get("content-disposition", "")
    assert oper.get("/dostepnosc/%d/dowody/strona-001.png" % bid).headers["content-type"] == "image/png"
    r = oper.get("/dostepnosc/%d/dowody/..%%2Fwynik.json" % bid)
    assert "schemat" not in r.text and ("Brak dowodu" in r.text or r.status_code == 404)
    assert "Brak dowodu" in oper.get("/dostepnosc/%d/dowody/wynik.json" % bid).text
    with open(os.path.join(kat, "dowody", "strona-002.png"), "ab") as f:
        f.write(b"zmiana")
    assert "niezgodne z sumami SHA-256: dowody/strona-002.png" in oper.get("/dostepnosc/%d" % bid).text
    # decyzje audytora: podgląd nie zapisuje, operator tak
    assert widz.post("/dostepnosc/oceny", data={"w_1.1.1": "spelnione", "csrf": widz.csrf}).status_code == 403
    dane = {"w_" + nr: "spelnione" for nr in ("1.3.1", "2.4.2", "4.1.2")}
    dane.update({"w_1.1.1": "niespelnione", "u_1.1.1": "Logo i ikony bez tekstu alternatywnego.", "w_1.2.1": "nie dotyczy", "csrf": oper.csrf})
    t = oper.post("/dostepnosc/oceny", data=dane).text
    assert "zmienionych kryteriów: 5" in t and "częściowo zgodna" in t
    assert "rrrr-mm-dd" in oper.post("/dostepnosc/deklaracja", data={"podmiot": "X", "data_publikacji": "9.12.2026", "csrf": oper.csrf}).text
    oper.post("/dostepnosc/deklaracja", data={"podmiot": "Gmina Testowa", "strona": URL, "nazwa_strony": "strona Gminy Testowej",
                                              "data_publikacji": "2020-01-15", "koordynator": "Jan Kowalski", "kontakt_email": "dostepnosc@gmina.test",
                                              "csrf": oper.csrf})
    h = oper.get("/dostepnosc/deklaracja.html").text
    for i in ("a11y-wstep", "a11y-podmiot", "a11y-url", "a11y-data-publikacja", "a11y-data-aktualizacja", "a11y-status",
              "a11y-data-sporzadzenie", "a11y-kontakt", "a11y-osoba", "a11y-email", "a11y-telefon", "a11y-procedura", "a11y-architektura"):
        assert 'id="%s"' % i in h, i
    assert "jest częściowo zgodna z ustawą z dnia 4 kwietnia 2019 r." in h and "Logo i ikony" in h and "samooceny" in h
    assert '<span id="a11y-data-publikacja">2020-01-15</span>' in h and "[uzupełnij]" in h
    dj = oper.get("/dostepnosc/deklaracja.json").json()
    assert dj["status"] == "częściowo zgodna" and dj["dane"]["podmiot"] == "Gmina Testowa"
    assert dj["niespelnione"][0]["kryterium"] == "1.1.1" and "Logo" in dj["niespelnione"][0]["opis"]
    # 1.4.0: zrzuty naruszeń według reguły i gotowość deklaracji do publikacji na BIP
    g = widz.get("/dostepnosc/%d/galeria" % bid).text
    assert 'id="g-image-alt"' in g and 'src="/dostepnosc/%d/dowody/strona-001-e01.png"' % bid in g
    assert 'id="g-image-alt"' not in widz.get("/dostepnosc/%d/galeria?waga=minor" % bid).text
    t = oper.get("/dostepnosc").text
    assert "nie jest jeszcze gotowa do publikacji" in t and "brak: telefon kontaktowy" in t and "kryteria bez decyzji audytora" in t
    from app import dostepnosc as _d
    pelne = {"podmiot": "Gmina Testowa", "strona": URL, "nazwa_strony": "strona Gminy Testowej", "data_publikacji": "2020-01-15", "data_aktualizacji": "2026-11-30",
             "data_przegladu": "2026-12-01", "koordynator": "Jan Kowalski", "kontakt_email": "dostepnosc@gmina.test",
             "kontakt_tel": "+48 77 000 00 00", "architektura": "Wejście bez progów, winda."}
    _d.zapisz_deklaracje(1, pelne, "test")
    oc = {"w_" + nr: "spelnione" for nr, *_ in _d.kryteria_dla(_d.standard(1))}
    oc.update({"w_1.1.1": "niespelnione", "u_1.1.1": "Logo i ikony bez tekstu alternatywnego.", "csrf": oper.csrf})
    oper.post("/dostepnosc/oceny", data=oc)
    assert _d.gotowosc_deklaracji(1)["gotowa"] and "gotowa do publikacji na BIP" in oper.get("/dostepnosc").text
    f = widz.get("/dostepnosc/deklaracja-bip.html").text
    assert f.startswith('<div id="a11y-deklaracja"') and "<html" not in f and "<body" not in f and 'id="a11y-status"' in f
    assert '<span id="a11y-data-przeglad">2026-12-01</span>' in f and "[uzupełnij]" not in f
    p = widz.get("/dostepnosc/raport.pdf")
    assert p.status_code == 200 and p.content[:5] == b"%PDF-"
    x = oper.get("/dostepnosc/raport.docx")
    assert x.status_code == 200 and x.content[:2] == b"PK"
    import io, zipfile as _zf
    tekst = _zf.ZipFile(io.BytesIO(x.content)).read("word/document.xml").decode()
    assert "Gmina Testowa" in tekst and "Logo i ikony" in tekst and "częściowo zgodna" in tekst
    assert "Przykłady naruszeń" in tekst and "word/media/image1.png" in _zf.ZipFile(io.BytesIO(x.content)).namelist()
    STAN["wcag"] = None


# ------------------------------------------------------------------ 1.0.0-rc11: priorytety CVE z Radaru Podatności
def _rekord_radaru(cve, kev=False, epss=None, ssvc=None, cvss=None, stan="PUBLISHED"):
    metryki = []
    if ssvc:
        metryki.append({"other": {"type": "ssvc", "content": {"options": [{"Exploitation": ssvc[0]}, {"Automatable": ssvc[1]},
                                                                          {"Technical Impact": ssvc[2]}]}}})
    cna = [{"cvssV3_1": {"baseScore": cvss}}] if cvss is not None else []
    return {"cve": cve, "cve_state": stan, "kev_membership": "listed_in_published_kev" if kev else "not_listed",
            "euvd_status": "unavailable", "epss_status": "present" if epss is not None else "absent", "probability": epss,
            "title": "Tytuł " + cve, "source_records": [],
            "cve_record": {"containers": [{"kind": "cna", "fields": {"metrics": cna}},
                                          {"kind": "adp", "is_cisa_adp": True, "fields": {"metrics": metryki}}]}}


@wymaga("radar")
def test_radar_regula_priorytetu():
    from app import radar
    p = lambda r: radar.priorytet(radar.fakty(r["cve"], r))[0]   # noqa: E731
    assert p(_rekord_radaru("CVE-2026-0001", kev=True)) == "now"
    assert p(_rekord_radaru("CVE-2026-0002", ssvc=("active", "no", "partial"))) == "now"
    assert p(_rekord_radaru("CVE-2026-0003", ssvc=("poc", "yes", "partial"))) == "high"
    assert p(_rekord_radaru("CVE-2026-0004", ssvc=("poc", "no", "partial"), epss=0.12)) == "high"
    assert p(_rekord_radaru("CVE-2026-0005", epss=0.01, cvss=7.5)) == "plan"
    assert p(_rekord_radaru("CVE-2026-0006", epss=0.01, cvss=5.0)) == "routine"
    assert p(_rekord_radaru("CVE-2026-0007")) == "none"
    assert p(_rekord_radaru("CVE-2026-0008", kev=True, stan="REJECTED")) == "na"
    assert radar.priorytet(radar.fakty("CVE-2026-0009", None))[0] == "outside"
    assert radar.wyciagnij("cve-2021-44228, CVE-2021-44228 i CVE-2019-11358; CVE-21-1", None) == ["CVE-2019-11358", "CVE-2021-44228"]


@wymaga("radar")
def test_radar_cve_z_zap_migawka_i_rejestr(monkeypatch):
    from app import radar
    oper, widz, adm = klient("oper"), klient("widz"), klient("admin")
    biblioteka = {"pluginid": "10003", "alert": "Vulnerable JS Library", "riskcode": "2", "confidence": "2", "cweid": "1395",
                  "desc": "jquery", "solution": "aktualizuj", "count": "1", "reference": "https://nvd.nist.gov/vuln/detail/CVE-2019-11358",
                  "otherinfo": "CVE-2020-11022\nCVE-2020-11023",
                  "instances": [{"uri": URL + "js/jquery.js", "method": "GET", "param": "", "evidence": "jquery-1.8.1"}]}
    os.makedirs(uslugi.RAPORTY, exist_ok=True)
    _raport("2026-12-09-100000-pasywny", [biblioteka])
    oper.post("/raporty/2026-12-09-100000-pasywny/do-rejestru", data={"ryzyko": "0", "csrf": oper.csrf})
    with baza() as con:
        r = con.execute("SELECT id, cve FROM rejestr WHERE plugin_id='10003'").fetchone()
    assert r["cve"] == "CVE-2019-11358,CVE-2020-11022,CVE-2020-11023"
    t = widz.get("/radar").text
    assert "CVE-2020-11022" in t and "Bez danych z Radaru: 3 z 3" in t
    assert widz.get("/radar/lista-cve.txt").text.split() == ["CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023"]
    # migawka: podgląd nie wczytuje; zły format odrzucony; poprawna liczy priorytet w panelu
    m = {"format": "gaptally-radar/1", "rewizja": "a" * 64, "zbudowano": "2026-12-03T22:25:19Z", "pobrano": "2026-12-09T10:00:00Z",
         "rekordy": {"CVE-2019-11358": _rekord_radaru("CVE-2019-11358", epss=0.2, cvss=6.1),
                     "CVE-2020-11022": _rekord_radaru("CVE-2020-11022", kev=True, cvss=6.9), "CVE-2020-11023": None}}
    pliki = lambda d: {"plik": ("m.json", json.dumps(d).encode(), "application/json")}   # noqa: E731
    assert widz.post("/radar/migawka", data={"csrf": widz.csrf}, files=pliki(m)).status_code == 403
    assert "Migawka odrzucona" in oper.post("/radar/migawka", data={"csrf": oper.csrf}, files=pliki(dict(m, format="x"))).text
    zly = dict(m, rekordy={"CVE-2019-11358": dict(_rekord_radaru("CVE-2019-11358"), cve="CVE-2000-0001")})
    assert "inny identyfikator" in oper.post("/radar/migawka", data={"csrf": oper.csrf}, files=pliki(zly)).text
    t = oper.post("/radar/migawka", data={"csrf": oper.csrf}, files=pliki(m)).text
    assert "Wczytano fakty dla 3" in t and "Natychmiast" in t and "Poza katalogiem" in t and "EPSS 20,00%" in t
    t = widz.get("/rejestr").text
    assert 'class="prio prio-now"' in t and "Priorytety CVE" in t
    t = widz.get("/rejestr/%d" % r["id"]).text
    assert "CVE-2020-11022</a>: <span class=\"prio prio-now\">Natychmiast</span>" in t and 'href="https://radarpodatnosci.pl/katalog?cve=CVE-2019-11358"' in t
    # ręczna zmiana CVE w pozycji; zapis bez pola nie usuwa identyfikatorów
    oper.post("/rejestr/%d" % r["id"], data={"walidacja": "potwierdzona", "status": "otwarta", "csrf": oper.csrf})
    with baza() as con:
        assert con.execute("SELECT cve FROM rejestr WHERE id=?", (r["id"],)).fetchone()["cve"].count("CVE-") == 3
    oper.post("/rejestr/%d" % r["id"], data={"walidacja": "potwierdzona", "status": "otwarta", "cve": "cve-2020-11022 <b>", "csrf": oper.csrf})
    with baza() as con:
        assert con.execute("SELECT cve FROM rejestr WHERE id=?", (r["id"],)).fetchone()["cve"] == "CVE-2020-11022"
    # eksport i raport końcowy niosą priorytet
    assert "Natychmiast (CVE-2020-11022)" in widz.get("/rejestr.csv").content.decode("utf-8-sig")
    from app import raport_koncowy
    d = raport_koncowy.dane(1)
    assert any("CVE-2020-11022 (Natychmiast: KEV)" in u["cve"] for u in d["ustalenia"])
    # pobieranie przez panel: domyślnie wyłączone; włącza administrator; host musi być na liście
    assert "wyłączone w tym projekcie" in oper.post("/radar/pobierz", data={"csrf": oper.csrf}).text
    assert oper.post("/radar/ustawienia", data={"online": "1", "csrf": oper.csrf}).status_code == 403
    adm.post("/radar/ustawienia", data={"online": "1", "csrf": adm.csrf})
    assert "GTZ_HOSTY_DODATKOWE" in oper.post("/radar/pobierz", data={"csrf": oper.csrf}).text
    monkeypatch.setenv("GTZ_HOSTY_DODATKOWE", "radarpodatnosci.pl")
    zapytania = []

    def _get(url):
        zapytania.append(url)
        if url.endswith("/api/catalog/meta"):
            return {"revision": "b" * 64, "built_at": "2026-12-09T00:00:00Z"}
        return {"revision": "b" * 64, "record": _rekord_radaru("CVE-2020-11022", ssvc=("poc", "yes", "total"))}
    monkeypatch.setattr(radar, "_get", _get)
    t = oper.post("/radar/pobierz", data={"csrf": oper.csrf}).text
    assert "Pobrano fakty dla 1" in t and zapytania[-1].endswith("/api/catalog/%s/cve/CVE-2020-11022" % ("b" * 64))
    assert "Wysoki" in widz.get("/radar").text
    assert "javascript:" not in widz.get("/radar").text


def test_radar_migracja_uzupelnia_cve():
    from app import db
    import sqlite3
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE rejestr (id INTEGER PRIMARY KEY, nazwa TEXT, opis TEXT, dowod TEXT, uwagi TEXT)")
    con.execute("CREATE TABLE projekty (id INTEGER PRIMARY KEY)")
    con.execute("INSERT INTO rejestr (nazwa, opis, dowod, uwagi) VALUES ('Log4Shell', 'cve-2021-44228', NULL, 'też CVE-2021-45046')")
    db._migracja_9(con)
    assert con.execute("SELECT cve FROM rejestr").fetchone()[0] == "CVE-2021-44228,CVE-2021-45046"


@wymaga("radar")
def test_radar_prawdziwa_migawka():
    """Migawka z narzędzia tools/radar-migawka.py (publiczne rekordy katalogu z 9.12.2026)."""
    from app import radar
    with open(os.path.join(os.path.dirname(__file__), "radar-migawka.json"), "rb") as f:
        n, rew = radar.wczytaj_migawke(1, f.read())
    d = radar.dane_projektu(1)
    assert n == 4 and d["CVE-2021-44228"]["poziom"] == "now" and "KEV" in d["CVE-2021-44228"]["podstawa"]
    assert d["CVE-2021-44228"]["cvss"] == 10.0 and d["CVE-2021-44228"]["ransomware"] == "Known"
    assert d["CVE-1999-99999"]["poziom"] == "outside" and d["CVE-2014-0160"]["poziom"] == "now"


@wymaga("radar")
def test_radar_import_listy_cve():
    from app import radar
    assert radar.czytaj_liste('"10.0.0.5","OpenSSH","CVE-2024-6387; CVE-2023-48795"\nserwer.gmina.pl:443 CVE-2021-44228\nbez hosta CVE-2014-0160\nnic tu nie ma\n') == [
        ("10.0.0.5", "CVE-2024-6387"), ("10.0.0.5", "CVE-2023-48795"), ("serwer.gmina.pl:443", "CVE-2021-44228"), ("", "CVE-2014-0160")]
    oper, widz = klient("oper"), klient("widz")
    lista = ("host;cve\n10.9.0.7;CVE-2021-44228\n10.9.0.7;CVE-2031-0001\n10.9.0.7;CVE-2021-44228\n").encode()
    pliki = {"plik": ("nessus.csv", lista, "text/csv")}
    assert widz.post("/radar/lista", data={"csrf": widz.csrf}, files=pliki).status_code == 403
    assert "nie ma identyfikatorów" in oper.post("/radar/lista", data={"csrf": oper.csrf}, files={"plik": ("x.txt", b"brak", "text/plain")}).text
    t = oper.post("/radar/lista", data={"csrf": oper.csrf}, files=pliki).text
    assert "Dodano 2 pozycji" in t
    assert "pominięto 2" in oper.post("/radar/lista", data={"csrf": oper.csrf}, files=pliki).text
    with baza() as con:
        r = {x["cve"]: x for x in con.execute("SELECT * FROM rejestr WHERE raport='lista CVE: nessus.csv'")}
    # dane z migawki (poprzedni test): Log4Shell z CVSS 10 i tytułem; nieznane CVE: ryzyko do ustalenia
    assert r["CVE-2021-44228"]["ryzyko"] == "Wysokie" and "Log4j2" in r["CVE-2021-44228"]["nazwa"] and r["CVE-2021-44228"]["url"] == "10.9.0.7"
    assert r["CVE-2031-0001"]["ryzyko"] == "Średnie" and "do ustalenia" in r["CVE-2031-0001"]["uwagi"]
    assert r["CVE-2031-0001"]["walidacja"] == "do oceny"
    assert "CVE-2031-0001" in widz.get("/radar").text


def test_webhook_telegram(monkeypatch):
    from app import integracje
    adm = klient("admin")
    url = "https://api.telegram.org/bot123456789:" + "A" * 35 + "/sendMessage"
    dane = {"nazwa": "Zespół TG", "rodzaj": "telegram", "zdarzenia": ["przebieg"], "csrf": adm.csrf}
    assert "identyfikator czatu" in adm.post("/projekty/1/webhooki", data=dict(dane, url=url, sekret="nie-czat")).text
    assert "token od @BotFather" in adm.post("/projekty/1/webhooki", data=dict(dane, url="https://api.telegram.org/x", sekret="-100123")).text
    t = adm.post("/projekty/1/webhooki", data=dict(dane, url=url, sekret="-1001234567890")).text
    assert "Webhook Zespół TG zapisany" in t and "A" * 35 not in t
    wyslane = []
    monkeypatch.setattr(integracje, "_post", lambda u, d, n: wyslane.append((u, json.loads(d))) or (200, b"{}"))
    with baza() as con:
        wid = con.execute("SELECT id FROM webhooki WHERE nazwa='Zespół TG'").fetchone()["id"]
    adm.post("/projekty/1/webhooki/%d/test" % wid, data={"csrf": adm.csrf})
    assert wyslane[-1][0] == url and wyslane[-1][1]["chat_id"] == "-1001234567890"
    assert "Wiadomość testowa" in wyslane[-1][1]["text"] and wyslane[-1][1]["disable_web_page_preview"] is True


# ------------------------------------------------------------------ 1.1: rejestr napraw
ZAP_XML = ('<?xml version="1.0"?><OWASPZAPReport version="2.16.1" generated="Mon, 7 Dec 2026 09:15:00">'
           '<site name="http://intranet.test" host="intranet.test" port="80" ssl="false"><alerts>'
           '<alertitem><pluginid>10020</pluginid><alert>Missing Anti-clickjacking Header</alert><riskcode>2</riskcode>'
           '<confidence>2</confidence><desc>&lt;p&gt;brak X-Frame-Options&lt;/p&gt;</desc><instances>'
           '<instance><uri>http://intranet.test/</uri><method>GET</method><param>x-frame-options</param></instance>'
           '<instance><uri>http://intranet.test/kontakt</uri><method>GET</method><param>x-frame-options</param></instance>'
           '</instances><solution>ustaw nagłówek</solution><reference>CVE-2021-44228</reference><cweid>1021</cweid></alertitem>'
           '<alertitem><pluginid>10096</pluginid><alert>Timestamp Disclosure</alert><riskcode>0</riskcode><confidence>1</confidence>'
           '<uri>http://intranet.test/a.js</uri><method>GET</method><param></param><solution>-</solution></alertitem>'
           '</alerts></site></OWASPZAPReport>').encode()


def test_import_raportu_zap_spoza_panelu():
    oper, widz = klient("oper"), klient("widz")
    pliki = {"plik": ("zap-desktop.xml", ZAP_XML, "application/xml")}
    assert widz.post("/raporty/import", data={"csrf": widz.csrf}, files=pliki).status_code == 403
    t = oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "1"}, files=pliki).text
    assert "Zaimportowano raport zap-desktop.xml (ZAP 2.16.1, 2 alertów, 3 wystąpień)" in t and "dodano 2 pozycji" in t
    assert "już zaimportowany" in oper.post("/raporty/import", data={"csrf": oper.csrf}, files=pliki).text
    rdzen = "2026-12-07-091500-zewnetrzny"
    assert os.path.exists(os.path.join(uslugi.RAPORTY, rdzen + ".json"))
    assert "spoza panelu" in widz.get("/raporty").text and "Missing Anti-clickjacking" in widz.get("/raporty/" + rdzen).text
    with baza() as con:
        r = con.execute("SELECT * FROM rejestr WHERE raport=? ORDER BY url", (rdzen,)).fetchall()
    assert [x["url"] for x in r] == ["http://intranet.test/", "http://intranet.test/kontakt"]
    assert r[0]["ryzyko"] == "Średnie" and r[0]["cve"] == "CVE-2021-44228" and r[0]["projekt_id"] == 1
    # JSON z kolejnego skanu: ta sama aplikacja, jedno wystąpienie naprawione -> retest między raportami spoza panelu
    dok = {"@version": "2.16.1", "@generated": "Tue, 8 Dec 2026 09:15:00", "site": [{"@name": "http://intranet.test", "alerts": [
        {"pluginid": "10020", "alert": "Missing Anti-clickjacking Header", "riskcode": "2", "confidence": "2",
         "instances": [{"uri": "http://intranet.test/kontakt", "method": "GET", "param": "x-frame-options"}]}]}]}
    t = oper.post("/raporty/import", data={"csrf": oper.csrf}, files={"plik": ("ci.json", json.dumps(dok).encode(), "application/json")}).text
    assert "(ZAP 2.16.1, 1 alertów, 1 wystąpień)" in t
    w = uslugi.porownaj(rdzen, "2026-12-08-091500-zewnetrzny")
    assert w["retest_mozliwy"] and {x["url"] for x in w["zniknely"]} == {"http://intranet.test/", "http://intranet.test/a.js"}
    oper.post("/porownanie/retest", data={"a": rdzen, "b": "2026-12-08-091500-zewnetrzny", "csrf": oper.csrf})
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE raport=? AND url='http://intranet.test/'", (rdzen,)).fetchone()
    assert x["status"] == "nie wykryto ponownie" and "nie wykryty w raporcie" in x["uwagi"] and not x["zamknieto"]


@pytest.mark.parametrize("dane,komunikat", [
    (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><OWASPZAPReport>&e;</OWASPZAPReport>', "encji"),
    (b'<?xml version="1.0"?><!DOCTYPE issues SYSTEM "http://zly.test/x.dtd"><issues></issues>', "zewnętrznej DTD"),
    (b'{"runs": "x"}', "brak listy"),
    (b'[{"template-id": "x"}]', "brak listy"),
    (b"<html><body>raport</body></html>", "nie jest raportem ZAP"),
    (b'{"wyniki": []}', "brak listy"),
    (b"PK\x03\x04", "SARIF 2.1.0, Nuclei"),
    (b"{nie json", "nie jest poprawny plik JSON"),
])
def test_import_raportu_zap_odrzuca(dane, komunikat):
    oper = klient("oper")
    t = oper.post("/raporty/import", data={"csrf": oper.csrf}, files={"plik": ("r.bin", dane, "application/octet-stream")}).text
    assert komunikat in t


def test_dowod_naprawy_terminy_i_czas(monkeypatch):
    oper, widz = klient("oper"), klient("widz")
    with baza() as con:
        rid = con.execute("SELECT id FROM rejestr WHERE projekt_id=1 AND status='otwarta' ORDER BY id LIMIT 1").fetchone()["id"]
    pola = {"csrf": oper.csrf, "walidacja": "potwierdzona", "odpowiedzialny": "Zespół WWW"}
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="zamknięta", dowod_naprawy="ok")).text
    assert "wymaga dowodu naprawy" in t
    with baza() as con:
        assert con.execute("SELECT status FROM rejestr WHERE id=?", (rid,)).fetchone()["status"] == "otwarta"
    # zły typ pliku dowodu
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="naprawiona"), files={"dowod_plik": ("x.exe", b"MZ\x90\x00\xff\xfe", "application/octet-stream")}).text
    assert "PDF, PNG, JPG albo tekstowym" in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="naprawiona", czas_dodaj="25"),
                  files={"dowod_plik": ("zrzut.png", b"\x89PNG\r\n\x1a\n" + b"0" * 20, "image/png")}).text
    assert "Brakuje: kto zatwierdził, zakres sprawdzenia, data sprawdzenia" in t      # rc14: plik to za mało
    zatw = {"dowod_zatwierdzil": "Jan Kowalski (kierownik IT)", "dowod_zakres": "retest strony głównej", "dowod_data": "2026-12-09"}
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, **zatw, status="naprawiona", czas_dodaj="25", pokrycie_reczne="1"),
                  files={"dowod_plik": ("zrzut.png", b"\x89PNG\r\n\x1a\n" + b"0" * 20, "image/png")}).text
    assert "Pozycja %d zapisana" % rid in t and "zrzut.png" in t and "25 min" in t
    r = widz.get("/rejestr/%d/dowod" % rid)
    assert r.status_code == 200 and r.content.startswith(b"\x89PNG") and "attachment" in r.headers["content-disposition"]
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone()
        assert x["zamknieto"] and x["czas_min"] == 25 and x["dowod_plik"].endswith(".png")
        assert x["dowod_zatwierdzil"].startswith("Jan Kowalski") and x["dowod_data"] == "2026-12-09"
        z = json.loads(con.execute("SELECT szczegoly FROM dziennik WHERE akcja='zmiana w rejestrze' ORDER BY id DESC LIMIT 1").fetchone()[0])
    assert z["status"] == ["otwarta", "naprawiona"] and z["czas_min"] == [0, 25]
    assert "czas" in oper.post("/rejestr/%d" % rid, data=dict(pola, status="naprawiona", czas_dodaj="dużo")).text.lower()
    # ponowne otwarcie czyści datę zamknięcia; korekta czasu nie schodzi poniżej zera
    oper.post("/rejestr/%d" % rid, data=dict(pola, status="w naprawie", czas_dodaj="-100", termin="2026-01-05"))
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone()
    assert x["zamknieto"] is None and x["czas_min"] == 0
    assert rid in [r["id"] for r in uslugi.po_terminie(1, "2026-12-10")]
    t = widz.get("/rejestr?po_terminie=1").text
    assert "po terminie: 2026-01-05" in t and "Po terminie" in t
    assert "Czas pracy i zamknięcia" in widz.get("/rejestr-czas").text
    # przypomnienie: raz dziennie, od 8:00 czasu polskiego, do webhooków ze zdarzeniem „termin”, bez szczegółów podatności
    wyslane = []
    monkeypatch.setattr(uslugi, "powiadom_tekst", lambda temat, tresc, p=None, z=None, link=None: wyslane.append((temat, tresc, p, z)))
    import datetime as _dt
    rano = _dt.datetime(2026, 12, 10, 6, 0, tzinfo=_dt.timezone.utc)        # 7:00 w Polsce
    assert uslugi.przypomnienia_terminow(rano) == []
    pozniej = rano + _dt.timedelta(hours=2)
    assert 1 in uslugi.przypomnienia_terminow(pozniej)
    temat, tresc, p, z = wyslane[0]
    assert "po terminie" in temat and "Zespół WWW" in tresc and z == "termin" and p == 1 and "x-frame" not in tresc.lower()
    assert uslugi.przypomnienia_terminow(pozniej + _dt.timedelta(hours=1)) == []     # drugi raz tego dnia nic
    w = widz.get("/rejestr.xlsx")
    from openpyxl import load_workbook
    ws = load_workbook(io.BytesIO(w.content))["Rejestr"]
    naglowki = [c.value for c in ws[1]]
    assert {"Dowód naprawy", "Czas pracy (min)", "Zamknięto"} <= set(naglowki)


def test_tryb_rejestr(monkeypatch):
    """1.1: instalacja w trybie Rejestr – bez stron skanowania, rejestr i import raportów działają."""
    oper = klient("oper")
    monkeypatch.setenv("GTZ_TRYB", "rejestr")
    r = oper.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/rejestr"
    for adres in ("/skan", "/przebiegi", "/przebiegi/1", "/dostepnosc", "/rozpoznanie", "/zakres", "/autoryzacje",
                  "/harmonogram", "/wersje", "/zgoda.pdf", "/start"):
        r = oper.get(adres)
        assert r.status_code == 404 and "trybie Rejestr" in r.text, adres
    assert oper.post("/skan/start", data={"csrf": oper.csrf, "plan": "pasywny"}).status_code == 404
    assert oper.get("/api/v1/przebiegi").status_code == 404
    t = oper.get("/rejestr").text
    assert "Rejestr napraw" in t and 'href="/skan"' not in t and 'href="/dostepnosc"' not in t and 'href="/rejestr-czas"' in t
    assert oper.get("/raporty").status_code == 200 and oper.get("/rejestr-czas").status_code == 200
    monkeypatch.delenv("GTZ_TRYB")
    assert 'href="/skan"' in oper.get("/rejestr").text and oper.get("/skan").status_code == 200


def test_wykonawca_tryb_rejestr_odmawia_skanu():
    import wykonawca as w

    def wyslij(polecenie):
        h = w.Obsluga.__new__(w.Obsluga)
        h.rfile = io.BytesIO((json.dumps({"polecenie": polecenie, "parametry": {}}) + "\n").encode())
        h.wfile = io.BytesIO()
        h.handle()
        return json.loads(h.wfile.getvalue())

    stary = w.KONF.get("tryb")
    w.KONF["tryb"] = "rejestr"
    try:
        for p in ("skan_start", "spis_start", "wcag_start", "obraz_pobierz"):
            odp = wyslij(p)
            assert odp["ok"] is False and "trybie Rejestr" in odp["blad"], p
    finally:
        w.KONF.pop("tryb", None)
        if stary:
            w.KONF["tryb"] = stary


def test_odroczenie_akceptacja_i_falszywy_alarm_wymagaja_uzasadnienia():
    """rc14: odroczona (z terminem w przyszłości), zaakceptowana i fałszywy alarm – tylko z uzasadnieniem."""
    oper = klient("oper")
    with baza() as con:
        rid = con.execute("SELECT id FROM rejestr WHERE projekt_id=1 AND status='otwarta' AND walidacja != 'fałszywy alarm' "
                          "ORDER BY id DESC LIMIT 1").fetchone()["id"]
    pola = {"csrf": oper.csrf, "walidacja": "potwierdzona", "odpowiedzialny": "Zespół WWW"}
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="zaakceptowana")).text
    assert "„zaakceptowana” wymaga uzasadnienia" in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, walidacja="fałszywy alarm", status="otwarta")).text
    assert "Fałszywy alarm wymaga uzasadnienia" in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, walidacja="fałszywy alarm", status="zamknięta")).text
    assert "Fałszywy alarm wymaga uzasadnienia" in t and "wymaga dowodu naprawy" not in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="odroczona", uzasadnienie="Czekamy na wydanie dostawcy w Q1")).text
    assert "nowego terminu naprawy w przyszłości" in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="odroczona", termin="2099-03-31",
                                                 uzasadnienie="Czekamy na wydanie dostawcy w Q1")).text
    assert "Pozycja %d zapisana" % rid in t
    t = oper.post("/rejestr/%d" % rid, data=dict(pola, status="zaakceptowana",
                                                 uzasadnienie="Ryzyko przyjęte przez dyrektora, system wycofywany w 2027",
                                                 akceptacja_do=(dt.date.today() + dt.timedelta(days=200)).isoformat())).text
    assert "Pozycja %d zapisana" % rid in t
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE id=?", (rid,)).fetchone()
    assert x["status"] == "zaakceptowana" and x["zamknieto"] and "dyrektora" in x["uzasadnienie"]
    assert "zaakceptowana (akceptacja ryzyka)" in oper.get("/rejestr/%d" % rid).text


def test_pelny_eksport_danych():
    import zipfile
    adm, oper = klient("admin"), klient("oper")
    assert oper.get("/eksport-danych.zip").status_code == 403
    r = adm.get("/eksport-danych.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    nazwy = set(z.namelist())
    assert {"manifest.json", "rejestr.xlsx", "rejestr.csv", "rejestr.json", "historia.csv"} <= nazwy
    m = json.loads(z.read("manifest.json"))
    assert m["format"] == "gaptally-eksport/1" and m["pozycje"] > 0
    import hashlib
    for n, h in m["pliki"].items():
        assert hashlib.sha256(z.read(n)).hexdigest() == h, n
    assert any(n.startswith("raporty/") for n in nazwy)
    with baza() as con:
        z_plikiem = con.execute("SELECT COUNT(*) FROM rejestr WHERE projekt_id=1 AND dowod_plik IS NOT NULL").fetchone()[0]
    assert sum(1 for n in nazwy if n.startswith("dowody/")) == z_plikiem == m["dowody"]
    assert "zmiana w rejestrze" in z.read("historia.csv").decode("utf-8-sig")


def test_powiadomienia_minimalna_tresc(monkeypatch):
    """rc14: e-mail i webhooki domyślnie bez opisu – sam temat i link; pełna treść tylko po GTZ_POWIADOMIENIA_PELNE=1."""
    monkeypatch.delenv("GTZ_POWIADOMIENIA_PELNE", raising=False)
    t = uslugi.tresc_wysylki("[GapTally] 3 pozycji rejestru po terminie naprawy", "Zespół WWW: 3 (pozycje 1, 2, 3)", "http://x/rejestr")
    assert "Zespół WWW" not in t and "3 pozycji rejestru po terminie" in t and "http://x/rejestr" in t
    monkeypatch.setenv("GTZ_POWIADOMIENIA_PELNE", "1")
    assert uslugi.tresc_wysylki("t", "pełny opis", "l") == "pełny opis"
    with baza() as con:
        assert con.execute("SELECT DEFAULT_VALUE FROM (SELECT dflt_value AS DEFAULT_VALUE FROM pragma_table_info('uzytkownicy') "
                           "WHERE name='powiadomienia')").fetchone()[0] == "0"


def test_kopia_z_nosnika_i_odtworzenie_z_konsoli(monkeypatch, capsys):
    """rc14: maszyna offline – kopia przyniesiona na nośniku trafia na listę kopii i odtwarza się bez przeglądarki."""
    import shutil
    from app import cli
    k = uslugi.utworz_kopie("test")
    with baza() as con:
        con.execute("DELETE FROM kopie WHERE plik=?", (k["plik"],))
    cli.kopia_lokalna("kopie-zarejestruj", k["plik"])
    with baza() as con:
        assert con.execute("SELECT wykonal FROM kopie WHERE plik=?", (k["plik"],)).fetchone()[0] == "cli (wczytana z nośnika)"
    with pytest.raises(SystemExit, match="już na liście"):
        cli.kopia_lokalna("kopie-zarejestruj", k["plik"])
    # zmieniony plik: suma niezgodna
    zly = "gaptally-zap-2020-01-01-000000.tar.gz"
    shutil.copy(os.path.join(uslugi.KOPIE, k["plik"]), os.path.join(uslugi.KOPIE, zly))
    with open(os.path.join(uslugi.KOPIE, zly + ".sha256"), "w") as f:
        f.write("0" * 64 + "  " + zly + "\n")
    with pytest.raises(SystemExit, match="niezgodna"):
        cli.kopia_lokalna("kopie-zarejestruj", zly)
    monkeypatch.setattr("app.wykonawca.stan_bezpieczny", lambda: {"skan": None})
    cli.kopia_lokalna("odtworz", k["plik"])
    assert "Odtworzono dane z kopii" in capsys.readouterr().out


# ------------------------------------------------------------------ rc16: raporty innych skanerów
SARIF = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [
    {"tool": {"driver": {"name": "Semgrep OSS", "semanticVersion": "1.99.0", "rules": [
        {"id": "python.lang.security.sqli", "shortDescription": {"text": "SQL sklejany z danych"},
         "fullDescription": {"text": "Zapytanie SQL budowane z danych użytkownika."}, "help": {"text": "Użyj parametrów."},
         "helpUri": "https://semgrep.dev/r/sqli", "properties": {"tags": ["CWE-89: Improper Neutralization"]}}]}},
     "versionControlProvenance": [{"repositoryUri": "https://git.test/urzad/bip"}],
     "results": [
         {"ruleId": "python.lang.security.sqli", "level": "error", "message": {"text": "kursor.execute z f-stringiem"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}]},
         {"ruleId": "python.lang.security.sqli", "level": "error", "message": {"text": "drugie wystąpienie w tej linii"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}]}]},
    {"tool": {"driver": {"name": "Trivy", "version": "0.58.0", "rules": [
        {"id": "CVE-2024-6345", "shortDescription": {"text": "setuptools: zdalne wykonanie kodu"},
         "properties": {"security-severity": "8.8", "tags": ["vulnerability", "HIGH"]}}]}},
     "results": [{"ruleIndex": 0, "level": "note", "message": {"text": "Package: setuptools 69.0.0, fixed 70.0.0"},
                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}, "region": {"startLine": 3}}}]}]}]}

NUCLEI_JSONL = "\n".join(json.dumps(x) for x in [
    {"template-id": "CVE-2021-44228", "info": {"name": "Apache Log4j RCE", "severity": "critical", "description": "Log4Shell",
                                              "remediation": "Aktualizacja log4j", "reference": ["https://logging.apache.org"],
                                              "classification": {"cve-id": ["cve-2021-44228"], "cwe-id": ["cwe-502"]}},
     "type": "http", "host": "https://bip.test", "matched-at": "https://bip.test/api", "request": "GET /api HTTP/1.1\r\nHost: bip.test",
     "extracted-results": ["jndi"], "timestamp": "2026-12-09T10:00:00.000Z"},
    {"template-id": "tech-detect", "info": {"name": "Wappalyzer", "severity": "info"}, "host": "https://bip.test",
     "matched-at": "https://bip.test/", "matcher-name": "nginx", "timestamp": "2026-12-09T10:00:01.000Z"}]).encode()

BURP_XML = '''<?xml version="1.0"?>
<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ATTLIST issues exportTime CDATA "">
]>
<issues burpVersion="2025.1" exportTime="Wed Dec 09 10:00:00 CET 2026">
  <issue><serialNumber>1</serialNumber><type>2097920</type><name>Cross-site scripting (reflected)</name>
    <host ip="10.0.0.5">https://bip.test</host><path><![CDATA[/szukaj]]></path><location><![CDATA[/szukaj [q URL parameter]]]></location>
    <severity>High</severity><confidence>Certain</confidence><issueBackground><![CDATA[<p>Odbite XSS.</p>]]></issueBackground>
    <remediationBackground><![CDATA[<p>Koduj dane wyjściowe.</p>]]></remediationBackground>
    <vulnerabilityClassifications><![CDATA[<ul><li><a href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></li></ul>]]></vulnerabilityClassifications>
    <issueDetail><![CDATA[Parametr <b>q</b> wraca bez kodowania.]]></issueDetail>
    <requestresponse><request method="GET" base64="true"><![CDATA[R0VUIC9zenVrYWo/cT14IEhUVFAvMS4x]]></request></requestresponse></issue>
  <issue><serialNumber>2</serialNumber><type>5245344</type><name>Frameable response</name><host ip="10.0.0.5">https://bip.test</host>
    <path><![CDATA[/]]></path><location><![CDATA[/]]></location><severity>Information</severity><confidence>Firm</confidence></issue>
</issues>'''.encode()


def test_import_sarif_nuclei_burp_do_rejestru():
    oper = klient("oper")
    def importuj(nazwa, dane):
        return oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                         files={"plik": (nazwa, dane, "application/octet-stream")}).text
    t = importuj("wyniki.sarif", json.dumps(SARIF).encode())
    assert "SARIF (Semgrep OSS, Trivy), 2 alertów, 3 wystąpień" in t and "dodano 3 pozycji" in t
    with baza() as con:
        s = {r["plugin_id"] + "|" + r["url"] + "|" + (r["parametr"] or ""): dict(r) for r in con.execute(
            "SELECT * FROM rejestr WHERE plugin_id LIKE 'semgrep-oss:%' OR plugin_id LIKE 'trivy:%'")}
    assert set(s) == {"semgrep-oss:python.lang.security.sqli|app/db.py:42|", "semgrep-oss:python.lang.security.sqli|app/db.py:42|#2",
                      "trivy:CVE-2024-6345|requirements.txt:3|"}
    sq = s["semgrep-oss:python.lang.security.sqli|app/db.py:42|"]
    assert sq["ryzyko"] == "Wysokie" and sq["cwe"] == "89" and sq["nazwa"] == "SQL sklejany z danych" and sq["rozwiazanie"] == "Użyj parametrów."
    tr = s["trivy:CVE-2024-6345|requirements.txt:3|"]
    assert tr["ryzyko"] == "Wysokie" and tr["cve"] == "CVE-2024-6345"          # security-severity 8.8 ważniejsze niż level „note”

    t = importuj("nuclei.jsonl", NUCLEI_JSONL)
    assert "(Nuclei, 2 alertów, 2 wystąpień)" in t
    with baza() as con:
        n = con.execute("SELECT * FROM rejestr WHERE plugin_id='nuclei:CVE-2021-44228'").fetchone()
        i = con.execute("SELECT * FROM rejestr WHERE plugin_id='nuclei:tech-detect'").fetchone()
    assert n["ryzyko"] == "Wysokie" and n["url"] == "https://bip.test/api" and n["metoda"] == "GET" and n["cwe"] == "502"
    assert "CVE-2021-44228" in n["cve"] and n["cel"] == "https://bip.test" and i["ryzyko"] == "Informacyjne" and i["parametr"] == "nginx"
    # ten sam wynik jako tablica JSON (-json-export) to inny plik, ale te same pozycje: duplikaty pominięte
    t = importuj("nuclei.json", json.dumps([json.loads(x) for x in NUCLEI_JSONL.decode().splitlines()]).encode())
    assert "dodano 0 pozycji (pominięto 2" in t

    t = importuj("burp.xml", BURP_XML)
    assert "(Burp Suite 2025.1, 2 alertów, 2 wystąpień)" in t
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE plugin_id='burp:2097920'").fetchone()
    assert x["url"] == "https://bip.test/szukaj" and x["parametr"] == "q" and x["metoda"] == "GET"
    assert x["ryzyko"] == "Wysokie" and x["pewnosc"] == "Wysoka" and x["cwe"] == "79" and x["opis"] == "Odbite XSS."
    rap = [g for g in uslugi.lista_raportow(1) if g.get("format") == "burp"]
    assert rap and "Burp Suite 2025.1" in oper.get("/raporty/" + rap[0]["rdzen"]).text


def test_retest_tylko_w_obrebie_narzedzia():
    """Raport Nuclei po raporcie ZAP nie może oznaczyć pozycji ZAP jako niewykrytych."""
    oper = klient("oper")
    zap = {"@version": "2.17.0", "@generated": "Mon, 14 Dec 2026 09:00:00", "site": [{"@name": "https://retest.test", "alerts": [
        {"pluginid": "10021", "alert": "X-Content-Type-Options", "riskcode": "1", "confidence": "2",
         "instances": [{"uri": "https://retest.test/", "method": "GET", "param": ""}]}]}]}
    oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
              files={"plik": ("zap.json", json.dumps(zap).encode(), "application/json")})
    nuc = {"template-id": "retest-x", "info": {"name": "x", "severity": "low"}, "host": "https://retest.test",
           "matched-at": "https://retest.test/x", "timestamp": "2026-12-15T09:00:00Z"}
    oper.post("/raporty/import", data={"csrf": oper.csrf}, files={"plik": ("n.json", json.dumps(nuc).encode(), "application/json")})
    a = "2026-12-14-090000-zewnetrzny"
    b = next(g["rdzen"] for g in uslugi.lista_raportow(1) if g.get("format") == "nuclei" and g["rdzen"] > a)
    assert not uslugi.porownaj(a, b)["retest_mozliwy"]
    with pytest.raises(ValueError, match="tego samego narzędzia"):
        uslugi.zapisz_retest(a, b, "test")


def test_api_wysylka_raportu_z_ci_i_bramka(monkeypatch):
    """rc17: raport z potoku przez API: import, rejestr, bramka pomijająca ocenione pozycje, ponowna wysyłka bez kopii."""
    admin = klient("admin")
    r = admin.post("/projekty/1/tokeny", data={"nazwa": "ci-raporty", "zakres": "pasywny", "dni": 30, "csrf": admin.csrf})
    token = re.search(r"gtz_[a-f0-9]{8}_[A-Za-z0-9_-]{43}", r.text).group(0)
    r = admin.post("/projekty/1/tokeny", data={"nazwa": "ci-odczyt", "zakres": "odczyt", "dni": 30, "csrf": admin.csrf})
    t_odczyt = re.search(r"gtz_[a-f0-9]{8}_[A-Za-z0-9_-]{43}", r.text).group(0)
    c = TestClient(app)
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.20.0", "rules": [
        {"id": "py/sql-injection", "shortDescription": {"text": "SQL injection CI"}, "properties": {"security-severity": "8.8"}},
        {"id": "py/xss", "shortDescription": {"text": "XSS CI"}, "properties": {"security-severity": "6.1"}}]}},
        "results": [{"ruleId": "py/sql-injection", "message": {"text": "a"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "ci/a.py"}, "region": {"startLine": 1}}}]},
                    {"ruleId": "py/sql-injection", "message": {"text": "b"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "ci/b.py"}, "region": {"startLine": 2}}}]},
                    {"ruleId": "py/xss", "message": {"text": "c"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "ci/c.py"}, "region": {"startLine": 3}}}]}]}]}
    dane = json.dumps(sarif).encode()
    h = {"Authorization": "Bearer " + token, "X-Nazwa-Pliku": "codeql.sarif"}
    assert c.post("/api/v1/raporty", content=dane, headers={"Authorization": "Bearer " + t_odczyt}).status_code == 403
    assert c.post("/api/v1/raporty?prog=zly", content=dane, headers=h).status_code == 422
    assert c.post("/api/v1/raporty", content=b"PK\x03\x04", headers=h).status_code == 422
    r = c.post("/api/v1/raporty?prog=wysokie", content=dane, headers=h)
    w = r.json()
    assert r.status_code == 201 and w["narzedzie"] == "CodeQL 2.20.0" and w["nowe"] == 3 and not w["duplikat"]
    assert w["ponad_progiem"] == 2 and not w["przechodzi"] and {x["url"] for x in w["blokuja"]} == {"ci/a.py:1", "ci/b.py:2"}
    # zespół ocenia pozycje w rejestrze: jedna to fałszywy alarm, druga odroczona do przyszłego terminu
    with baza() as con:
        ra = con.execute("SELECT id FROM rejestr WHERE url='ci/a.py:1'").fetchone()["id"]
        rb = con.execute("SELECT id FROM rejestr WHERE url='ci/b.py:2'").fetchone()["id"]
        con.execute("UPDATE rejestr SET walidacja='fałszywy alarm', status='zamknięta' WHERE id=?", (ra,))
        con.execute("UPDATE rejestr SET status='odroczona', termin='2099-01-01' WHERE id=?", (rb,))
    r = c.post("/api/v1/raporty?prog=wysokie", content=dane, headers=h)
    w = r.json()
    assert r.status_code == 200 and w["duplikat"] and w["przechodzi"] and w["ponad_progiem"] == 0
    assert {x["powod"] for x in w["pominiete_z_rejestru"]} == {"fałszywy alarm", "odroczona"}
    # odroczenie po terminie znów blokuje; próg „srednie” łapie też XSS
    with baza() as con:
        con.execute("UPDATE rejestr SET termin='2020-01-01' WHERE id=?", (rb,))
    w = c.post("/api/v1/raporty?prog=srednie", content=dane, headers=h).json()
    assert w["ponad_progiem"] == 2 and {x["url"] for x in w["blokuja"]} == {"ci/b.py:2", "ci/c.py:3"}
    assert c.post("/api/v1/raporty?prog=brak", content=dane, headers=h).json()["przechodzi"]
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM raporty_zewnetrzne WHERE nazwa_pliku='codeql.sarif'").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE uzytkownik='api:ci-raporty' AND akcja='import raportu ZAP'").fetchone()[0] == 1


@wymaga("ksc")
def test_raport_stanu_podatnosci_ksc():
    """rc18: raport okresowy pod KSC/NIS2: liczby, po terminie, decyzje z uzasadnieniem, braki, PDF i dziennik."""
    from app import raport_ksc
    from app.czas import teraz_iso
    widz = klient("widz")
    with baza() as con:
        ids = [r["id"] for r in con.execute("SELECT id FROM rejestr WHERE projekt_id=1 ORDER BY id LIMIT 4")]
        con.execute("UPDATE rejestr SET status='otwarta', walidacja='potwierdzona', ryzyko='Wysokie', termin='2020-01-01', "
                    "odpowiedzialny='' WHERE id=?", (ids[0],))
        con.execute("UPDATE rejestr SET status='zaakceptowana', walidacja='potwierdzona', uzasadnienie='Ryzyko przyjęte do wymiany systemu', "
                    "zmienil='admin', zmieniono=? WHERE id=?", (teraz_iso(), ids[1]))
        con.execute("UPDATE rejestr SET status='odroczona', walidacja='potwierdzona', termin='2020-02-01', uzasadnienie=NULL WHERE id=?", (ids[2],))
    d = raport_ksc.dane(1)
    assert d["od"] < d["do"] and len(d["trend"]) == 6
    assert ids[0] in [p["id"] for p in d["po_terminie"]] and ids[2] not in [p["id"] for p in d["po_terminie"]]
    assert ids[2] in [p["id"] for p in d["odroczone_po_terminie"]]
    dec = {p["id"]: p for p in d["decyzje"]}
    assert dec[ids[1]]["decyzja"] == "akceptacja ryzyka" and dec[ids[2]]["decyzja"] == "odroczenie"
    assert ids[2] in [p["id"] for p in d["decyzje_bez_uzasadnienia"]]
    zd = " ".join(raport_ksc.wnioski(d))
    assert "Po terminie naprawy jest" in zd and "bez osoby odpowiedzialnej" in zd and "bez uzasadnienia" in zd
    assert raport_ksc.popraw_okres("2026-12-31", "2026-01-01") == ("2026-01-01", "2026-12-31")
    assert raport_ksc.popraw_okres("zle", "") == raport_ksc.okres_domyslny()
    t = widz.get("/raport-ksc?od=2026-01-01&do=2026-12-31").text
    assert "Stan obsługi podatności" in t and "Ryzyko przyjęte do wymiany systemu" in t and "Decyzje o ryzyku" in t
    r = widz.get("/raport-ksc.pdf?od=2026-01-01&do=2026-12-31")
    assert r.status_code == 200 and r.content[:4] == b"%PDF" and "stan-podatnosci-" in r.headers["content-disposition"]
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='raport stanu podatności PDF'").fetchone()[0] >= 1


def test_wszystkie_projekty_zestawienie():
    """rc19: zbiorczy stan napraw tylko z projektów dostępnych dla konta, od najpilniejszego; CSV; przełączenie na raport."""
    from app import stan_organizacji
    from app.czas import teraz_iso
    admin = klient("admin")
    admin.post("/projekty", data={"nazwa": "Serwis drugi", "klient": "Urząd", "opis": "", "prefiksy": "", "csrf": admin.csrf})
    with baza() as con:
        p2 = con.execute("SELECT id FROM projekty WHERE nazwa='Serwis drugi'").fetchone()["id"]
        con.execute("INSERT INTO rejestr (wykryto, raport, cel, nazwa, plugin_id, ryzyko, pewnosc, url, metoda, parametr, "
                    "zmieniono, zmienil, projekt_id, status, walidacja, termin) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (teraz_iso(), "r", "https://drugi.test", "Pilne", "org-1", "Wysokie", "Wysoka", "https://drugi.test/x",
                     "GET", "", teraz_iso(), "test", p2, "otwarta", "potwierdzona", "2020-01-01"))
    t = admin.get("/organizacja").text
    assert "Serwis drugi" in t and "Wszystkie projekty" in t and ("Otwórz raport" if "ksc" in MODULY else "Otwórz rejestr") in t
    lista = [{"id": 1, "nazwa": "Domyślny"}, {"id": p2, "nazwa": "Serwis drugi"}]
    z = stan_organizacji.zestawienie(lista)
    assert z["projekty"][0]["id"] == p2 or z["projekty"][0]["pilnosc"] >= z["projekty"][1]["pilnosc"]
    drugi = next(w for w in z["projekty"] if w["id"] == p2)
    assert drugi["wysokie"] == 1 and drugi["po_terminie"] == 1 and len(drugi["trend"]) == 6
    assert z["suma"]["otwarte"] == sum(w["otwarte"] for w in z["projekty"])
    r = admin.get("/organizacja.csv")
    assert r.status_code == 200 and r.content.startswith("﻿".encode()) and "Serwis drugi" in r.content.decode("utf-8-sig")
    # przełączenie z zestawienia wraca na raport stanu podatności wybranego projektu
    r = admin.post("/projekt", data={"projekt": p2, "wroc_do": "/raport-ksc", "csrf": admin.csrf}, follow_redirects=False)
    assert r.headers["location"].endswith("/raport-ksc")
    admin.post("/projekt", data={"projekt": 1, "wroc_do": "/", "csrf": admin.csrf})
    # osoba z podglądem w jednym projekcie nie widzi drugiego ani pozycji menu
    widz = klient("widz")
    t = widz.get("/organizacja").text
    assert "Serwis drugi" not in t and 'href="/organizacja"' not in t


def test_rejestr_szkolen():
    """rc20: szkolenia z dowodem, domyślna ważność 12 miesięcy, stan ważności, uprawnienia, raport KSC i eksport danych."""
    import datetime as _dt
    import io as _io
    import zipfile as _zf
    from app import szkolenia
    oper, widz, admin = klient("oper"), klient("widz"), klient("admin")
    dzis = szkolenia.dzis()
    pola = {"osoba": "Anna Kowalska", "grupa": "kierownictwo", "rodzaj": "nis2-kierownictwo", "data": dzis, "prowadzacy": "Firma X"}
    assert widz.post("/szkolenia", data=dict(pola, csrf=widz.csrf)).status_code == 403
    jutro = (_dt.date.fromisoformat(dzis) + _dt.timedelta(days=1)).isoformat()
    assert "nie może być z przyszłości" in oper.post("/szkolenia", data=dict(pola, data=jutro, csrf=oper.csrf)).text
    assert "Wybierz grupę" in oper.post("/szkolenia", data=dict(pola, grupa="zla", csrf=oper.csrf)).text
    t = oper.post("/szkolenia", data=dict(pola, csrf=oper.csrf),
                  files={"dowod_plik": ("certyfikat.pdf", b"%PDF-1.4 certyfikat", "application/pdf")}).text
    assert "Szkolenie zapisane" in t
    stare = (_dt.date.fromisoformat(dzis) - _dt.timedelta(days=500)).isoformat()
    oper.post("/szkolenia", data={"osoba": "Jan Nowak", "grupa": "pracownicy", "rodzaj": "cyberhigiena", "data": stare, "csrf": oper.csrf})
    blisko = (_dt.date.fromisoformat(dzis) - _dt.timedelta(days=350)).isoformat()
    oper.post("/szkolenia", data={"osoba": "Ewa Zielińska", "grupa": "programisci", "rodzaj": "bezpieczne-programowanie",
                                  "data": blisko, "csrf": oper.csrf})
    w = {r["osoba"]: r for r in szkolenia.lista(1)}
    assert w["Anna Kowalska"]["stan"] == "ważne" and w["Anna Kowalska"]["waznosc"][:4] == str(int(dzis[:4]) + 1)
    assert w["Jan Nowak"]["stan"] == "wygasło" and w["Ewa Zielińska"]["stan"] == "wygasa wkrótce"
    assert szkolenia.stan("2020-02-29") == "wygasło" and szkolenia._plus_miesiace(_dt.date(2024, 2, 29), 12) == _dt.date(2025, 2, 28)
    p = szkolenia.podsumowanie(1)
    assert p["kierownictwo_nis2_wazne"] == 1 and p["grupy"]["pracownicy"]["wygaslo"] == 1 and p["grupy"]["programisci"]["wygasa"] == 1
    t = widz.get("/szkolenia").text
    assert "Anna Kowalska" in t and "Do odnowienia" in t and "certyfikat.pdf" in t and "Dodaj szkolenie" not in t
    sid = w["Anna Kowalska"]["id"]
    r = widz.get("/szkolenia/%d/dowod" % sid)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and "attachment" in r.headers["content-disposition"]
    if "ksc" in MODULY:  # raport KSC (moduł): część o szkoleniach i zdanie w podsumowaniu
        from app import raport_ksc
        d = raport_ksc.dane(1)
        assert "kierownictwo z ważnym szkoleniem z zarządzania ryzykiem 1 z 1" in " ".join(raport_ksc.wnioski(d))
        assert "Kierownictwo z ważnym szkoleniem" in widz.get("/raport-ksc").text
        assert widz.get("/raport-ksc.pdf").content[:4] == b"%PDF"
    # pełny eksport zawiera rejestr szkoleń z plikiem dowodu
    z = _zf.ZipFile(_io.BytesIO(admin.get("/eksport-danych.zip").content))
    assert "Anna Kowalska" in z.read("szkolenia.csv").decode("utf-8-sig")
    assert any(n.startswith("szkolenia/%d-" % sid) for n in z.namelist())
    # usuwa tylko administrator, wpis zostaje w dzienniku
    assert oper.post("/szkolenia/%d/usun" % sid, data={"csrf": oper.csrf}).status_code == 403
    assert "usunięty" in admin.post("/szkolenia/%d/usun" % sid, data={"csrf": admin.csrf}).text
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='szkolenie usunięte' AND obiekt=?", ("szkolenie %d" % sid,)).fetchone()[0] == 1


@wymaga("ksc")
def test_lekcje_powiazane_z_wynikami():
    """rc21: dopasowanie lekcji do reguły ZAP, CWE i CVE; lekcja przy pozycji; potwierdzenie zapisuje szkolenie z dowodem."""
    from app import lekcje, szkolenia
    assert lekcje.dopasuj("40012") == "xss" and lekcje.dopasuj("semgrep-oss:python.x", "CWE-89: SQL") == "sqli"
    assert lekcje.dopasuj("trivy:CVE-2024-1234", None, "lodash") == "biblioteki"
    assert lekcje.dopasuj("nuclei:abc", None, "Open Redirect detected") == "przekierowania" and lekcje.dopasuj("99999") is None
    for k, l in lekcje.LEKCJE.items():
        assert len(l["sekcje"]) == 3 and 0 <= l["poprawna"] < len(l["odpowiedzi"]) and l["reguly"] + l["cwe"], k
    with baza() as con:
        rid = con.execute("INSERT INTO rejestr (wykryto, projekt_id, nazwa, plugin_id, ryzyko, url, metoda, parametr, cwe) "
                          "VALUES ('2026-12-09T00:00:00+00:00', 1, 'Cross Site Scripting (Reflected)', '40012', 'Wysokie', 'http://lab/l', "
                          "'GET', 'q-lekcja', '79')").lastrowid
    widz = klient("widz")
    t = widz.get("/rejestr/%d" % rid).text
    assert "/lekcje/xss?pozycja=%d" % rid in t
    assert "Cross-Site Scripting (XSS)" in widz.get("/lekcje").text
    t = widz.get("/lekcje/xss?pozycja=%d" % rid).text
    assert "Pytanie kontrolne" in t and "textContent" in t
    assert widz.get("/lekcje/nie-ma").status_code == 404
    przed = len(szkolenia.lista(1))
    t = widz.post("/lekcje/xss", data={"odpowiedz": "2", "pozycja": rid, "csrf": widz.csrf}).text
    assert "To nie jest poprawna odpowiedź" in t and len(szkolenia.lista(1)) == przed
    t = widz.post("/lekcje/xss", data={"odpowiedz": "0", "grupa": "programisci", "pozycja": rid, "csrf": widz.csrf}).text
    assert "Lekcja potwierdzona" in t
    s = szkolenia.lista(1)[0]
    assert s["prowadzacy"] == "lekcja:xss" and s["rodzaj"] == "bezpieczne-programowanie" and s["dowod_plik"] and s["stan"] == "ważne"
    r = widz.get("/szkolenia/%d/dowod" % s["id"])
    assert "Lekcja: Cross-Site Scripting (XSS)" in r.content.decode() and "pozycja rejestru: %d" % rid in r.content.decode()
    assert "Lekcję potwierdzono" in widz.get("/lekcje/xss").text


def test_przeglad_bezpieczenstwa_rc22():
    """rc22: formuły w CSV, XML w UTF-16 i kolejność bramki CI."""
    from app import eksport, uslugi
    assert eksport.bez_formul("=HYPERLINK(1)") == "'=HYPERLINK(1)" and eksport.bez_formul(None) == "" and eksport.bez_formul("ok") == "ok"
    xml16 = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY x "y">]><issues/>'.encode("utf-16-le")
    with pytest.raises(uslugi.BladRaportu, match="UTF-8"):
        uslugi.importuj_raport_zap(xml16, "a.xml", 1, "test")
    with pytest.raises(uslugi.BladRaportu):
        uslugi.importuj_raport_zap(b"\xff\xfe" + xml16, "a.xml", 1, "test")
    adm = klient("admin")
    adm.post("/szkolenia", data={"osoba": "=cmd|' /C calc'!A0", "grupa": "it", "rodzaj": "inne", "data": "2026-01-02", "csrf": adm.csrf})
    import io as _io, zipfile as _zf
    z = _zf.ZipFile(_io.BytesIO(adm.get("/eksport-danych.zip").content))
    assert "'=cmd|" in z.read("szkolenia.csv").decode("utf-8-sig")


def test_rejestr_wedlug_reguly_i_ocena_zbiorcza():
    """1.0.2: widok według reguły, ocena zbiorcza (fałszywy alarm z uzasadnieniem), sortowanie, stronicowanie, menu eksportu."""
    with baza() as con:
        for i in range(3):
            con.execute("INSERT INTO rejestr (wykryto, projekt_id, nazwa, plugin_id, ryzyko, url, metoda, parametr) VALUES "
                        "('2026-12-09T00:00:00+00:00', 1, 'Grupa testowa UX', 'ux-1', 'Średnie', ?, 'GET', '')", ("http://lab/ux%d" % i,))
    oper, widz = klient("oper"), klient("widz")
    t = widz.get("/rejestr?widok=reguly").text
    assert "Grupa testowa UX" in t and "Według reguły" in t and "Oceń wszystkie" not in t
    assert widz.post("/rejestr/grupa", data={"plugin_id": "ux-1", "nazwa": "Grupa testowa UX", "walidacja": "potwierdzona",
                                             "csrf": widz.csrf}).status_code == 403
    t = oper.post("/rejestr/grupa", data={"plugin_id": "ux-1", "nazwa": "Grupa testowa UX", "walidacja": "fałszywy alarm",
                                          "csrf": oper.csrf}).text
    assert "wymaga uzasadnienia" in t
    t = oper.post("/rejestr/grupa", data={"plugin_id": "ux-1", "nazwa": "Grupa testowa UX", "walidacja": "potwierdzona",
                                          "odpowiedzialny": "Zespół UX", "termin": "2027-01-15", "csrf": oper.csrf}).text
    assert "Zmieniono 3 pozycji" in t
    with baza() as con:
        w = con.execute("SELECT walidacja, odpowiedzialny, termin, status FROM rejestr WHERE plugin_id='ux-1'").fetchall()
        assert all(r["walidacja"] == "potwierdzona" and r["odpowiedzialny"] == "Zespół UX" and r["status"] == "otwarta" for r in w)
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='zmiana pozycji rejestru (zbiorczo)'").fetchone()[0] >= 3
    t = oper.post("/rejestr/grupa", data={"plugin_id": "ux-1", "nazwa": "Grupa testowa UX", "walidacja": "potwierdzona", "csrf": oper.csrf}).text
    assert "Brak pozycji do zmiany" in t                      # domyślnie tylko „do oceny”
    t = widz.get("/rejestr?sort=termin").text
    assert 'aria-sort="ascending"' in t and "Arkusz XLSX" in t and ("Priorytety CVE" in t) == ("radar" in MODULY)
    assert widz.get("/rejestr?sort=zly").status_code == 200


def test_formularz_pozycji_pola_warunkowe():
    """1.0.3: uzasadnienie i dowód są polami warunkowymi (CSS :has), rzadkie pola w „Więcej pól”."""
    with baza() as con:
        rid = con.execute("INSERT INTO rejestr (wykryto, projekt_id, nazwa, plugin_id, ryzyko, url, metoda, parametr) VALUES "
                          "('2026-12-09T00:00:00+00:00', 1, 'Pola warunkowe', 'ux-2', 'Niskie', 'http://lab/p', 'GET', '')").lastrowid
    t = klient("oper").get("/rejestr/%d" % rid).text
    assert 'class="pion pozycja-form"' in t and 'id="dowod" class="warunkowe"' in t and 'id="uzasadnienie" class="warunkowe"' in t
    assert 'option value="fałszywy alarm"' in t and "Więcej pól" in t


def test_rejestr_polskie_nazwy_alertow():
    """1.0.3: rejestr pokazuje polską nazwę reguły ZAP (oryginał w podpowiedzi) i narzędzie przy pozycjach z importu."""
    with baza() as con:
        con.execute("INSERT INTO rejestr (wykryto, projekt_id, nazwa, plugin_id, ryzyko, url, metoda, parametr) VALUES "
                    "('2026-12-09T00:00:00+00:00', 1, 'Cookie No HttpOnly Flag', '10010', 'Niskie', 'http://lab/c', 'GET', 'sid')")
        con.execute("INSERT INTO rejestr (wykryto, projekt_id, nazwa, plugin_id, ryzyko, url, metoda, parametr) VALUES "
                    "('2026-12-09T00:00:00+00:00', 1, 'Biblioteka z CVE', 'trivy:CVE-2026-1', 'Wysokie', 'pkg:npm/x', '', '')")
    t = klient("widz").get("/rejestr?szukaj=HttpOnly").text
    assert "Ciasteczko bez flagi HttpOnly" in t and 'title="Cookie No HttpOnly Flag"' in t
    t = klient("widz").get("/rejestr?szukaj=Biblioteka+z+CVE").text
    assert 'class="znak narzedzie">trivy<' in t


@wymaga("dostepnosc")
def test_monitor_wcag_harmonogram_trend_zadania_retest_kontrakt():
    """1.1.0: monitor WCAG – zadania z naruszeń, retest automatyczny i ponowne otwarcie, trend, harmonogram, WCAG 2.2,
    raport okresowy i sekcja „dostepnosc” w gaptally-podsumowanie/1. Tylko wyniki syntetyczne (bez przeglądarki)."""
    import datetime as _dt
    from app import monitor_wcag, podsumowanie
    oper, widz = klient("oper"), klient("widz")
    teraz = _dt.datetime.now(_dt.timezone.utc)
    STAN.update({"skan": None, "spis": None, "wcag": None, "wcag_obraz": "sha256:" + "c" * 64})
    oper.get("/zakres")
    oper.post("/projekt", data={"projekt": 1, "csrf": oper.csrf})
    with baza() as con:
        con.execute("INSERT INTO zakresy (url, prefiks, wylaczenia, zapisal, zapisano, nazwa, projekt_id) VALUES (?,?,?,?,?,?,1)",
                    (URL, URL, "[]", "oper", teraz.isoformat(), "cel-monitor"))
        con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) "
                    "VALUES (?,?,?,?,?,?,?,?,1)", (URL, "pasywny", (teraz - _dt.timedelta(hours=1)).isoformat(),
                                                  (teraz + _dt.timedelta(days=30)).isoformat(), "WCAG-MON", "Anna", "admin", teraz.isoformat()))
        aid = con.execute("SELECT MAX(id) FROM autoryzacje").fetchone()[0]
    p1, p2 = URL + "m1", URL + "m2"

    def naruszenie(regula, waga, sel, liczba=1):
        return {"id": regula, "impact": waga, "help": "Opis " + regula, "helpUrl": None, "kryteria": ["1.1.1"], "liczba": liczba,
                "nodes": [{"target": [sel], "html": "<x>", "podsumowanie": "napraw"}]}

    def badanie(strony):
        _r = oper.post("/dostepnosc/start", data={"cel": "cel-monitor", "autoryzacja": aid, "adresy": p1 + "\n" + p2, "widok": "komputer",
                                             "csrf": oper.csrf})
        assert STAN.get("wcag"), re.findall(r"komunikat[^>]*>([^<]+)", _r.text)
        bid = STAN["wcag"]["badanie"]
        kat = os.path.join(TMP, "dostepnosc", "badanie-%d" % bid)
        os.makedirs(kat, exist_ok=True)
        with open(os.path.join(kat, "wynik.json"), "w", encoding="utf-8") as f:
            json.dump({"schemat": "gaptally-wcag/1", "strony": [{"nr": i + 1, "url": u, "naruszenia": n, "do_sprawdzenia": []}
                                                                for i, (u, n) in enumerate(strony)]}, f)
        STAN["wcag"].update({"status": "zakonczony", "kod": 0, "koniec": "2026-12-11T08:00:00Z"})
        oper.get("/dostepnosc")                       # synchronizacja: zapis wyniku i retest
        STAN["wcag"] = None
        return bid

    b1 = badanie([(p1, [naruszenie("image-alt", "critical", "img.a", 3), naruszenie("label", "serious", "#q")]),
                  (p2, [naruszenie("image-alt", "critical", "img.b")])])
    assert widz.post("/dostepnosc/%d/zadania" % b1, data={"csrf": widz.csrf}).status_code == 403
    t = oper.post("/dostepnosc/%d/zadania" % b1, data={"csrf": oper.csrf}).text
    assert "Utworzono 3 zadań" in t
    assert "Utworzono 0 zadań" in oper.post("/dostepnosc/%d/zadania" % b1, data={"csrf": oper.csrf}).text   # bez duplikatów
    with baza() as con:
        z = {r["klucz_wcag"]: r for r in con.execute("SELECT * FROM rejestr WHERE klucz_wcag IS NOT NULL AND cel='cel-monitor'")}
    k_alt1 = "image-alt|%s|komputer" % p1
    assert set(z) == {k_alt1, "label|%s|komputer" % p1, "image-alt|%s|komputer" % p2}
    assert z[k_alt1]["ryzyko"] == "Wysokie" and z[k_alt1]["plugin_id"] == "wcag:image-alt" and z[k_alt1]["parametr"] == "img.a (+2)"
    # badanie 2: image-alt na m1 naprawione → „nie wykryto ponownie”; trend: 1 ustąpione
    b2 = badanie([(p1, [naruszenie("label", "serious", "#q")]), (p2, [naruszenie("image-alt", "critical", "img.b")])])
    with baza() as con:
        r = con.execute("SELECT status, uwagi FROM rejestr WHERE klucz_wcag=?", (k_alt1,)).fetchone()
        assert r["status"] == "nie wykryto ponownie" and "Badanie WCAG %d" % b2 in r["uwagi"]
        assert con.execute("SELECT status FROM rejestr WHERE klucz_wcag=?", ("label|%s|komputer" % p1,)).fetchone()[0] == "otwarta"
    tr = monitor_wcag.trend(dostepnosc_pobierz(b2))
    assert tr == {"nowe": 0, "ustapione": 1, "powracajace": 0, "poprzednie_badanie": b1}
    # badanie 3: image-alt wraca → zadanie otwarte ponownie, trend: powracające
    b3 = badanie([(p1, [naruszenie("image-alt", "critical", "img.a"), naruszenie("label", "serious", "#q")]),
                  (p2, [naruszenie("image-alt", "critical", "img.b")])])
    with baza() as con:
        assert con.execute("SELECT status FROM rejestr WHERE klucz_wcag=?", (k_alt1,)).fetchone()[0] == "otwarta"
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='retest WCAG'").fetchone()[0] >= 2
    assert monitor_wcag.trend(dostepnosc_pobierz(b3))["powracajace"] == 1
    t = oper.get("/dostepnosc/%d" % b3).text
    assert "powracające 1" in t and "Utwórz zadania w rejestrze napraw" in t
    t = oper.get("/dostepnosc").text
    assert "Monitoring" in t and "Raport okresowy PDF" in t and "Brak włączonego harmonogramu" in t
    # sekcja kontraktu dla GRC
    d = podsumowanie.zbuduj(1, "stan")["dostepnosc"]
    assert set(d) == {"wersja_wcag", "poziom", "ostatnie_badanie", "naruszenia", "reguly_naruszone", "trend", "lista_kontrolna",
                      "zadania", "harmonogram", "ograniczenie"}
    assert d["ostatnie_badanie"]["id"] == b3 and d["ostatnie_badanie"]["koniec"].endswith("+00:00")
    assert d["naruszenia"]["krytyczne"] == 2 and d["naruszenia"]["powazne"] == 1 and d["reguly_naruszone"] == 2
    assert d["zadania"]["otwarte"] >= 3 and d["harmonogram"] == {"aktywny": False, "nastepne": None}
    assert "adres" not in json.dumps(d) and URL not in json.dumps(d)
    # harmonogram: start o wyznaczonej godzinie z autoryzacją ważną teraz, raz dziennie
    dzien = str(teraz.astimezone(_dt.timezone(_dt.timedelta(hours=1))).isoweekday())
    t = oper.post("/dostepnosc/harmonogram", data={"cel": "cel-monitor", "adresy": p1, "widok": "komputer", "dni": [dzien],
                                                   "godzina": "00:00", "zadania": "1", "csrf": oper.csrf}).text
    assert "Dodano harmonogram badań" in t
    assert "Wybierz co najmniej jeden dzień" in oper.post("/dostepnosc/harmonogram", data={
        "cel": "cel-monitor", "adresy": p1, "godzina": "06:00", "csrf": oper.csrf}).text
    assert "spoza prefiksu" in oper.post("/dostepnosc/harmonogram", data={
        "cel": "cel-monitor", "adresy": "http://obcy.example/", "dni": ["1"], "godzina": "06:00", "csrf": oper.csrf}).text
    nowe = monitor_wcag.harmonogram_krok(stan=dict(STAN))
    assert len(nowe) == 1
    b4 = dostepnosc_pobierz(nowe[0])
    assert b4["harmonogram_id"] and b4["uruchomil"].startswith("harmonogram WCAG")
    STAN["wcag"] = None
    assert monitor_wcag.harmonogram_krok(stan=dict(STAN)) == []          # ten dzień już obsłużony
    d = podsumowanie.zbuduj(1, "stan")["dostepnosc"]
    assert d["harmonogram"]["aktywny"] is True and d["harmonogram"]["nastepne"]
    # WCAG 2.2 na liście kontrolnej
    t = oper.post("/dostepnosc/standard", data={"standard": "2.2", "csrf": oper.csrf}).text
    assert "2.5.8 Rozmiar celu (minimum)" in t and "4.1.1 Poprawność" not in t and "WCAG 2.2 AA" in t
    assert podsumowanie.zbuduj(1, "stan")["dostepnosc"]["lista_kontrolna"]["kryteriow"] == 55
    oper.post("/dostepnosc/standard", data={"standard": "2.1", "csrf": oper.csrf})
    # raport okresowy
    r = widz.get("/dostepnosc/raport-okresowy.pdf")
    assert r.status_code == 200 and r.content[:4] == b"%PDF"
    assert widz.get("/dostepnosc/raport-okresowy.docx").content[:2] == b"PK"
    tekst = " ".join(str(x) for x in monitor_wcag.tresc_raportu_okresowego(1))
    assert "30–40%" in tekst and "image-alt" in tekst
    with baza() as con:
        con.execute("DELETE FROM harmonogram_wcag")


def dostepnosc_pobierz(bid):
    from app import dostepnosc
    return dostepnosc.pobierz(bid)


# ------------------------------------------------------------------ 1.2.0: moduły i rdzeń bez nich
@wymaga("asystent", "dostepnosc", "greenbone", "koordynator", "ksc", "radar", "rozpoznanie", "skanery")
def test_moduly_wbudowane_aktywne():
    from app import moduly, pomoc
    assert {m.id for m in moduly.AKTYWNE} == {"asystent", "dostepnosc", "greenbone", "koordynator", "ksc", "radar", "rozpoznanie", "skanery"}
    assert all(m.licencja == "LicenseRef-GapTally-Jedna-Instalacja" for m in moduly.AKTYWNE)
    assert {"dostepnosc", "radar", "rozpoznanie"} <= set(pomoc.TYTULY)
    assert moduly.cve_karta("CVE-2021-44228").startswith("https://radarpodatnosci.pl/")
    assert moduly.lekcja_dla("40018", None, "SQL Injection", None)[0]


def test_rdzen_dziala_bez_modulow():
    import subprocess
    skrypt = os.path.join(os.path.dirname(__file__), "rdzen_bez_modulow.py")
    w = subprocess.run([sys.executable, skrypt], capture_output=True, text=True, timeout=180,
                       env={k: v for k, v in os.environ.items() if not k.startswith("GTZ_")})
    assert w.returncode == 0, w.stdout[-2000:] + w.stderr[-4000:]
    assert "rdzeń bez modułów: OK" in w.stdout


# ------------------------------------------------------------------ 1.2.0: Greenbone i status „niezweryfikowane”
def _gb_xml(czas, status, wyniki, hosty, bledy=""):
    res = "".join('''<result id="r{i}"><name>{n}</name><host>{ip}<hostname>srv-{ip}</hostname></host><port>{port}</port>
<nvt oid="{oid}"><name>{n}</name><tags>summary=Opis {n}.|insight=Szczegóły.|solution=Zaktualizuj.|solution_type=VendorFix</tags>
<solution type="VendorFix">Zaktualizuj pakiet.</solution><refs><ref type="cve" id="CVE-2023-44487"/><ref type="url" id="https://example.org/a"/></refs></nvt>
<threat>{z}</threat><severity>{s}</severity><qod><value>80</value><type>remote_banner</type></qod><description>Wykryto: {n}</description></result>'''
                  .format(i=i, ip=ip, port=port, oid=oid, n=n, z=z, s=s) for i, (ip, port, oid, n, z, s) in enumerate(wyniki))
    hs = "".join("<host><ip>%s</ip></host>" % h for h in hosty)
    return ('''<?xml version="1.0" encoding="UTF-8"?>
<report id="x" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5" extension="xml" content_type="text/xml">
<report id="x"><gmp><version>22.4</version></gmp><scan_run_status>%s</scan_run_status><scan_start>%s</scan_start>
<results>%s</results>%s<errors>%s</errors></report></report>''' % (status, czas, res, hs, bledy)).encode()


def test_import_greenbone_xml_csv_i_retest_niezweryfikowane():
    oper = klient("oper")
    def importuj(nazwa, dane):
        return oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                         files={"plik": (nazwa, dane, "application/octet-stream")}).text
    W = [("10.9.0.5", "443/tcp", "1.3.6.1.4.1.25623.1.0.1", "HTTP/2 Rapid Reset", "High", "7.5"),
         ("10.9.0.5", "22/tcp", "1.3.6.1.4.1.25623.1.0.2", "Słaby szyfr SSH", "Medium", "5.3"),
         ("10.9.0.6", "general/tcp", "1.3.6.1.4.1.25623.1.0.3", "OS Detection", "Log", "0.0"),
         ("10.9.0.6", "80/tcp", "1.3.6.1.4.1.25623.1.0.4", "Fałszywy", "False Positive", "5.0"),
         ("10.9.0.7", "80/tcp", "1.3.6.1.4.1.25623.1.0.5", "Stary Apache", "High", "8.1")]
    t = importuj("gb.xml", _gb_xml("2026-12-16T09:00:00Z", "Done", W, ["10.9.0.5", "10.9.0.6", "10.9.0.7"]))
    assert "(Greenbone 22.4, 4 alertów, 4 wystąpień)" in t and "dodano 4 pozycji" in t
    with baza() as con:
        rr = {r["plugin_id"]: dict(r) for r in con.execute("SELECT * FROM rejestr WHERE plugin_id LIKE 'greenbone:%'")}
    h = rr["greenbone:1.3.6.1.4.1.25623.1.0.1"]
    assert h["ryzyko"] == "Wysokie" and h["url"] == "10.9.0.5 443/tcp" and h["cel"] == "10.9.0.5" and h["cve"] == "CVE-2023-44487"
    assert h["pewnosc"] == "Wysoka" and h["rozwiazanie"] == "Zaktualizuj pakiet." and "Opis HTTP/2 Rapid Reset." in h["opis"]
    assert rr["greenbone:1.3.6.1.4.1.25623.1.0.3"]["ryzyko"] == "Informacyjne" and "greenbone:1.3.6.1.4.1.25623.1.0.4" not in rr

    # B: przerwany skan bez żadnych wyników -> wszystko „niezweryfikowane”, nic nie zamknięte
    a = "2026-12-16-090000-zewnetrzny"
    importuj("gb-b.xml", _gb_xml("2026-12-17T09:00:00Z", "Interrupted", [], ["10.9.0.5"]))
    b = "2026-12-17-090000-zewnetrzny"
    p = uslugi.porownaj(a, b)
    assert p["retest_mozliwy"] and not p["kompletnosc_b"]["pelny"] and "Interrupted" in p["kompletnosc_b"]["powod"]
    assert "Raport B jest niepełny" in oper.get("/porownanie?a=%s&b=%s" % (a, b)).text
    w = uslugi.zapisz_retest(a, b, "test")
    assert w["nie_wykryto"] == [] and len(w["niezweryfikowane"]) == 4
    with baza() as con:
        assert {r["status"] for r in con.execute("SELECT status FROM rejestr WHERE plugin_id LIKE 'greenbone:%'")} == {"niezweryfikowane"}
        assert "nie potwierdzono" in con.execute("SELECT uwagi FROM rejestr WHERE id=?", (h["id"],)).fetchone()["uwagi"]

    # C: pełny skan: 10.9.0.5 bez Rapid Reset (naprawione), szyfr SSH nadal jest; 10.9.0.6 z błędem logowania;
    # 10.9.0.7 poza raportem (niedostępny) -> tylko Rapid Reset „nie wykryto ponownie”
    blad = '<error><host>10.9.0.6<asset asset_id=""/></host><port>22/tcp</port><description>SSH Login Failed</description></error>'
    importuj("gb-c.xml", _gb_xml("2026-12-18T09:00:00Z", "Done", [W[1]], ["10.9.0.5", "10.9.0.6"], blad))
    c = "2026-12-18-090000-zewnetrzny"
    assert "Raport A jest niepełny" in oper.get("/porownanie?a=%s&b=%s" % (b, c)).text
    w = uslugi.zapisz_retest(a, c, "test")   # porównanie z ostatnim pełnym raportem
    with baza() as con:
        st = {r["plugin_id"].rsplit(".", 1)[1]: r["status"] for r in con.execute("SELECT plugin_id, status FROM rejestr WHERE plugin_id LIKE 'greenbone:%'")}
    assert st == {"1": "nie wykryto ponownie", "2": "otwarta", "3": "niezweryfikowane", "5": "niezweryfikowane"}, st
    assert w["ponownie"] == [] and len(w["nie_wykryto"]) == 1  # 1.3.0: sam import raportu C otworzył pozycję 2 ponownie

    # CSV Results: ten sam format kolumn co GSA; ręczny powód niepełności przy reteście
    csv_t = ("IP,Hostname,Port,Port Protocol,CVSS,Severity,QoD,Solution Type,NVT Name,Summary,Specific Result,NVT OID,CVEs,"
             "Task ID,Task Name,Timestamp,Result ID,Impact,Solution,Affected Software/OS,Vulnerability Insight,"
             "Vulnerability Detection Method,Product Detection Result,BIDs,CERTs,Other References\n"
             '10.9.1.1,www,443,tcp,9.8,Critical,95,VendorFix,OpenSSL krytyczny,"Opis, z przecinkiem",wersja 1.0.2,'
             "1.3.6.1.4.1.25623.1.0.9,CVE-2022-3602,t,Zadanie,2026-12-19T10:00:00Z,r1,,Zaktualizuj OpenSSL.,,,,,,,\n")
    t = importuj("gb.csv", csv_t.encode())
    assert "(Greenbone, 1 alertów, 1 wystąpień)" in t
    with baza() as con:
        x = con.execute("SELECT * FROM rejestr WHERE plugin_id='greenbone:1.3.6.1.4.1.25623.1.0.9'").fetchone()
    assert x["ryzyko"] == "Wysokie" and x["url"] == "10.9.1.1 443/tcp" and x["cve"] == "CVE-2022-3602" and x["opis"] == "Opis, z przecinkiem"
    csv_b = csv_t.split("\n")[0] + "\n" + '10.9.1.1,www,,tcp,0.0,Log,80,,Host żyje,,,1.3.6.1.4.1.25623.1.0.10,,t,Zadanie,2026-12-20T10:00:00Z,r2,,,,,,,,,\n'
    importuj("gb2.csv", csv_b.encode())
    rap = sorted(g["rdzen"] for g in uslugi.lista_raportow(1) if g.get("format") == "greenbone" and g["rdzen"] > c)
    r = oper.post("/porownanie/retest", data={"csrf": oper.csrf, "a": rap[0], "b": rap[1], "niepelny": "błąd logowania skanera"})
    assert "1 niezweryfikowanych" in r.text
    with baza() as con:
        assert con.execute("SELECT status FROM rejestr WHERE id=?", (x["id"],)).fetchone()["status"] == "niezweryfikowane"
    assert importuj("zly.csv", b"a,b,c\n1,2,3\n").count("Greenbone/OpenVAS (XML, CSV)")


def test_raport_sla_miesieczny():
    from app import raport_sla
    from app.czas import STREFA, teraz_utc
    dzis = teraz_utc().astimezone(STREFA).date()
    def iso(dni):
        return (dt.datetime.combine(dzis - dt.timedelta(days=dni), dt.time(12)).replace(tzinfo=STREFA)).isoformat()
    with baza() as con:
        con.execute("INSERT INTO projekty (nazwa, klient, opis, prefiksy, utworzyl, utworzono) VALUES ('SLA test','','','[]','test',?)", (iso(0),))
        pid = con.execute("SELECT id FROM projekty WHERE nazwa='SLA test'").fetchone()["id"]
        dane = [  # (dni od wykrycia, ryzyko, cel, status, zamknięto dni temu, walidacja)
            (40, "Wysokie", "app-a", "otwarta", None, "potwierdzona"),          # po SLA (14)
            (5, "Wysokie", "app-a", "otwarta", None, "potwierdzona"),           # w SLA
            (50, "Średnie", "app-b", "niezweryfikowane", None, "potwierdzona"),  # po SLA (30), niezweryfikowana
            (20, "Wysokie", "app-b", "naprawiona", 0, "potwierdzona"),          # zamknięta po SLA
            (10, "Wysokie", "app-b", "naprawiona", 0, "potwierdzona"),          # zamknięta w SLA
            (60, "Wysokie", "app-c", "otwarta", None, "fałszywy alarm"),        # pominięta
            (200, "Informacyjne", "app-c", "otwarta", None, "do oceny")]       # bez SLA
        for i, (w, ryz, cel, st, zam, wal) in enumerate(dane):
            con.execute("INSERT INTO rejestr (wykryto, zamknieto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, status, walidacja, projekt_id) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (iso(w), iso(zam) if zam is not None else None, cel, "SLA %d" % i, "sla%d" % i,
                                                             ryz, "http://%s/%d" % (cel, i), "GET", "", st, wal, pid))
    d = raport_sla.dane(pid, "")
    L = d["licz"]
    assert L["Wysokie"]["otwarte"] == 2 and L["Wysokie"]["po_sla"] == 1 and L["Średnie"]["po_sla"] == 1
    assert L["Informacyjne"]["po_sla"] == 0 and d["razem"]["po_sla"] == 2 and d["razem"]["niezweryfikowane"] == 1
    if dzis.day >= 1:  # obie zamknięte dziś: jedna w SLA, jedna po
        assert L["Wysokie"]["zamkniete"] == 2 and L["Wysokie"]["zgodnosc"] == 50 and d["zamkniete_po_sla"] == 1
    assert [s["system"] for s in d["systemy"]][:2] == ["app-a", "app-b"] and d["przekroczenia"][0]["ryzyko"] == "Wysokie"
    assert len(d["trend"]) == 6 and d["trend"][-1]["po_sla"] == 2
    admin = klient("admin")
    admin.post("/projekt", data={"projekt": pid, "csrf": admin.csrf})
    t = admin.get("/raport-sla").text
    assert "Raport SLA" in t and "app-b" in t and "Przekroczenia SLA (2)" in t
    assert admin.get("/raport-sla.pdf").content[:4] == b"%PDF"
    c = admin.get("/raport-sla.csv")
    assert c.status_code == 200 and "Dni po SLA" in c.content.decode("utf-8-sig") and "SLA 0" in c.content.decode("utf-8-sig")
    assert "podaj liczbę dni" in admin.post("/raport-sla/ustawienia", data={"csrf": admin.csrf, "wysokie": "abc"}).text
    admin.post("/raport-sla/ustawienia", data={"csrf": admin.csrf, "wysokie": "60", "srednie": "30", "niskie": "90", "informacyjne": ""})
    assert raport_sla.dane(pid)["licz"]["Wysokie"]["po_sla"] == 0
    widz = klient("widz")
    assert widz.post("/raport-sla/ustawienia", data={"csrf": widz.csrf, "wysokie": "1"}).status_code == 403
    admin.post("/projekt", data={"projekt": 1, "csrf": admin.csrf})


def test_systemy_i_rola_wlasciciela_systemu():
    from app import zasoby
    assert zasoby.pasuje("https://bip.gmina.pl/", "https://bip.gmina.pl/a?x=1", "")
    assert zasoby.pasuje("10.0.1.", "10.0.1.7 443/tcp", "10.0.1.7") and not zasoby.pasuje("10.0.1.", "10.0.10.7 22", "")
    assert zasoby.pasuje("*.gmina.pl", "http://www.gmina.pl/", "") and zasoby.pasuje("scada-1", "", "scada-1")
    with baza() as con:
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES ('wlas','Wlas','podglad',?,0,'2026-01-01')",
                    (hash_hasla(HASLO),))
        uid = con.execute("SELECT id FROM uzytkownicy WHERE login='wlas'").fetchone()["id"]
        for i, (url, ryz) in enumerate((("https://bip-test.gmina.pl/a", "Wysokie"), ("https://bip-test.gmina.pl/b", "Niskie"),
                                        ("10.9.9.5 502/tcp", "Wysokie"))):
            con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, status, walidacja, projekt_id) "
                        "VALUES ('2026-12-01T10:00:00+00:00',?,?,?,?,?,'GET','','otwarta','potwierdzona',1)",
                        (url.split()[0], "Zasob %d" % i, "zas%d" % i, ryz, url))
        ids = [r["id"] for r in con.execute("SELECT id FROM rejestr WHERE plugin_id LIKE 'zas%' ORDER BY plugin_id")]
    admin, oper, widz = klient("admin"), klient("oper"), klient("widz")
    assert "Nazwa systemu" in oper.post("/zasoby", data={"csrf": oper.csrf, "nazwa": "x", "typ": "IT"}).text
    oper.post("/zasoby", data={"csrf": oper.csrf, "nazwa": "BIP test", "typ": "WWW", "wlasciciel_biz": "Sekretarz",
                               "wzorce": "https://bip-test.gmina.pl/"})
    oper.post("/zasoby", data={"csrf": oper.csrf, "nazwa": "SCADA test", "typ": "OT", "wzorce": "10.9.9."})
    z = {x["nazwa"]: x for x in zasoby.lista(1)}
    assert z["BIP test"]["pozycji"] == 2 and z["SCADA test"]["pozycji"] == 1 and z["SCADA test"]["typ"] == "OT"
    assert "BIP test" in oper.get("/zasoby").text and widz.get("/zasoby").status_code == 403
    assert oper.post("/zasoby/%d/wlasciciele" % z["BIP test"]["id"], data={"csrf": oper.csrf, "konto": uid}).status_code == 403
    admin.post("/projekty/1/czlonkowie", data={"csrf": admin.csrf, "uzytkownik": uid, "rola": "wlasciciel"})
    admin.post("/zasoby/%d/wlasciciele" % z["BIP test"]["id"], data={"csrf": admin.csrf, "konto": [str(uid)]})
    assert [k["login"] for k in zasoby.lista(1)[0]["wlasciciele"]] == ["wlas"]
    # ręczne przypisanie wygrywa z wzorcami
    oper.post("/rejestr/%d/zasob" % ids[1], data={"csrf": oper.csrf, "zasob": str(z["SCADA test"]["id"])})
    oper.post("/zasoby", data={"csrf": oper.csrf, "zid": z["BIP test"]["id"], "nazwa": "BIP test", "typ": "WWW", "wzorce": "https://bip-test.gmina.pl/"})
    with baza() as con:
        assert con.execute("SELECT zasob_id FROM rejestr WHERE id=?", (ids[1],)).fetchone()[0] == z["SCADA test"]["id"]
    oper.post("/rejestr/%d/zasob" % ids[1], data={"csrf": oper.csrf, "zasob": "auto"})
    w = klient("wlas")
    t = w.get("/rejestr").text
    assert "Zasob 0" in t and "Zasob 1" in t and "Zasob 2" not in t and "Skan" not in t.split("</nav>")[0]
    assert w.get("/rejestr/%d" % ids[2]).status_code == 404 and w.get("/rejestr/%d" % ids[0]).status_code == 200
    assert w.get("/skan").status_code == 403 and w.get("/zasoby").status_code == 403 and w.get("/rejestr.csv").status_code == 403
    assert w.get("/", follow_redirects=False).headers["location"] == "/rejestr"
    assert "Twoje systemy" in w.get("/raport-sla").text and w.get("/raport-sla.pdf").content[:4] == b"%PDF"
    assert "Zasob 2" not in w.get("/raport-sla.csv").content.decode("utf-8-sig")
    assert w.post("/rejestr/%d" % ids[0], data={"csrf": w.csrf, "walidacja": "potwierdzona", "status": "zamknięta"}).status_code == 403
    assert "co najmniej 10" in w.post("/rejestr/%d/naprawa" % ids[0], data={"csrf": w.csrf, "opis": "krótko"}).text
    w.post("/rejestr/%d/naprawa" % ids[0], data={"csrf": w.csrf, "opis": "Zaktualizowano bibliotekę formularzy", "planowany": "2099-01-31"})
    assert w.post("/rejestr/%d/naprawa" % ids[2], data={"csrf": w.csrf, "opis": "Cudza pozycja systemu"}).status_code == 404
    assert widz.post("/rejestr/%d/naprawa" % ids[1], data={"csrf": widz.csrf, "opis": "Podgląd nie zgłasza"}).status_code == 403
    with baza() as con:
        r = con.execute("SELECT status, uwagi FROM rejestr WHERE id=?", (ids[0],)).fetchone()
        assert r["status"] == "w naprawie" and "zgłoszenie naprawy (plan: 2099-01-31)" in r["uwagi"]
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='zgłoszenie naprawy'").fetchone()[0] == 1
    assert "SCADA test" in oper.get("/raport-sla").text
    oper.post("/zasoby/%d/usun" % z["SCADA test"]["id"], data={"csrf": oper.csrf})
    with baza() as con:
        assert con.execute("SELECT zasob_id FROM rejestr WHERE id=?", (ids[2],)).fetchone()[0] is None
        con.execute("DELETE FROM rejestr WHERE plugin_id LIKE 'zas%'")


def test_akceptacja_ryzyka_z_data_waznosci():
    from app.czas import STREFA, teraz_utc
    with baza() as con:
        con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, status, walidacja, projekt_id) "
                    "VALUES ('2026-12-01T10:00:00+00:00','x','Akc','akc1','Średnie','http://akc/1','GET','','otwarta','potwierdzona',1)")
        rid = con.execute("SELECT id FROM rejestr WHERE plugin_id='akc1'").fetchone()["id"]
    oper = klient("oper")
    dzis = teraz_utc().astimezone(STREFA).date()
    baza_f = {"csrf": oper.csrf, "walidacja": "potwierdzona", "status": "zaakceptowana", "uzasadnienie": "Decyzja kierownika z 1.12, system wycofywany"}
    assert "wymaga daty ważności" in oper.post("/rejestr/%d" % rid, data=baza_f).text
    assert "wymaga daty ważności" in oper.post("/rejestr/%d" % rid, data={**baza_f, "akceptacja_do": "2099-01-01"}).text
    do = (dzis + dt.timedelta(days=10)).isoformat()
    oper.post("/rejestr/%d" % rid, data={**baza_f, "akceptacja_do": do, "srodki_kompensacyjne": "Dostęp tylko z VPN"})
    with baza() as con:
        r = con.execute("SELECT status, akceptacja_do, srodki_kompensacyjne FROM rejestr WHERE id=?", (rid,)).fetchone()
    assert (r["status"], r["akceptacja_do"], r["srodki_kompensacyjne"]) == ("zaakceptowana", do, "Dostęp tylko z VPN")
    t = oper.get("/rejestr?akceptacje=1").text
    assert "Akceptacje do przeglądu" in t and "Akc" in t and "ważna do %s" % do in oper.get("/rejestr/%d" % rid).text
    poludnie = dt.datetime.combine(dzis, dt.time(12)).replace(tzinfo=STREFA)
    assert 1 in uslugi.akceptacje_krok(poludnie) and uslugi.akceptacje_krok(poludnie) == []  # przypomnienie raz dziennie
    with baza() as con:
        con.execute("UPDATE rejestr SET akceptacja_do=? WHERE id=?", ((dzis - dt.timedelta(days=1)).isoformat(), rid))
        con.execute("DELETE FROM przeglad_akceptacji")
    uslugi.akceptacje_krok(poludnie)
    with baza() as con:
        r = con.execute("SELECT status, zamknieto, uwagi FROM rejestr WHERE id=?", (rid,)).fetchone()
        assert r["status"] == "otwarta" and r["zamknieto"] is None and "akceptacja ryzyka wygasła" in r["uwagi"]
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='akceptacja ryzyka wygasła'").fetchone()[0] == 1
        con.execute("DELETE FROM rejestr WHERE id=?", (rid,))


def test_import_kampanii_gophish_zbiorczo():
    from app import szkolenia
    csv_gp = ("id,status,ip,latitude,longitude,send_date,reported,modified_date,email,first_name,last_name,position\n"
              "a,Email Sent,,0,0,2026-11-20T09:00:00Z,false,,jan@ex.pl,Jan,K,IT\n"
              "b,Email Opened,1.2.3.4,0,0,2026-11-20T09:01:00Z,true,,ola@ex.pl,Ola,N,HR\n"
              "c,Clicked Link,1.2.3.5,0,0,2026-11-20T09:02:00Z,false,,ewa@ex.pl,Ewa,M,HR\n"
              "d,Submitted Data,1.2.3.6,0,0,2026-11-21T09:02:00Z,false,,adam@ex.pl,Adam,P,IT\n"
              "e,Error,,0,0,,false,,zly@ex.pl,Z,L,IT\n").encode()
    lic = szkolenia.czytaj_gophish(csv_gp, "Listopad 2026.csv")
    assert (lic["wyslane"], lic["otwarte"], lic["klikniete"], lic["dane"], lic["zgloszone"], lic["bledy"]) == (4, 3, 2, 1, 1, 1)
    assert lic["data"] == "2026-11-20" and lic["nazwa"] == "Listopad 2026"
    podsum = json.dumps({"id": 3, "name": "Grudzień", "launch_date": "2026-12-02T08:00:00Z",
                         "stats": {"total": 50, "sent": 48, "opened": 30, "clicked": 9, "submitted_data": 3, "email_reported": 12, "error": 2}})
    assert szkolenia.czytaj_gophish(podsum.encode())["klikniete"] == 9
    for zly in (b"", b"a,b\n1,2\n", b'{"x":1}', json.dumps({"stats": {"sent": 2, "clicked": 5}}).encode()):
        try:
            szkolenia.czytaj_gophish(zly)
            raise AssertionError("powinien być błąd")
        except ValueError:
            pass
    oper, widz = klient("oper"), klient("widz")
    t = oper.post("/szkolenia/phishing", data={"csrf": oper.csrf, "grupa": "pracownicy"},
                  files={"plik": ("kampania.csv", csv_gp, "text/csv")}).text
    assert "wysłano 4, kliknięto 2, zgłoszono 1" in t and "Kampanie phishingowe" in t and "50%" in t
    assert "jan@ex.pl" not in t and "Adam" not in t
    with baza() as con:
        assert "jan@ex.pl" not in json.dumps([dict(r) for r in con.execute("SELECT * FROM kampanie_phishing")])
        kid = con.execute("SELECT id FROM kampanie_phishing ORDER BY id DESC").fetchone()["id"]
    assert widz.post("/szkolenia/phishing", data={"csrf": widz.csrf}, files={"plik": ("k.csv", csv_gp, "text/csv")}).status_code == 403
    assert oper.post("/szkolenia/phishing/%d/usun" % kid, data={"csrf": oper.csrf}).status_code == 403
    admin = klient("admin")
    admin.post("/szkolenia/phishing/%d/usun" % kid, data={"csrf": admin.csrf})
    assert szkolenia.kampanie(1) == []


def test_logowanie_ldap_active_directory(monkeypatch):
    from ldap3 import MOCK_SYNC, Connection, Server
    from app import ldap_ad
    serwer = Server("mock")
    c = Connection(serwer, user="cn=svc,dc=gmina,dc=local", password="svc-haslo", client_strategy=MOCK_SYNC)
    c.strategy.add_entry("cn=svc,dc=gmina,dc=local", {"userPassword": "svc-haslo", "objectClass": "person"})
    c.strategy.add_entry("cn=Anna Nowak,ou=it,dc=gmina,dc=local", {"objectClass": "user", "sAMAccountName": "anowak", "userPassword": "Domena-1",
                                                                 "displayName": "Anna Nowak", "mail": "anna@gmina.local",
                                                                 "memberOf": ["CN=GTZ-Operatorzy,OU=Grupy,DC=gmina,DC=local"]})
    c.strategy.add_entry("cn=Jan Bez,ou=it,dc=gmina,dc=local", {"objectClass": "user", "sAMAccountName": "jbez", "userPassword": "Domena-2",
                                                              "memberOf": ["CN=Inni,DC=gmina,DC=local"]})
    monkeypatch.setattr(ldap_ad, "_STRATEGIA", MOCK_SYNC)
    monkeypatch.setattr(ldap_ad, "_serwer", lambda k: serwer)
    for k, v in {"GTZ_LDAP_URL": "ldaps://dc1.gmina.local", "GTZ_LDAP_BAZA": "dc=gmina,dc=local", "GTZ_LDAP_KONTO": "cn=svc,dc=gmina,dc=local",
                 "GTZ_LDAP_HASLO": "svc-haslo", "GTZ_LDAP_OPERATOR": "GTZ-Operatorzy"}.items():
        monkeypatch.setenv(k, v)
    k = ldap_ad.konfig()
    assert k["blad"] is None and ldap_ad.uwierzytelnij(k, "anowak", "Domena-1")["rola"] == "operator"
    for login, haslo in (("anowak", ""), ("anowak", "zle"), ("a*)(uid=*", "x"), ("*", "Domena-1")):
        try:
            ldap_ad.uwierzytelnij(k, login, haslo)
            raise AssertionError("powinna być odmowa: %s" % login)
        except ldap_ad.BladLDAP as e:
            assert e.komunikat == ldap_ad.ZLE
    monkeypatch.setenv("GTZ_LDAP_URL", "ldap://dc1.gmina.local")
    assert "bez szyfrowania" in ldap_ad.konfig()["blad"]
    monkeypatch.setenv("GTZ_LDAP_URL", "ldaps://dc1.gmina.local")

    def zaloguj(login, haslo):
        cl = TestClient(app)
        csrf = re.search(r'name="csrf" value="([^"]+)"', cl.get("/logowanie").text).group(1)
        return cl, cl.post("/logowanie", data={"login": login, "haslo": haslo, "csrf": csrf}, follow_redirects=False)
    cl, r = zaloguj("anowak", "Domena-1")
    assert r.status_code == 303 and r.headers["location"] == "/"
    with baza() as con:
        u = con.execute("SELECT * FROM uzytkownicy WHERE sso_id='anowak'").fetchone()
        assert u["rola"] == "operator" and u["email"] == "anna@gmina.local" and u["sso_podmiot"].startswith("ldap|cn=anna nowak")
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='logowanie' AND szczegoly LIKE '%LDAP (Active Directory)%'").fetchone()[0] == 1
    assert "Konto domenowe (Active Directory)" in TestClient(app).get("/logowanie").text
    _, r = zaloguj("jbez", "Domena-2")
    assert "nie ma dostępu" in TestClient(app).get("/logowanie").text or r.status_code == 303
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM uzytkownicy WHERE sso_id='jbez'").fetchone()[0] == 0
    _, r = zaloguj("oper", HASLO)  # konto z hasłem lokalnym nadal loguje się lokalnie
    assert r.headers["location"] == "/"
    with baza() as con:
        con.execute("DELETE FROM uzytkownicy WHERE sso_id='anowak'")


def test_govtech_t01_t06_obserwacje_pokrycie_i_ponowne_otwarcie():
    """GovTech T01–T06 na danych syntetycznych: obserwacje, niezweryfikowane z przyczyną, zamknięcie z dowodem pokrycia,
    ponowne otwarcie z historią."""
    oper = klient("oper")
    def importuj(nazwa, dane):
        return oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                         files={"plik": (nazwa, dane, "application/octet-stream")}).text
    W = [("10.8.0.5", "443/tcp", "1.3.6.1.4.1.25623.1.0.81", "Synt. TLS", "High", "7.5"),
         ("10.8.0.6", "22/tcp", "1.3.6.1.4.1.25623.1.0.82", "Synt. SSH", "Medium", "5.3")]
    importuj("t-a.xml", _gb_xml("2027-01-04T09:00:00Z", "Done", W, ["10.8.0.5", "10.8.0.6"]))
    a = "2027-01-04-090000-zewnetrzny"
    # T01: ten sam wynik w kolejnym skanie = jedna pozycja, dwie obserwacje; ten sam raport drugi raz nic nie dubluje
    importuj("t-b.xml", _gb_xml("2027-01-05T09:00:00Z", "Done", W, ["10.8.0.5", "10.8.0.6"]))
    b = "2027-01-05-090000-zewnetrzny"
    uslugi.importuj_do_rejestru(b, None, 0, "test", 1)
    with baza() as con:
        ids = {r["plugin_id"][-2:]: r["id"] for r in con.execute("SELECT id, plugin_id FROM rejestr WHERE plugin_id LIKE 'greenbone:%.8_'")}
        assert len(ids) == 2
        assert con.execute("SELECT COUNT(*) FROM obserwacje WHERE rejestr_id=? AND wynik='wykryto'", (ids["81"],)).fetchone()[0] == 2
    # T02 + T03: host 10.8.0.6 niedostępny, 10.8.0.5 z błędem logowania -> niezweryfikowane z przyczyną, dowód zostaje
    blad = '<error><host>10.8.0.5<asset asset_id=""/></host><port>443/tcp</port><description>Authentication failed</description></error>'
    importuj("t-c.xml", _gb_xml("2027-01-06T09:00:00Z", "Done", [], ["10.8.0.5"], blad))
    c = "2027-01-06-090000-zewnetrzny"
    w = uslugi.zapisz_retest(b, c, "test")
    assert sorted(w["niezweryfikowane"]) == sorted(ids.values()) and w["nie_wykryto"] == []
    with baza() as con:
        r81, r82 = (dict(con.execute("SELECT * FROM rejestr WHERE id=?", (ids[k],)).fetchone()) for k in ("81", "82"))
    assert "Authentication failed" in r81["przyczyna"] and "poza raportem B" in r82["przyczyna"] and r81["dowod"]
    t = oper.get("/rejestr/%d" % ids["82"]).text
    assert "Niezweryfikowane:" in t and "poza raportem B" in t and "Historia obserwacji" in t
    # T04: zmiana zakresu i wyłączony test w przebiegu panelu
    komp = {"pelny": True, "hosty": None, "bledy": {}, "prefiks": "https://app.test/a/", "wylaczenia": ["^https://app.test/a/admin.*"],
            "reguly_off": {"40012"}}
    assert "poza zakresem" in uslugi._powod_niezweryfikowania({"url": "https://app.test/b/x", "plugin_id": "1"}, komp, "")
    assert "wyłączony z zakresu" in uslugi._powod_niezweryfikowania({"url": "https://app.test/a/admin/1", "plugin_id": "1"}, komp, "")
    assert "wyłączona w skanie B" in uslugi._powod_niezweryfikowania({"url": "https://app.test/a/x", "plugin_id": "40012"}, komp, "")
    assert uslugi._powod_niezweryfikowania({"url": "https://app.test/a/x", "plugin_id": "1"}, komp, "") is None
    from app import plany
    assert plany.reguly_wylaczone("jobs:\n- type: activeScan\n  policyDefinition:\n    rules:\n    - {id: 40012, threshold: 'off'}\n"
                                  "    - {id: 10, threshold: medium}\n") == [40012]
    # T05: pełny, porównywalny retest bez wykrycia -> dopiero wtedy zamknięcie bez ręcznego potwierdzenia pokrycia
    pola = {"csrf": oper.csrf, "walidacja": "potwierdzona", "status": "naprawiona", "dowod_naprawy": "Aktualizacja biblioteki TLS",
            "dowod_zatwierdzil": "Kierownik IT", "dowod_zakres": "retest Greenbone", "dowod_data": "2027-01-07"}
    assert "potwierdzenie pokrycia" in oper.post("/rejestr/%d" % ids["81"], data=pola).text
    importuj("t-d.xml", _gb_xml("2027-01-07T09:00:00Z", "Done", [W[1]], ["10.8.0.5", "10.8.0.6"]))
    d = "2027-01-07-090000-zewnetrzny"
    w = uslugi.zapisz_retest(b, d, "test")
    assert w["nie_wykryto"] == [ids["81"]]
    assert uslugi.pokrycie_retestem(ids["81"])["raport"] == d
    assert "Pozycja %d zapisana" % ids["81"] in oper.post("/rejestr/%d" % ids["81"], data=pola).text
    # T06: ponowne wykrycie po zamknięciu -> otwarta, historia zachowana; stary raport nie cofa zamknięcia
    uslugi.importuj_do_rejestru(a, None, 0, "test", 1)
    with baza() as con:
        assert con.execute("SELECT status FROM rejestr WHERE id=?", (ids["81"],)).fetchone()["status"] == "naprawiona"
    importuj("t-e.xml", _gb_xml("2027-01-09T09:00:00Z", "Done", W, ["10.8.0.5", "10.8.0.6"]))
    with baza() as con:
        r = con.execute("SELECT status, zamknieto FROM rejestr WHERE id=?", (ids["81"],)).fetchone()
        assert r["status"] == "otwarta" and r["zamknieto"] is None
    wyniki = [o["wynik"] for o in uslugi.historia(ids["81"])]
    assert wyniki == ["wykryto", "wykryto", "niezweryfikowane", "nie wykryto", "zamknięto", "wykryto", "ponownie otwarto"], wyniki
    assert uslugi.pokrycie_retestem(ids["81"]) is None
    with baza() as con:
        con.execute("DELETE FROM rejestr WHERE id IN (%s)" % ",".join(str(i) for i in ids.values()))


def test_podsumowanie_niesie_niezweryfikowane_bez_adresow():
    from app import podsumowanie
    with baza() as con:
        con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, status, walidacja, przyczyna, projekt_id) "
                    "VALUES ('2026-12-01T10:00:00+00:00','10.7.0.1','Nz','nz1','Wysokie','10.7.0.1 22/tcp','','','niezweryfikowane',"
                    "'potwierdzona','host 10.7.0.1 poza raportem B (niedostępny albo zmiana zakresu)',1)")
    d = podsumowanie.zbuduj(1, "ustalenia")
    assert d["rejestr"]["niezweryfikowane"]["Wysokie"] >= 1 and d["rejestr"]["wedlug_statusu"]["niezweryfikowane"] >= 1
    x = next(u for u in d["ustalenia"] if u["plugin_id"] == "nz1")
    assert x["przyczyna_niezweryfikowania"] == "host niedostępny" and "10.7.0.1" not in json.dumps(d["ustalenia"])
    with baza() as con:
        con.execute("DELETE FROM rejestr WHERE plugin_id='nz1'")


def test_govtech_t07_eksport_siem_ponowienie_bez_utraty(monkeypatch):
    from app import monitoring, siem
    from app.czas import teraz_utc
    from app.bezpieczenstwo import zapisz_dziennik
    monkeypatch.setenv("GTZ_SIEM_URL", "https://siem.test/odbior")
    monkeypatch.setenv("GTZ_SIEM_TOKEN", "t" * 40)
    monkeypatch.setenv("GTZ_WEZEL", "wezel-test")
    with baza() as con:
        con.execute("DELETE FROM siem_stan")
    odebrane, awaria = [], {"tak": False}
    def nadawca(k, zd):
        if awaria["tak"]:
            raise OSError("odbiornik niedostępny")
        odebrane.extend(zd)
    monkeypatch.setitem(siem.NADAWCY, "https", nadawca)
    teraz = teraz_utc()
    assert siem.krok(teraz) == 0  # pierwszy obieg: kursor na końcu dziennika (GTZ_SIEM_OD=teraz)
    zapisz_dziennik(None, "logowanie", "anna", {"haslo": "Tajne-1", "token": "abc", "metoda": "LDAP"}, uzytkownik="anna")
    zapisz_dziennik(None, "zmiana w rejestrze", "pozycja 1", "Authorization: Bearer abcdefghijkl", uzytkownik="oper")
    assert siem.krok(teraz) == 2
    z = odebrane[0]
    assert z["schemat"] == "gaptally-zdarzenie/1" and z["kategoria"] == "uwierzytelnienie" and z["wezel"] == "wezel-test"
    assert z["szczegoly"] == {"haslo": "[usunięto]", "token": "[usunięto]", "metoda": "LDAP"} and "abcdefghijkl" not in json.dumps(odebrane)
    assert set(z) <= {"schemat", "id", "numer", "czas", "wezel", "zrodlo", "kategoria", "akcja", "wynik", "waga", "obiekt", "uzytkownik", "ip", "szczegoly"}
    # awaria odbiornika: kursor stoi, alarm w monitoringu, ponowienie po odstępie
    awaria["tak"] = True
    zapisz_dziennik(None, "odmowa dostępu", "/skan", "x", "odmowa", uzytkownik="widz")
    assert siem.krok(teraz) == 0 and siem.stan()["zaleglosc"] == 1 and siem.stan()["bledy_z_rzedu"] == 1
    kontrola = next(x for x in monitoring.kontrole("t") if x["klucz"] == "siem")
    assert kontrola["stan"] == "błąd" and "nie giną" in kontrola["opis"]
    awaria["tak"] = False
    assert siem.krok(teraz) == 0  # przed upływem odstępu bez próby
    assert siem.krok(teraz + dt.timedelta(seconds=31)) == 1
    ids = [x["id"] for x in odebrane]
    assert len(ids) == len(set(ids)) == 3 and odebrane[-1]["waga"] == "ostrzeżenie"
    # stabilne id: to samo zdarzenie ma to samo id przy ponownym zbudowaniu
    with baza() as con:
        w = con.execute("SELECT * FROM dziennik WHERE id=?", (odebrane[0]["numer"],)).fetchone()
    assert siem.zdarzenie(w, "wezel-test")["id"] == odebrane[0]["id"]
    assert next(x for x in monitoring.kontrole("t") if x["klucz"] == "siem")["stan"] == "ok"
    monkeypatch.setenv("GTZ_SIEM_URL", "http://siem.test/")
    assert siem.konfig()["blad"] and siem.krok() == 0


def test_govtech_t08_swiezosc_silnikow_alarm(monkeypatch):
    from app import monitoring
    from app.czas import teraz_utc
    stare = (teraz_utc() - dt.timedelta(days=90)).isoformat()
    with baza() as con:
        con.execute("INSERT INTO wersje (czas, zdarzenie, biezacy, uwagi, wykonal) VALUES (?, 'aktualizacja (przełączenie)', 'sha256:x', '', 'test')", (stare,))
        con.execute("INSERT INTO raporty_zewnetrzne (rdzen, projekt_id, nazwa_pliku, format, sha256, alerty, zaimportowal, zaimportowano) "
                    "VALUES ('2026-09-01-000000-zewnetrzny', 1, 'gb.xml', 'greenbone', 'f'||hex(randomblob(8)), 0, 'test', ?)", (stare,))
    k = {x["klucz"]: x for x in monitoring.kontrole("t")}
    assert k["swiezosc_zap"]["stan"] == "uwaga" and "nieaktualne" in k["swiezosc_zap"]["opis"]
    assert k["swiezosc_greenbone"]["stan"] == "ok"  # w bazie są też świeże raporty z innych testów
    monkeypatch.setenv("GTZ_GREENBONE_MAKS_DNI", "-1")
    assert next(x for x in monitoring.kontrole("t") if x["klucz"] == "swiezosc_greenbone")["stan"] == "uwaga"
    with baza() as con:
        con.execute("DELETE FROM wersje WHERE wykonal='test' AND czas=?", (stare,))
        con.execute("DELETE FROM raporty_zewnetrzne WHERE rdzen='2026-09-01-000000-zewnetrzny'")


def test_stopka_odnosnik_do_kodu_zrodlowego_agpl():
    t = klient("widz").get("/rejestr").text
    assert "kod źródłowy rdzenia (AGPL-3.0)" in t and 'href="https://github.com/' in t


def test_podsumowanie_sla_i_systemy_dla_grc():
    from app import podsumowanie
    with baza() as con:
        con.execute("INSERT INTO zasoby (projekt_id, nazwa, typ, wlasciciel_biz, wzorce) VALUES (1, 'SCADA wodociągu', 'OT', 'Kierownik stacji', '[\"10.77.0.\"]')")
        zid = con.execute("SELECT id FROM zasoby WHERE nazwa='SCADA wodociągu'").fetchone()["id"]
        con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, status, walidacja, projekt_id) "
                    "VALUES ('2026-10-01T10:00:00+00:00','10.77.0.5','Stary Modbus','grc1','Wysokie','10.77.0.5 502/tcp','','','otwarta','potwierdzona',1)")
    d = podsumowanie.zbuduj(1, "stan")
    s = next(x for x in d["zasoby"]["systemy"] if x["id"] == zid)
    assert s["typ"] == "OT" and s["otwarte"]["Wysokie"] == 1 and s["kandydat_ryzyka"] and s["po_sla"] >= 1
    assert "wlasciciel_biznesowy" not in s and "10.77" not in json.dumps(d["zasoby"]) + json.dumps(d["sla"])
    assert d["sla"]["dni"]["Wysokie"] and set(d["sla"]["wedlug_ryzyka"]) == {"Wysokie", "Średnie", "Niskie", "Informacyjne"}
    d = podsumowanie.zbuduj(1, "ustalenia")
    assert next(x for x in d["zasoby"]["systemy"] if x["id"] == zid)["wlasciciel_biznesowy"] == "Kierownik stacji"
    assert next(u for u in d["ustalenia"] if u["plugin_id"] == "grc1")["zasob_id"] == zid
    with baza() as con:
        con.execute("DELETE FROM rejestr WHERE plugin_id='grc1'")
        con.execute("DELETE FROM zasoby WHERE id=?", (zid,))


@wymaga("koordynator")
def test_panel_koordynatora_odbior_i_wspolny_sla():
    import hashlib as _h
    import hmac as _hm
    from app import koordynator, monitoring, podsumowanie
    admin, widz = klient("admin"), klient("widz")
    assert widz.get("/koordynator").status_code == 403
    t = admin.post("/koordynator/jednostki", data={"nazwa": "Wodociągi", "wezel": "wodociagi", "csrf": admin.csrf}).text
    token = re.search(r'value="([A-Za-z0-9_-]{40,})" size="50" aria-label="Klucz jednostki"', t).group(1)
    assert "GTZ_KONSOLA_TOKEN" in t
    with baza() as con:
        assert token not in con.execute("SELECT token FROM jednostki WHERE wezel='wodociagi'").fetchone()["token"]  # zaszyfrowany
    admin.post("/koordynator/jednostki", data={"nazwa": "Ciepłownia", "wezel": "cieplo", "csrf": admin.csrf})
    # podsumowanie węzła „wodociagi” (zbudowane przez ten sam panel, z podmienionym węzłem)
    d = podsumowanie.zbuduj(1, "stan")
    d["wezel"]["id"] = "wodociagi"
    d["rejestr"]["otwarte"]["Wysokie"] = 3
    d["sla"]["wedlug_ryzyka"]["Wysokie"].update({"po_sla": 2, "zamkniete": 4, "zamkniete_w_sla": 3})
    dane = podsumowanie.tresc(d)
    ok_h = {"X-Gaptally-Kontrakt": "gaptally-podsumowanie/1", "X-Gaptally-Wezel": "wodociagi",
            "X-Gaptally-Podpis": "sha256=" + _hm.new(token.encode(), dane, _h.sha256).hexdigest(), "Content-Type": "application/json"}
    anon = TestClient(app)
    assert anon.post("/api/konsola/podsumowanie", content=dane, headers=dict(ok_h, **{"X-Gaptally-Podpis": "sha256=" + "0" * 64})).status_code == 401
    assert anon.post("/api/konsola/podsumowanie", content=dane, headers=dict(ok_h, **{"X-Gaptally-Wezel": "cieplo"})).status_code == 401
    r = anon.post("/api/konsola/podsumowanie", content=dane, headers=ok_h)
    assert r.status_code == 200 and r.json()["zapisano"] is True
    # starsze podsumowanie nie nadpisuje nowszego
    d2 = json.loads(dane)
    d2["utworzono"] = "2020-01-01T00:00:00+00:00"
    d2["rejestr"]["otwarte"]["Wysokie"] = 99
    dane2 = podsumowanie.tresc(d2)
    r = anon.post("/api/konsola/podsumowanie", content=dane2, headers=dict(ok_h, **{"X-Gaptally-Podpis": "sha256=" + _hm.new(token.encode(), dane2, _h.sha256).hexdigest()}))
    assert r.status_code == 200 and r.json()["zapisano"] is False
    z = koordynator.zestawienie()
    w = next(j for j in z["jednostki"] if j["wezel"] == "wodociagi")
    assert w["otwarte"]["Wysokie"] == 3 and w["po_sla"]["Wysokie"] == 2 and w["stan"] == "ok"
    assert next(j for j in z["jednostki"] if j["wezel"] == "cieplo")["stan"] == "brak danych"
    assert z["jednostki"][0]["wezel"] == "cieplo"  # najpierw jednostka bez danych
    k = next(x for x in monitoring.kontrole("t") if x["klucz"] == "koordynator")
    assert k["stan"] == "uwaga" and "Ciepłownia" in k["opis"]
    t = admin.get("/koordynator").text
    assert "Wodociągi" in t and "brak danych" in t and token not in t
    assert admin.get("/koordynator.pdf").content[:4] == b"%PDF" and "Wodociągi" in admin.get("/koordynator.csv").content.decode("utf-8-sig")
    jid = next(j["id"] for j in koordynator.jednostki() if j["wezel"] == "cieplo")
    admin.post("/koordynator/jednostki/%d/usun" % jid, data={"csrf": admin.csrf})
    assert all(j["wezel"] != "cieplo" for j in koordynator.jednostki())
    with baza() as con:
        assert con.execute("SELECT COUNT(*) FROM dziennik WHERE akcja='odmowa podsumowania jednostki'").fetchone()[0] >= 2


@wymaga("greenbone")
def test_skany_greenbone_z_panelu_autoryzacja_import_retest(monkeypatch):
    import socketserver as _ss
    from xml.etree import ElementTree as ET
    from app import greenbone_zadania as gz, monitoring
    from app.czas import teraz_utc
    TASK, TGT = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    R1, R2, R3 = ("99999999-0000-0000-0000-00000000000%d" % i for i in (1, 2, 3))
    S = {"stan": "Done", "hosty": "10.66.0.5, 10.66.0.6", "raporty": {}, "starty": 0, "stopy": 0, "rid": [R1, R2, R3],
         "ostatni": "", "feed": "202612110600"}

    def odp(el):
        tag = el.tag
        if tag == "authenticate":
            ok = el.findtext("credentials/username") == "gtz" and el.findtext("credentials/password") == "tajne"
            return '<authenticate_response status="%s" status_text="x"/>' % ("200" if ok else "400")
        if tag == "get_tasks":
            return ('<get_tasks_response status="200"><task id="%s"><name>Serwery wodociągu</name><status>%s</status><progress>-1</progress>'
                    '<target id="%s"/><last_report><report id="%s"/></last_report></task></get_tasks_response>' % (TASK, S["stan"], TGT, S["ostatni"]))
        if tag == "get_targets":
            return '<get_targets_response status="200"><target id="%s"><hosts>%s</hosts><exclude_hosts/></target></get_targets_response>' % (TGT, S["hosty"])
        if tag == "start_task":
            S["starty"] += 1
            S["stan"], S["ostatni"] = "Running", S["rid"].pop(0)
            return '<start_task_response status="202"><report_id>%s</report_id></start_task_response>' % S["ostatni"]
        if tag == "stop_task":
            S["stopy"] += 1
            S["stan"] = "Stopped"
            return '<stop_task_response status="202"/>'
        if tag == "get_reports":
            tresc = S["raporty"][el.get("report_id")].decode().split("?>", 1)[1]
            return '<get_reports_response status="200" status_text="OK">%s</get_reports_response>' % tresc
        if tag == "get_feeds":
            return '<get_feeds_response status="200"><feed><type>NVT</type><name>Greenbone Community Feed</name><version>%s</version></feed></get_feeds_response>' % S["feed"]
        return '<%s_response status="400" status_text="nieznane"/>' % tag

    class Gvmd(_ss.StreamRequestHandler):
        def handle(self):
            while True:
                p, g = ET.XMLPullParser(events=("start", "end")), 0
                while True:
                    ch = self.request.recv(65536)
                    if not ch:
                        return
                    p.feed(ch)
                    gotowe = None
                    for ev, el in p.read_events():
                        g += 1 if ev == "start" else -1
                        if ev == "end" and g == 0:
                            gotowe = el
                    if gotowe is not None:
                        self.request.sendall(odp(gotowe).encode())
                        break

    srv = _ss.ThreadingTCPServer(("127.0.0.1", 0), Gvmd)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("GTZ_GREENBONE_URL", "tcp://127.0.0.1:%d" % srv.server_address[1])
    monkeypatch.setenv("GTZ_GREENBONE_BEZ_TLS", "1")
    monkeypatch.setenv("GTZ_GREENBONE_LOGIN", "gtz")
    monkeypatch.setenv("GTZ_GREENBONE_HASLO", "tajne")
    teraz = teraz_utc()
    with baza() as con:
        for cel, tryb in (("10.66.0.0/24", "aktywny"), ("10.66.0.0/24", "pasywny")):
            con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) VALUES (?,?,?,?,?,?,?,?,1)",
                        (cel, tryb, (teraz - dt.timedelta(hours=1)).isoformat(), (teraz + dt.timedelta(hours=3)).isoformat(), "z.pdf", "Wójt", "admin", teraz.isoformat()))
        akt, pas = [r["id"] for r in con.execute("SELECT id FROM autoryzacje WHERE cel='10.66.0.0/24' ORDER BY id DESC LIMIT 2")][::-1]
    oper, widz = klient("oper"), klient("widz")
    assert "Serwery wodociągu" in oper.get("/greenbone").text
    assert widz.post("/greenbone/zadania", data={"task_id": TASK, "autoryzacja": akt, "csrf": widz.csrf}).status_code == 403
    oper.post("/greenbone/zadania", data={"task_id": TASK, "autoryzacja": pas, "co_dni": "7", "godzina": "03:00", "csrf": oper.csrf})
    z = gz.lista(1)[0]
    assert z["hosty"] == "10.66.0.5, 10.66.0.6" and z["nastepny"]
    # autoryzacja pasywna i host spoza celu: bez startu
    assert "wymaga autoryzacji skanu aktywnego" in oper.post("/greenbone/zadania/%d/start" % z["id"], data={"csrf": oper.csrf}).text
    with baza() as con:
        con.execute("UPDATE greenbone_zadania SET autoryzacja_id=? WHERE id=?", (akt, z["id"]))
    S["hosty"] = "10.66.0.5, 10.77.0.1"
    assert "spoza celu autoryzacji" in oper.post("/greenbone/zadania/%d/start" % z["id"], data={"csrf": oper.csrf}).text
    S["hosty"] = "10.66.0.0/28"
    assert S["starty"] == 0
    # pierwszy skan: start, koniec, import do rejestru
    oper.post("/greenbone/zadania/%d/start" % z["id"], data={"csrf": oper.csrf})
    assert S["starty"] == 1 and gz.lista(1)[0]["stan"] == "uruchomione"
    W = [("10.66.0.5", "443/tcp", "1.3.6.1.4.1.25623.1.99.1", "Stary OpenSSL", "High", "7.5"),
         ("10.66.0.6", "22/tcp", "1.3.6.1.4.1.25623.1.99.2", "SSH z hasłem", "Medium", "5.0")]
    S["raporty"][R1] = _gb_xml("2026-12-20T09:00:00Z", "Done", W, ["10.66.0.5", "10.66.0.6"])
    S["stan"] = "Done"
    assert gz.krok(wymus=True) and gz.lista(1)[0]["stan"] == "bezczynne"
    with baza() as con:
        st = {r["plugin_id"]: r["status"] for r in con.execute("SELECT plugin_id, status FROM rejestr WHERE plugin_id LIKE 'greenbone:%.99.%'")}
    assert st == {"greenbone:1.3.6.1.4.1.25623.1.99.1": "otwarta", "greenbone:1.3.6.1.4.1.25623.1.99.2": "otwarta"}
    # drugi skan przerwany i bez jednego wyniku: retest daje „niezweryfikowane”, nie zamknięcie
    oper.post("/greenbone/zadania/%d/start" % z["id"], data={"csrf": oper.csrf})
    S["raporty"][R2] = _gb_xml("2026-12-21T09:00:00Z", "Interrupted", W[:1], ["10.66.0.5", "10.66.0.6"])
    S["stan"] = "Interrupted"
    gz.krok(wymus=True)
    with baza() as con:
        assert con.execute("SELECT status FROM rejestr WHERE plugin_id='greenbone:1.3.6.1.4.1.25623.1.99.2'").fetchone()["status"] == "niezweryfikowane"
    assert "niezweryfikowane 1" in gz.lista(1)[0]["ostatni_wynik"]
    # ten sam raport drugi raz: bez ponownego importu
    with baza() as con:
        con.execute("UPDATE greenbone_zadania SET stan='uruchomione' WHERE id=?", (z["id"],))
    gz.krok(wymus=True)
    assert "raport już był w panelu" in gz.lista(1)[0]["ostatni_wynik"]
    # koniec okna w trakcie skanu: zatrzymanie w Greenbone
    S["stan"] = "Done"
    oper.post("/greenbone/zadania/%d/start" % z["id"], data={"csrf": oper.csrf})
    with baza() as con:
        con.execute("UPDATE autoryzacje SET do=? WHERE id=?", ((teraz - dt.timedelta(minutes=1)).isoformat(), akt))
    gz.krok(wymus=True)
    assert S["stopy"] == 1
    # harmonogram bez ważnej autoryzacji: pominięty z powodem, termin przesunięty
    with baza() as con:
        con.execute("UPDATE greenbone_zadania SET stan='bezczynne', nastepny=? WHERE id=?", ((teraz - dt.timedelta(minutes=5)).isoformat(), z["id"]))
    starty = S["starty"]
    gz.krok(wymus=True)
    z2 = gz.lista(1)[0]
    assert S["starty"] == starty and "pominięto start z harmonogramu" in z2["ostatni_blad"] and z2["nastepny"] > teraz.isoformat()
    # monitoring: połączenie i świeżość feedu
    k = {x["klucz"]: x for x in monitoring.kontrole("t")}
    assert k["greenbone_gmp"]["stan"] == "ok" and k["greenbone_feed"]["stan"] == "ok"
    S["feed"] = "202601010000"
    assert next(x for x in monitoring.kontrole("t") if x["klucz"] == "greenbone_feed")["stan"] == "uwaga"
    monkeypatch.setenv("GTZ_GREENBONE_HASLO", "zle")
    assert next(x for x in monitoring.kontrole("t") if x["klucz"] == "greenbone_gmp")["stan"] == "błąd"
    # cel autoryzacji jako adres URL hosta; zakres od-do odrzucony
    a = {"cel": "https://10.66.0.5:8443/app/", "tryb": "aktywny", "uniewazniona": None}
    assert gz.hosty_objete(a, ["10.66.0.5"])[0] and not gz.hosty_objete(a, ["10.66.0.6"])[0]
    assert "zakres" in gz.hosty_objete({"cel": "10.66.0.0/24"}, ["10.66.0.1-10.66.0.9"])[1]
    srv.shutdown()
    with baza() as con:
        con.execute("DELETE FROM greenbone_zadania")


# ------------------------------------------------------------------ 1.5.0: import Nmap XML
def _nmap_xml(start, hosty, wyjscie="success"):
    hs = []
    for ip, stan, porty in hosty:
        ps = "".join('<port protocol="%s" portid="%s"><state state="%s" reason="syn-ack"/><service name="%s" product="%s" version="%s"%s/>%s</port>'
                     % (pr, nr, st, us, prod, wer, ' tunnel="ssl"' if tun else "", sk) for pr, nr, st, us, prod, wer, tun, sk in porty)
        hs.append('<host><status state="%s" reason="%s"/><address addr="%s" addrtype="ipv4"/><hostnames><hostname name="srv-%s" type="PTR"/></hostnames>'
                  '<ports>%s</ports></host>' % (stan, "syn-ack" if stan == "up" else "no-response", ip, ip.split(".")[-1], ps))
    fin = '<runstats><finished time="%d" exit="%s"%s/></runstats>' % (start + 60, wyjscie, ' errormsg="przerwano"' if wyjscie != "success" else "") if wyjscie else ""
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>\n<nmaprun scanner="nmap" args="nmap -sV -oX" start="%d" version="7.95" xmloutputversion="1.05">'
            '%s%s</nmaprun>' % (start, "".join(hs), fin)).encode()


def test_import_nmap_xml_uslugi_nse_i_retest():
    oper = klient("oper")
    def importuj(nazwa, dane):
        return oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                         files={"plik": (nazwa, dane, "application/octet-stream")}).text
    def rdzen_pliku(nazwa):
        with baza() as con:
            return con.execute("SELECT rdzen FROM raporty_zewnetrzne WHERE nazwa_pliku=? ORDER BY zaimportowano DESC", (nazwa,)).fetchone()["rdzen"]
    VULN = ('<script id="smb-vuln-ms17-010" output="&#10;  VULNERABLE:&#10;  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)&#10;'
            '    State: VULNERABLE&#10;    IDs:  CVE:CVE-2017-0143"/>')
    NIE = '<script id="ssl-heartbleed" output="NOT VULNERABLE"/>'
    H1 = [("tcp", "22", "open", "ssh", "OpenSSH", "9.6", False, ""), ("tcp", "23", "open", "telnet", "", "", False, ""),
          ("tcp", "445", "open", "microsoft-ds", "Samba", "4.1", False, VULN), ("tcp", "636", "open", "ldap", "OpenLDAP", "", True, NIE),
          ("tcp", "8080", "closed", "http-proxy", "", "", False, "")]
    H2 = [("tcp", "2375", "open", "docker", "Docker", "24.0", False, ""), ("tcp", "22", "open", "ssh", "OpenSSH", "9.2", False, "")]
    t = importuj("nmap.xml", _nmap_xml(1797670800, [("10.55.0.5", "up", H1), ("10.55.0.6", "up", H2), ("10.55.0.7", "down", [])]))
    assert "Nmap 7.95" in t and "dodano 7 pozycji" in t, t[t.find("komunikat"):][:400]
    with baza() as con:
        rr = {(r["plugin_id"], r["cel"]): dict(r) for r in con.execute("SELECT * FROM rejestr WHERE plugin_id LIKE 'nmap:%'")}
    assert rr[("nmap:usluga:telnet", "10.55.0.5")]["ryzyko"] == "Średnie"
    assert rr[("nmap:usluga:ssh", "10.55.0.5")]["ryzyko"] == "Informacyjne"
    assert rr[("nmap:usluga:docker", "10.55.0.6")]["ryzyko"] == "Wysokie"
    assert rr[("nmap:usluga:ldap", "10.55.0.5")]["ryzyko"] == "Informacyjne"          # LDAPS (tunel ssl)
    n = rr[("nmap:nse:smb-vuln-ms17-010", "10.55.0.5")]
    assert n["cve"] == "CVE-2017-0143" and n["url"] == "10.55.0.5 445/tcp"
    assert not any(k[0] == "nmap:nse:ssl-heartbleed" for k in rr) and not any("http-proxy" in k[0] for k in rr)
    a = rdzen_pliku("nmap.xml")
    assert uslugi.wczytaj_raport(a)["hosty_bledy"] == {"10.55.0.7": "host nie odpowiadał (no-response)"}
    # retest: telnet zamknięty na .5 -> „nie wykryto”; host .6 nie odpowiada -> jego pozycje „niezweryfikowane”
    H1b = [x for x in H1 if x[1] != "23"]
    importuj("nmap-b.xml", _nmap_xml(1797757200, [("10.55.0.5", "up", H1b), ("10.55.0.6", "down", [])]))
    b = rdzen_pliku("nmap-b.xml")
    p = uslugi.porownaj(a, b)
    assert p["retest_mozliwy"] and p["kompletnosc_b"]["pelny"]
    uslugi.zapisz_retest(a, b, "oper", "")
    with baza() as con:
        st = {(r["plugin_id"], r["cel"]): r["status"] for r in con.execute("SELECT plugin_id, cel, status FROM rejestr WHERE plugin_id LIKE 'nmap:%'")}
    assert st[("nmap:usluga:telnet", "10.55.0.5")] == uslugi.NIE_WYKRYTO
    assert st[("nmap:usluga:docker", "10.55.0.6")] == uslugi.NIEZWERYFIKOWANE
    assert st[("nmap:usluga:ssh", "10.55.0.5")] == "otwarta"
    # skan bez podsumowania (przerwany) jest niepełny
    importuj("nmap-c.xml", _nmap_xml(1797843600, [("10.55.0.5", "up", H1b)], wyjscie=""))
    c = rdzen_pliku("nmap-c.xml")
    assert not uslugi.kompletnosc(c)["pelny"]


def test_import_testssl_json_plaski_i_pretty():
    import json as _j
    oper = klient("oper")
    def importuj(nazwa, dane):
        return oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                         files={"plik": (nazwa, dane, "application/json")}).text
    P = [{"id": "service", "ip": "bip.gmina.test/10.44.0.5", "port": "443", "severity": "INFO", "finding": "HTTP"},
         {"id": "TLS1_1", "ip": "bip.gmina.test/10.44.0.5", "port": "443", "severity": "LOW", "finding": "offered (deprecated)"},
         {"id": "cert_notAfter <hostCert#1>", "ip": "bip.gmina.test/10.44.0.5", "port": "443", "severity": "CRITICAL", "finding": "2026-11-30 12:00"},
         {"id": "ROBOT", "ip": "bip.gmina.test/10.44.0.5", "port": "443", "severity": "HIGH", "cve": "CVE-2017-17382 CVE-2017-17427",
          "cwe": "CWE-203", "finding": "VULNERABLE (NOT ok)"},
         {"id": "HSTS", "ip": "bip.gmina.test/10.44.0.5", "port": "443", "severity": "OK", "finding": "182 days"},
         {"id": "scanProblem", "ip": "poczta.gmina.test/10.44.0.6", "port": "443", "severity": "FATAL", "finding": "Can't connect"}]
    t = importuj("testssl.json", _j.dumps(P).encode())
    assert "testssl.sh" in t and "dodano 3 pozycji" in t
    with baza() as con:
        rr = {r["plugin_id"]: dict(r) for r in con.execute("SELECT * FROM rejestr WHERE plugin_id LIKE 'testssl:%'")}
    assert set(rr) == {"testssl:TLS1_1", "testssl:cert_notAfter", "testssl:ROBOT"}
    assert rr["testssl:cert_notAfter"]["ryzyko"] == "Wysokie" and rr["testssl:cert_notAfter"]["cel"] == "bip.gmina.test"
    assert rr["testssl:ROBOT"]["cve"] == "CVE-2017-17382,CVE-2017-17427" and rr["testssl:ROBOT"]["cwe"] == "203"
    assert rr["testssl:TLS1_1"]["rozwiazanie"] == "Wyłącz TLS 1.1." and rr["testssl:TLS1_1"]["url"] == "bip.gmina.test:443"
    with baza() as con:
        a = con.execute("SELECT rdzen FROM raporty_zewnetrzne WHERE nazwa_pliku='testssl.json'").fetchone()["rdzen"]
    assert uslugi.wczytaj_raport(a)["hosty_bledy"] == {"poczta.gmina.test": "problem skanu testssl.sh: Can't connect"}
    # --jsonfile-pretty: certyfikat odnowiony, TLS 1.1 wciąż włączony
    Q = {"Invocation": "testssl.sh --jsonfile-pretty x bip.gmina.test", "at": "lab", "version": "3.2.1", "openssl": "OpenSSL 3",
         "startTime": "1797930000", "scanResult": [{"targetHost": "bip.gmina.test", "ip": "10.44.0.5", "port": "443", "service": "HTTP",
         "protocols": [{"id": "TLS1_1", "severity": "LOW", "finding": "offered (deprecated)"}],
         "serverDefaults": [{"id": "cert_notAfter <hostCert#1>", "severity": "OK", "finding": "2027-11-30 12:00"}],
         "vulnerabilities": [{"id": "ROBOT", "severity": "OK", "finding": "not vulnerable"}]}], "scanTime": 60}
    t = importuj("testssl-pretty.json", _j.dumps(Q).encode())
    assert "testssl.sh 3.2.1" in t
    with baza() as con:
        b = con.execute("SELECT rdzen FROM raporty_zewnetrzne WHERE nazwa_pliku='testssl-pretty.json'").fetchone()["rdzen"]
    assert b > a and uslugi.porownaj(a, b)["retest_mozliwy"]
    uslugi.zapisz_retest(a, b, "oper", "")
    with baza() as con:
        st = {r["plugin_id"]: r["status"] for r in con.execute("SELECT plugin_id, status FROM rejestr WHERE plugin_id LIKE 'testssl:%'")}
    assert st == {"testssl:TLS1_1": "otwarta", "testssl:cert_notAfter": uslugi.NIE_WYKRYTO, "testssl:ROBOT": uslugi.NIE_WYKRYTO}


# ------------------------------------------------------------------ 1.5.0: moduł Skanery sieciowe
def test_wykonawca_narzedzia_kontrola_celow(tmp_path, monkeypatch):
    import wykonawca as w
    wywolania = []

    def atrapa(*a, **k):
        wywolania.append(a)
        if a[:2] == ("image", "inspect"):
            return 0, "d" * 64, ""
        if a[0] == "ps":
            return 0, "", ""
        return 0, "abc", ""
    monkeypatch.setattr(w, "docker", atrapa)
    monkeypatch.setattr(w.threading, "Thread", lambda *a, **k: type("T", (), {"start": lambda self: None})())
    (tmp_path / "run").mkdir()
    w.KONF.clear()
    w.KONF.update({"dane": str(tmp_path), "silnik": "podman", "dozwolone_cele": [URL, "https://bip.gmina.test/"], "dozwolone_sieci": ["10.66.0.0/24"],
                   "siec": "gtz-lab", "etykieta": "gaptally-zap", "obraz_repo": "ghcr.io/zaproxy/zaproxy",
                   "max_minut": {"pasywny": 30, "aktywny": 95}})
    w.STAN.update({"skan": None, "spis": None, "wcag": None, "narzedzia": None})
    for zle in ({"narzedzie": "nmap", "zadanie": 1, "cele": ["10.66.0.5"]},
                {"narzedzie": "naabu", "zadanie": 1, "cele": ["10.67.0.5"]},
                {"narzedzie": "naabu", "zadanie": 1, "cele": ["evil.test"]},
                {"narzedzie": "testssl", "zadanie": 1, "cele": ["bip.gmina.test:99999"]},
                {"narzedzie": "nuclei", "zadanie": 1, "cele": ["https://bip.gmina.test.evil/"]},
                {"narzedzie": "nuclei", "zadanie": 1, "cele": ["https://bip.gmina.test/ -t /etc"]},
                {"narzedzie": "naabu", "zadanie": True, "cele": ["10.66.0.5"]},
                {"narzedzie": "naabu", "zadanie": 1, "cele": ["10.66.0.5"], "porty": "1-65535 -exclude"}):
        with pytest.raises(w.Odmowa):
            w.narzedzia_start(zle)
    assert w.narzedzia_start({"narzedzie": "naabu", "zadanie": 3, "cele": ["10.66.0.5", "gtz-lab-cel"], "porty": "top1000"})["uruchomiono"]
    run = next(a for a in wywolania if a[0] == "run")
    assert run[-6:] == ("/wyniki/zadanie-3", "--porty", "top1000", "--", "10.66.0.5", "gtz-lab-cel")
    for para in (("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"), ("--network", "gtz-lab")):
        assert run[run.index(para[0]) + 1] == para[1]
    assert "--read-only" in run
    with pytest.raises(w.Odmowa, match="już istnieje|trwa"):
        w.narzedzia_start({"narzedzie": "testssl", "zadanie": 3, "cele": ["bip.gmina.test:443"]})
    w.STAN["narzedzia"] = None
    assert w.narzedzia_start({"narzedzie": "nuclei", "zadanie": 4, "cele": ["https://bip.gmina.test/bip/"]})["uruchomiono"]
    assert w.stan({})["narzedzia_obraz"]


def test_import_naabu_jsonl():
    oper = klient("oper")
    linie = [{"host": "srv.gmina.test", "ip": "10.66.0.9", "port": 3389, "protocol": "tcp", "timestamp": "2026-12-22T10:00:00Z"},
             {"host": "srv.gmina.test", "ip": "10.66.0.9", "port": 443, "protocol": "tcp", "timestamp": "2026-12-22T10:00:01Z"},
             {"ip": "10.66.0.10", "port": 12345, "protocol": "tcp", "timestamp": "2026-12-22T10:00:02Z"}]
    t = oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                  files={"plik": ("naabu.jsonl", "\n".join(json.dumps(x) for x in linie).encode(), "application/octet-stream")}).text
    assert "dodano 3 pozycji" in t
    with baza() as con:
        rr = {r["plugin_id"]: dict(r) for r in con.execute("SELECT * FROM rejestr WHERE plugin_id LIKE 'naabu:%'")}
    assert rr["naabu:port:ms-wbt-server"]["ryzyko"] == "Średnie" and rr["naabu:port:ms-wbt-server"]["cel"] == "srv.gmina.test"
    assert rr["naabu:port:port-12345"]["nazwa"] == "Otwarty port: 12345" and rr["naabu:port:https"]["ryzyko"] == "Informacyjne"


@wymaga("skanery")
def test_skanery_sieciowe_autoryzacja_import_retest_certyfikaty(monkeypatch):
    from app import skanery, monitoring
    from app.czas import teraz_utc
    teraz = teraz_utc()
    with baza() as con:
        for cel, tryb in (("10.88.0.0/24", "aktywny"), ("10.88.0.0/24", "pasywny"), ("https://www.gmina.test/", "aktywny")):
            con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) VALUES (?,?,?,?,?,?,?,?,1)",
                        (cel, tryb, (teraz - dt.timedelta(hours=1)).isoformat(), (teraz + dt.timedelta(hours=5)).isoformat(), "z.pdf", "Wójt", "admin", teraz.isoformat()))
        ids = [r["id"] for r in con.execute("SELECT id FROM autoryzacje ORDER BY id DESC LIMIT 3")][::-1]
    akt, pas, url = ids
    STAN.update({"skan": None, "spis": None, "wcag": None, "narzedzia": None, "narzedzia_obraz": "sha256:" + "e" * 64})
    oper, widz = klient("oper"), klient("widz")
    assert "Skanery sieciowe" in widz.get("/skanery").text
    assert widz.post("/skanery/uruchom", data={"narzedzie": "naabu", "autoryzacja": akt, "cele": "10.88.0.5", "csrf": widz.csrf}).status_code == 403
    def start(narz, aid, cele):
        return oper.post("/skanery/uruchom", data={"narzedzie": narz, "autoryzacja": aid, "cele": cele, "csrf": oper.csrf}).text
    przed = len(WYWOLANIA)
    assert "wymaga autoryzacji skanu aktywnego" in start("naabu", pas, "10.88.0.5")
    assert "spoza celu autoryzacji" in start("testssl", akt, "10.88.0.5:443\n10.89.0.1")
    assert "wykracza poza cel" in start("nuclei", url, "https://inna.gmina.test/")
    assert not [w for w in WYWOLANIA[przed:] if w["polecenie"] == "narzedzia_start"]
    # sprawdzenie certyfikatu: wystarczy autoryzacja pasywna
    start("certyfikaty", pas, "10.88.0.5:443")
    zad = [w for w in WYWOLANIA if w["polecenie"] == "narzedzia_start"][-1]["parametry"]
    assert zad["narzedzie"] == "certyfikaty" and zad["cele"] == ["10.88.0.5:443"]
    zid = zad["zadanie"]
    kat = os.path.join(skanery.katalog(), "zadanie-%d" % zid)
    os.makedirs(kat)
    wyg = (teraz + dt.timedelta(days=12)).strftime("%Y-%m-%d %H:%M")
    W1 = [{"id": "cert_notAfter <hostCert#1>", "ip": "10.88.0.5/10.88.0.5", "port": "443", "severity": "MEDIUM", "finding": wyg},
          {"id": "TLS1_1", "ip": "10.88.0.5/10.88.0.5", "port": "443", "severity": "LOW", "finding": "offered"}]
    with open(os.path.join(kat, "testssl-1.json"), "w") as f:
        json.dump(W1, f)
    STAN["narzedzia"].update({"status": "zakonczony", "kod": 2, "pliki": ["testssl-1.json"]})
    widz.get("/skanery")
    z = skanery.lista(1)[0]
    assert z["stan"] == "zakonczone" and z["raport"] and "2 nowych pozycji" in z["opis"]
    k = next(x for x in monitoring.kontrole("t") if x["klucz"] == "certyfikaty")
    assert k["stan"] == "uwaga" and "10.88.0.5:443" in k["opis"]
    # drugie sprawdzenie: odnowiony certyfikat i TLS 1.1 wyłączony -> retest „nie wykryto”
    STAN["narzedzia"] = None
    start("certyfikaty", pas, "10.88.0.5:443")
    zid2 = [w for w in WYWOLANIA if w["polecenie"] == "narzedzia_start"][-1]["parametry"]["zadanie"]
    kat2 = os.path.join(skanery.katalog(), "zadanie-%d" % zid2)
    os.makedirs(kat2)
    with open(os.path.join(kat2, "testssl-1.json"), "w") as f:
        json.dump([{"id": "cert_notAfter <hostCert#1>", "ip": "10.88.0.5/10.88.0.5", "port": "443", "severity": "OK",
                    "finding": (teraz + dt.timedelta(days=300)).strftime("%Y-%m-%d %H:%M")},
                   {"id": "HSTS", "ip": "10.88.0.5/10.88.0.5", "port": "443", "severity": "LOW", "finding": "not offered"}], f)
    STAN["narzedzia"].update({"status": "zakonczony", "kod": 1, "pliki": ["testssl-1.json"]})
    widz.get("/skanery")
    z2 = skanery.lista(1)[0]
    assert "retest: nie wykryto 2" in z2["opis"], z2["opis"]
    assert next(x for x in monitoring.kontrole("t") if x["klucz"] == "certyfikaty")["stan"] == "ok"
    # zadanie bez znalezisk: bez raportu
    STAN["narzedzia"] = None
    start("naabu", akt, "10.88.0.7")
    zid3 = [w for w in WYWOLANIA if w["polecenie"] == "narzedzia_start"][-1]["parametry"]["zadanie"]
    STAN["narzedzia"].update({"status": "zakonczony", "kod": 0, "pliki": []})
    widz.get("/skanery")
    assert skanery.lista(1)[0]["stan"] == "bez_wynikow"
    # harmonogram: start o czasie, a bez ważnej autoryzacji pominięcie z powodem
    STAN["narzedzia"] = None
    oper.post("/skanery/harmonogram", data={"narzedzie": "certyfikaty", "autoryzacja": pas, "cele": "10.88.0.5:443", "co_dni": "7",
                                            "godzina": "06:00", "csrf": oper.csrf})
    h = skanery.harmonogramy(1)[0]
    with baza() as con:
        con.execute("UPDATE skanery_harmonogram SET nastepny=? WHERE id=?", ((teraz - dt.timedelta(minutes=1)).isoformat(), h["id"]))
    assert skanery.harmonogram_krok() and STAN["narzedzia"]["status"] == "trwa"
    STAN["narzedzia"] = None
    with baza() as con:
        con.execute("UPDATE skanery_harmonogram SET nastepny=? WHERE id=?", ((teraz - dt.timedelta(minutes=1)).isoformat(), h["id"]))
        con.execute("UPDATE autoryzacje SET uniewazniona=? WHERE id=?", (teraz.isoformat(), pas))
    assert not skanery.harmonogram_krok() and "unieważniona" in skanery.harmonogramy(1)[0]["ostatni_blad"]
    with baza() as con:
        con.execute("DELETE FROM skanery_harmonogram")
    STAN.update({"narzedzia": None})


def test_import_trivy_json_bez_tresci_sekretow():
    oper = klient("oper")
    r = {"SchemaVersion": 2, "CreatedAt": "2026-12-23T08:00:00Z", "ArtifactName": "registry.gmina.test/ezd:2.4", "ArtifactType": "container_image",
         "Results": [{"Target": "debian 12", "Class": "os-pkgs", "Vulnerabilities": [
             {"VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server", "InstalledVersion": "9.2p1-2", "FixedVersion": "9.2p1-2+deb12u3",
              "Severity": "HIGH", "Title": "regreSSHion", "Description": "Wyścig w obsłudze sygnału.", "CweIDs": ["CWE-364"]},
             {"VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-client", "InstalledVersion": "9.2p1-2", "Severity": "HIGH"}]},
             {"Target": "app/.env", "Class": "secret", "Secrets": [{"RuleID": "aws-access-key-id", "Category": "AWS", "Severity": "CRITICAL",
              "Title": "AWS Access Key ID", "StartLine": 3, "Match": "AWS_KEY=AKIAIOSFODNN7EXAMPLE"}]},
             {"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
                 {"ID": "DS002", "Title": "Obraz działa jako root", "Severity": "HIGH", "Status": "FAIL", "Resolution": "Dodaj USER.", "Message": "brak USER"},
                 {"ID": "DS001", "Title": "ok", "Severity": "LOW", "Status": "PASS"}]}]}
    t = oper.post("/raporty/import", data={"csrf": oper.csrf, "do_rejestru": "1", "ryzyko": "0"},
                  files={"plik": ("trivy.json", json.dumps(r).encode(), "application/json")}).text
    assert "dodano 4 pozycji" in t, re.findall(r"komunikat[^>]*>([^<]+)", t)
    with baza() as con:
        rr = [dict(x) for x in con.execute("SELECT * FROM rejestr WHERE plugin_id LIKE 'trivy:%'")]
    ssh = [x for x in rr if x["plugin_id"] == "trivy:CVE-2024-6387"]
    assert len(ssh) == 2 and ssh[0]["ryzyko"] == "Wysokie" and ssh[0]["cve"] == "CVE-2024-6387"
    assert any("9.2p1-2+deb12u3" in (x["rozwiazanie"] or "") for x in ssh)
    assert {x["plugin_id"] for x in rr} >= {"trivy:sekret:aws-access-key-id", "trivy:DS002"} and "trivy:DS001" not in {x["plugin_id"] for x in rr}
    with baza() as con:
        assert not con.execute("SELECT 1 FROM rejestr WHERE COALESCE(dowod,'') || COALESCE(opis,'') LIKE '%AKIAIOSFODNN7EXAMPLE%'").fetchone()


def test_autoryzacja_sieciowa_host_ip_cidr():
    adm = klient("admin")
    teraz = dt.datetime.now(uslugi.STREFA)
    def dodaj(cel):
        return adm.post("/autoryzacje", data={"cel": cel, "tryb": "aktywny", "od": (teraz - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M"),
                                              "do": (teraz + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"), "dokument": "SIEC/%s" % cel,
                                              "zatwierdzil": "Wójt", "csrf": adm.csrf}).text
    for cel in ("10.91.0.0/24", "srv-ezd.gmina.test", "10.91.0.7"):
        dodaj(cel)
    for zly in ("10.0.0.0/8", "10.91.0.1/24", "a b", "host;rm"):
        assert "Cel" in dodaj(zly)
    with baza() as con:
        cele = {r["cel"] for r in con.execute("SELECT cel FROM autoryzacje WHERE dokument LIKE 'SIEC/%'")}
    assert cele == {"10.91.0.0/24", "srv-ezd.gmina.test", "10.91.0.7"}


@wymaga("asystent", "skanery")
def test_asystent_ai_propozycje_granice_automat_tlumaczenie(monkeypatch):
    import http.server as _hs
    from app import asystent, skanery
    from app.czas import teraz_utc
    PROSBY = []

    class Ollama(_hs.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b'{"models":[]}')

        def do_POST(self):
            cialo = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            PROSBY.append(cialo)
            tresc = cialo["messages"][1]["content"]
            if "opis" in cialo["messages"][0]["content"] and "Tłumaczysz" in cialo["messages"][0]["content"]:
                odp = {"opis": "Serwer ujawnia wersję oprogramowania.", "rozwiazanie": "Ukryj wersję w nagłówku Server."}
            else:
                odp = {"kroki": [{"narzedzie": "nuclei", "cele": ["https://10.77.0.5:443/"], "tagi": ["nginx", "rce-exploit"],
                                  "uzasadnienie": "Serwer nginx na porcie 443."},
                                 {"narzedzie": "naabu", "cele": ["nowy.gmina.test"], "uzasadnienie": "Subdomena z certyfikatu."},
                                 {"narzedzie": "nmap", "cele": ["10.77.0.5"], "uzasadnienie": "x"}]}
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"message": {"role": "assistant", "content": json.dumps(odp)}}).encode())

    srv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("GTZ_LLM_URL", "http://127.0.0.1:%d" % srv.server_address[1])
    monkeypatch.setenv("GTZ_LLM_MODEL", "bielik")
    teraz = teraz_utc()
    with baza() as con:
        con.execute("INSERT INTO autoryzacje (cel, tryb, od, do, dokument, zatwierdzil, utworzyl, utworzono, projekt_id) VALUES (?,?,?,?,?,?,?,?,1)",
                    ("10.77.0.0/24", "aktywny", (teraz - dt.timedelta(hours=1)).isoformat(), (teraz + dt.timedelta(hours=5)).isoformat(), "AI.pdf", "Wójt", "admin", teraz.isoformat()))
        aid = con.execute("SELECT max(id) FROM autoryzacje").fetchone()[0]
    STAN.update({"skan": None, "spis": None, "wcag": None, "narzedzia": None, "narzedzia_obraz": "sha256:" + "e" * 64})
    adm, oper = klient("admin"), klient("oper")
    # naabu zakończony: port 443 i 22 na 10.77.0.5 (hasło w danych nie może trafić do modelu)
    oper.post("/skanery/uruchom", data={"narzedzie": "naabu", "autoryzacja": aid, "cele": "10.77.0.5", "csrf": oper.csrf})
    zid = STAN["narzedzia"]["zadanie"]
    kat = os.path.join(skanery.katalog(), "zadanie-%d" % zid)
    os.makedirs(kat)
    with open(os.path.join(kat, "naabu.jsonl"), "w") as f:
        f.write('{"ip":"10.77.0.5","port":443,"protocol":"tcp","timestamp":"2026-12-24T10:00:00Z"}\n'
                '{"ip":"10.77.0.5","port":22,"protocol":"tcp","timestamp":"2026-12-24T10:00:00Z","note":"password=Tajne123!"}\n')
    STAN["narzedzia"].update({"status": "zakonczony", "kod": 0, "pliki": ["naabu.jsonl"]})
    oper.get("/skanery")
    assert skanery.lista(1)[0]["stan"] == "zakonczone"
    asystent.krok()
    asystent.czekaj()
    assert PROSBY
    assert not any("Tajne123" in json.dumps(p) for p in PROSBY)
    # model dostaje też starsze zadania z innych testów; ten sam krok nie powtarza się, więc kroki modelu szukamy w całym projekcie
    pr = {(p["autor"], p["narzedzie"]): p for p in asystent.propozycje(1) if p["zrodlo_id"] == zid or p["autor"] == "model"}
    assert pr[("reguła", "testssl")]["stan"] == "gotowa" and pr[("reguła", "testssl")]["cele_lista"] == ["10.77.0.5:443"]
    assert pr[("reguła", "nuclei")]["cele_lista"] == ["https://10.77.0.5:443/"]
    assert ("model", "nuclei") not in pr                                   # tagi spoza wyników odrzucone, ten sam krok co reguła nie wraca
    assert pr[("model", "naabu")]["stan"] == "poza_autoryzacja"          # nowy host: tylko propozycja
    assert ("model", "nmap") not in pr
    t = oper.get("/asystent").text
    assert "poza autoryzacją" in t and "Dodaj autoryzację" in t
    # drugi przebieg krok: bez ponownej analizy tego samego zadania
    n = len(asystent.propozycje(1))
    asystent.krok()
    asystent.czekaj()
    assert len(asystent.propozycje(1)) == n
    # tryb automatyczny: asystent uruchamia jedną gotową propozycję w granicach autoryzacji
    assert oper.post("/asystent/ustawienia", data={"tryb": "automatycznie", "limit_dzienny": "1", "glebokosc": "2", "csrf": oper.csrf}).status_code == 403
    adm.post("/asystent/ustawienia", data={"tryb": "automatycznie", "limit_dzienny": "1", "glebokosc": "2", "tlumaczenia": "1", "csrf": adm.csrf})
    STAN["narzedzia"] = None
    asystent.krok()
    uruch = [p for p in asystent.propozycje(1) if p["stan"] == "uruchomiona"]
    assert len(uruch) == 1 and uruch[0]["decyzja"] == "asystent" and STAN["narzedzia"]["status"] == "trwa"
    zad = [w for w in WYWOLANIA if w["polecenie"] == "narzedzia_start"][-1]["parametry"]
    assert zad["narzedzie"] == uruch[0]["narzedzie"]
    # limit dzienny 1: kolejna gotowa propozycja czeka
    STAN["narzedzia"] = None
    asystent.krok()
    assert len([p for p in asystent.propozycje(1) if p["stan"] == "uruchomiona"]) == 1
    # poza autoryzacją człowiek też nie uruchomi (ponowna ocena)
    t = oper.post("/asystent/propozycje/%d/uruchom" % pr[("model", "naabu")]["id"], data={"csrf": oper.csrf}).text
    assert "Nie uruchomiono" in t
    # tłumaczenie angielskiego opisu z Nuclei
    with baza() as con:
        con.execute("INSERT INTO rejestr (plugin_id, nazwa, ryzyko, opis, rozwiazanie, status, projekt_id, url, cel, wykryto) VALUES "
                    "('nuclei:tech-detect','Version disclosure','Niskie','The server discloses its version in the Server header which could help an attacker.',"
                    "'Update the configuration.','otwarta',1,'https://10.77.0.5/','10.77.0.5',?)", (teraz.isoformat(),))
        rid = con.execute("SELECT max(id) FROM rejestr").fetchone()[0]
    asystent.krok()
    asystent.czekaj()
    with baza() as con:
        r = con.execute("SELECT opis, rozwiazanie FROM rejestr WHERE id=?", (rid,)).fetchone()
        org = con.execute("SELECT opis_oryginal FROM llm_tlumaczenia WHERE rejestr_id=?", (rid,)).fetchone()
    assert r["opis"].startswith("Serwer ujawnia wersję") and "Tłumaczenie maszynowe" in r["opis"] and "Ukryj wersję" in r["rozwiazanie"]
    assert org["opis_oryginal"].startswith("The server discloses")
    # model zewnętrzny bez zgody: odmowa
    monkeypatch.setenv("GTZ_LLM_URL", "https://llm.example.eu/v1")
    from app import llm
    assert "GTZ_LLM_ZEWNETRZNY" in llm.konfig()["blad"]
    srv.shutdown()
    adm.post("/asystent/ustawienia", data={"tryb": "propozycje", "limit_dzienny": "10", "glebokosc": "3", "csrf": adm.csrf})
    STAN["narzedzia"] = None


@wymaga("asystent")
def test_llm_redakcja():
    from app import llm
    t = llm.redaguj("login: jan.kowalski@gmina.pl password=Tajne1! Authorization: Bearer abc.def\ntel. 601 234 567, PESEL 85010112345, "
                    "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXRlc3Q AKIAIOSFODNN7EXAMPLE 10.0.0.5:443 nginx/1.24.0")
    for zle in ("jan.kowalski", "Tajne1", "Bearer abc", "601 234 567", "85010112345", "eyJhbGci", "AKIAIOSFODNN7EXAMPLE"):
        assert zle not in t, zle
    assert "10.0.0.5:443" in t and "nginx/1.24.0" in t


@wymaga("asystent")
def test_asystent_pisze_teksty_do_zatwierdzenia(monkeypatch):
    from app import asystent, llm
    monkeypatch.setenv("GTZ_LLM_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("GTZ_LLM_MODEL", "bielik")
    wyslane = []
    def atrapa(cel, system, tresc, kto="asystent", **k):
        wyslane.append((cel, tresc))
        return {"tytul": "Prośba o naprawę", "tresc": "Szanowni Państwo,\n\nprosimy o usunięcie podatności w systemie EZD.\n\n[uzupełnij]"}
    monkeypatch.setattr(llm, "zapytaj", atrapa)
    oper, widz = klient("oper"), klient("widz")
    with baza() as con:
        con.execute("INSERT INTO zasoby (projekt_id, nazwa, typ, wlasciciel_biz, wzorce) VALUES (1, 'EZD-teksty', 'IT', 'Sekretarz', '[]')")
        zid = con.execute("SELECT id FROM zasoby WHERE nazwa='EZD-teksty'").fetchone()[0]
    assert widz.post("/asystent/teksty", data={"rodzaj": "komunikat", "temat": "phishing", "csrf": widz.csrf}).status_code == 403
    t = oper.post("/asystent/teksty", data={"rodzaj": "pismo_wlasciciel", "obiekt": str(zid), "csrf": oper.csrf}).text
    assert "pisze wersję roboczą w tle" in t
    asystent.czekaj()
    t = oper.get("/asystent").text
    assert "wersja robocza" in t and "Prośba o naprawę" in t
    assert wyslane[-1][0] == "tekst: pismo_wlasciciel" and "EZD-teksty" in wyslane[-1][1] and "Sekretarz" in wyslane[-1][1]
    assert "Podaj temat" in oper.post("/asystent/teksty", data={"rodzaj": "komunikat", "csrf": oper.csrf}).text
    oper.post("/asystent/teksty", data={"rodzaj": "streszczenie", "csrf": oper.csrf})
    asystent.czekaj()
    assert "Otwarte pozycje w rejestrze razem" in wyslane[-1][1]
    tid = asystent.teksty(1)[0]["id"]
    t = oper.post("/asystent/teksty/%d/zatwierdz" % tid, data={"tresc": "Szanowni Państwo, poprawiona treść.", "csrf": oper.csrf}).text
    assert "Zatwierdzono" in t
    z = [x for x in asystent.teksty(1) if x["id"] == tid][0]
    assert z["zatwierdzil"] == "oper" and z["tresc"] == "Szanowni Państwo, poprawiona treść."


@wymaga("asystent")
def test_asystent_kontrola_liczb_i_tagow():
    from app import asystent
    assert asystent.liczby_spoza_danych("Otwartych jest 37 pozycji, w tym 7 wysokich i 12%.", '{"a": "otwarte 7, zgodność 12%"}') == ["37"]
    assert asystent.liczby_spoza_danych("1. SQL Injection, miejsca: 2\n12. XSS, miejsca: 40", '{"m": [2, 4]}') == ["40"]
    assert asystent.tagi_z_wynikow({"technologie": ["WordPress 6.4", "nginx/1.24"], "x": "php-fpm"}) == ["wordpress", "nginx", "php"]
