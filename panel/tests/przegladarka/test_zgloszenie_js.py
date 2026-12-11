# SPDX-License-Identifier: AGPL-3.0-only
"""Test w prawdziwej przeglądarce (Playwright, Chromium): formularz zgłoszenia z jedynym skryptem panelu.

Sprawdza to, czego nie sprawdzi TestClient: skrypt ładuje się mimo CSP, wklejenie obrazu ze schowka dołącza zrzut
do pola pliku i pokazuje podgląd, formularz wysyła zrzut, a na innych stronach skrypty są zablokowane.

Uruchamianie (z katalogu kompletu, z zależnościami panelu i Playwright):
    pip install -r panel/requirements.txt pytest playwright && python -m playwright install chromium
    PYTHONPATH=panel python -m pytest -q panel/tests/przegladarka
Bez pakietu playwright test jest pomijany (np. w obrazie panelu).
"""
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

LOGIN, HASLO = "zglaszajacy", "Przegladarka-Test-2026!"


def _wolny_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def serwer():
    dane = tempfile.mkdtemp()
    port = _wolny_port()
    katalog_panelu = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    env = dict(os.environ, GTZ_DANE=dane, GTZ_GNIAZDO=os.path.join(dane, "brak.sock"), GTZ_2FA="brak", GTZ_TLO="0",
               GTZ_HASLO=HASLO, PYTHONPATH=katalog_panelu)
    subprocess.run([sys.executable, "-m", "app.cli", "utworz-admina", LOGIN, "Test Przeglądarki"], env=env, check=True,
                   cwd=katalog_panelu, stdout=subprocess.DEVNULL)
    con = sqlite3.connect(os.path.join(dane, "panel.db"))
    con.execute("UPDATE uzytkownicy SET zmiana_hasla=0 WHERE login=?", (LOGIN,))
    con.commit()
    con.close()
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                            env=env, cwd=katalog_panelu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    adres = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            if urllib.request.urlopen(adres + "/zdrowie", timeout=1).read() == b"ok":
                break
        except OSError:
            time.sleep(0.2)
    else:
        proc.kill()
        pytest.fail("panel nie wystartował")
    yield adres, dane
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def strona(serwer):
    adres, _ = serwer
    with sync_api.sync_playwright() as p:
        przegladarka = p.chromium.launch()
        kontekst = przegladarka.new_context()
        s = kontekst.new_page()
        s.bledy_csp = []
        s.on("console", lambda m: s.bledy_csp.append(m.text) if "Content Security Policy" in m.text else None)
        s.goto(adres + "/logowanie")
        s.fill("input[name=login]", LOGIN)
        s.fill("input[name=haslo]", HASLO)
        s.click("form button")
        s.wait_for_url(lambda u: "/logowanie" not in u)
        yield s
        przegladarka.close()


def test_wklejenie_zrzutu_i_wyslanie(serwer, strona):
    adres, dane = serwer
    strona.goto(adres + "/zgloszenie?strona=/skan")
    # skrypt działa: narzędzia zrzutu widoczne, podpowiedź dla przeglądarki bez skryptów ukryta
    assert strona.is_visible("#zrzut-narzedzia") and strona.is_hidden("#zrzut-bez-js")
    # wklejenie obrazu PNG ze schowka (jak po Win+Shift+S i Ctrl+V)
    strona.evaluate("""async () => {
        const c = document.createElement('canvas'); c.width = 64; c.height = 40;
        const g = c.getContext('2d'); g.fillStyle = '#ffd84a'; g.fillRect(0, 0, 64, 40);
        const blob = await new Promise(ok => c.toBlob(ok, 'image/png'));
        const dt = new DataTransfer(); dt.items.add(new File([blob], 'schowek.png', {type: 'image/png'}));
        document.body.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, bubbles: true}));
    }""")
    strona.wait_for_selector("#zrzut-podglad:not([hidden])")
    assert "ze schowka" in strona.inner_text("#zrzut-info")
    assert strona.evaluate("document.getElementById('zrzut').files.length") == 1
    assert strona.evaluate("document.getElementById('zrzut').files[0].name").startswith("zrzut-")
    # usunięcie i ponowne wklejenie nie zostawia starego pliku
    strona.click("#zrzut-usun")
    assert strona.evaluate("document.getElementById('zrzut').files.length") == 0 and strona.is_hidden("#zrzut-podglad")
    strona.evaluate("""async () => {
        const c = document.createElement('canvas'); c.width = 32; c.height = 32;
        const blob = await new Promise(ok => c.toBlob(ok, 'image/png'));
        const dt = new DataTransfer(); dt.items.add(new File([blob], 'b.png', {type: 'image/png'}));
        document.body.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, bubbles: true}));
    }""")
    strona.wait_for_selector("#zrzut-podglad:not([hidden])")
    strona.fill("input[name=tytul]", "Test przeglądarki: zrzut ze schowka")
    strona.fill("textarea[name=opis]", "Zgłoszenie z testu Playwright.")
    strona.click("#formularz-zgloszenia button.zolty")
    strona.wait_for_url(lambda u: "/zgloszenia/" in u)
    assert strona.locator("img").count() >= 1                    # zrzut wyświetlony przy zgłoszeniu
    con = sqlite3.connect(os.path.join(dane, "panel.db"))
    pliki = con.execute("SELECT typ, zrzut FROM zgloszenia_pliki").fetchall()
    con.close()
    assert pliki == [("image/png", 1)]
    assert strona.bledy_csp == []


def test_skrypty_zablokowane_poza_formularzem(serwer, strona):
    adres, _ = serwer
    odp = strona.goto(adres + "/pomoc")
    assert "script-src 'none'" in odp.headers["content-security-policy"]
    strona.bledy_csp.clear()
    strona.evaluate("""() => { const s = document.createElement('script'); s.src = '/static/zgloszenie.js';
                               document.head.appendChild(s); }""")
    strona.wait_for_timeout(500)
    assert any("script-src" in b for b in strona.bledy_csp)     # przeglądarka odmówiła wykonania skryptu
