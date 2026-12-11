# SPDX-License-Identifier: AGPL-3.0-only
"""Rdzeń bez modułów (1.2.0): uruchamiany przez test_rdzen_dziala_bez_modulow w osobnym procesie z GTZ_MODULY=brak,
bo trasy modułów dołącza się przy imporcie aplikacji. Kod wyjścia 0 = rdzeń działa i nie odsyła do modułów."""
import os
import re
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update({"GTZ_DANE": TMP, "GTZ_GNIAZDO": os.path.join(TMP, "brak.sock"), "GTZ_2FA": "brak", "GTZ_TLO": "0",
                   "GTZ_MODULY": "brak"})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

from app import moduly, podsumowanie, pomoc  # noqa: E402
from app.bezpieczenstwo import hash_hasla  # noqa: E402
from app.db import baza  # noqa: E402
from app.main import app  # noqa: E402

HASLO = "Test-Haslo-123!"
MODULOWE = ("/dostepnosc", "/radar", "/rozpoznanie", "/lekcje", "/raport-ksc")

assert moduly.AKTYWNE == [], moduly.AKTYWNE
assert not {"dostepnosc", "radar", "rozpoznanie"} & set(pomoc.TYTULY), pomoc.TYTULY
with baza() as con:
    con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, zmiana_hasla, utworzono) VALUES (?,?,?,?,0,?)",
                ("admin", "Admin", "administrator", hash_hasla(HASLO), "2026-01-01T00:00:00+00:00"))
    rid = con.execute("INSERT INTO rejestr (wykryto, cel, nazwa, plugin_id, ryzyko, url, metoda, parametr, dowod, projekt_id, cve) "
                      "VALUES (?,?,?,?,?,?,?,?,?,1,?)", ("2026-01-01T00:00:00+00:00", "http://cel/", "SQL Injection", "40018",
                                                         "Wysokie", "http://cel/a", "GET", "id", "x", "CVE-2021-44228")).lastrowid

c = TestClient(app)
csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/logowanie").text).group(1)
r = c.post("/logowanie", data={"login": "admin", "haslo": HASLO, "csrf": csrf}, follow_redirects=False)
assert r.status_code == 303, r.status_code

for s in ("/", "/rejestr", "/rejestr/%d" % rid, "/raporty", "/szkolenia", "/raport-koncowy", "/zakres", "/autoryzacje",
          "/harmonogram", "/pomoc", "/pomoc/rejestr", "/rejestr-czas", "/organizacja", "/raport-sla", "/porownanie", "/zasoby"):
    r = c.get(s)
    assert r.status_code == 200, (s, r.status_code)
    for m in MODULOWE:
        assert not re.search(r'href="%s["/?.]' % re.escape(m), r.text), (s, m)
assert "Radar" not in c.get("/rejestr/%d" % rid).text
for s in ("/rejestr.xlsx", "/rejestr.csv"):
    assert c.get(s).status_code == 200, s
for m in MODULOWE + ("/pomoc/dostepnosc",):
    assert c.get(m).status_code == 404, m
d = podsumowanie.zbuduj(1, "stan")
assert d["dostepnosc"] is None and d["rejestr"]["otwarte"]["Wysokie"] == 1, d
print("rdzeń bez modułów: OK")
