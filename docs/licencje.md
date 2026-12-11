# Licencje plików

Zasady są w [LICENCJA.md](../LICENCJA.md). Tu jest wykaz plików modułów na licencji „jedna instalacja”
(`LicenseRef-GapTally-Jedna-Instalacja`). Pozostałe pliki repozytorium należą do rdzenia (`AGPL-3.0-only`).

| Moduł | Pliki |
| --- | --- |
| Dostępność z monitorem WCAG | panel/app/mod_dostepnosc.py, panel/app/dostepnosc.py, panel/app/monitor_wcag.py, panel/app/wcag_reczne.py, panel/app/trasy/dostepnosc.py, szablony dostepnosc*.html i pomoc/dostepnosc.html, moduly/wcag/ |
| Asystent AI (od 1.5.0) | panel/app/mod_asystent.py, panel/app/asystent.py, panel/app/llm.py, panel/app/trasy/asystent.py, szablon asystent.html i pomoc/asystent.html |
| Skanery sieciowe (od 1.5.0) | panel/app/mod_skanery.py, panel/app/skanery.py, panel/app/trasy/skanery.py, szablon skanery.html i pomoc/skanery.html, obraz moduly/narzedzia (skrypt gtz-narzedzia; testssl.sh, Nuclei, nuclei-templates i naabu na własnych licencjach, opis w moduly/narzedzia/ZRODLO) |
| Skany Greenbone z panelu (od 1.4.0) | panel/app/mod_greenbone.py, panel/app/gmp.py, panel/app/greenbone_zadania.py, panel/app/trasy/greenbone.py, szablon greenbone.html i pomoc/greenbone.html |
| Panel koordynatora (od 1.4.0) | panel/app/mod_koordynator.py, panel/app/koordynator.py, panel/app/trasy/koordynator.py, szablon koordynator.html i pomoc/koordynator.html |
| Raport KSC/NIS2 i lekcje | panel/app/mod_ksc.py, panel/app/raport_ksc.py, panel/app/lekcje.py, panel/app/trasy/ksc.py, szablony raport_ksc*.html i lekcj*.html |
| Priorytety CVE z Radaru | panel/app/mod_radar.py, panel/app/radar.py, panel/app/trasy/radar.py, szablony radar*.html i pomoc/radar.html, tools/radar-migawka.py, panel/tests/radar-migawka.json |
| Rozpoznanie (Harvester) | panel/app/mod_rozpoznanie.py, panel/app/rozpoznanie.py, panel/app/trasy/rozpoznanie.py, szablony rozpoznanie*.html i pomoc/rozpoznanie.html, moduly/harvester/, tools/synchronizuj-moduly.sh |

Od 1.2.0 rdzeń nie importuje kodu modułów wprost. Moduł rejestruje się plikiem `mod_*.py` (obiekt `Modul`
z panel/app/moduly.py) albo, w osobnym pakiecie, punktem wejścia w grupie `gaptally.moduly`, i dokłada trasy, pozycje
menu, tematy pomocy, pracę w tle, sekcje podsumowania i usługi (priorytety CVE, lekcja przy pozycji). Wydanie
Community to rdzeń bez plików z tabeli; test `test_rdzen_dziala_bez_modulow` uruchamia panel z `GTZ_MODULY=brak`
i sprawdza, że strony rdzenia działają i nie odsyłają do modułów.

Migracje bazy dla tabel modułów zostają w rdzeniu (puste tabele nie przeszkadzają), tak samo polecenia wykonawcy
uruchamiające kontenery modułów (`wcag_start`, `spis_start`). Do rozdzielenia repozytoriów (styczeń 2027) repozytorium
jest prywatne i nic nie jest rozpowszechniane na AGPL-3.0.

Pole `dostepnosc` w podsumowaniu dla konsoli i GRC (panel/app/podsumowanie.py) należy do rdzenia jako część kontraktu;
bez modułu Dostępność ma wartość `null`.
