# Wzór: protokół przekazania wyników audytu i zakończenia pracy maszyny audytu

> Wzór roboczy. Protokół usunięcia danych generuje polecenie `sudo gaptally zakoncz-audyt <katalog> --potwierdzam` (plik `protokol-usuniecia-<czas>.txt` z listą usuniętych plików i ich sum SHA-256); ten protokół go uzupełnia i spina z umową.

**Dotyczy zgody nr:** `<OP-2027-01>`  **Umowa:** `<…>`  **Data:** `<dd.mm.rrrr>`

## 1. Przekazane materiały

| Lp. | Materiał | Plik / nośnik | Suma SHA-256 | Sposób przekazania |
| --- | --- | --- | --- | --- |
| 1 | Raport z audytu (PDF z panelu, `/raporty/<…>/pdf`) | | | |
| 2 | Rejestr podatności (XLSX, `/rejestr.xlsx`) | | | |
| 3 | Archiwum danych panelu (`gaptally-audyt-<czas>.tar.gz`, zawiera poświadczenia celów) | | | `<zaszyfrowane, hasło osobnym kanałem>` |
| 4 | Protokół usunięcia danych (`protokol-usuniecia-<czas>.txt` i lista `.pliki`) | | | |

## 2. Przebieg audytu (z panelu)

| Pole | Wartość |
| --- | --- |
| Okres skanowania | od `<…>` do `<…>` |
| Liczba przebiegów pasywnych / aktywnych | `<…>` / `<…>` |
| Cele (zgodne z pkt 3 zgody) | `<…>` |
| Pozycje w rejestrze: wysokie / średnie / niskie / informacyjne | `<…>` |
| Przerwania na wezwanie zamawiającego | `<brak / opis>` |

## 3. Zakończenie pracy maszyny

* ☐ Dane panelu usunięte poleceniem `gaptally zakoncz-audyt`; w protokole „Pliki danych pozostałe po usunięciu: 0”.
* ☐ Lista dozwolonych celów wykonawcy pusta (`gaptally cele`).
* ☐ Dostęp administracyjny wykonawcy odebrany (konto, klucze SSH, VPN).
* ☐ Maszyna wyłączona i usunięta przez zamawiającego, łącznie z migawkami i kopiami zapasowymi (na dyskach SSD i w migawkach nadpisanie plików nie gwarantuje fizycznego usunięcia; skuteczne jest usunięcie całego dysku wirtualnego).

## 4. Podpisy

| Przekazujący (wykonawca) | Przyjmujący (zamawiający) |
| --- | --- |
| `<imię, nazwisko>` | `<imię, nazwisko, stanowisko>` |
| data, podpis: | data, podpis: |
