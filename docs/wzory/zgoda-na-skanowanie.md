# Wzór: zgoda na instalację maszyny audytu i na skanowanie bezpieczeństwa

> Wzór roboczy do uzgodnienia z klientem i jego prawnikiem. Nie jest poradą prawną. Pola w nawiasach ostrych uzupełnia się przed podpisem. Podpisany dokument (PDF) dołącza się w panelu do autoryzacji skanowania; panel zapisuje jego skrót SHA-256.

**Numer dokumentu:** `<np. OP-2027-01>`  **Data:** `<dd.mm.rrrr>`

## 1. Strony

* **Zamawiający (właściciel systemów):** `<nazwa, adres, NIP>`, reprezentowany przez `<imię, nazwisko, stanowisko>`.
* **Wykonawca audytu:** `<nazwa, adres, NIP>`, reprezentowany przez `<imię, nazwisko>`.
* **Umowa, której dotyczy zgoda:** `<numer i data umowy lub zlecenia>`.

## 2. Maszyna audytu

Zamawiający zgadza się na uruchomienie w swoim środowisku maszyny wirtualnej z oprogramowaniem GapTally ZAP Panel (panel, wykonawca poleceń, skaner OWASP ZAP), na warunkach:

| Pole | Wartość |
| --- | --- |
| Środowisko i sieć | `<hiperwizor, segment sieci, adres IP maszyny>` |
| Dostęp administracyjny wykonawcy | `<SSH z adresów …, VPN …, konto …>` |
| Dostęp maszyny do Internetu | `<brak / tylko aktualizacje / pełny>` |
| Okres utrzymania maszyny | od `<data>` do `<data>`; po tym terminie dane są usuwane zgodnie z pkt 6 |

Panel jest dostępny wyłącznie lokalnie na maszynie (adres 127.0.0.1) przez tunel SSH; nie wystawia żadnej usługi do sieci zamawiającego.

## 3. Cele skanowania

Skanowane mogą być wyłącznie poniższe adresy. Wykonawca wpisuje je na serwerze poleceniem `gaptally cel-dodaj`; skaner odrzuca każdy inny adres.

| Lp. | Adres (URL z prefiksem ścieżki) | System / właściciel merytoryczny | Ścieżki wyłączone (nie wolno ich dotykać) |
| --- | --- | --- | --- |
| 1 | `<https://…/>` | `<…>` | `<np. /wyloguj, /usun, /admin/…>` |
| 2 | | | |

## 4. Tryb i okna czasowe

| Tryb | Co robi | Zgoda | Okno czasowe |
| --- | --- | --- | --- |
| Pasywny | przegląda strony i analizuje odpowiedzi, nie wysyła ataków | ☐ tak ☐ nie | `<od dd.mm godz. – do dd.mm godz.>` |
| Aktywny | wysyła testowe żądania atakujące (np. wstrzyknięcia) do celów z pkt 3 | ☐ tak ☐ nie | `<od … – do …>` |

* Konta testowe do logowania w aplikacjach: `<loginy, role; przekazane osobnym kanałem>`.
* Środowisko: ☐ produkcyjne ☐ testowe / przedprodukcyjne. Kopia danych przed skanem aktywnym: `<tak, wykonuje …>`.
* Wykonawca przerywa skan natychmiast na wezwanie osoby kontaktowej zamawiającego.

## 5. Kontakty w czasie skanowania

| Rola | Imię i nazwisko | Telefon | E-mail |
| --- | --- | --- | --- |
| Osoba zatwierdzająca po stronie zamawiającego | | | |
| Administrator aplikacji (dostępny w oknie skanu aktywnego) | | | |
| Kierownik audytu po stronie wykonawcy | | | |

## 6. Dane i ich usunięcie

* Wyniki skanów, raporty i rejestr podatności są przechowywane wyłącznie na maszynie audytu. Wykonawca nie przesyła ich poza środowisko zamawiającego, chyba że strony ustalą inaczej: `<sposób przekazania raportu>`.
* Po zakończeniu audytu wykonawca eksportuje dane (polecenie `gaptally zakoncz-audyt`), przekazuje archiwum `<zamawiającemu / zaszyfrowane, hasło osobnym kanałem>`, usuwa dane z maszyny i sporządza protokół usunięcia podpisywany przez obie strony.
* Kopie migawkowe i kopie zapasowe maszyny wykonane przez zamawiającego usuwa zamawiający.

## 7. Podpisy

| Za zamawiającego | Za wykonawcę |
| --- | --- |
| `<imię, nazwisko, stanowisko>` | `<imię, nazwisko>` |
| data, podpis: | data, podpis: |
