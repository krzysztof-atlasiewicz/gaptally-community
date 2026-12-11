# Przebieg audytu w pilotażu (od 1.0.0-rc8)

Instrukcja dla audytora: kolejne kroki od pustego panelu do protokołu usunięcia danych. Instalację maszyny u klienta,
wymagania i listę kontrolną dnia instalacji opisuje [wdrozenie-u-klienta.md](wdrozenie-u-klienta.md); tu zakłada się,
że `sudo gaptally stan` pokazuje działający panel i wykonawcę, a cele ze zgody są na liście `sudo gaptally cele`.

Panel otwiera się przez tunel SSH: `ssh -L 8095:127.0.0.1:8095 <maszyna>`, potem http://127.0.0.1:8095/. Przy każdej
stronie jest pomoc kontekstowa (odnośnik „Pomoc” w nagłówku).

## Krok 0. Konta

1. Administrator: `sudo gaptally utworz-admina <login> "Imię Nazwisko"`, pierwsze logowanie, zmiana hasła startowego,
   konfiguracja TOTP (obowiązkowa).
2. Konta operatorów i podglądu dla osób klienta: strona **Użytkownicy**. Rola „podgląd” widzi wyniki, nie uruchamia
   niczego i nie zmienia decyzji.

## Krok 1. Projekt i zgoda

1. **Projekty**: projekt na audyt (nazwa klienta i zakresu); prefiksy adresów projektu zgodne ze zgodą.
2. **Autoryzacje → Przygotuj dokument zgody**: dokument zgody generowany z danych projektu (PDF albo DOCX) do podpisu przez klienta, jeśli klient nie ma
   własnego wzoru. Panel ostrzega, gdy cel w zgodzie nie jest na liście dozwolonych celów maszyny.
3. **Autoryzacje**: wpis z podpisanym plikiem zgody, trybem (pasywny albo aktywny), oknem czasowym, numerem dokumentu,
   osobą zatwierdzającą i kontaktem. Każde uruchomienie (spis, badanie dostępności, skan) sprawdza autoryzację
   i okno; po oknie wykonawca zatrzymuje zadanie sam.

## Krok 2. Rozpoznanie (moduł Harvester)

1. **Zakres**: cel (adres z prefiksem) bez wyłączeń albo z wyłączeniami znanymi z góry.
2. **Rozpoznanie**: „Uruchom spis” dla celu. Spis jest bierny: tylko GET i HEAD, w obrębie prefiksu, bez formularzy
   i bez odnośników wyglądających na akcję (wylogowanie, usunięcie, wypisanie). Trwa zwykle kilka minut.
3. Wynik spisu: strony, formularze, technologie, hosty zewnętrzne, zalecenia konfiguracyjne (trafiają do rejestru jako
   „do oceny”) i **propozycja wyłączeń** z uzasadnieniem (logowanie, cele formularzy POST, odnośniki akcji, ścieżki
   administracyjne). Przejrzyj ją z administratorem aplikacji i dopisz wybrane ścieżki do zakresu przyciskiem pod listą.
4. Spis bez stron podaje przyczynę. Najczęstsza: cel w sieci wewnętrznej klienta, którą trzeba dopuścić
   (`sudo gaptally spis-siec-dodaj <CIDR>`).
5. Kolejny spis tego samego celu pokazuje zmiany od poprzedniego i podpowiada ponowny skan, gdy pojawiły się nowe strony,
   formularze albo zalecenia.

## Krok 3. Skan ZAP

1. **Skan**: przebieg pasywny (profil „Szybki” na start) z autoryzacją pasywną. Ocena „zakończony” oznacza, że wszystkie
   zadania planu się wykonały; „zakończony z ostrzeżeniami” i „nieudany” mają opis przyczyny.
2. Przebieg aktywny tylko w oknie zgody na tryb aktywny i z administratorem aplikacji klienta pod telefonem. Panel prosi
   o dodatkowe potwierdzenie.
3. **Raporty**: alerty przebiegu; „Do rejestru” przenosi je do rejestru (bez duplikatów).

## Krok 4. Rejestr i weryfikacja

1. **Rejestr**: każda pozycja ma walidację (do oceny, potwierdzona, fałszywy alarm), status (otwarta, w naprawie,
   naprawiona, zaakceptowana, zamknięta) i uzasadnienie decyzji. Pozycje ze spisu i ze skanu są razem; źródło widać przy pozycji.
2. Eksport rejestru do XLSX dla klienta; retest po poprawkach przez nowy przebieg i porównanie.

## Krok 5. Dostępność (jeśli audyt WCAG jest w umowie)

1. **Dostępność**: próba stron (podpowiedź z ostatniego spisu; uzgodnij ją z klientem, najwyżej 200 stron), badanie
   w widoku komputera i drugie w widoku telefonu. Przeglądarka tylko czyta strony: bez formularzy, bez żądań innych
   niż GET i HEAD, bez adresów wewnętrznych spoza celu.
2. Wynik badania to podpowiedź: dla każdego z 50 kryteriów lista kontrolna pokazuje naruszone reguły, zrzuty elementów
   i wskazówkę „Jak sprawdzić” do testu ręcznego. Decyzję (spełnione, niespełnione, nie dotyczy) i uwagi wpisuje audytor
   przy każdym kryterium; bez decyzji raport jest oznaczony jako roboczy.
3. Dane do deklaracji (podmiot, daty, osoba kontaktowa, ewentualny audytor zewnętrzny), potem **Raport PDF/DOCX**
   i **Projekt deklaracji (HTML)** w strukturze z warunków technicznych publikacji deklaracji. Deklarację publikuje
   podmiot publiczny.

## Krok 6. Raport końcowy

**Raport końcowy** (PDF albo DOCX) zbiera projekt, podstawę (autoryzacje użyte w przebiegach), zakres, przebiegi
i ustalenia z rejestru z decyzjami. Przejrzyj go przed przekazaniem; pozycje „do oceny” są w nim wyróżnione.

## Krok 7. Zakończenie

1. Pobierz przez tunel raport końcowy, raport dostępności, eksport rejestru i projekt deklaracji.
2. `sudo gaptally zakoncz-audyt <katalog> --potwierdzam`: archiwum wszystkich danych, usunięcie z maszyny, protokół
   do podpisu obu stron (szczegóły: [wdrozenie-u-klienta.md](wdrozenie-u-klienta.md), rozdz. 7).
3. Protokół przekazania wyników: [wzory/protokol-przekazania-wynikow.md](wzory/protokol-przekazania-wynikow.md).

## Aktualizacja w trakcie pilotażu

Nowa wersja przychodzi jako paczka offline. Na maszynie klienta:

```
sha256sum -c gaptally-zap-panel-<wersja>-offline-amd64.tar.sha256
tar -xf gaptally-zap-panel-<wersja>-offline-amd64.tar
sudo gaptally aktualizuj ./gaptally-zap-panel-<wersja>-offline-amd64
```

Aktualizacja robi kopię bazy, wczytuje obrazy z paczki (bez Internetu), uruchamia panel i sprawdza go; przy błędzie
wraca do poprzedniej wersji sama. Ręczny powrót: `sudo gaptally powrot`. Nie aktualizuj w trakcie przebiegu skanu,
spisu ani badania dostępności.

## Gdy coś nie działa

| Objaw | Co sprawdzić |
| --- | --- |
| Przycisk startu nieaktywny | autoryzacja w oknie czasowym dla tego celu i trybu; cel na liście `sudo gaptally cele` |
| „Moduł nie jest zainstalowany” na Rozpoznaniu albo Dostępności | `sudo gaptally stan`; paczka offline zawiera `obrazy/harvester.tar` i `obrazy/wcag.tar` |
| Spis bez stron | opis wyniku spisu; sieć prywatna celu: `sudo gaptally spis-siec-dodaj <CIDR>`; `sudo gaptally gotowosc` |
| Badanie dostępności: „strona przekierowała poza prefiks” | strona przekierowuje na inny adres (np. logowanie SSO); dodaj właściwy prefiks jako cel albo pomiń stronę |
| Przebieg „nieudany” | opis przebiegu i log (strona przebiegu); osiągalność celu z sieci skanera: `sudo gaptally gotowosc` |
| Panel nie odpowiada | `sudo gaptally stan`; `journalctl -u gaptally-wykonawca`; po aktualizacji `sudo gaptally powrot` |
