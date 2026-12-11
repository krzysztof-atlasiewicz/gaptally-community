# Kontrakt importu wyników modułów: `gaptally-import/1`

Moduły GapTally oddają wyniki w paczce ZIP. Od 1.0.0-rc5 moduł Harvester (spis powierzchni, strona Rozpoznanie) działa na maszynie audytu w osobnym kontenerze uruchamianym przez wykonawcę i oddaje paczkę, którą panel importuje sam. Paczkę z modułu uruchomionego poza panelem importuje się ręcznie albo przez API. Panel nie uruchamia kodu modułów. Przyjmuje tylko ich wyniki, sprawdza paczkę, przypisuje ją do projektu klienta i dopisuje ustalenia do rejestru. Granica bezpieczeństwa panelu, czyli wykonawca z listą dozwolonych poleceń, zostaje bez zmian.

Kontrakt jest wersjonowany. Zmiana niezgodna wstecz dostaje nową nazwę (`gaptally-import/2`), a panel odrzuca wersję, której nie zna.

## Paczka

Archiwum ZIP o rozmiarze do 20 MB, najwyżej 500 plików i 100 MB po rozpakowaniu. W katalogu głównym leży `manifest.json`. Pozostałe pliki mogą leżeć w podkatalogach (najwyżej 3 poziomy). Nazwy składają się z liter, cyfr i znaków `. _ -`, bez `..`, ukośników wstecznych i ścieżek bezwzględnych.

```
paczka.zip
├── manifest.json
├── ustalenia.json
├── spis.json            (opcjonalnie)
└── dowody/
    └── naglowki-1.txt   (opcjonalnie)
```

## `manifest.json`

```json
{
  "kontrakt": "gaptally-import/1",
  "modul": "harvester",
  "wersja_modulu": "1.1.0",
  "utworzono": "2027-06-01T10:00:00+02:00",
  "projekt": {"id": 2, "nazwa": "Klient A"},
  "autoryzacja": "AUT/2027/14",
  "pliki": [
    {"sciezka": "ustalenia.json", "rodzaj": "ustalenia", "rozmiar": 1834, "sha256": "9f2c…"},
    {"sciezka": "dowody/naglowki-1.txt", "rodzaj": "dowod", "rozmiar": 412, "sha256": "41aa…"}
  ]
}
```

| Pole | Wymagane | Opis |
|---|---|---|
| `kontrakt` | tak | dokładnie `gaptally-import/1` |
| `modul` | tak | `harvester`, `rwap` albo `inny` |
| `wersja_modulu` | tak | do 40 znaków |
| `utworzono` | tak | czas ISO 8601 ze strefą |
| `projekt` | tak | `id` (liczba) i `nazwa` projektu w panelu; oba muszą się zgadzać z projektem, do którego importujemy |
| `autoryzacja` | nie | sygnatura dokumentu zgody, na podstawie której moduł zebrał dane |
| `pliki` | tak | każdy plik paczki poza manifestem: `sciezka`, `rodzaj` (`ustalenia`, `spis`, `dowod`), `rozmiar` w bajtach, `sha256` (64 małe znaki szesnastkowe) |

## Plik rodzaju `ustalenia`

```json
{
  "ustalenia": [
    {
      "id": "H-0001",
      "regula": "naglowki-bezpieczenstwa",
      "tytul": "Brak nagłówka Content-Security-Policy",
      "ryzyko": "srednie",
      "pewnosc": "wysoka",
      "url": "https://klient-a.example/aplikacja/",
      "metoda": "GET",
      "parametr": "",
      "fakt": "Odpowiedź GET / nie zawiera nagłówka Content-Security-Policy.",
      "wniosek": "Przeglądarka nie ogranicza źródeł skryptów.",
      "rozwiazanie": "Ustaw politykę CSP dopasowaną do aplikacji.",
      "dowod": "HTTP/1.1 200 OK …",
      "dowod_plik": "dowody/naglowki-1.txt",
      "cwe": 693,
      "decyzja": {"wynik": "potwierdzone", "kto": "Jan Audytor", "kiedy": "2027-06-01T12:00:00+02:00"}
    }
  ]
}
```

| Pole | Wymagane | Opis |
|---|---|---|
| `id` | tak | identyfikator w module; litery, cyfry i `. _ : / -`, do 100 znaków |
| `regula` | tak | reguła albo test modułu, ten sam zestaw znaków |
| `tytul` | tak | do 300 znaków |
| `ryzyko` | tak | `wysokie`, `srednie`, `niskie`, `informacyjne` |
| `pewnosc` | nie | `wysoka`, `srednia` (domyślnie), `niska` |
| `url` | tak | adres http(s) w adresach projektu |
| `metoda`, `parametr` | nie | jak w alertach ZAP |
| `fakt`, `wniosek`, `opis` | nie | obserwacja oddzielona od interpretacji; do 4000 znaków każde |
| `rozwiazanie` | nie | zalecenie, do 4000 znaków |
| `dowod` | nie | fragment dowodu, do 500 znaków |
| `dowod_plik` | nie | ścieżka pliku rodzaju `dowod` z manifestu |
| `cwe` | nie | numer CWE |
| `decyzja` | nie | decyzja człowieka: `wynik` (`potwierdzone` albo `odrzucone`), `kto`, `kiedy` |

Pliki rodzaju `spis` i `dowod` mają dowolną treść. W 0.14 panel sprawdza ich sumy i przechowuje je razem z paczką. Strona Rozpoznanie (od 1.0.0-rc5) czyta spis i propozycję zakresu z paczki Harvestera.

## Co sprawdza panel

Paczka jest przyjmowana w całości albo odrzucana w całości. Odrzuca ją, gdy:

1. plik nie jest ZIP, przekracza limity albo ma niedozwoloną nazwę pliku;
2. brakuje manifestu, wersja kontraktu jest inna albo brakuje pola wymaganego;
3. projekt w manifeście nie jest projektem, do którego importujemy (inny numer albo nazwa), albo projekt jest zarchiwizowany;
4. w paczce jest plik spoza manifestu albo brakuje pliku z manifestu;
5. rozmiar albo suma SHA-256 któregoś pliku nie zgadza się z manifestem;
6. ustalenie ma błędne pole, adres poza adresami projektu albo adres innego projektu;
7. paczka zawiera dwa ustalenia o tej samej regule, adresie, metodzie i parametrze;
8. ta sama paczka (ta sama suma SHA-256) została już zaimportowana do projektu.

Każdy import i każda odmowa trafiają do dziennika zdarzeń.

## Co trafia do rejestru

| Pole rejestru | Wartość |
|---|---|
| Nazwa alertu | `tytul` |
| ID reguły | `<modul>:<regula>`, np. `harvester:naglowki-bezpieczenstwa` |
| Cel | nazwa modułu |
| Raport | `import:<pierwsze 12 znaków SHA-256 paczki>` |
| Ryzyko, pewność | po polsku, jak dla alertów ZAP |
| Opis | `opis`, potem `Fakt: …` i `Wniosek: …` |
| Walidacja | bez decyzji „do oceny”; `potwierdzone` daje „potwierdzona”, `odrzucone` daje „fałszywy alarm” |
| Uwagi | opis decyzji modułu (kto i kiedy) |
| Wykryto | `utworzono` z manifestu |

Pozycja, która już jest w rejestrze (ta sama reguła, adres, metoda i parametr), zostaje bez zmian i liczy się jako pominięta. Paczka zostaje zapisana w katalogu danych panelu (`importy/<sha256>.zip`) jako dowód pochodzenia pozycji.

## Jak przekazać paczkę

- W panelu: strona **Rejestr**, sekcja „Import wyników modułów” (rola operatora projektu).
- Z potoku albo modułu: `POST /api/v1/importy` z tokenem projektu o zakresie co najmniej „pasywny”, paczka w treści żądania:

```
curl -sf -H "Authorization: Bearer $GAPTALLY_TOKEN" -H "Content-Type: application/zip" \
     -H "X-Nazwa-Pliku: paczka.zip" --data-binary @paczka.zip "$GAPTALLY_URL/api/v1/importy"
```

Odpowiedź 201 zawiera numer importu, moduł, sumę paczki oraz liczby ustaleń, nowych i pominiętych pozycji. Błąd kontraktu daje 422 z opisem w polu `blad`.

Schemat JSON manifestu i pliku ustaleń: [kontrakt-importu.schema.json](kontrakt-importu.schema.json). Pomocnik do budowy paczek w Pythonie: `importy.zbuduj_paczke(manifest, pliki)` w kodzie panelu.
