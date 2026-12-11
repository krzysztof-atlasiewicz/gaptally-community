# API GapTally ZAP Panel (v1)

API służy do uruchamiania skanów z potoków CI/CD i do pobierania wyników bez logowania do panelu. Działa w tym samym procesie co panel, pod adresem `/api/v1`, i przestrzega tych samych reguł:

* skan startuje tylko na celu z projektu tokenu;
* potrzebna jest autoryzacja tego projektu, a start musi mieścić się w jej oknie czasowym;
* wykonawca sprawdza plany jak przy każdym innym starcie;
* każde wywołanie trafia do dziennika zdarzeń. Jako użytkownik zapisuje się `api:<nazwa tokenu>`, a odmowy mają wynik „odmowa”.

## Token

Token tworzy administrator na stronie projektu (**Projekty → projekt → Tokeny API**):

* Nazwa, np. „potok CI sklepu”.
* Zakres:
  * `odczyt`: stan, przebiegi, raporty, rejestr;
  * `pasywny`: odczyt i start skanu pasywnego;
  * `aktywny`: odczyt i start skanu pasywnego albo aktywnego.
* Ważność: od 1 do 365 dni, domyślnie 90.

Pełny token (`gtz_<8 znaków>_<43 znaki>`) widać tylko raz, zaraz po utworzeniu. Panel zapisuje jego identyfikator i skrót SHA-256, więc tokenu nie da się odczytać ani z bazy, ani z kopii. Token przestaje działać, gdy:

* wygaśnie;
* administrator go unieważni;
* projekt zostanie zarchiwizowany.

Token podaje się w nagłówku `Authorization: Bearer gtz_…`. API nie używa ciasteczek, więc nie wymaga tokenu CSRF.

## Dostęp sieciowy

Panel słucha tylko na `127.0.0.1` serwera skanującego. Potok dociera do niego na jeden z trzech sposobów:

* przez runner na tym samym serwerze (GitHub Actions self-hosted, GitLab Runner typu shell);
* przez tunel SSH;
* przez proxy z TLS (tryb HTTPS z 0.13, opisany w `docs/administracja.md`). Jeśli wystawiasz `/api/` za proxy, ogranicz tę ścieżkę do adresów runnerów.

## Wywołania

Błędy zwracane są jako JSON `{"blad": "opis po polsku"}` z kodem HTTP:

| Kod | Znaczenie |
| --- | --- |
| 401 | brak tokenu, token nieznany, wygasły, unieważniony albo projekt zarchiwizowany |
| 403 | zakres tokenu nie pozwala na tę operację |
| 404 | brak obiektu w projekcie tokenu |
| 409 | konflikt: trwa inny przebieg, start poza oknem autoryzacji, odmowa wykonawcy, brak raportu |
| 422 | błędne albo brakujące pola |

| Metoda i ścieżka | Zakres | Opis |
| --- | --- | --- |
| `GET /api/v1/projekt` | odczyt | projekt, dane tokenu, czy skaner jest zajęty, cele z prefiksem i dostępnymi profilami, ważne autoryzacje |
| `POST /api/v1/przebiegi` | pasywny / aktywny | start przebiegu; treść JSON opisana niżej; odpowiedź 201 i nagłówek `Location` |
| `GET /api/v1/przebiegi?limit=20` | odczyt | ostatnie przebiegi projektu (najwyżej 200) |
| `GET /api/v1/przebiegi/{id}` | odczyt | stan przebiegu; dla trwającego pole `postep` w procentach |
| `GET /api/v1/przebiegi/{id}/alerty?prog=wysokie` | odczyt | liczby alertów według ryzyka, lista alertów i bramka |
| `GET /api/v1/przebiegi/{id}/raport.json` | odczyt | raport JSON ZAP przebiegu |
| `GET /api/v1/rejestr?status=&ryzyko=&walidacja=` | odczyt | pozycje rejestru podatności projektu |
| `POST /api/v1/raporty?prog=wysokie&do_rejestru=1&ryzyko=1` | pasywny | raport skanera w treści żądania (od 1.0.0-rc17): import, zapis do rejestru i bramka; opis niżej |

Treść JSON dla `POST /api/v1/przebiegi`:

* `cel`: nazwa celu z projektu tokenu;
* `plan`: `pasywny` albo `aktywny`;
* `autoryzacja`: identyfikator autoryzacji;
* `profil` (opcjonalnie): `standardowy`, `szybki` albo `api`;
* `potwierdzam_aktywny`: przy planie aktywnym obowiązkowo `true`, odpowiednik potwierdzenia w panelu.

Pola przebiegu:

* `id`, `plan`, `profil`, `cel`, `status` (`trwa` albo `zakonczony`);
* `ocena`, `ocena_opis`, `kod`;
* `start`, `stop_o` (godzina obowiązkowego zatrzymania), `koniec`;
* `raport`: rdzeń nazwy raportu;
* `udany`: `true` tylko dla przebiegu technicznie zakończonego (kod 0, wszystkie zadania, raporty). Przebieg nieudany albo przerwany nie może przejść bramki, nawet jeśli ma zero alertów.

Bramka (`/alerty`):

* parametr `prog`: `wysokie`, `srednie`, `niskie`, `informacyjne` albo `brak`;
* `ponad_progiem`: liczba alertów o ryzyku równym progowi lub wyższym;
* `przechodzi`: `udany` i brak alertów od progu w górę.

Przykład w powłoce (wymaga `curl` i `jq`):

```sh
H="Authorization: Bearer $GAPTALLY_TOKEN"
curl -sS -H "$H" "$GAPTALLY_URL/api/v1/projekt" | jq '.autoryzacje'
curl -sS -H "$H" -H 'Content-Type: application/json' \
     -d '{"cel":"sklep","plan":"pasywny","autoryzacja":12}' "$GAPTALLY_URL/api/v1/przebiegi"
curl -sS -H "$H" "$GAPTALLY_URL/api/v1/przebiegi/57/alerty?prog=srednie" | jq '.przechodzi'
```

## Wysyłka raportów skanerów z CI (od 1.0.0-rc17)

`POST /api/v1/raporty` przyjmuje w treści żądania surowy plik raportu (do 50 MB): ZAP (JSON, XML), SARIF 2.1.0 (Semgrep, Trivy, CodeQL, GitHub code scanning, Snyk), Nuclei (JSON, JSONL), Burp Suite (XML), Greenbone/OpenVAS (XML, CSV), Nmap (XML), testssl.sh (JSON) , naabu (JSONL) albo Trivy (JSON). Format panel rozpoznaje po treści, nazwę pliku podaje nagłówek `X-Nazwa-Pliku`. Działa też w trybie Rejestr, bez skanera.

Parametry:

* `prog`: próg bramki, jak przy `/alerty`;
* `do_rejestru`: `1` (domyślnie) zapisuje nowe pozycje w rejestrze, `0` sam raport;
* `ryzyko`: od jakiego ryzyka zapisywać pozycje (0 informacyjne … 3 wysokie, domyślnie 1).

Odpowiedź (201, a 200 dla pliku wysłanego już wcześniej, `"duplikat": true`, bez ponownego importu):

* `rdzen`, `format`, `narzedzie`, `alerty`, `wystapienia`, `nowe` (nowe pozycje rejestru);
* `liczby`: wystąpienia według ryzyka;
* `ponad_progiem`, `przechodzi`, `blokuja`: wystąpienia od progu w górę, które zatrzymują potok;
* `pominiete_z_rejestru`: wystąpienia od progu, które zespół już ocenił w rejestrze i bramka je pomija: fałszywy alarm, zaakceptowane ryzyko albo odroczenie z terminem w przyszłości (po terminie znów blokują).

Klient `tools/api/gaptally_raport.py <plik> --prog wysokie` (biblioteka standardowa Pythona) kończy się kodem 0, gdy bramka przechodzi, 1 przy wystąpieniach od progu i 3 przy błędzie. Gotowe przykłady: `tools/api/przyklady/github-actions-raporty.yml` (Semgrep i Trivy) i `gitlab-ci-raporty.yml` (Semgrep, Trivy, Nuclei).

```sh
curl -sS -H "Authorization: Bearer $GAPTALLY_TOKEN" -H "X-Nazwa-Pliku: semgrep.sarif" \
     --data-binary @semgrep.sarif "$GAPTALLY_URL/api/v1/raporty?prog=wysokie" | jq '.przechodzi, .blokuja'
```

## Klient dla potoków

`tools/api/gaptally_ci.py` korzysta tylko z biblioteki standardowej Pythona 3.8+. Robi kolejno:

1. Uruchamia przebieg. Bez `--autoryzacja` wybiera pierwszą ważną autoryzację projektu, która obejmuje plan.
2. Czeka na koniec przebiegu.
3. Zapisuje raport JSON (`--raport`).
4. Sprawdza bramkę (`--prog`).

Kody wyjścia:

* `0`: przechodzi;
* `1`: alerty od progu w górę;
* `2`: przebieg nieudany albo przerwany;
* `3`: błąd tokenu, autoryzacji, połączenia albo czasu.

Zmienne środowiskowe:

* `GAPTALLY_URL` i `GAPTALLY_TOKEN`: adres panelu i token, obowiązkowe;
* `GAPTALLY_CA`: opcjonalny plik urzędu certyfikacji proxy.

Przykłady potoków:

* `tools/api/przyklady/github-actions.yml`
* `tools/api/przyklady/gitlab-ci.yml`

Skan trwa minuty, a przy planie aktywnym nawet ponad godzinę. Ustaw w potoku limit czasu dłuższy niż `--czekaj-min` (domyślnie 120 minut).
