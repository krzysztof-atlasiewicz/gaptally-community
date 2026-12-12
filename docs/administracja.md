# GapTally ZAP Panel – dokumentacja administratora (wersja 1.1.0)

Dokument dla osoby, która instaluje panel na serwerze klienta, aktualizuje go, pilnuje kopii i odtwarza dane po awarii. Opisuje też model zagrożeń: co panel chroni, przed kim i czego nie chroni.

Polecenia zaczynające się od `sudo gaptally` wykonuje się na serwerze panelu. Skrypt `gaptally` instaluje się w `/usr/local/sbin` przy pierwszej instalacji; przed nią używa się `sudo ./deploy/gaptally` z katalogu kompletu.

## 1. Wymagania

| Element | Wymaganie |
|---|---|
| System | Linux z systemd: sprawdzone Oracle Linux 9 (aarch64), docelowo także RHEL 9, Ubuntu 24.04, Debian 12 |
| Podman | 4.4 lub nowszy (pliki quadlet), tryb bez roota |
| Inne pakiety | python3, curl, tar |
| Pamięć | 2 GB RAM wolne w trakcie skanu (ZAP do 1,5 GB, panel 512 MB) |
| Dysk | 6 GB na obraz ZAP i obrazy panelu, plus miejsce na raporty i kopie; aktualizacja wymaga 1 GB wolnego |
| SELinux | może zostać w trybie Enforcing; zalecany moduł `deploy/selinux/gaptally_panel.te` |
| Sieć | dostęp do rejestru obrazów przy instalacji (ghcr.io, docker.io); w czasie pracy wyjście do badanych aplikacji, poczty, Jira, serwera kopii |

## 2. Instalacja

1. Skopiuj komplet na serwer i rozpakuj, np. `~/gtz-0.14.0`.
2. Zainstaluj (konto systemowe `gtzwyk` powstanie, jeśli go brak):

   ```bash
   cd ~/gtz-0.14.0
   sudo GTZ_SELINUX_MODUL=1 ./deploy/gaptally instaluj gtzwyk
   ```

   `GTZ_SELINUX_MODUL=1` wgrywa moduł SELinux pozwalający kontenerowi panelu łączyć się z gniazdem wykonawcy; bez niego kontener panelu działa bez etykiety SELinux. Usługi laboratoryjne (cel testowy, poczta, odbiornik webhooków, dostawca tożsamości, serwer kopii) wyłącza się zmiennymi `GTZ_LAB_POCZTA=0`, `GTZ_LAB_HAK=0`, `GTZ_LAB_IDP=0`, `GTZ_LAB_KOPIE=0`. Na serwerze klienta zwykle wyłącza się wszystkie.
3. Ustaw cele, które wykonawca może skanować, i obraz ZAP:

   ```bash
   sudo vi /etc/gaptally-zap/wykonawca.json     # dozwolone_cele, siec, obraz_tag
   sudo systemctl restart gaptally-wykonawca
   ```

   Wykonawca odrzuca każdy skan celu spoza `dozwolone_cele`, nawet gdy panel zostałby przejęty.
4. Utwórz pierwszego administratora (hasło startowe podaje się ze standardowego wejścia; panel wymusi jego zmianę):

   ```bash
   sudo gaptally utworz-admina admin "Imię Nazwisko"
   ```

5. Sprawdź stan: `sudo gaptally stan`. Panel odpowiada na `http://127.0.0.1:8095/` tylko na tym serwerze.
6. Zaloguj się przez tunel SSH ze swojego komputera: `ssh -L 8095:127.0.0.1:8095 serwer`, potem `http://127.0.0.1:8095/`. Włącz drugi składnik (TOTP) na koncie administratora (Konto → Logowanie dwuskładnikowe).
7. Skonfiguruj kopie poza serwerem (rozdział 6) i zapisz plik klucza sekretów w bezpiecznym miejscu (rozdział 7).

### Tryb Rejestr: instalacja bez skanera (od 1.0.0-rc12)

Gdy organizacja skanuje sama (ZAP w CI, zewnętrzny audytor) i potrzebuje tylko rejestru napraw, instaluje się profil `rejestr`:

```bash
sudo GTZ_PROFIL=rejestr ./deploy/gaptally instaluj gtzwyk
```

Instalator pomija obraz ZAP, moduły Harvester i WCAG oraz usługi laboratoryjne; wystarczą 2 GB pamięci i 5 GB dysku (`sudo GTZ_PROFIL=rejestr ./deploy/gaptally gotowosc`). Panel prowadzi wtedy do rejestru, a strony skanu, przebiegów, zakresu, autoryzacji, harmonogramu, wersji ZAP, rozpoznania i dostępności odpowiadają 404 z wyjaśnieniem. Wykonawca dostaje `"tryb": "rejestr"` w `wykonawca.json` i odmawia startu skanu, spisu, badania dostępności i pobrania obrazu, nawet gdyby panel został przejęty. Raporty ZAP wgrywa się na stronie Raporty (import raportu JSON albo XML), listy z innych narzędzi na stronie Rejestr. Paczkę offline tylko z obrazem panelu buduje `bash tools/paczka-offline.sh amd64 <katalog> rejestr`.

Przejście na pełny profil: `sudo GTZ_PROFIL=pelny ./deploy/gaptally instaluj` z katalogu kompletu (dane zostają).

## 3. Ustawienia (`/etc/gaptally-zap/panel.env`)

Plik należy do roota z grupą konta panelu (0640). Po zmianie: `sudo gaptally przeladuj` (panel startuje z nowymi ustawieniami i jest sprawdzany).

| Zmienna | Znaczenie | Domyślnie |
|---|---|---|
| `GTZ_PANEL_URL` | adres panelu widziany przez użytkowników (linki w poczcie, SSO); `https://` włącza tryb HTTPS | `http://127.0.0.1:8095` |
| `GTZ_HTTPS=1` | tryb HTTPS za proxy: ciasteczka `Secure`, HSTS, nagłówki `X-Forwarded-*` | wyłączony |
| `GTZ_HSTS_S` | czas HSTS w sekundach | 31536000 |
| `GTZ_ZAUFANE_PROXY` | adresy lub sieci CIDR, od których panel przyjmuje `X-Forwarded-*` | każdy proces tego serwera |
| `GTZ_2FA` | kto musi mieć TOTP: `administrator`, `wszyscy`, `brak` | `administrator` |
| `GTZ_MODULY` | moduły panelu (od 1.2.0): brak zmiennej = wszystkie zainstalowane, `brak` = sam rdzeń, lista po przecinku = tylko te (`dostepnosc`, `ksc`, `radar`, `rozpoznanie`) | wszystkie |
| `GTZ_HASLA` | kto loguje się hasłem przy SSO: `wszyscy`, `administrator`, `nikt` | `wszyscy` |
| `GTZ_SMTP_HOST`, `_PORT`, `_TLS`, `_LOGIN`, `_HASLO`, `_OD` | poczta (powiadomienia, przypomnienia, alarmy) | brak poczty |
| `GTZ_POWIADOMIENIA_PELNE` | `1`: e-mail i webhooki z pełnym opisem (cele, odpowiedzialni, wyniki porównania); domyślnie tylko temat (liczby, numery) i link do panelu (od 1.0.0-rc14) | `0` |
| `GTZ_OIDC_ISSUER`, `_KLIENT`, `_SEKRET`, `_NAZWA`, `_ADMIN`, `_OPERATOR`, `_PODGLAD`, `_GRUPY`, `_MFA` | logowanie SSO (OpenID Connect) i mapowanie grup na role | brak SSO |
| `GTZ_LDAP_URL`, `_STARTTLS`, `_CA`, `_BAZA`, `_KONTO`, `_HASLO`, `_UPN`, `_FILTR`, `_NAZWA`, `_ADMIN`, `_OPERATOR`, `_PODGLAD` | logowanie kontem domenowym LDAP/Active Directory (od 1.3.0), opis w `panel/app/ldap_ad.py`; konta z hasłem lokalnym logują się nim | brak LDAP |
| `GTZ_SIEM_URL`, `GTZ_SIEM_TOKEN`, `GTZ_SIEM_SYSLOG`, `GTZ_SIEM_CA`, `GTZ_SIEM_OD` | eksport dziennika zdarzeń do SIEM (od 1.3.0), opis w `docs/siem.md` | brak eksportu |
| `GTZ_ZAP_MAKS_DNI`, `GTZ_GREENBONE_MAKS_DNI` | po ilu dniach bez aktualizacji obrazu ZAP albo bez nowego raportu Greenbone monitoring zgłasza „uwaga” (od 1.3.0) | 60, 35 |
| `GTZ_LLM_URL`, `GTZ_LLM_MODEL`, `GTZ_LLM_TYP`, `GTZ_LLM_KLUCZ`, `GTZ_LLM_ZEWNETRZNY` | moduł Asystent AI (od 1.5.0): model językowy (Ollama `http://127.0.0.1:11434` albo interfejs zgodny z OpenAI); model poza siecią lokalną tylko przez HTTPS i z `GTZ_LLM_ZEWNETRZNY=1` | brak (asystent działa na regułach); od 1.5.1 najprościej `sudo gaptally llm <model>` (Ollama w sieci wewnętrznej, tylko dla panelu), `llm-stan`, `llm-wylacz [--usun-model]`; `GTZ_LLM_TIMEOUT` (s, domyślnie 600), `GTZ_OBRAZ_LLM`, `GTZ_LLM_PAMIEC` (domyślnie 6g) |
| `GTZ_CERTYFIKAT_DNI` | moduł Skanery sieciowe (od 1.5.0): ile dni przed wygaśnięciem certyfikatu monitoring zgłasza „uwaga” | 30 |
| `GTZ_KOORDYNATOR_MAKS_DNI` | moduł Panel koordynatora (od 1.4.0): po ilu dniach bez podsumowania jednostka jest „nieaktualna” | 8 |
| `GTZ_GREENBONE_URL`, `_LOGIN`, `_HASLO`, `_CA`, `_FEED_MAKS_DNI`, `_BEZ_TLS` | moduł Skany Greenbone (od 1.4.0): połączenie GMP z gvmd (`tls://host:9390`), wiek feedu NVT dla monitoringu; opis w `panel/app/gmp.py` | brak |
| `GTZ_ZRODLO_URL` | adres kodu źródłowego w stopce (AGPL-3.0 art. 13), dla zmienionych wersji rdzenia | repozytorium gaptally-community |
| `GTZ_HOSTY_DODATKOWE` | dodatkowe hosty dozwolone dla webhooków i Jira | lista wbudowana |
| `GTZ_METRYKI_TOKEN` | token (16+ znaków) do `/metryki` (Prometheus) | wyłączone |
| `GTZ_DYSK_UWAGA_GB`, `GTZ_DYSK_BLAD_GB`, `GTZ_KOPIA_MAX_DNI`, `GTZ_MONITORING_CO` | progi monitoringu | 5, 2, 7, 300 |
| `GTZ_KOPIA_GODZINA` | codzienna kopia automatyczna (czas lokalny), pusta wartość wyłącza | `02:30` |
| `GTZ_KOPIA_RETENCJA_DNI`, `GTZ_KOPIA_MIN` | retencja kopii automatycznych na serwerze | 14 dni, min. 3 |
| `GTZ_KOPIE_ZDALNE` | `sftp` albo `s3` (rozdział 6) | tylko lokalnie |

Sekrety w tym pliku (hasło SMTP, sekret SSO, klucz S3) czyta tylko root i Podman konta panelu. Sekrety wpisywane w panelu (TOTP, webhooki, token Jira) leżą w bazie zaszyfrowane (rozdział 7).

### Dane logowania do badanych aplikacji (`/etc/gaptally-zap/poswiadczenia.json`)

Plik czyta tylko wykonawca (właściciel: konto wykonawcy, prawa 0600); panel go nie widzi. Klucz to dozwolony cel z `wykonawca.json`. Wpis ma jedną z dwóch postaci:

```json
{"https://serwis.example.pl/": {"login": "konto-testowe", "haslo": "..."},
 "https://api.example.pl/": {"naglowek": "Authorization", "wartosc": "Bearer ..."}}
```

Pierwsza służy do logowania formularzem, druga (od 0.14) do tokenu w nagłówku. Od 0.14.1 jeden wpis może zawierać oba zestawy pól, a sposób logowania wybiera zakres celu w panelu; nazwa nagłówka jest domyślnie `Authorization`. Wpisy z innym kluczem niż dozwolony cel albo ze znakiem nowej linii są pomijane. Po zmianie pliku nie trzeba restartu: wykonawca czyta go przy każdym starcie skanu.

### Wspólna blokada ciężkich zadań (`blokada_wspolna`, od 0.14.1)

Gdy na tym samym serwerze działa inny system z ciężkimi zadaniami (np. cykl katalogu Radaru Podatności), w `wykonawca.json` można wskazać plik blokady `flock`, którego ten system używa:

```json
"blokada_wspolna": "/run/lock/ciezkie-zadania.lock"
```

Wykonawca otwiera plik tylko do odczytu (nie tworzy go i nie zmienia). Przed startem skanu bierze blokadę bez czekania: gdy trzyma ją inne zadanie, start jest odrzucany z komunikatem „na serwerze trwa inne ciężkie zadanie”. Blokada jest trzymana do końca przebiegu, więc inne zadanie czeka na koniec skanu. Uwaga: skan aktywny może trwać do 95 minut; system, który czeka na blokadę krócej (Radar czeka do 60 minut), może w tym czasie zgłosić błąd cyklu. Brak pliku blokady nie blokuje skanu. Po zmianie: `sudo systemctl restart gaptally-wykonawca`.

## 4. Dostęp do panelu

**Tunel SSH (domyślnie).** Panel słucha tylko na 127.0.0.1. Każdy użytkownik łączy się tunelem SSH; dostęp kontroluje konto SSH na serwerze. Tak zostaje, dopóki klient nie zdecyduje inaczej.

**Serwer proxy z TLS (od 0.13).** Gdy użytkownicy mają wchodzić przeglądarką bez tunelu, nginx albo Caddy na tym samym serwerze przyjmuje HTTPS i przekazuje żądania na 127.0.0.1:8095. Przykłady: `deploy/proxy/nginx-gaptally.conf` i `deploy/proxy/Caddyfile` (przekierowanie z HTTP, TLS 1.2/1.3, ograniczenie do sieci firmowej, limit przesyłanych plików). W `panel.env` ustaw `GTZ_PANEL_URL=https://…` i `GTZ_HTTPS=1`, potem `sudo gaptally przeladuj`. Panel wysyła wtedy ciasteczka z flagą `Secure`, nagłówek `Strict-Transport-Security` i zapisuje w dzienniku adres klienta z nagłówka `X-Forwarded-For`.

Wystawienie panelu do internetu jest decyzją klienta. Zalecenie: tylko sieć firmowa lub VPN, SSO z MFA albo obowiązkowy TOTP dla wszystkich (`GTZ_2FA=wszyscy`).

## 5. Aktualizacja i powrót

```bash
cd ~ && tar -xf gaptally-zap-panel-0.13.1.tar     # albo rozpakuj zip
sudo gaptally aktualizuj ~/gtz-0.13.1
```

Aktualizacja: sprawdza miejsce (1 GB) i czy nie trwa skan; buduje nowy obraz obok starego; zatrzymuje panel; kopiuje bazę, wykonawcę i plik quadlet do `/opt/gaptally-zap/dane/kopie/aktualizacja-<czas>-<stara>-<nowa>/`; przełącza wersję; sprawdza, czy panel odpowiada, łączy się z wykonawcą i obie części są w nowej wersji. Gdy kontrola nie przejdzie w 120 s, wraca sama do poprzedniej wersji i bazy. Migracje bazy są numerowane; przed każdą powstaje spójna kopia bazy.

Ręczny powrót do wersji sprzed ostatniej aktualizacji: `sudo gaptally powrot`. Powrót przywraca bazę sprzed aktualizacji, więc zmiany zapisane później przepadają (zostają w kopii aktualizacji).

Wersja 0.13 przy pierwszym starcie szyfruje sekrety w bazie (migracja 2) i tworzy plik klucza `/opt/gaptally-zap/dane/sekrety.key`. Panel 0.12 nie odczyta zaszyfrowanych sekretów, dlatego powrót z 0.13 do 0.12 przywraca też bazę sprzed aktualizacji (robi to `gaptally powrot`).

## 6. Kopie

### Pełny eksport danych projektu (od 1.0.0-rc14)

Dane należą do klienta i zabiera je zawsze, niezależnie od licencji i stanu skanera. Administrator projektu pobiera w panelu przycisk „Pełny eksport” na stronie Rejestr, a bez przeglądarki:

```bash
sudo gaptally eksport-danych 1 /root/eksport      # numer projektu, katalog docelowy
```

Archiwum ZIP zawiera rejestr (XLSX, CSV, JSON ze wszystkimi polami), historię zmian pozycji z dziennika (`historia.csv`), pliki dowodów (`dowody/`), raporty ZAP projektu (`raporty/`) i `manifest.json` z sumami SHA-256 każdego pliku. Eksport zapisuje się w dzienniku. Pełne zakończenie pracy na maszynie (eksport wszystkiego i usunięcie danych z protokołem) robi `gaptally zakoncz-audyt`.


**Co obejmuje kopia.** Bazę panelu (konta, autoryzacje, zakresy, przebiegi, rejestr, dziennik), plany, raporty, logi przebiegów i pliki zgód, w jednym pliku `gaptally-zap-RRRR-MM-DD-GGMMSS.tar.gz` z sumą SHA-256 w pliku `.sha256`. Nie obejmuje obrazu ZAP ani pliku klucza sekretów.

**Kopie automatyczne.** Codziennie o `GTZ_KOPIA_GODZINA` (domyślnie 02:30), nie w trakcie skanu (kopia czeka na jego koniec). Kopie automatyczne starsze niż `GTZ_KOPIA_RETENCJA_DNI` są usuwane z serwera, ale zawsze zostaje `GTZ_KOPIA_MIN` najnowszych. Kopie ręczne i kopie bezpieczeństwa sprzed odtworzenia retencja pomija; usuwa się je ręcznie z katalogu `/opt/gaptally-zap/dane/kopie/`. Kopia teraz: przycisk na stronie Kopie albo `sudo gaptally kopia`.

**Poza serwer: SFTP.** Na serwerze kopii załóż konto z katalogiem na kopie. Potem:

```bash
sudo gaptally kopie-klucz-sftp           # tworzy klucz panelu i wypisuje klucz publiczny
# klucz publiczny dopisz do ~/.ssh/authorized_keys konta kopii na serwerze kopii
ssh-keyscan -t ed25519 kopie.example.pl  # klucz hosta serwera kopii
```

W `panel.env`:

```
GTZ_KOPIE_ZDALNE=sftp
GTZ_SFTP_HOST=kopie.example.pl
GTZ_SFTP_PORT=22
GTZ_SFTP_LOGIN=gaptally
GTZ_SFTP_KATALOG=/srv/kopie/gaptally
GTZ_SFTP_KLUCZ_HOSTA=ssh-ed25519 AAAA...      # z ssh-keyscan; bez niego panel się nie połączy
```

**Poza serwer: S3** (AWS S3 albo zgodny: MinIO, Wasabi, OVH, Hetzner, Backblaze B2). Utwórz koszyk i klucz dostępu z prawem `PutObject`, `GetObject` i `ListBucket` tylko do tego koszyka (najlepiej z włączoną wersjonowaniem i blokadą usuwania). W `panel.env`:

```
GTZ_KOPIE_ZDALNE=s3
GTZ_S3_ADRES=https://s3.eu-central-1.amazonaws.com
GTZ_S3_REGION=eu-central-1
GTZ_S3_KOSZYK=firma-gaptally-kopie
GTZ_S3_PREFIKS=panel1/
GTZ_S3_KLUCZ_ID=...
GTZ_S3_SEKRET=...
```

Po zmianie `sudo gaptally przeladuj`, potem na stronie Kopie przycisk „Wyślij poza serwer” przy najnowszej kopii, żeby sprawdzić połączenie. Kopie automatyczne trafiają poza serwer same; nieudana wysyłka jest ponawiana co godzinę, widać ją w kolumnie „Poza serwerem”, w dzienniku i w kontroli „Kopia poza serwerem” na stronie Stan instalacji (alarm, gdy włączone są powiadomienia).

Panel niczego nie usuwa na serwerze zdalnym. Retencję ustawia się regułą cyklu życia koszyka S3 (np. usuwanie po 90 dniach) albo zadaniem na serwerze SFTP.

## 7. Klucz sekretów

Sekrety wpisywane w panelu: tajne klucze TOTP kont, adresy i sekrety podpisu webhooków (adres Teams lub Slack sam jest tokenem) i tokeny Jira są w bazie zaszyfrowane AES-256-GCM kluczem z pliku `/opt/gaptally-zap/dane/sekrety.key` (prawa 0600, tworzony przy pierwszym starcie 0.13). Kopia bazy bez tego pliku nie zdradza sekretów.

* **Kopia klucza.** Zapisz plik `sekrety.key` poza serwerem, osobno od kopii danych (sejf haseł, zaszyfrowany nośnik). Bez niego po odtworzeniu na nowym serwerze sekrety są nieczytelne (rozdział 8).
* **Stan.** `sudo gaptally klucz-stan` albo kontrola „Klucz sekretów” na stronie Stan instalacji: identyfikator klucza bieżącego, liczba kluczy w pliku, prawa pliku, liczba sekretów zapisanych jawnym tekstem (powinno być 0).
* **Rotacja.** `sudo gaptally rotuj-klucz` tworzy nowy klucz bieżący i przeszyfrowuje wszystkie sekrety. Stare klucze zostają w pliku do odczytu kopii sprzed rotacji. Gdy klucz mógł wyciec: `sudo gaptally rotuj-klucz --usun-stare` (kopie sprzed rotacji stracą wtedy sekrety), a potem zmień też same sekrety u źródła (nowy token Jira, nowe adresy webhooków, ponowne włączenie TOTP). Po rotacji zapisz nowy plik klucza poza serwerem.

## 8. Odtwarzanie

**Z kopii na tym samym serwerze.** Strona Kopie → „Odtwórz…” przy wybranej kopii (tylko administrator, poza trwającym skanem i pustą kolejką). Panel sprawdza sumę SHA-256, spójność bazy, obecność aktywnego administratora i wersję schematu, zapisuje kopię bezpieczeństwa stanu bieżącego, odtwarza bazę i katalogi, uruchamia migracje, gdy kopia pochodzi ze starszej wersji. Dziennik zdarzeń nie traci wpisów późniejszych niż kopia.

**Z kopii na serwerze zdalnym.** Strona Kopie → „Kopie na serwerze zdalnym” → „Pobierz na serwer panelu” (albo `sudo gaptally kopie-zdalne` i `sudo gaptally kopie-pobierz <plik>`). Panel pobiera plik i jego sumę, odrzuca kopię o niezgodnej sumie, a zgodną dopisuje do listy kopii, skąd odtwarza się ją jak każdą inną.

**Z kopii na nośniku (maszyna bez sieci, od 1.0.0-rc15).** Skopiuj plik kopii razem z plikiem `.sha256` na serwer i:

```bash
sudo gaptally kopie-wczytaj /media/nosnik/gaptally-zap-2026-12-10-120000.tar.gz
sudo gaptally odtworz gaptally-zap-2026-12-10-120000.tar.gz
```

Panel sprawdza sumę SHA-256, dopisuje kopię do listy i odtwarza ją tak samo jak przycisk „Odtwórz…” (z kopią bezpieczeństwa stanu bieżącego). Odtworzenie odmawia przy trwającym skanie albo startach w kolejce.

**Na nowym serwerze po awarii.**

1. Zainstaluj panel tej samej wersji co kopia albo nowszej (rozdział 2), z tymi samymi ustawieniami `panel.env` i `wykonawca.json`.
2. Włóż zapisany plik klucza w miejsce pliku utworzonego przy instalacji: `sudo install -m 0600 -o gtzwyk -g gtzwyk sekrety.key /opt/gaptally-zap/dane/sekrety.key`, potem `sudo gaptally przeladuj`.
3. Utwórz tymczasowego administratora (`sudo gaptally utworz-admina`), skonfiguruj serwer kopii, pobierz kopię z serwera zdalnego i odtwórz ją (bez sieci: `gaptally kopie-wczytaj` i `gaptally odtworz`, jak wyżej). Po odtworzeniu obowiązują konta z kopii.
4. Bez pliku klucza: dane wracają, ale sekrety są nieczytelne. Administrator resetuje TOTP kont (Użytkownicy → reset 2FA), wpisuje od nowa token Jira i webhooki. Kontrola „Klucz sekretów” pokazuje wtedy błąd przy próbie odczytu.
5. Sprawdź `sudo gaptally stan`, stronę Stan instalacji i wykonaj przebieg kontrolny (Wersje ZAP → przebieg kontrolny).

Odtworzenie z kopii zdalnej warto przećwiczyć raz na kwartał na osobnej maszynie.

## 9. Monitoring

Strona Stan instalacji (administrator) pokazuje kontrole: wykonawca, silnik kontenerów, miejsce na dane i obrazy, obraz ZAP, pamięć, kopia, kopia poza serwerem, ostatni przebieg, praca w tle, poczta, webhooki, SSO, baza, klucz sekretów. Panel sprawdza je co `GTZ_MONITORING_CO` sekund i przy zmianie stanu wysyła alarm administratorom z włączonymi powiadomieniami i do webhooków ze zdarzeniem „alarmy monitoringu”. Metryki Prometheus: `GET /metryki` z nagłówkiem `Authorization: Bearer <GTZ_METRYKI_TOKEN>`.

Dziennik zdarzeń (Dziennik) zapisuje logowania, zmiany kont, autoryzacje, skany, kopie, odtworzenia, rotacje klucza i zmiany integracji. Nie da się go wyczyścić z panelu.

## 10. Moduły: Harvester i WCAG (od 1.0.0-rc5 i rc6)

Moduły działają na tej samej maszynie co panel, w osobnych kontenerach uruchamianych przez wykonawcę (Podman bez roota, konto `gtzwyk`). Instalator i `gaptally aktualizuj` budują ich obrazy z katalogu `moduly/` kompletu (`localhost/gaptally-harvester:<wersja>`, `localhost/gaptally-wcag:<wersja>`, etykieta `:biezacy`), a paczka offline wczytuje gotowe obrazy z `obrazy/harvester.tar` i `obrazy/wcag.tar`. Bez obrazu strona modułu w panelu pokazuje komunikat, a reszta panelu działa.

| | Harvester (Rozpoznanie) | WCAG (Dostępność) |
|---|---|---|
| Polecenia wykonawcy | `spis_start`, `spis_stop` | `wcag_start`, `wcag_stop` |
| Kontener | `gtz-harvester`: tylko do odczytu, bez uprawnień, 512 MB, 128 procesów | `gtz-wcag`: tylko do odczytu, bez uprawnień, 1,5 GB, 512 procesów, `/tmp` w pamięci 512 MB |
| Ruch | GET i HEAD w obrębie prefiksu celu z `dozwolone_cele`, bez formularzy | Chromium: GET i HEAD, inne żądania przerywane; nawigacja poza prefiks przerywana |
| Wyniki | `dane/spisy/spis-N.json` i `.zip` (paczka `gaptally-import/1`) | `dane/dostepnosc/badanie-N/` (wynik, dowody, `MANIFEST.sha256`) |
| Limit czasu | `max_minut.spis` (domyślnie 30) | `max_minut.wcag` (domyślnie 60) |

Spis, badanie dostępności i skan ZAP wzajemnie się wykluczają. Każdy wymaga autoryzacji w trybie pasywnym z oknem, a wykonawca sprawdza cel z `dozwolone_cele` niezależnie od panelu.

Harvester domyślnie odrzuca adresy prywatne (ochrona przed przekierowaniem do sieci wewnętrznej). Cel w sieci wewnętrznej klienta wymaga dopuszczenia jej poleceniem `sudo gaptally spis-siec-dodaj <CIDR>` (zapis do `spis_sieci` w `/etc/gaptally-zap/wykonawca.json` z restartem wykonawcy; `siec_skanera` oznacza podsieć sieci kontenerów skanera; lista: `spis-sieci`, usunięcie: `spis-siec-usun`). Przeglądarka modułu WCAG pobiera zasoby osadzone na stronie (np. czcionki z CDN) tak jak zwykły odwiedzający: tylko GET.

Wyniki modułów są w katalogu danych, więc trafiają do kopii i do eksportu `zakoncz-audyt`.

### 10.1 Monitor WCAG (od 1.1.0)

Na stronie „Dostępność” w części „Monitoring” operator dodaje harmonogram badań: cel, próbę stron, dni tygodnia, godzinę i widok. Badanie z harmonogramu startuje tak samo jak badanie na żądanie: z autoryzacją celu ważną w chwili startu (tryb pasywny), w prefiksie celu i tylko wtedy, gdy skaner jest wolny. Bez autoryzacji panel pomija badanie, zapisuje powód w dzienniku i wysyła powiadomienie. Gdy skaner jest zajęty, czeka do końca dnia.

- Trend: przy każdym badaniu panel porównuje elementy z naruszeniami (reguła + strona + selektor) z poprzednim badaniem tego samego celu i widoku: nowe, ustąpione i powracające.
- Zadania: przycisk „Utwórz zadania w rejestrze napraw” na stronie badania (albo automatycznie przy harmonogramie z tą opcją) dodaje jedną pozycję rejestru na regułę i stronę. Kolejne badanie tego celu i widoku ustawia „nie wykryto ponownie”, gdy naruszenia już nie ma, albo otwiera zadanie, gdy wróci. Zamknięcie nadal wymaga dowodu naprawy. Zaakceptowane ryzyko i fałszywe alarmy zostają bez zmian.
- Standard listy kontrolnej: WCAG 2.1 AA (50 kryteriów, domyślnie, zgodnie z ustawą o dostępności cyfrowej) albo WCAG 2.2 AA (55 kryteriów). Moduł WCAG od 0.4.0 sprawdza też reguły axe-core z tagami WCAG 2.2.
- Raport okresowy (PDF/DOCX, 30 dni) zaczyna się od ograniczenia: test automatyczny wykrywa tylko część problemów, o zgodności decyduje audytor.
- Sekcja `dostepnosc` w podsumowaniu `gaptally-podsumowanie/1` (wysyłka do konsoli lub GRC przy poziomie zgody „stan” lub „ustalenia”): liczby naruszeń według wagi, trend, status listy kontrolnej, zadania i harmonogram; bez adresów, selektorów i dowodów.

## 10a. Dowody dla audytu KSC/NIS2 (od 1.0.0-rc18)

Strony dostępne w obu trybach (pełnym i Rejestr) dla każdej roli, dodawanie wpisów od roli operatora:

| Strona | Do czego | Podstawa |
| --- | --- | --- |
| Stan podatności (`/raport-ksc`, PDF) | stan obsługi podatności w okresie, terminy, odroczenia, trend, szkolenia, miejsce na podpis przeglądu kierownictwa | NIS2 art. 20 ust. 1, art. 21 ust. 2 lit. a, e, f |
| Szkolenia (`/szkolenia`) | rejestr szkoleń z ważnością i plikiem dowodu; usuwa tylko administrator | art. 20 ust. 2, art. 21 ust. 2 lit. g |
| Lekcje (`/lekcje`) | 12 krótkich lekcji bezpiecznego programowania; poprawna odpowiedź zapisuje szkolenie z potwierdzeniem | art. 21 ust. 2 lit. e, g |
| Wszystkie projekty (`/organizacja`, CSV) | zbiorczy stan napraw dla konta z dostępem do kilku projektów | – |

Pełny eksport danych (`sudo gaptally eksport-danych`) zawiera także `szkolenia.csv` z plikami dowodów. Wartości w plikach CSV zaczynające się od `=`, `+`, `-` lub `@` dostają apostrof, żeby arkusz nie wykonał ich jako formuły.

## 11. Model zagrożeń

### Co chronimy

| Zasób | Dlaczego |
|---|---|
| Wyniki skanów (raporty, rejestr podatności) | mapa słabych punktów aplikacji klienta |
| Autoryzacje i pliki zgód | podstawa prawna skanowania; skan bez zgody to atak |
| Dane logowania do badanych aplikacji | dostęp do aplikacji klienta |
| Konta panelu i ich drugi składnik | kto może uruchomić skan |
| Sekrety integracji (Jira, webhooki, SMTP, SSO, S3) | dostęp do systemów klienta |
| Kopie danych | zawierają wszystko powyżej |

### Granice zaufania

```
przeglądarka ──(tunel SSH albo proxy TLS)──► panel (kontener bez roota, tylko odczyt, bez uprawnień)
panel ──(gniazdo Unix, polecenia z listy)──► wykonawca (usługa systemowa, konto bez uprawnień administratora)
wykonawca ──(Podman bez roota)──► kontener ZAP (sieć do celu z listy dozwolonych celów)
panel ──(HTTPS)──► Jira, webhooki, SSO, poczta, serwer kopii
```

### Zagrożenia i zabezpieczenia

| Zagrożenie | Zabezpieczenie | Ryzyko szczątkowe |
|---|---|---|
| Skan celu bez zgody (pomyłka albo przejęte konto operatora) | okno autoryzacji z plikiem zgody; wykonawca sprawdza `dozwolone_cele` niezależnie od panelu; plan skanu sprawdzany przez wykonawcę | administrator serwera może zmienić `dozwolone_cele` |
| Przejęcie konta panelu | hasła z oceną siły, blokada po nieudanych próbach, TOTP obowiązkowy dla administratorów, SSO z MFA, sesja 8 h, ciasteczka `SameSite=Strict` (i `Secure` w trybie HTTPS) | phishing kodu TOTP w czasie rzeczywistym |
| XSS, CSRF, clickjacking | Content-Security-Policy `script-src 'none'` (wyjątek: formularz zgłoszenia, tylko skrypt własny), tokeny CSRF, `frame-ancestors 'none'`, szablony z automatycznym kodowaniem | nowy wyjątek od zasady bez skryptów osłabiłby ochronę; każdy ma test |
| Ucieczka z kontenera panelu | Podman bez roota, system plików tylko do odczytu, `DropCapability=all`, `NoNewPrivileges`, limity pamięci i procesów, SELinux `container_t` z modułem | błąd jądra |
| Przejęty panel wydaje dowolne polecenia | wykonawca przyjmuje tylko polecenia z listy z kontrolą parametrów; skaner w osobnym kontenerze; obraz ZAP przypięty sumą | przejęty panel może uruchomić skan celu z listy dozwolonych |
| Wyciek bazy albo kopii | sekrety integracji i TOTP zaszyfrowane kluczem spoza bazy; kopie z sumą SHA-256 | raporty i rejestr w kopii są jawne: kopie przechowywać na zaufanym serwerze, S3 z szyfrowaniem po stronie serwera |
| Podmiana kopii | suma SHA-256 sprawdzana przed odtworzeniem i przy pobraniu z serwera zdalnego; kontrola elementów archiwum (bez dowiązań i ścieżek spoza katalogów) | ktoś z dostępem do serwera kopii może podmienić plik razem z sumą; dlatego odtworzenie wymaga decyzji administratora |
| Podsłuch ruchu | tunel SSH albo TLS na proxy, HSTS; SFTP z przypiętym kluczem hosta; S3 przez HTTPS | proxy i panel na tym samym serwerze: ruch 127.0.0.1 nieszyfrowany |
| Fałszowanie adresu klienta w dzienniku | nagłówki proxy przyjmowane tylko w trybie HTTPS i tylko z adresów `GTZ_ZAUFANE_PROXY`; port panelu tylko na 127.0.0.1 | proces na serwerze może podać fałszywy adres |
| Utrata danych | kopie codzienne, poza serwerem, retencja, kopia przed migracją i aktualizacją, automatyczny powrót | utrata pliku klucza oznacza utratę sekretów (dane zostają) |
| Moduł (Harvester, WCAG) dotyka celu niezgodnie ze zgodą | ten sam cel z `dozwolone_cele` i ta sama autoryzacja z oknem co skan pasywny; tylko GET i HEAD (w przeglądarce WCAG inne metody przerywane); kontenery bez uprawnień, tylko do odczytu, z limitem czasu do końca okna | przeglądarka WCAG wykonuje JavaScript strony i pobiera zasoby osadzone z innych hostów (tylko GET) |
| Dowody audytu dostępności zmienione po badaniu | sumy SHA-256 w `MANIFEST.sha256`, sprawdzane przy każdym wyświetleniu wyniku | administrator serwera może podmienić pliki razem z manifestem |
| Zmiany ZAP psujące ocenę przebiegu | przebieg kontrolny przy aktualizacji ZAP, powrót do poprzedniego obrazu | nowa wersja ZAP może zmienić wyniki skanów |

### Poza zakresem

* Administrator serwera (root) ma pełny dostęp do danych panelu i klucza sekretów.
* Bezpieczeństwo samego serwera (aktualizacje systemu, SSH, zapora) należy do klienta.
* Panel nie chroni przed skutkami skanu aktywnego dla badanej aplikacji; dlatego skan aktywny wymaga zgody i okna czasowego.

## Moduł Skanery sieciowe (od 1.5.0)

Wykonawca uruchamia testssl.sh, Nuclei i naabu tylko na celach z `/etc/gaptally-zap/wykonawca.json`: hostach z listy `dozwolone_cele` (dla Nuclei: adresach URL z tymi prefiksami) i adresach IP w sieciach `dozwolone_sieci` (lista CIDR, domyślnie pusta; od 1.5.2 `sudo gaptally siec-skanerow-dodaj 10.20.0.0/24`, `siec-skanerow-usun`, `sieci-skanerow`, najwyżej /16). Limit czasu zadania ustawia `max_minut.narzedzia` (domyślnie 120 minut). Obraz `gaptally-narzedzia` buduje `gaptally aktualizuj` (pobiera testssl.sh, Nuclei z szablonami i naabu w wersjach przypiętych sumami SHA-256), a paczka offline ma go gotowy. Szablony Nuclei aktualizuje nowa wersja GapTally, nie sam skaner.
