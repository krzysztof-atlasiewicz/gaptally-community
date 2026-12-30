![GapTally Community: otwarty rejestr podatności dla zespołów IT, od wykrycia, przez termin i naprawę, po retest.](.github/baner.png)

# GapTally Community

Rejestr podatności z panelem do skanera OWASP ZAP, dla zespołów IT w administracji i firmach, które muszą
udokumentować zarządzanie podatnościami (KSC/NIS2, audyty, zamówienia). Rdzeń GapTally na licencji GNU AGPL-3.0.

## Co robi

- **Rejestr podatności**: wyniki ze skanów ZAP i importów (Greenbone/OpenVAS, SARIF, Nuclei, Burp, kontrakt JSON),
  walidacja, odpowiedzialny i termin, odroczenia, akceptacja ryzyka z datą ważności, dowód naprawy, eksport XLSX/CSV.
- **Cykl życia podatności**: historia obserwacji każdej pozycji, status „niezweryfikowane” z przyczyną, gdy retest nie
  mógł niczego potwierdzić, zamknięcie dopiero po pełnym reteście albo potwierdzonym sprawdzeniu ręcznym, ponowne otwarcie
  po ponownym wykryciu.
- **Skan ZAP pod kontrolą**: autoryzacje z oknem czasowym i dokumentem zgody, zakres i wyłączenia, plany pasywny
  i aktywny, harmonogram, kolejka, porównanie przebiegów i retest. Skaner uruchamia osobny wykonawca z zamkniętą listą
  poleceń; panel nie ma dostępu do silnika kontenerów.
- **Systemy i właściciele**: systemy IT, OT i WWW z właścicielem biznesowym i technicznym; rola „właściciel systemu”
  widzi tylko swoje pozycje.
- **Raporty**: raport SLA dla kierownictwa, raport końcowy z audytu (PDF, DOCX), zestawienie wszystkich projektów.
- **Konta i bezpieczeństwo**: role, TOTP, SSO (OpenID Connect), LDAP/Active Directory, tokeny API, dziennik zdarzeń
  z eksportem do SIEM, szyfrowane sekrety, kopie zapasowe lokalne i zdalne (SFTP, S3).
- **Rejestr szkoleń** z dowodami i importem zbiorczych wyników kampanii GoPhish.
- **Tryb Rejestr**: instalacja bez skanera, tylko na importy.

Strony renderowane po stronie serwera, bez JavaScriptu (CSP `script-src 'none'`), po polsku, z pomocą kontekstową
przy każdej stronie. Panel nasłuchuje tylko na 127.0.0.1 (dostęp tunelem SSH albo przez własne proxy HTTPS).

## Architektura

```
przeglądarka ──(tunel SSH)──► 127.0.0.1:8095 ─► kontener gtz-panel (Podman bez roota, read-only)
                                                   │ gniazdo Unix
                                                   ▼
                                     wykonawca.py (usługa systemd, konto bez roota)
                                                   │ stała lista poleceń, argumenty bez powłoki
                                                   ▼
                                       podman run gtz-zap (ZAP Automation Framework) ──► cele ze zgody
```

Wykonawca niezależnie od panelu sprawdza plan: tylko cele z listy dozwolonych, brak skryptów, limit czasu i koniec okna
autoryzacji (zatrzymuje skan także wtedy, gdy panel nie działa).

## Instalacja

Wymagania: Linux x86-64 albo aarch64 z systemd i cgroup v2 (sprawdzone: AlmaLinux 9, Oracle Linux 9 z SELinux
w trybie Enforcing, Debian 13), Podman 4.4+ z quadletem, 2 vCPU, 8 GB RAM, 40 GB dysku.

```sh
sudo dnf install -y podman git python3-pyyaml          # AlmaLinux, Rocky, Oracle Linux 9
# sudo apt install -y podman git python3-yaml uidmap curl   # Debian 13
git clone https://github.com/krzysztof-atlasiewicz/gaptally-community.git
cd gaptally-community
sudo ./deploy/gaptally gotowosc          # sprawdza maszynę przed instalacją
sudo ./deploy/gaptally instaluj gtzwyk   # panel, wykonawca i skaner na koncie bez roota
sudo gaptally stan
sudo gaptally utworz-admina admin "Imię Nazwisko"
```

Potem `ssh -L 8095:127.0.0.1:8095 <serwer>` i http://127.0.0.1:8095/. Krok po kroku, z czasami i pierwszym skanem
celu laboratoryjnego: [docs/instalacja-15-minut.md](docs/instalacja-15-minut.md). Instalacja offline (paczka z obrazami)
i lista kontrolna wdrożenia: [docs/wdrozenie-u-klienta.md](docs/wdrozenie-u-klienta.md). Administracja, zmienne
konfiguracji i model zagrożeń: [docs/administracja.md](docs/administracja.md). API: [docs/api.md](docs/api.md).

Skanuj wyłącznie systemy, na które masz pisemną zgodę właściciela. Panel wymaga autoryzacji z oknem czasowym przed
każdym skanem.

## Moduły

Rdzeń działa samodzielnie. Moduły na osobnej licencji („jedna instalacja”) dokładają: badanie i monitor dostępności
WCAG z deklaracją, raport stanu podatności KSC/NIS2 z lekcjami dla programistów, priorytety CVE z Radaru Podatności
i bierne rozpoznanie aplikacji przed skanem. Moduły rejestrują się przez `panel/app/moduly.py` (plik `mod_*.py` albo
punkt wejścia `gaptally.moduly`), więc rdzeń nie zależy od ich kodu.

## Licencja i wkład

Rdzeń: GNU AGPL-3.0 ([LICENSE](LICENSE), zasady w [LICENCJA.md](LICENCJA.md)). Kto udostępnia zmieniony rdzeń
użytkownikom przez sieć, musi im udostępnić kod swoich zmian (stopka panelu: zmienna `GTZ_ZRODLO_URL`). Nazwa
„GapTally” nie jest objęta licencją. Wkład przez pull request z podpisem DCO: [CONTRIBUTING.md](CONTRIBUTING.md).
Zgłaszanie podatności w samym GapTally: [SECURITY.md](SECURITY.md).
