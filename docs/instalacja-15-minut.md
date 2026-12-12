# Instalacja w 15 minut: od czystego serwera do pierwszego raportu

Ta strona prowadzi od świeżo zainstalowanego serwera Linux do pierwszego raportu skanu celu laboratoryjnego, który
instalator uruchamia razem z panelem. Na laboratorium można bezpiecznie przećwiczyć całą ścieżkę: zakres,
autoryzację, skan, raport i rejestr. Skanowanie systemów jednostki zaczyna się dopiero po podpisaniu zgody
([wzory/zgoda-na-skanowanie.md](wzory/zgoda-na-skanowanie.md)).

Pierwszy raport celu laboratoryjnego miał 7 alertów (3 średnie, 4 niskie: brak nagłówków ochronnych, ciasteczko
bez flag, brak tokenu CSRF), czyli dokładnie to, co laboratorium ma pokazać.

Czasy zmierzono 12.12.2026 na czystej instalacji AlmaLinux 9 z szybkim łączem. Najdłuższy krok to pobranie obrazu
skanera OWASP ZAP (ok. 2,3 GB): przy łączu 100 Mb/s dolicz ok. 3–4 minuty, a na serwerze z 2 vCPU dolicz 2–3 minuty
na budowę obrazu panelu.

| Krok | Czas zmierzony | Na typowym serwerze gminy |
| --- | --- | --- |
| 1. Pakiety systemowe | 10 s | 1 min |
| 2. Pobranie i sprawdzenie gotowości | 5 s | 1 min |
| 3. Instalacja | 1 min | 5–7 min |
| 4. Pierwszy administrator i tunel SSH | 1 min | 1 min |
| 5. Logowanie, zmiana hasła i logowanie dwuskładnikowe | 2 min | 2 min |
| 6. Zakres i autoryzacja celu laboratoryjnego | 2 min | 2 min |
| 7. Przebieg pasywny w profilu „Szybki” i raport | 1 min | 1–3 min |
| **Razem** | **ok. 8 min** | **ok. 15 min** |

## Wymagania

Linux x86-64 albo aarch64 z systemd: AlmaLinux, Rocky albo Oracle Linux 9, RHEL 9, Debian 13 lub Ubuntu 24.04.
Co najmniej 2 vCPU, 8 GB pamięci i 40 GB dysku. Dostęp przez SSH z kontem z prawem `sudo`. Bez Internetu na
serwerze instaluje się z paczki offline ([wdrozenie-u-klienta.md](wdrozenie-u-klienta.md), rozdział 3).

## 1. Pakiety systemowe

```sh
sudo dnf install -y podman git python3-pyyaml                 # AlmaLinux, Rocky, Oracle Linux, RHEL 9
sudo apt install -y podman git python3-yaml uidmap curl       # Debian 13, Ubuntu 24.04
```

## 2. Pobranie i sprawdzenie gotowości

```sh
git clone https://github.com/krzysztof-atlasiewicz/gaptally-community.git
cd gaptally-community
sudo ./deploy/gaptally gotowosc
```

Polecenie niczego nie zmienia. Każdy błąd ma obok podpowiedź, co doinstalować albo zmienić. Najczęstsze:

* **port 8095 zajęty**: wybierz inny, np. `export GTZ_PORT=8195` przed instalacją (i ten sam port w tunelu SSH);
* **systemd-logind nie działa** (zdarza się w obrazach kontenerowych i minimalnych): `sudo systemctl unmask --now systemd-logind`.

## 3. Instalacja

```sh
sudo ./deploy/gaptally instaluj gtzwyk
```

Instalator zakłada konto systemowe `gtzwyk`, buduje obraz panelu, pobiera skaner OWASP ZAP i uruchamia wszystko
w Podmanie bez uprawnień administratora: panel, wykonawcę poleceń, skaner i cel laboratoryjny. Na końcu wypisuje
adres panelu i wynik kontroli `/zdrowie: ok`. Stan w każdej chwili: `sudo gaptally stan`.

## 4. Pierwszy administrator i tunel SSH

```sh
sudo gaptally utworz-admina admin "Imię Nazwisko"      # pyta o hasło startowe (co najmniej 12 znaków)
```

Panel nasłuchuje tylko na 127.0.0.1 serwera. Na swoim komputerze otwórz tunel i zostaw okno otwarte:

```sh
ssh -L 8095:127.0.0.1:8095 uzytkownik@serwer
```

Potem w przeglądarce: http://127.0.0.1:8095/.

## 5. Logowanie, zmiana hasła i logowanie dwuskładnikowe

Zaloguj się hasłem startowym. Panel od razu poprosi o własne hasło (12 znaków, 3 grupy znaków), a potem o
logowanie dwuskładnikowe: zeskanuj kod QR aplikacją uwierzytelniającą (Microsoft Authenticator, Google
Authenticator, Aegis, 1Password) i wpisz kod. Bez tego konto administratora nie przejdzie dalej.

Pulpit pokazuje „Kreator pierwszego uruchomienia”. Kolejne kroki prowadzą przez niego.

## 6. Zakres i autoryzacja celu laboratoryjnego

1. **Zakres**: nazwa celu `laboratorium`, adres startowy `http://gtz-lab-cel:8000/aplikacja/` (jedyny cel, na
   który instalator pozwala skanerowi). Przycisk „Sprawdź i zapisz do obu planów”.
2. **Autoryzacja**: panel podpowiada cel z zakresu i okno od teraz na 4 godziny. Wpisz sygnaturę dokumentu zgody
   (dla laboratorium np. `LAB/ZGODA/1`) i osobę zatwierdzającą, potem „Zapisz autoryzację”. Przy prawdziwym celu
   dołącz plik PDF zgody.

## 7. Pierwszy przebieg

Na stronie **Skan** wybierz profil **Szybki**, zaznacz potwierdzenie, że zakres odpowiada autoryzacji, i kliknij
„Uruchom przebieg pasywny (Szybki)”. Bez zaznaczonego potwierdzenia przeglądarka nie wyśle formularza. Strona odświeża się sama. Przebieg pasywny nie wysyła ładunków ataku; skan
aktywny wymaga osobnej autoryzacji w trybie aktywnym.

Po zakończeniu: **Raporty** (raport HTML i PDF z ocenami) i **Rejestr**, gdzie alerty ocenia się, przypisuje
systemom i właścicielom oraz śledzi terminy napraw.

## Dalej

* Prawdziwy cel: `sudo gaptally cel-dodaj https://serwis.gmina.pl/`, potem nowy zakres i autoryzacja z plikiem zgody.
* Kopie, aktualizacje, konfiguracja poczty i logowania przez SSO: [administracja.md](administracja.md).
* Maszyna audytu u klienta i lista kontrolna dnia instalacji: [wdrozenie-u-klienta.md](wdrozenie-u-klienta.md).
