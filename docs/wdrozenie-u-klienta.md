# Maszyna audytu u klienta (od 0.16)

Pełny GapTally ZAP Panel (panel, wykonawca, skaner ZAP) działa na małej maszynie wirtualnej w środowisku zamawiającego audyt, instalowanej za jego pisemną zgodą. Skaner stoi przy badanych systemach, a dane audytu zostają u klienta. Panel działa samodzielnie, bez żadnej usługi zewnętrznej (decyzja z grudnia 2026: bez konsoli globalnej w chmurze). Funkcja podsumowania dla konsoli (rozdz. 6) zostaje uśpiona i domyślnie wyłączona.

## 1. Przed instalacją: ustalenia z klientem

* Pisemna zgoda na instalację maszyny i na skanowanie: lista adresów (cele), tryb (pasywny albo aktywny), okno czasowe. Ten sam dokument wpisuje się potem w panelu jako autoryzację z plikiem zgody. Wzór: [wzory/zgoda-na-skanowanie.md](wzory/zgoda-na-skanowanie.md) (także hosty i sieci dla skanerów sieciowych oraz zasady Asystenta AI); po instalacji [wzory/protokol-odbioru-instalacji.md](wzory/protokol-odbioru-instalacji.md); na koniec [wzory/protokol-przekazania-wynikow.md](wzory/protokol-przekazania-wynikow.md).
* Instrukcja dla właścicieli systemów w jednostce: [instrukcja-wlasciciela-systemu.md](instrukcja-wlasciciela-systemu.md). Pierwsza instalacja krok po kroku: [instalacja-15-minut.md](instalacja-15-minut.md).
* Kto daje dostęp do maszyny (SSH albo VPN klienta) i kto ze strony klienta podpisze protokół usunięcia danych na koniec.
* Czy z sieci maszyny jest dostęp do Internetu (jeśli nie: paczka offline, punkt 2).
* Czy klient zgadza się na wysyłkę podsumowania do konsoli i na jakim poziomie (domyślnie: brak wysyłki).

## 2. Maszyna

| Zasób | Wartość |
| --- | --- |
| System | Debian 12 lub 13, Ubuntu 24.04, RHEL 9 lub zgodny (Rocky, Alma, Oracle Linux) |
| Procesor, pamięć, dysk | 2 vCPU, 8 GB RAM (skaner do 4 GB), 40 GB |
| Pakiety | `podman` (4.4 lub nowszy, z quadlet), `curl`, `python3` z modułem YAML (`python3-yaml` w Debianie i Ubuntu, `python3-pyyaml` w RHEL), `uidmap` (Debian i Ubuntu) |
| Sieć | ruch wychodzący z maszyny do celów audytu; ruch przychodzący tylko SSH od administratora |

Pakiety bez Internetu instaluje się z repozytorium albo obrazu ISO klienta. Instalator sprawdza je przed zmianami.

## 3. Paczka offline

Na komputerze z siecią i Dockerem albo Podmanem, w katalogu repozytorium:

```
bash tools/paczka-offline.sh amd64 /sciezka/wyjsciowa
```

Wynik `gaptally-zap-panel-<wersja>-offline-amd64.tar` (około 1,6 GB) zawiera komplet i katalog `obrazy/` z gotowymi obrazami panelu, skanera i modułów (Harvester do Rozpoznania, WCAG do audytu dostępności, około 0,45 GB razem w paczce) oraz sumami SHA-256. Bez Internetu na maszynie klienta moduły instalują się tylko z paczki offline (budowa obrazu modułu pobiera pakiety z sieci). Suma całej paczki jest w pliku `.sha256` obok. Paczkę przenosi się na maszynę klienta i sprawdza sumę: `sha256sum -c …tar.sha256`.

## 4. Instalacja w profilu „węzeł”

```
tar -xf gaptally-zap-panel-<wersja>-offline-amd64.tar
cd gaptally-zap-panel-<wersja>-offline-amd64
sudo GTZ_PROFIL=wezel ./deploy/gaptally instaluj
sudo gaptally utworz-admina <login> "Imię Nazwisko"
sudo gaptally cel-dodaj https://aplikacja.klient.pl/
```

Profil „węzeł”:

* nie instaluje usług laboratoryjnych (cel testowy, poczta, odbiornik webhooków, dostawca tożsamości, serwer kopii);
* tworzy sieć skanera `gtz-skan` z wyjściem do sieci klienta (w profilu pełnym skaner pracuje w sieci laboratorium bez wyjścia);
* zaczyna od pustej listy dozwolonych celów. Cele dodaje i usuwa administrator maszyny poleceniami `gaptally cel-dodaj`, `gaptally cel-usun` i `gaptally cele`. Wykonawca odrzuca każdy inny adres niezależnie od panelu.
* spis powierzchni (strona **Rozpoznanie**, moduł Harvester) łączy się domyślnie tylko z adresami publicznymi. Gdy cel leży w sieci wewnętrznej klienta (np. 10.20.0.0/16), administrator dopuszcza tę sieć poleceniem `sudo gaptally spis-siec-dodaj 10.20.0.0/16` (lista: `sudo gaptally spis-sieci`, usunięcie: `spis-siec-usun`). Spis, który nie pobrał żadnej strony z tego powodu, mówi o tym w opisie wyniku. Spis i tak nie wychodzi poza prefiks celu z listy dozwolonych celów.

Profil zapisuje się w `/etc/gaptally-zap/profil`, więc `gaptally aktualizuj` go zachowuje. Aktualizacja z paczki offline działa tak samo: `sudo gaptally aktualizuj <katalog paczki>`.

Dostęp do panelu: `ssh -L 8095:127.0.0.1:8095 <maszyna>`, potem http://127.0.0.1:8095/.

## 5. W trakcie audytu

* Autoryzacja w panelu z plikiem zgody klienta i oknem czasowym, zakres celu, potem przebiegi pasywne i aktywne jak zwykle.
* Ustalenia z innych modułów (np. spis powierzchni, audyt WCAG) trafiają do rejestru przez import paczki `gaptally-import/1`.
* Raport PDF i eksport rejestru pobiera się przez tunel SSH.

## 6. Konsola globalna (opcja)

Na stronie projektu, w części „Konsola globalna”, administrator ustawia poziom zgody klienta:

| Poziom | Co wychodzi |
| --- | --- |
| brak (domyślnie) | nic |
| stan i liczby | stan przebiegów, liczby pozycji rejestru według ryzyka i statusu |
| stan, liczby i lista ustaleń | dodatkowo nazwa, ryzyko, status, reguła i CWE każdej pozycji; bez adresów, parametrów i dowodów |

„Podgląd” pobiera dokładnie tę treść, która zostałaby wysłana. Wysyłka wymaga dodatkowo ustawień serwera w `/etc/gaptally-zap/panel.env`: `GTZ_KONSOLA_URL` (adres https konsoli), `GTZ_KONSOLA_TOKEN` (co najmniej 32 znaki, wspólny z konsolą), `GTZ_HOSTY_DODATKOWE` z hostem konsoli i opcjonalnie `GTZ_WEZEL` (nazwa maszyny w konsoli), potem `sudo gaptally przeladuj`. Konsola nigdy nie łączy się z maszyną. Format: `docs/kontrakt-podsumowania.md`.

## 7. Zakończenie audytu

```
sudo gaptally zakoncz-audyt /root/wynik-audytu --potwierdzam
```

1. Eksport wszystkich danych panelu i ustawień do archiwum `gaptally-audyt-<czas>.tar.gz` (uprawnienia 0600). Archiwum zawiera poświadczenia celów: przekazuje się je klientowi albo przechowuje zaszyfrowane zgodnie z umową.
2. Spis usuwanych plików z sumami SHA-256.
3. Usunięcie bazy, raportów, przebiegów, kopii, załączników, poświadczeń, ustawień panelu, listy dozwolonych celów i sieci dopuszczonych dla spisu (`shred -u`, gdy dostępny).
4. Protokół `protokol-usuniecia-<czas>.txt` z sumą eksportu, liczbą usuniętych plików i miejscem na dwa podpisy.

Panel zostaje uruchomiony z pustą bazą. Na dyskach SSD i w migawkach maszyny wirtualnej nadpisanie plików nie gwarantuje usunięcia fizycznego, dlatego na koniec współpracy administrator środowiska klienta usuwa całą maszynę i jej dysk.

## 8. Lista kontrolna dnia instalacji

Przed wyjazdem:

- [ ] Paczka offline właściwej architektury (zwykle `amd64`) i jej suma `.sha256` na nośniku; ta sama wersja przetestowana próbą generalną.
- [ ] Podpisana zgoda klienta w PDF: cele, tryb, okno czasowe, osoba zatwierdzająca i kontakt.
- [ ] Ustalony dostęp do maszyny (konto z sudo, SSH albo VPN) i osoba po stronie klienta.
- [ ] Wydruk protokołu usunięcia danych do podpisu na koniec (wzór generuje `zakoncz-audyt`).

Na miejscu:

- [ ] `sudo GTZ_PROFIL=wezel ./deploy/gaptally gotowosc` z rozpakowanego kompletu: wynik „gotowa” (sprawdza system, architekturę paczki, systemd, cgroup v2, pamięć, dysk, Podmana, newuidmap, moduł YAML, synchronizację czasu i port panelu).
- [ ] `sha256sum -c …tar.sha256`, rozpakowanie, `sudo GTZ_PROFIL=wezel ./deploy/gaptally instaluj`.
- [ ] `sudo gaptally stan`: panel healthy, wykonawca aktywny, brak kontenerów laboratorium.
- [ ] `sudo gaptally cel-dodaj …` dla każdego celu ze zgody i nic ponad to; `sudo gaptally cele` zgadza się z dokumentem.
- [ ] `sudo gaptally gotowosc` po dodaniu celów: każdy cel „OK” (nazwa rozwiązuje się, port osiągalny, odpowiedź HTTP z sieci skanera). Błąd przy celu wyjaśnia się z administratorem sieci klienta przed oknem skanowania.
- [ ] Z maszyny: `curl -sI <cel>` odpowiada (sieć i zapory klienta przepuszczają ruch).
- [ ] `sudo gaptally utworz-admina …`, logowanie przez tunel SSH, zmiana hasła startowego i włączenie TOTP.
- [ ] Autoryzacja w panelu z plikiem zgody; zakres celu z wyłączeniami ścieżek, których nie wolno dotykać (np. wylogowanie, usuwanie).
- [ ] Pierwszy przebieg pasywny w profilu „Szybki”; ocena „zakończony”; alerty w raporcie.
- [ ] Przebiegi aktywne tylko w oknie ze zgody, z kontaktem do administratora aplikacji klienta pod telefonem.
- [ ] Rozpoznanie: spis każdego celu przed pierwszym skanem; propozycja wyłączeń przejrzana i dopisana do zakresu. Dla celu w sieci wewnętrznej sieć dopuszczona: `sudo gaptally spis-siec-dodaj <CIDR>`.
- [ ] Dostępność (jeśli audyt WCAG jest w umowie): próba stron uzgodniona z klientem, badanie w widoku komputera i telefonu, decyzje audytora przy wszystkich 50 kryteriach przed raportem.

Na koniec:

- [ ] Raport PDF i eksport rejestru pobrane; pozycje zweryfikowane i opisane.
- [ ] `sudo gaptally zakoncz-audyt <katalog> --potwierdzam`; archiwum przekazane zgodnie z umową; protokół podpisany przez obie strony.
- [ ] Klient usuwa maszynę i jej dysk albo potwierdza na piśmie, że to zrobi.

Próba generalna przed wyjazdem (na dowolnej maszynie w profilu „węzeł” z celem testowym):

```
sudo GTZ_HASLO_ADMIN=<hasło> GTZ_CEL=<adres celu> python3 tools/proba_audytu.py http://127.0.0.1:8095 --aktywny --moduly
```
