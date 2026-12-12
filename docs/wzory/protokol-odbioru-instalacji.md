# Protokół odbioru instalacji GapTally ZAP Panel

> Wzór do wypełnienia. Pola w nawiasach `<…>` uzupełnia wykonawca instalacji; protokół podpisują obie strony
> w dniu przekazania. Szczegóły kroków: [../instalacja-15-minut.md](../instalacja-15-minut.md) i
> [../wdrozenie-u-klienta.md](../wdrozenie-u-klienta.md).

## 1. Dane instalacji

| Pole | Wartość |
| --- | --- |
| Zamawiający | `<nazwa jednostki>` |
| Serwer | `<nazwa hosta, system, vCPU, RAM, dysk>` |
| Wersja GapTally (`sudo gaptally stan`) | `<np. 1.5.2>` |
| Profil instalacji | ☐ pełny ☐ węzeł audytu ☐ rejestr napraw |
| Moduły objęte licencją | ☐ Rozpoznanie ☐ Dostępność ☐ Raport KSC/NIS2 ☐ Radar CVE ☐ Skany Greenbone ☐ Panel koordynatora ☐ Skanery sieciowe ☐ Asystent AI |
| Instalacja | ☐ z Internetu ☐ z paczki offline, suma SHA-256 zgodna: `<pierwsze 12 znaków>` |

## 2. Lista kontrolna odbioru

| Lp. | Sprawdzenie | Wynik |
| --- | --- | --- |
| 1 | `sudo gaptally gotowosc`: wynik „gotowa” | ☐ |
| 2 | `sudo gaptally stan`: panel `/zdrowie: ok`, wykonawca aktywny, wersje zgodne | ☐ |
| 3 | Panel nasłuchuje tylko na 127.0.0.1 (`ss -ltn` nie pokazuje portu panelu na innych adresach); dostęp przez tunel SSH działa | ☐ |
| 4 | Konto administratora zamawiającego założone; hasło zmienione przy pierwszym logowaniu; logowanie dwuskładnikowe włączone | ☐ |
| 5 | Dozwolone cele (`sudo gaptally cele`) i sieci skanerów (`sudo gaptally sieci-skanerow`) zgodne ze zgodą na skanowanie, nic ponad to | ☐ |
| 6 | `sudo gaptally gotowosc` po dodaniu celów: każdy cel osiągalny z sieci skanera | ☐ |
| 7 | Autoryzacja w panelu z dołączonym plikiem zgody; zakres celu z wyłączeniami ścieżek | ☐ |
| 8 | Pierwszy przebieg pasywny w profilu „Szybki”: ocena „zakończony”, raport HTML i PDF otwierają się | ☐ |
| 9 | Kopia bazy wykonana (`sudo gaptally kopia`) i widoczna na stronie Kopie; jeśli uzgodniono, wysyłka kopii poza serwer działa | ☐ |
| 10 | Poczta (powiadomienia) albo SSO skonfigurowane, jeśli są w umowie: wiadomość próbna doszła, logowanie SSO działa | ☐ nie dotyczy ☐ |
| 11 | Asystent AI: tryb ustawiony zgodnie ze zgodą (wyłączony / propozycje / automatycznie); model lokalny działa (`sudo gaptally llm-stan`) albo zgoda na model zewnętrzny załączona | ☐ nie dotyczy ☐ |
| 12 | Systemy i właściciele wpisani (strona Systemy); konta właścicieli systemów założone z rolą „właściciel systemu” | ☐ nie dotyczy ☐ |
| 13 | Zamawiający otrzymał: instrukcję administratora (`docs/administracja.md`), instrukcję właściciela systemu, ten protokół | ☐ |

## 3. Uwagi i usterki

| Lp. | Opis | Termin usunięcia | Odpowiada |
| --- | --- | --- | --- |
| 1 | | | |

## 4. Decyzja

☐ Instalacja odebrana bez uwag.
☐ Instalacja odebrana z uwagami z pkt 3, które wykonawca usunie w podanych terminach.
☐ Instalacja nieodebrana; powód: `<…>`

| | Zamawiający | Wykonawca |
| --- | --- | --- |
| Imię i nazwisko, stanowisko | | |
| Data i podpis | | |
