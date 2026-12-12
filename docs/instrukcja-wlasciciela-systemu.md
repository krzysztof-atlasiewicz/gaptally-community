# Instrukcja dla właściciela systemu

Dla osoby odpowiedzialnej za system w jednostce (np. kierownika referatu, informatyka, opiekuna aplikacji
u dostawcy), której administrator panelu nadał rolę **właściciel systemu**. Zajmie to 10 minut lektury.

## Co widzisz w panelu

Po zalogowaniu widzisz tylko pozycje rejestru podatności **swoich systemów** i raport SLA dla nich. Nie
uruchamiasz skanów i nie zmieniasz autoryzacji: to zadania audytora (operatora).

Każda pozycja ma:

* **ryzyko** (wysokie, średnie, niskie, informacyjne) i **termin naprawy** wynikający z SLA jednostki
  (domyślnie wysokie 14 dni, średnie 30, niskie 90 od wykrycia);
* **opis** i **rozwiązanie** (opisy z narzędzi angielskich mogą być przetłumaczone maszynowo; oryginał zostaje
  w panelu);
* **status**: otwarta, w naprawie, naprawiona, fałszywy alarm, zaakceptowana, niezweryfikowane.

## Co robisz

1. **Przejrzyj pozycje** od wysokich i od tych po terminie (filtry na górze rejestru).
2. **Zgłoś naprawę**: przy pozycji przycisk „Zgłoś naprawę”, krótki opis planu i planowana data. Pozycja
   przechodzi do statusu „w naprawie”, a audytor widzi Twój plan.
3. **Po wdrożeniu poprawki** daj znać audytorowi. Pozycję zamyka audytor po ponownym teście (retest), a nie
   właściciel: tak raport pozostaje wiarygodny dla kierownictwa i kontroli.
4. **Gdy naprawa nie jest możliwa** (np. system wycofywany, brak poprawki dostawcy), uzgodnij z kierownictwem
   akceptację ryzyka. Akceptacja ma uzasadnienie, środki kompensacyjne i datę ważności (najdalej 3 lata); po tej
   dacie pozycja sama wraca do statusu „otwarta”.

## Pismo z panelu

Audytor może przygotować w panelu pismo do Ciebie z listą otwartych pozycji systemu (moduł Asystent AI). Takie
pismo zawsze przegląda i zatwierdza człowiek; nie zawiera adresów ani szczegółów pozwalających na atak.

## Bezpieczeństwo konta

* Logowanie hasłem i drugim składnikiem (aplikacja uwierzytelniająca) albo przez logowanie jednostki (SSO).
* Panel jest dostępny tylko przez tunel SSH albo VPN jednostki; nie wysyłaj nikomu linków do panelu ani zrzutów
  ekranu z opisami podatności poza jednostkę.
* Sesja wygasa po 30 minutach bezczynności.

## Pytania

Do audytora (operatora panelu) w jednostce: `<imię, nazwisko, telefon, e-mail>`.
