# SPDX-License-Identifier: AGPL-3.0-only
"""Polskie nazwy, opisy i rekomendacje najczęstszych reguł ZAP (0.14) do raportu PDF i widoku raportu.

Klucz: identyfikator reguły ZAP (pluginid). Dla reguł spoza słownika raport pokazuje oryginalny tekst ZAP.
Treści napisane dla klienta końcowego: co to znaczy i co zrobić, bez szczegółów konkretnej aplikacji."""

OPISY = {
    # ---------------------------------------------------------------- nagłówki i konfiguracja (analiza pasywna)
    "10010": ("Ciasteczko bez flagi HttpOnly",
              "Ciasteczko jest dostępne dla skryptów JavaScript na stronie. Jeśli w aplikacji wystąpi luka XSS, napastnik może je odczytać, "
              "a w przypadku ciasteczka sesji przejąć sesję użytkownika.",
              "Ustaw flagę HttpOnly dla ciasteczek, których nie musi czytać kod JavaScript, w szczególności dla ciasteczek sesji."),
    "10011": ("Ciasteczko bez flagi Secure",
              "Ciasteczko może zostać wysłane nieszyfrowanym połączeniem HTTP i podsłuchane w sieci.",
              "Ustaw flagę Secure dla ciasteczek aplikacji dostępnej przez HTTPS, zwłaszcza dla ciasteczek sesji i uwierzytelnienia."),
    "10015": ("Niepełne ustawienia pamięci podręcznej (Cache-Control)",
              "Odpowiedź może zostać zapisana w pamięci podręcznej przeglądarki lub serwera pośredniczącego. Dla stron z danymi "
              "osobowymi lub po zalogowaniu oznacza to ryzyko odczytania ich przez kolejną osobę korzystającą z tego samego urządzenia.",
              "Dla stron z danymi wrażliwymi ustaw nagłówek Cache-Control: no-store (oraz Pragma: no-cache dla starszych pośredników)."),
    "10017": ("Skrypt JavaScript dołączany z innej domeny",
              "Strona wczytuje skrypty z zewnętrznej domeny. Przejęcie lub zmiana tej domeny pozwoliłaby wykonać dowolny kod w aplikacji.",
              "Dołączaj skrypty z zaufanych źródeł, najlepiej z własnego serwera; dla skryptów zewnętrznych stosuj atrybut integrity (SRI)."),
    "10019": ("Brak nagłówka Content-Type",
              "Odpowiedź nie określa typu treści. Przeglądarka może zgadywać typ i potraktować dane jako HTML lub skrypt.",
              "Każda odpowiedź z treścią powinna mieć nagłówek Content-Type z właściwym typem i kodowaniem znaków."),
    "10020": ("Brak ochrony przed osadzaniem strony (clickjacking)",
              "Strona może zostać osadzona w ramce na obcej stronie. Napastnik może nakłonić użytkownika do kliknięcia elementu "
              "aplikacji bez jego wiedzy (clickjacking).",
              "Ustaw nagłówek Content-Security-Policy z dyrektywą frame-ancestors (np. 'none' lub 'self') albo X-Frame-Options: DENY."),
    "10021": ("Brak nagłówka X-Content-Type-Options",
              "Bez tego nagłówka starsze przeglądarki mogą interpretować pliki inaczej, niż wskazuje serwer, np. obraz jako skrypt.",
              "Ustaw nagłówek X-Content-Type-Options: nosniff we wszystkich odpowiedziach."),
    "10023": ("Ujawnienie informacji: komunikaty diagnostyczne",
              "Odpowiedź zawiera komunikat błędu lub informacje diagnostyczne, które ułatwiają rozpoznanie technologii i słabych punktów.",
              "Wyłącz tryb diagnostyczny na środowiskach dostępnych dla użytkowników; pokazuj ogólny komunikat, szczegóły zapisuj w logach."),
    "10024": ("Ujawnienie informacji: dane wrażliwe w adresie URL",
              "Adres URL zawiera dane, które wyglądają na wrażliwe (np. hasło, token, PESEL). Adresy trafiają do historii przeglądarki, "
              "logów serwerów i nagłówka Referer.",
              "Przekazuj dane wrażliwe w treści żądania POST lub w nagłówkach, nigdy w adresie URL."),
    "10027": ("Ujawnienie informacji: podejrzane komentarze",
              "Kod strony zawiera komentarze ze słowami sugerującymi informacje wewnętrzne (np. TODO, hasło, błąd, admin).",
              "Usuń z kodu wysyłanego do przeglądarki komentarze z informacjami wewnętrznymi; sprawdź, czy nie ujawniają danych."),
    "10035": ("Brak nagłówka Strict-Transport-Security (HSTS)",
              "Przeglądarka nie wie, że z serwisem należy łączyć się wyłącznie przez HTTPS. Napastnik w tej samej sieci może próbować "
              "przechwycić pierwsze połączenie HTTP.",
              "Ustaw nagłówek Strict-Transport-Security, np. max-age=31536000; includeSubDomains, w odpowiedziach przez HTTPS."),
    "10036": ("Serwer ujawnia wersję w nagłówku Server",
              "Nagłówek Server zawiera nazwę i wersję oprogramowania serwera, co ułatwia dobranie znanych podatności.",
              "Skonfiguruj serwer tak, aby nagłówek Server nie zawierał wersji (albo usuń go)."),
    "10037": ("Serwer ujawnia technologię w nagłówku X-Powered-By",
              "Nagłówek X-Powered-By wskazuje użytą technologię i często jej wersję, co ułatwia atak.",
              "Wyłącz nagłówek X-Powered-By w konfiguracji serwera aplikacji lub frameworka."),
    "10038": ("Brak nagłówka Content-Security-Policy (CSP)",
              "Polityka CSP ogranicza, skąd strona może wczytywać skrypty i inne zasoby. Bez niej skutki ewentualnej luki XSS są większe.",
              "Wprowadź nagłówek Content-Security-Policy, zaczynając od polityki ograniczającej skrypty do własnej domeny (script-src 'self')."),
    "10049": ("Treść może być przechowywana w pamięci podręcznej",
              "Odpowiedź może zostać zapisana przez pośredniczące serwery pamięci podręcznej. To informacja do weryfikacji, istotna dla stron "
              "z danymi użytkowników.",
              "Dla treści prywatnych ustaw Cache-Control: no-store lub private; treści publiczne mogą pozostać w pamięci podręcznej."),
    "10054": ("Ciasteczko bez atrybutu SameSite",
              "Ciasteczko jest wysyłane także przy żądaniach inicjowanych z innych stron, co ułatwia ataki CSRF.",
              "Ustaw atrybut SameSite=Lax (lub Strict) dla ciasteczek sesji i uwierzytelnienia."),
    "10055": ("Słabości polityki Content-Security-Policy",
              "Polityka CSP istnieje, ale zawiera ustawienia osłabiające ochronę, np. 'unsafe-inline', symbol * lub brak dyrektyw domyślnych.",
              "Zaostrz politykę CSP: usuń 'unsafe-inline' i 'unsafe-eval', wskaż konkretne źródła, ustaw default-src i frame-ancestors."),
    "10062": ("Ujawnienie danych osobowych",
              "Odpowiedź zawiera dane wyglądające na dane osobowe (np. numer karty płatniczej).",
              "Sprawdź, czy dane muszą być wysyłane; maskuj je i ogranicz do osób uprawnionych."),
    "10063": ("Brak nagłówka Permissions-Policy",
              "Nagłówek Permissions-Policy ogranicza dostęp strony do funkcji przeglądarki (kamera, mikrofon, lokalizacja).",
              "Ustaw nagłówek Permissions-Policy wyłączający funkcje, z których aplikacja nie korzysta."),
    "10096": ("Ujawnienie znacznika czasu",
              "Odpowiedź zawiera wartości wyglądające na znaczniki czasu systemu. Zwykle to informacja bez skutków, do weryfikacji.",
              "Sprawdź, czy wartości nie ujawniają informacji wewnętrznych; jeśli nie, alert można oznaczyć jako fałszywy alarm."),
    "10098": ("Błędna konfiguracja CORS",
              "Serwer zezwala na odczyt odpowiedzi przez strony z dowolnych domen (Access-Control-Allow-Origin: *).",
              "Zezwalaj na dostęp tylko z zaufanych domen; nie łącz szerokiego CORS z danymi wymagającymi zalogowania."),
    "10105": ("Słaba metoda uwierzytelniania",
              "Dane logowania są przesyłane w sposób łatwy do przechwycenia lub odtworzenia, np. uwierzytelnianie Basic bez HTTPS.",
              "Przesyłaj dane logowania wyłącznie przez HTTPS i stosuj nowoczesne metody uwierzytelniania."),
    "10110": ("Niebezpieczne funkcje JavaScript",
              "Kod strony używa funkcji, które przy danych od użytkownika mogą prowadzić do wykonania kodu (np. eval).",
              "Zastąp niebezpieczne funkcje bezpiecznymi odpowiednikami; nigdy nie przekazuj do nich danych od użytkownika."),
    "10202": ("Brak tokenów ochrony przed CSRF",
              "Formularz nie zawiera tokenu chroniącego przed fałszowaniem żądań (CSRF). Obca strona może wysłać formularz w imieniu "
              "zalogowanego użytkownika.",
              "Dodaj do formularzy zmieniających dane losowy token CSRF sprawdzany przez serwer i ustaw ciasteczkom SameSite."),
    "10003": ("Podatna biblioteka JavaScript",
              "Aplikacja używa wersji biblioteki JavaScript ze znanymi podatnościami.",
              "Zaktualizuj bibliotekę do wersji bez znanych podatności i wprowadź regularny przegląd zależności."),
    "10106": ("Serwis dostępny tylko przez HTTP",
              "Serwis nie oferuje połączenia HTTPS. Dane, w tym hasła i ciasteczka, są przesyłane bez szyfrowania.",
              "Włącz HTTPS z aktualnym certyfikatem, przekieruj ruch HTTP na HTTPS i ustaw HSTS."),
    "90022": ("Ujawnienie informacji: komunikat błędu aplikacji",
              "Strona zwraca komunikat błędu aplikacji lub serwera (np. ślad stosu), który ujawnia szczegóły budowy aplikacji.",
              "Obsługuj błędy centralnie: użytkownik dostaje ogólny komunikat, szczegóły trafiają wyłącznie do logów."),
    "90033": ("Zbyt szeroki zakres ciasteczka",
              "Ciasteczko jest ustawione dla domeny nadrzędnej, więc trafia także do innych serwisów w tej domenie.",
              "Ustaw ciasteczka dla konkretnej domeny aplikacji, bez atrybutu Domain obejmującego domenę nadrzędną."),
    # ---------------------------------------------------------------- skan aktywny
    "10104": ("Fuzzer nagłówka User-Agent (informacyjne)",
              "ZAP wysłał żądania z różnymi wartościami nagłówka User-Agent (przeglądarki, roboty wyszukiwarek, "
              "urządzenia mobilne) i porównał odpowiedzi. Alert informuje, że aplikacja odpowiada inaczej zależnie "
              "od deklarowanego klienta. Sam w sobie nie jest podatnością, ale wskazuje treści albo funkcje widoczne "
              "tylko dla części klientów, które warto objąć testem.",
              "Sprawdź, czy różnice w odpowiedziach są zamierzone. Kontrola dostępu nie może opierać się na nagłówku "
              "User-Agent, bo klient ustawia go dowolnie."),
    "40012": ("Cross-Site Scripting (odbity)",
              "Dane z żądania wracają na stronę bez właściwego kodowania. Napastnik może przygotować link, który wykona jego skrypt "
              "w przeglądarce ofiary, np. przejmie sesję albo podmieni treść strony.",
              "Koduj dane wyjściowe zgodnie z kontekstem (HTML, atrybut, JavaScript, URL), waliduj dane wejściowe i wprowadź politykę CSP."),
    "40014": ("Cross-Site Scripting (trwały)",
              "Dane zapisane przez jednego użytkownika są wyświetlane innym bez właściwego kodowania. Skrypt napastnika wykonuje się "
              "u każdej osoby, która otworzy stronę.",
              "Koduj dane przy wyświetlaniu zgodnie z kontekstem, waliduj dane przy zapisie i wprowadź politykę CSP."),
    "40026": ("Cross-Site Scripting (DOM)",
              "Kod JavaScript strony wstawia do dokumentu dane kontrolowane przez użytkownika (np. z adresu URL) w niebezpieczny sposób.",
              "Używaj bezpiecznych metod (textContent zamiast innerHTML), koduj dane i wprowadź politykę CSP, najlepiej z Trusted Types."),
    "40018": ("SQL Injection",
              "Dane z żądania trafiają do zapytania SQL bez właściwego oddzielenia. Napastnik może odczytać lub zmienić dane w bazie, "
              "a czasem przejąć serwer.",
              "Używaj zapytań parametryzowanych (prepared statements) lub ORM; ogranicz uprawnienia konta bazy danych."),
    "40019": ("SQL Injection (MySQL, opóźnienie czasowe)",
              "Odpowiedź serwera opóźnia się zgodnie z wstrzykniętym poleceniem bazy MySQL, co wskazuje na SQL Injection.",
              "Używaj zapytań parametryzowanych; ogranicz uprawnienia konta bazy danych."),
    "40022": ("SQL Injection (PostgreSQL, opóźnienie czasowe)",
              "Odpowiedź serwera opóźnia się zgodnie z wstrzykniętym poleceniem bazy PostgreSQL, co wskazuje na SQL Injection.",
              "Używaj zapytań parametryzowanych; ogranicz uprawnienia konta bazy danych."),
    "40024": ("SQL Injection (SQLite)",
              "Odpowiedzi serwera wskazują, że dane z żądania trafiają do zapytania bazy SQLite bez właściwego oddzielenia.",
              "Używaj zapytań parametryzowanych; nie składaj zapytań z tekstu podanego przez użytkownika."),
    "6": ("Path Traversal (dostęp do plików poza katalogiem)",
          "Parametr pozwala wskazać plik na serwerze, także poza katalogiem aplikacji (np. ../../etc/passwd).",
          "Nie buduj ścieżek z danych użytkownika; stosuj listę dozwolonych plików lub identyfikatory zamiast nazw plików."),
    "7": ("Remote File Inclusion",
          "Aplikacja wczytuje i wykonuje plik wskazany adresem podanym przez użytkownika.",
          "Nie wczytuj plików ani kodu na podstawie adresów od użytkownika; stosuj listę dozwolonych zasobów."),
    "90020": ("Wstrzyknięcie poleceń systemu operacyjnego",
              "Dane z żądania trafiają do polecenia systemowego. Napastnik może wykonać dowolne polecenia na serwerze.",
              "Nie uruchamiaj poleceń systemu z danymi użytkownika; używaj funkcji bibliotek zamiast powłoki i ściśle waliduj dane."),
    "90019": ("Wstrzyknięcie kodu po stronie serwera",
              "Dane z żądania są wykonywane jako kod po stronie serwera (np. PHP, ASP).",
              "Nie wykonuj kodu zbudowanego z danych użytkownika; usuń funkcje typu eval z przetwarzania żądań."),
    "90023": ("XML External Entity (XXE)",
              "Parser XML przetwarza encje zewnętrzne, co pozwala odczytać pliki serwera lub wysyłać żądania z serwera.",
              "Wyłącz w parserze XML obsługę DTD i encji zewnętrznych."),
    "20019": ("Przekierowanie do zewnętrznego adresu",
              "Parametr pozwala przekierować użytkownika na dowolną stronę. Ułatwia to phishing pod szyldem zaufanej domeny.",
              "Przekierowuj tylko na adresy z listy dozwolonych lub na ścieżki względne w obrębie aplikacji."),
    "40003": ("CRLF Injection (wstrzyknięcie nagłówków)",
              "Znaki nowej linii z żądania trafiają do nagłówków odpowiedzi, co pozwala dopisać własne nagłówki lub treść.",
              "Usuwaj lub odrzucaj znaki CR i LF w danych umieszczanych w nagłówkach odpowiedzi."),
    "40009": ("Server Side Include",
              "Serwer wykonuje dyrektywy SSI zawarte w danych od użytkownika.",
              "Wyłącz obsługę SSI albo nie umieszczaj danych użytkownika w stronach przetwarzanych przez SSI."),
    "40034": ("Wyciek pliku .env",
              "Plik .env z konfiguracją aplikacji (często z hasłami i kluczami) jest dostępny z internetu.",
              "Zablokuj dostęp do pliku .env na serwerze i zmień ujawnione hasła i klucze."),
    "40035": ("Dostępny ukryty plik",
              "Serwer udostępnia plik, który nie powinien być publiczny (np. kopię zapasową, konfigurację, repozytorium).",
              "Usuń plik z katalogu publicznego albo zablokuj do niego dostęp; sprawdź, czy nie ujawnił danych."),
    "40042": ("Wyciek informacji przez Spring Actuator",
              "Punkty diagnostyczne Spring Boot Actuator są dostępne publicznie i ujawniają konfigurację lub stan aplikacji.",
              "Wyłącz publiczny dostęp do punktów Actuator albo zabezpiecz je uwierzytelnieniem."),
    "10045": ("Ujawnienie kodu źródłowego: katalog /WEB-INF",
              "Pliki z katalogu /WEB-INF aplikacji Java (konfiguracja, klasy) są dostępne z internetu.",
              "Skonfiguruj serwer tak, aby katalog /WEB-INF nie był udostępniany."),
    "10048": ("Zdalne wykonanie kodu: Shellshock",
              "Serwer jest podatny na Shellshock (błąd powłoki Bash), co pozwala wykonać polecenia na serwerze.",
              "Zaktualizuj powłokę Bash i oprogramowanie serwera; wyłącz niepotrzebne skrypty CGI."),
    "20012": ("Słabości tokenów CSRF",
              "Tokeny CSRF w formularzach są przewidywalne lub nie są sprawdzane przez serwer.",
              "Generuj losowe tokeny CSRF dla sesji lub żądania i odrzucaj żądania bez prawidłowego tokenu."),
}


def przetlumacz(alerty: list) -> int:
    """Podmienia nazwę, opis i rozwiązanie alertów ze słownika (oryginalna nazwa ZAP zostaje w polu nazwa_zap).
    Zwraca liczbę przetłumaczonych alertów."""
    n = 0
    for a in alerty:
        o = OPISY.get(str(a.get("plugin_id") or ""))
        if o:
            a["nazwa_zap"] = a.get("nazwa")
            a["nazwa"], a["opis"], a["rozwiazanie"] = o
            n += 1
    return n
