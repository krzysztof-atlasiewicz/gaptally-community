# Eksport zdarzeń do SIEM (od 1.3.0)

Panel wysyła wpisy dziennika zdarzeń (logowania, odmowy dostępu, zmiany kont, skany, zmiany w rejestrze, kopie,
aktualizacje) do systemu SIEM jako JSON o schemacie `gaptally-zdarzenie/1`: przez HTTPS (paczki) albo syslog RFC 5424
(TCP z TLS, TCP, UDP). Konfiguracja jest w `/etc/gaptally-zap/panel.env`; opis zmiennych w `panel/app/siem.py`
(`GTZ_SIEM_URL`, `GTZ_SIEM_TOKEN`, `GTZ_SIEM_SYSLOG`, `GTZ_SIEM_CA`, `GTZ_SIEM_OD`).

## Gwarancje

- **Stabilny identyfikator.** `id` to UUID5 z węzła, numeru i czasu wpisu dziennika: to samo zdarzenie ma zawsze to
  samo `id`, także po ponowieniu, a po odtworzeniu kopii bazy nowe wpisy nie dostaną identyfikatorów starych.
- **Bez utraty.** Kursor (numer ostatniego wysłanego wpisu) przesuwa się dopiero po potwierdzeniu odbioru (HTTP 2xx,
  zapis do gniazda TCP). Awaria odbiornika zatrzymuje kursor; kolejne próby co 30 s, 1, 2, 4… do 15 min.
- **Kontrolowane duplikaty.** Dostarczanie co najmniej raz: po awarii w trakcie paczki część zdarzeń może przyjść
  drugi raz z tym samym `id`. Odbiornik odrzuca duplikaty po `id`.
- **Bez sekretów.** Klucze szczegółów wyglądające na hasło, token, sekret, klucz, cookie albo TOTP mają wartość
  `[usunięto]`; tokeny Bearer w tekście są wycinane. Dziennik z założenia nie zapisuje haseł.
- **Alarm zamiast ciszy.** Kontrola „Eksport do SIEM” w monitoringu (strona Stan, metryki Prometheus, alarmy e-mail)
  ma stan „błąd”, gdy odbiornik nie przyjmuje zdarzeń, i „uwaga” przy zaległości ponad 400 zdarzeń.

## Paczka HTTPS

`POST` z `Content-Type: application/json`, nagłówkiem `X-GapTally-Podpis: sha256=<HMAC-SHA256 treści kluczem
GTZ_SIEM_TOKEN>` i `Authorization: Bearer <GTZ_SIEM_TOKEN>`:

```json
{"schemat": "gaptally-zdarzenie/1", "wezel": "audyt-gmina", "zdarzenia": [ZDARZENIE, ...]}
```

## Zdarzenie (JSON Schema)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "gaptally-zdarzenie/1",
  "type": "object",
  "required": ["schemat", "id", "numer", "czas", "wezel", "zrodlo", "kategoria", "akcja", "wynik", "waga"],
  "properties": {
    "schemat": {"const": "gaptally-zdarzenie/1"},
    "id": {"type": "string", "format": "uuid"},
    "numer": {"type": "integer", "description": "numer wpisu dziennika w węźle (rosnący)"},
    "czas": {"type": "string", "format": "date-time"},
    "wezel": {"type": "string"},
    "zrodlo": {"const": "gaptally-zap-panel"},
    "kategoria": {"enum": ["uwierzytelnienie", "dostęp", "konta", "skan", "rejestr", "system", "inne"]},
    "akcja": {"type": "string"},
    "wynik": {"type": "string", "description": "ok, odmowa, błąd"},
    "waga": {"enum": ["informacja", "ostrzeżenie"]},
    "obiekt": {"type": ["string", "null"]},
    "uzytkownik": {"type": ["string", "null"]},
    "ip": {"type": ["string", "null"]},
    "szczegoly": {"description": "obiekt albo tekst ze szczegółami wpisu, bez sekretów"}
  },
  "additionalProperties": false
}
```

## Syslog

Każde zdarzenie to jedna wiadomość RFC 5424 (`facility` 13 – log audit; `severity` 4 dla ostrzeżeń, 6 dla informacji),
APP-NAME `gaptally`, MSGID równy kategorii, treść to JSON zdarzenia. Przez TCP ramkowanie długością (RFC 6587).
