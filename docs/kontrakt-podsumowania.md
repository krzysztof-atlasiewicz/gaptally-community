# Kontrakt podsumowania dla konsoli: `gaptally-podsumowanie/1` (od 0.16)

Maszyna audytu (węzeł) wysyła `POST` na `GTZ_KONSOLA_URL` z treścią JSON (UTF-8, klucze posortowane, bez spacji) i nagłówkami:

| Nagłówek | Wartość |
| --- | --- |
| `Content-Type` | `application/json` |
| `X-Gaptally-Kontrakt` | `gaptally-podsumowanie/1` |
| `X-Gaptally-Wezel` | identyfikator węzła (`GTZ_WEZEL`, domyślnie nazwa maszyny) |
| `X-Gaptally-Podpis` | `sha256=<hex>`: HMAC-SHA256 treści kluczem `GTZ_KONSOLA_TOKEN` |

Konsola sprawdza podpis kluczem przypisanym do węzła i odpowiada kodem 2xx. Panel nie wykonuje przekierowań i łączy się tylko z hostem z listy `GTZ_HOSTY_DODATKOWE`, wyłącznie przez HTTPS.

## Treść

```json
{
  "kontrakt": "gaptally-podsumowanie/1",
  "utworzono": "2026-12-09T10:00:00+01:00",
  "poziom": "stan",
  "wezel": {"id": "audyt-gmina", "wersja_panelu": "0.16.0"},
  "projekt": {"id": 2, "nazwa": "…", "klient": "…", "archiwum": null},
  "przebiegi": {"razem": 7, "udane": 6,
                "ostatni": {"id": 7, "plan": "aktywny", "status": "zakonczony", "ocena": "zakonczony",
                            "start": "…", "koniec": "…"}},
  "rejestr": {"razem": 41, "otwarte": {"Wysokie": 1, "Średnie": 6, "Niskie": 12, "Informacyjne": 9},
              "wedlug_statusu": {"otwarta": 28, "naprawiona": 13},
              "niezweryfikowane": {"Wysokie": 0, "Średnie": 0, "Niskie": 0, "Informacyjne": 0}}
}
```

Przy poziomie `ustalenia` dochodzi lista `ustalenia`: `id`, `nazwa`, `ryzyko`, `status`, `walidacja`, `plugin_id`, `cwe`, `wykryto`, `termin`, a od 1.3.0 `przyczyna_niezweryfikowania` (kategoria, gdy status to `niezweryfikowane`, inaczej `null`). Adresy, parametry, dowody, opisy i uwagi nigdy nie są wysyłane.

Poziom `brak` (domyślny) nie wysyła niczego. Poziom ustawia administrator panelu na stronie projektu; każda zmiana i każda wysyłka trafia do dziennika zdarzeń.

## Status „niezweryfikowane” (od 1.2.0, liczby od 1.3.0)

Pozycja `niezweryfikowane` to podatność nadal otwarta, której ostatni retest nie mógł potwierdzić (niepełny albo przerwany
skan, host niedostępny, błąd logowania skanera, zmiana zakresu, wyłączony test, decyzja audytora). Nie jest zamknięta i
nie jest liczona w `otwarte` (tam tylko status `otwarta`). Od 1.3.0 `rejestr.niezweryfikowane` podaje ich liczbę według
ryzyka, a `wedlug_statusu` ma klucz `niezweryfikowane`. Kategorie przyczyny w `ustalenia`: `niepełny skan`,
`host niedostępny`, `błąd logowania`, `błąd skanu hosta`, `zmiana zakresu`, `test wyłączony`, `decyzja audytora`.
Odbiorca powinien je traktować jako otwarte bez potwierdzenia, nigdy jako naprawione.

## Sekcje `sla` i `zasoby` (od 1.4.0)

`sla` to liczby z raportu SLA projektu za bieżący miesiąc (bez adresów i nazw pozycji): `miesiac`, `stan_na`, `dni`
(SLA w dniach według ryzyka, `null` = bez SLA), `wedlug_ryzyka` (dla każdego ryzyka: `otwarte`, `po_sla`, `zamkniete`,
`zamkniete_w_sla`, `zgodnosc` w procentach albo `null`, `mediana_dni`), `razem` (`otwarte`, `po_sla`, `zamkniete`,
`zgodnosc`, `niezweryfikowane`, `akceptacje`) i `trend` z sześciu miesięcy (`miesiac`, `otwarte`, `po_sla`, `zamkniete`,
`zgodnosc`).

`zasoby.systemy` to systemy projektu (strona Systemy): `id` (stały w węźle), `nazwa`, `typ` (`IT`, `OT`, `WWW`),
`otwarte` i `niezweryfikowane` według ryzyka (otwarte to statusy otwarta, w naprawie i odroczona), `po_sla`,
`najstarsze_wykrycie` i `kandydat_ryzyka`. `kandydat_ryzyka` jest `true`, gdy system ma otwartą albo niepotwierdzoną
pozycję wysokiego ryzyka albo pozycję po terminie SLA: GRC zakłada wtedy albo aktualizuje ryzyko zasobu (klucz
`wezel.id` + `projekt.id` + `systemy[].id`), a gdy flaga wróci do `false`, proponuje zamknięcie ryzyka. Poziom
`ustalenia` dokłada `wlasciciel_biznesowy` i `wlasciciel_techniczny`, a każde ustalenie ma `zasob_id` (`null` bez
systemu). `zasoby.otwarte_bez_systemu` to liczba otwartych pozycji nieprzypisanych do żadnego systemu.

## Sekcja `dostepnosc` (od 1.1.0)

Liczby z monitora WCAG uzgodnione z GRC: `wersja_wcag`, `poziom`, `ostatnie_badanie` (`koniec` w ISO-8601 ze strefą
albo `null`), `naruszenia` według wagi, `reguly_naruszone`, `trend`, `lista_kontrolna`, `zadania`, `harmonogram`,
`ograniczenie`. Bez adresów i dowodów. Od 1.2.0 cała sekcja ma wartość `null`, gdy w panelu nie ma modułu Dostępność
(np. wydanie Community): odbiorca traktuje to jako „nie dotyczy” i nie ostrzega o braku badania.
