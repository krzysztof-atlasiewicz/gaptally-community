# SPDX-License-Identifier: AGPL-3.0-only
"""Pomoc wbudowana (0.11): tematy pomocy, wyszukiwanie, pomoc kontekstowa i lista kontrolna szybkiego startu."""
import html
import os
import re

from . import moduly

KATALOG = os.path.join(os.path.dirname(__file__), "templates", "pomoc")

# (identyfikator, tytuł, jedno zdanie opisu); kolejność = kolejność w spisie pomocy
TEMATY = [
    ("start", "Szybki start", "Pierwszy skan w pięciu krokach i lista kontrolna pierwszego uruchomienia."),
    ("zakres", "Zakres i cele", "Adres startowy, dozwolony prefiks, wyłączenia i skan z logowaniem."),
    ("autoryzacje", "Autoryzacje i okno czasowe", "Dlaczego bez autoryzacji nie da się uruchomić skanu i jak ją wpisać."),
    ("skan", "Skan, kolejka i harmonogram", "Start, profil planu, postęp, zatrzymanie, kolejka i skany cykliczne."),
    ("zakonczenie", "Kiedy przebieg jest udany", "Jak panel ocenia zakończenie przebiegu i co znaczą oceny."),
    ("rejestr", "Raporty i rejestr podatności", "Alerty, ocena, odpowiedzialni, retest, eksport XLSX/CSV i raport PDF."),
    ("blokady", "Dlaczego coś jest zablokowane", "Najczęstsze komunikaty o blokadzie i co z nimi zrobić."),
    ("role", "Role i projekty", "Administrator, operator i podgląd; projekty klientów i członkowie."),
    ("konto", "Konto, hasło, 2FA i SSO", "Zmiana hasła, kod z aplikacji, logowanie przez dostawcę tożsamości."),
    ("wersje", "Wersje ZAP i kopie", "Aktualizacja skanera z przebiegiem kontrolnym, powrót i kopie danych."),
    ("integracje", "Powiadomienia i integracje", "E-mail, webhooki Teams/Slack/JSON i zgłoszenia w Jira."),
    ("api", "API i potoki CI/CD", "Tokeny projektu, start skanu z potoku i bramka progu ryzyka."),
    ("import", "Import wyników modułów", "Paczka gaptally-import/1: manifest z sumami SHA-256, ustalenia do rejestru."),
    ("monitoring", "Stan instalacji i monitoring", "Kontrole stanu, alarmy, metryki i dziennik zdarzeń."),
    ("zgloszenia", "Zgłaszanie problemów", "Przycisk „Zgłoś problem”, zrzut ekranu, załączniki i obsługa zgłoszeń."),
    ("slownik", "Słownik pojęć", "Przebieg, plan, profil, straż zakresu, wykonawca i inne pojęcia."),
]
# 1.2.0: tematy zainstalowanych modułów (Rozpoznanie, Dostępność, Radar) stoją przed tematem o imporcie
_i = [k for k, _, _ in TEMATY].index("import")
TEMATY[_i:_i] = moduly.tematy_pomocy()
TYTULY = {k: t for k, t, _ in TEMATY}

# pomoc kontekstowa: początek ścieżki strony -> temat (najdłuższe dopasowanie wygrywa)
KONTEKST = {
    "/": "start", "/zakres": "zakres", "/autoryzacje": "autoryzacje", "/skan": "skan", "/kolejka": "skan",
    "/harmonogram": "skan", "/przebiegi": "zakonczenie", "/raporty": "rejestr", "/raport-koncowy": "rejestr", "/raport-sla": "rejestr", "/zasoby": "rejestr", "/organizacja": "rejestr", "/szkolenia": "rejestr", "/zgoda": "autoryzacje", "/rejestr": "rejestr", "/rejestr-czas": "rejestr",
    "/porownanie": "rejestr", "/wersje": "wersje", "/kopie": "wersje", "/projekty": "role", "/uzytkownicy": "role",
    "/konto": "konto", "/haslo": "konto", "/stan": "monitoring", "/dziennik": "monitoring",
    "/zgloszenie": "zgloszenia", "/zgloszenia": "zgloszenia", "/pomoc": "start", "/start": "start",
    # 0.15: strony logowania prowadzą do pomocy o koncie (hasło, 2FA, SSO)
    "/logowanie": "konto", "/sso": "konto", "/wylogowano": "konto",
}
KONTEKST.update(moduly.kontekst_pomocy())


def temat_dla(sciezka: str) -> str:
    sciezka = sciezka or "/"
    najlepszy = ""
    for p in KONTEKST:
        if (sciezka == p or sciezka.startswith(p.rstrip("/") + "/")) and len(p) > len(najlepszy):
            najlepszy = p
    return KONTEKST.get(najlepszy, "start")


def _tekst(temat: str) -> str:
    """Treść tematu jako zwykły tekst (bez znaczników Jinja i HTML) do wyszukiwania."""
    with open(os.path.join(KATALOG, temat + ".html"), encoding="utf-8") as f:
        s = f.read()
    s = re.sub(r"\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", " ", s, flags=re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


_INDEKS: dict[str, str] = {}


def szukaj(zapytanie: str, limit: int = 12) -> list[dict]:
    """Tematy zawierające wszystkie słowa zapytania (bez rozróżniania wielkości liter), z fragmentem tekstu."""
    slowa = [s for s in re.split(r"\s+", (zapytanie or "").strip().lower()) if len(s) >= 2][:8]
    if not slowa:
        return []
    if not _INDEKS:
        _INDEKS.update({k: _tekst(k) for k, _, _ in TEMATY})
    wyniki = []
    for k, tytul, opis in TEMATY:
        tekst = _INDEKS[k]
        niskie = (tytul + " " + tekst).lower()
        if not all(s in niskie for s in slowa):
            continue
        trafien = sum(niskie.count(s) for s in slowa) + 5 * sum(s in tytul.lower() for s in slowa)
        i = tekst.lower().find(slowa[0])
        fragment = (("…" if i > 60 else "") + tekst[max(0, i - 60):i + 140] + "…") if i >= 0 else opis
        wyniki.append({"temat": k, "tytul": tytul, "fragment": fragment, "trafien": trafien})
    wyniki.sort(key=lambda w: -w["trafien"])
    return wyniki[:limit]
