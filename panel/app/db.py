# SPDX-License-Identifier: AGPL-3.0-only
"""Baza SQLite panelu (jeden plik w katalogu danych)."""
import datetime as dt
import os
import sqlite3
from contextlib import contextmanager
from urllib.parse import urlsplit

DANE = os.environ.get("GTZ_DANE", "/dane")
SCIEZKA = os.path.join(DANE, "panel.db")

SCHEMAT = """
CREATE TABLE IF NOT EXISTS uzytkownicy (
  id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, nazwa TEXT NOT NULL,
  rola TEXT NOT NULL CHECK (rola IN ('administrator','operator','podglad')),
  haslo TEXT NOT NULL, aktywny INTEGER NOT NULL DEFAULT 1,
  nieudane INTEGER NOT NULL DEFAULT 0, blokada_do TEXT, zmiana_hasla INTEGER NOT NULL DEFAULT 1,
  utworzono TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dziennik (
  id INTEGER PRIMARY KEY, czas TEXT NOT NULL, uzytkownik TEXT, ip TEXT,
  akcja TEXT NOT NULL, obiekt TEXT, szczegoly TEXT, wynik TEXT NOT NULL DEFAULT 'ok'
);
CREATE TABLE IF NOT EXISTS autoryzacje (
  id INTEGER PRIMARY KEY, cel TEXT NOT NULL, tryb TEXT NOT NULL CHECK (tryb IN ('pasywny','aktywny')),
  od TEXT NOT NULL, do TEXT NOT NULL, dokument TEXT NOT NULL, zatwierdzil TEXT NOT NULL,
  kontakt TEXT, uwagi TEXT, utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL,
  uniewazniona TEXT, uniewaznil TEXT
);
CREATE TABLE IF NOT EXISTS zakresy (
  id INTEGER PRIMARY KEY, url TEXT NOT NULL, prefiks TEXT NOT NULL, wylaczenia TEXT NOT NULL,
  sha_pasywny TEXT, sha_aktywny TEXT, zapisal TEXT NOT NULL, zapisano TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS przebiegi (
  id INTEGER PRIMARY KEY, plan TEXT NOT NULL, rodzaj TEXT NOT NULL DEFAULT 'zwykly',
  obraz TEXT, obraz_id TEXT, autoryzacja_id INTEGER REFERENCES autoryzacje(id), zakres_id INTEGER,
  cel TEXT, uruchomil TEXT NOT NULL, start TEXT NOT NULL, stop_o TEXT, koniec TEXT,
  kod INTEGER, ocena TEXT, ocena_opis TEXT, pliki TEXT, zatrzymanie TEXT, status TEXT NOT NULL DEFAULT 'trwa'
);
CREATE TABLE IF NOT EXISTS rejestr (
  id INTEGER PRIMARY KEY, wykryto TEXT NOT NULL, przebieg_id INTEGER, raport TEXT,
  cel TEXT, nazwa TEXT NOT NULL, plugin_id TEXT, ryzyko TEXT, pewnosc TEXT,
  url TEXT, metoda TEXT, parametr TEXT, dowod TEXT, cwe TEXT, opis TEXT, rozwiazanie TEXT,
  walidacja TEXT NOT NULL DEFAULT 'do oceny', status TEXT NOT NULL DEFAULT 'otwarta',
  odpowiedzialny TEXT, termin TEXT, retest TEXT, uwagi TEXT,
  zmieniono TEXT, zmienil TEXT,
  UNIQUE (plugin_id, url, metoda, parametr)
);
CREATE TABLE IF NOT EXISTS wersje (
  id INTEGER PRIMARY KEY, czas TEXT NOT NULL, zdarzenie TEXT NOT NULL,
  biezacy TEXT, poprzedni TEXT, wersja_zap TEXT, przebieg_kontrolny INTEGER, uwagi TEXT, wykonal TEXT
);
CREATE TABLE IF NOT EXISTS kopie (
  id INTEGER PRIMARY KEY, czas TEXT NOT NULL, plik TEXT NOT NULL, sha256 TEXT NOT NULL,
  rozmiar INTEGER NOT NULL, wykonal TEXT NOT NULL
);
"""


def polacz():
    con = sqlite3.connect(SCIEZKA, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    return con


@contextmanager
def baza():
    con = polacz()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


# Wersja schematu zapisana w PRAGMA user_version. Migracja nr 1 sprowadza bazę z dowolnej wersji 0.2–0.11
# do schematu 0.11 (warunki na istniejących kolumnach, bez numeru); od 0.12 każda zmiana schematu to kolejna
# funkcja na liście MIGRACJE, wykonywana raz, po spójnej kopii bazy w katalogu kopii.
class BladSchematu(RuntimeError):
    pass


def _migracja_1(con):
    con.executescript(SCHEMAT)
    # migracje 0.2: kolumny dodawane do istniejącej bazy
    kolumny = {r[1] for r in con.execute("PRAGMA table_info(uzytkownicy)")}
    for nazwa, typ in (("totp_sekret", "TEXT"), ("totp_krok", "INTEGER NOT NULL DEFAULT 0"), ("email", "TEXT"),
                       ("powiadomienia", "INTEGER NOT NULL DEFAULT 0")):
        if nazwa not in kolumny:
            con.execute("ALTER TABLE uzytkownicy ADD COLUMN %s %s" % (nazwa, typ))
    kol_z = {r[1] for r in con.execute("PRAGMA table_info(zakresy)")}
    if "logowanie" not in kol_z:
        con.execute("ALTER TABLE zakresy ADD COLUMN logowanie TEXT")
    # migracje 0.3: nazwane cele, załącznik zgody, przypomnienia, kolejka startów
    if "nazwa" not in kol_z:
        con.execute("ALTER TABLE zakresy ADD COLUMN nazwa TEXT")
    for r in con.execute("SELECT id, url FROM zakresy WHERE nazwa IS NULL").fetchall():
        con.execute("UPDATE zakresy SET nazwa=? WHERE id=?", (urlsplit(r["url"]).hostname or "cel", r["id"]))
    kol_a = {r[1] for r in con.execute("PRAGMA table_info(autoryzacje)")}
    for nazwa, typ in (("zalacznik_sha", "TEXT"), ("zalacznik_nazwa", "TEXT"), ("zalacznik_rozmiar", "INTEGER"),
                       ("przypomniano", "TEXT")):
        if nazwa not in kol_a:
            con.execute("ALTER TABLE autoryzacje ADD COLUMN %s %s" % (nazwa, typ))
    con.execute("""CREATE TABLE IF NOT EXISTS kolejka (
      id INTEGER PRIMARY KEY, plan TEXT NOT NULL, cel TEXT NOT NULL, autoryzacja_id INTEGER NOT NULL,
      start_po TEXT NOT NULL, utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'oczekuje', przebieg_id INTEGER, powod TEXT, zmieniono TEXT)""")
    # 0.4: harmonogram cyklicznych skanów (dni: numery ISO 1=pon..7=nd, godzina czasu polskiego)
    con.execute("""CREATE TABLE IF NOT EXISTS harmonogram (
      id INTEGER PRIMARY KEY, cel TEXT NOT NULL, plan TEXT NOT NULL, dni TEXT NOT NULL, godzina TEXT NOT NULL,
      aktywny INTEGER NOT NULL DEFAULT 1, utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL, ostatnio TEXT, wynik TEXT)""")
    # 0.5: profile planów (NULL = standardowy) i adres definicji OpenAPI celu; zadania planu użytego w przebiegu
    for tabela, kolumny in (("zakresy", (("profil", "TEXT"), ("api_url", "TEXT"))),
                            ("przebiegi", (("profil", "TEXT"), ("zadania", "TEXT"))),
                            ("kolejka", (("profil", "TEXT"),)), ("harmonogram", (("profil", "TEXT"),))):
        obecne = {r[1] for r in con.execute("PRAGMA table_info(%s)" % tabela)}  # nosec B608 – nazwa tabeli ze stałej listy
        for nazwa, typ in kolumny:
            if nazwa not in obecne:
                con.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabela, nazwa, typ))  # nosec B608
    # 0.6: projekty klientów. Każdy obiekt należy do projektu; dotychczasowe dane trafiają do projektu nr 1,
    # a dotychczasowi operatorzy i osoby z podglądem zostają jego członkami z tą samą rolą.
    con.execute("""CREATE TABLE IF NOT EXISTS projekty (
      id INTEGER PRIMARY KEY, nazwa TEXT UNIQUE NOT NULL, klient TEXT, opis TEXT,
      prefiksy TEXT NOT NULL DEFAULT '[]', utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL, archiwum TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS czlonkowie (
      projekt_id INTEGER NOT NULL REFERENCES projekty(id), uzytkownik_id INTEGER NOT NULL REFERENCES uzytkownicy(id),
      rola TEXT NOT NULL CHECK (rola IN ('operator','podglad')), dodal TEXT NOT NULL, dodano TEXT NOT NULL,
      PRIMARY KEY (projekt_id, uzytkownik_id))""")
    nowy_projekt = con.execute("SELECT COUNT(*) FROM projekty").fetchone()[0] == 0
    if nowy_projekt:
        teraz = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        con.execute("INSERT INTO projekty (id, nazwa, klient, opis, prefiksy, utworzyl, utworzono) VALUES (1,?,?,?,?,?,?)",
                    ("Projekt domyślny", None, "Dane sprzed wprowadzenia projektów.", "[]", "system", teraz))
        for r in con.execute("SELECT id, rola FROM uzytkownicy WHERE rola IN ('operator','podglad')").fetchall():
            con.execute("INSERT OR IGNORE INTO czlonkowie (projekt_id, uzytkownik_id, rola, dodal, dodano) VALUES (1,?,?,?,?)",
                        (r["id"], r["rola"], "system", teraz))
    for tabela in ("zakresy", "autoryzacje", "przebiegi", "rejestr", "kolejka", "harmonogram"):
        if "projekt_id" not in {r[1] for r in con.execute("PRAGMA table_info(%s)" % tabela)}:  # nosec B608 – nazwa tabeli ze stałej listy
            con.execute("ALTER TABLE %s ADD COLUMN projekt_id INTEGER" % tabela)  # nosec B608
        con.execute("UPDATE %s SET projekt_id=1 WHERE projekt_id IS NULL" % tabela)  # nosec B608
    # 0.7: integracje projektu: webhooki (Teams, Slack, JSON) i Jira; klucz zgłoszenia przy pozycji rejestru
    con.execute("""CREATE TABLE IF NOT EXISTS webhooki (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa TEXT NOT NULL,
      rodzaj TEXT NOT NULL CHECK (rodzaj IN ('teams','slack','json')), url TEXT NOT NULL, sekret TEXT,
      zdarzenia TEXT NOT NULL DEFAULT '[]', aktywny INTEGER NOT NULL DEFAULT 1, utworzyl TEXT NOT NULL,
      utworzono TEXT NOT NULL, ostatnio TEXT, wynik TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS jira (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), url TEXT NOT NULL, klucz TEXT NOT NULL, typ TEXT NOT NULL,
      uwierz TEXT NOT NULL CHECK (uwierz IN ('cloud','pat')), login TEXT, token TEXT,
      priorytet INTEGER NOT NULL DEFAULT 1, termin INTEGER NOT NULL DEFAULT 1, zmienil TEXT NOT NULL, zmieniono TEXT NOT NULL)""")
    kol_r = {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}
    for nazwa in ("jira_klucz", "jira_url"):
        if nazwa not in kol_r:
            con.execute("ALTER TABLE rejestr ADD COLUMN %s TEXT" % nazwa)
    # 0.8: logowanie SSO (OpenID Connect): identyfikator nadany w panelu (e-mail/UPN) i powiązany podmiot (iss|sub)
    kol_u = {r[1] for r in con.execute("PRAGMA table_info(uzytkownicy)")}
    for nazwa in ("sso_id", "sso_podmiot", "sso_ostatnio"):
        if nazwa not in kol_u:
            con.execute("ALTER TABLE uzytkownicy ADD COLUMN %s TEXT" % nazwa)
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS uzytkownicy_sso_id ON uzytkownicy(sso_id)")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS uzytkownicy_sso_podmiot ON uzytkownicy(sso_podmiot)")
    # 0.9: monitoring: ostatni stan każdej kontroli (alarm przy zmianie)
    con.execute("""CREATE TABLE IF NOT EXISTS monitoring (
      klucz TEXT PRIMARY KEY, nazwa TEXT NOT NULL, stan TEXT NOT NULL, opis TEXT, od TEXT NOT NULL, sprawdzono TEXT NOT NULL)""")
    # 0.11: zgłoszenia problemów z załącznikami; ukrycie zaproszenia do szybkiego startu na pulpicie
    con.execute("""CREATE TABLE IF NOT EXISTS zgloszenia (
      id INTEGER PRIMARY KEY, utworzono TEXT NOT NULL, zglaszajacy TEXT NOT NULL, nazwa_zglaszajacego TEXT,
      projekt_id INTEGER, rodzaj TEXT NOT NULL CHECK (rodzaj IN ('blad','pytanie','propozycja')),
      tytul TEXT NOT NULL, opis TEXT NOT NULL, strona TEXT, diagnostyka TEXT,
      status TEXT NOT NULL DEFAULT 'nowe' CHECK (status IN ('nowe','w toku','rozwiązane','odrzucone')),
      notatka TEXT, zmienil TEXT, zmieniono TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS zgloszenia_pliki (
      id INTEGER PRIMARY KEY, zgloszenie_id INTEGER NOT NULL REFERENCES zgloszenia(id), nazwa TEXT NOT NULL,
      plik TEXT NOT NULL UNIQUE, typ TEXT NOT NULL, rozmiar INTEGER NOT NULL, sha256 TEXT NOT NULL,
      zrzut INTEGER NOT NULL DEFAULT 0)""")
    if "przewodnik_ukryty" not in {r[1] for r in con.execute("PRAGMA table_info(uzytkownicy)")}:
        con.execute("ALTER TABLE uzytkownicy ADD COLUMN przewodnik_ukryty INTEGER NOT NULL DEFAULT 0")


def _migracja_2(con):
    """0.13: sekrety (TOTP, adresy i sekrety webhooków, token Jira) szyfrowane kluczem z pliku 0600;
    przy kopiach stan wysyłki poza serwer (SFTP/S3)."""
    from . import szyfr
    szyfr.zaszyfruj_baze(con)
    kolumny = {r[1] for r in con.execute("PRAGMA table_info(kopie)")}
    for nazwa in ("zdalnie", "zdalnie_wynik"):
        if nazwa not in kolumny:
            con.execute("ALTER TABLE kopie ADD COLUMN %s TEXT" % nazwa)


def _migracja_3(con):
    """0.14: tokeny API per projekt (w bazie tylko identyfikator i SHA-256 tokenu); ustawienia profilu własnego celu."""
    con.execute("""CREATE TABLE IF NOT EXISTS api_tokeny (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa TEXT NOT NULL,
      ident TEXT UNIQUE NOT NULL, skrot TEXT NOT NULL,
      zakres TEXT NOT NULL CHECK (zakres IN ('odczyt','pasywny','aktywny')),
      utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL, wygasa TEXT NOT NULL, ostatnio TEXT,
      uniewazniony TEXT, uniewaznil TEXT)""")
    # profil własny: ustawienia zadań i polityki skanu przy wersji zakresu celu (JSON)
    if "wlasny" not in {r[1] for r in con.execute("PRAGMA table_info(zakresy)")}:
        con.execute("ALTER TABLE zakresy ADD COLUMN wlasny TEXT")
    # logowanie do badanej aplikacji tokenem w nagłówku (token zna tylko wykonawca)
    if "naglowek" not in {r[1] for r in con.execute("PRAGMA table_info(zakresy)")}:
        con.execute("ALTER TABLE zakresy ADD COLUMN naglowek INTEGER NOT NULL DEFAULT 0")
    # kontrakt importu wyników modułów (gaptally-import/1): paczki przyjęte do projektu i ich ustalenia w rejestrze
    con.execute("""CREATE TABLE IF NOT EXISTS importy (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), modul TEXT NOT NULL,
      wersja_modulu TEXT NOT NULL, kontrakt TEXT NOT NULL, sha256 TEXT NOT NULL, rozmiar INTEGER NOT NULL,
      nazwa_pliku TEXT, utworzono_w_module TEXT NOT NULL, zaimportowano TEXT NOT NULL, kto TEXT NOT NULL,
      ustalen INTEGER NOT NULL, nowe INTEGER, pominiete INTEGER, autoryzacja TEXT,
      UNIQUE (projekt_id, sha256))""")
    if "import_id" not in {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}:
        con.execute("ALTER TABLE rejestr ADD COLUMN import_id INTEGER")


def _migracja_4(con):
    """0.16: poziom zgody projektu na wysyłkę podsumowania do konsoli globalnej (domyślnie brak wysyłki)."""
    if "konsola" not in {r[1] for r in con.execute("PRAGMA table_info(projekty)")}:
        con.execute("ALTER TABLE projekty ADD COLUMN konsola TEXT NOT NULL DEFAULT 'brak'")
    if "konsola_wyslano" not in {r[1] for r in con.execute("PRAGMA table_info(projekty)")}:
        con.execute("ALTER TABLE projekty ADD COLUMN konsola_wyslano TEXT")


def _migracja_5(con):
    """1.0.0-rc3: ustawienia raportu końcowego projektu (tytuł, wnioski audytora, czy uwzględniać alerty do oceny)."""
    con.execute("""CREATE TABLE IF NOT EXISTS raport_koncowy (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), tytul TEXT NOT NULL, wnioski TEXT NOT NULL DEFAULT '',
      do_oceny INTEGER NOT NULL DEFAULT 1, zmienil TEXT, zmieniono TEXT)""")


def _migracja_6(con):
    """1.0.0-rc4: dane dokumentu zgody projektu (zgoda generowana z panelu)."""
    con.execute("""CREATE TABLE IF NOT EXISTS zgoda_projekt (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), dane TEXT NOT NULL, zmienil TEXT, zmieniono TEXT)""")


def _migracja_7(con):
    """1.0.0-rc5: spisy powierzchni (Rozpoznanie, moduł Harvester)."""
    con.execute("""CREATE TABLE IF NOT EXISTS spisy (
      id INTEGER PRIMARY KEY AUTOINCREMENT, projekt_id INTEGER NOT NULL REFERENCES projekty(id), cel TEXT NOT NULL,
      prefiks TEXT NOT NULL, zakres_id INTEGER, autoryzacja_id INTEGER REFERENCES autoryzacje(id), uruchomil TEXT,
      start TEXT NOT NULL, stop_o TEXT, koniec TEXT, stan TEXT NOT NULL, kod INTEGER, opis TEXT, statystyki TEXT,
      import_id INTEGER, wylaczenia TEXT)""")


def _migracja_8(con):
    """1.0.0-rc6: audyt dostępności (badania modułem WCAG, decyzje audytora, dane do deklaracji dostępności)."""
    con.execute("""CREATE TABLE IF NOT EXISTS badania_wcag (
      id INTEGER PRIMARY KEY AUTOINCREMENT, projekt_id INTEGER NOT NULL REFERENCES projekty(id), cel TEXT NOT NULL,
      prefiks TEXT NOT NULL, autoryzacja_id INTEGER REFERENCES autoryzacje(id), uruchomil TEXT, start TEXT NOT NULL,
      stop_o TEXT, koniec TEXT, stan TEXT NOT NULL, kod INTEGER, opis TEXT, adresy TEXT, widok TEXT, podsumowanie TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS oceny_wcag (
      projekt_id INTEGER NOT NULL REFERENCES projekty(id), kryterium TEXT NOT NULL, wynik TEXT NOT NULL, uwagi TEXT,
      ocenil TEXT, oceniono TEXT, PRIMARY KEY (projekt_id, kryterium))""")
    con.execute("""CREATE TABLE IF NOT EXISTS dostepnosc_projekt (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), dane TEXT NOT NULL, zapisal TEXT, zapisano TEXT)""")



def _migracja_9(con):
    """1.0.0-rc9: identyfikatory CVE przy pozycjach rejestru i fakty z Radaru Podatności (per projekt)."""
    import re
    if "cve" not in {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}:
        con.execute("ALTER TABLE rejestr ADD COLUMN cve TEXT")
    wz = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,7}\b")
    for r in con.execute("SELECT id, nazwa, opis, dowod, uwagi FROM rejestr").fetchall():
        znalezione = sorted({m for t in r[1:] if t for m in wz.findall(t.upper())})[:20]
        if znalezione:
            con.execute("UPDATE rejestr SET cve=? WHERE id=?", (",".join(znalezione), r[0]))
    con.execute("""CREATE TABLE IF NOT EXISTS radar_cve (
      projekt_id INTEGER NOT NULL REFERENCES projekty(id), cve TEXT NOT NULL, rewizja TEXT NOT NULL, zbudowano TEXT,
      pobrano TEXT NOT NULL, zrodlo TEXT NOT NULL, fakty TEXT NOT NULL, PRIMARY KEY (projekt_id, cve))""")
    con.execute("""CREATE TABLE IF NOT EXISTS radar_projekt (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), online INTEGER NOT NULL DEFAULT 0, zmienil TEXT, zmieniono TEXT)""")


def _migracja_10(con):
    """1.1: webhook rodzaju „telegram” (przebudowa tabeli, bo SQLite nie zmienia ograniczenia CHECK)."""
    con.execute("""CREATE TABLE webhooki_nowe (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa TEXT NOT NULL,
      rodzaj TEXT NOT NULL CHECK (rodzaj IN ('teams','slack','telegram','json')), url TEXT NOT NULL, sekret TEXT,
      zdarzenia TEXT NOT NULL DEFAULT '[]', aktywny INTEGER NOT NULL DEFAULT 1, utworzyl TEXT NOT NULL,
      utworzono TEXT NOT NULL, ostatnio TEXT, wynik TEXT)""")
    con.execute("INSERT INTO webhooki_nowe (id, projekt_id, nazwa, rodzaj, url, sekret, zdarzenia, aktywny, utworzyl, utworzono, "
                "ostatnio, wynik) SELECT id, projekt_id, nazwa, rodzaj, url, sekret, zdarzenia, aktywny, utworzyl, utworzono, "
                "ostatnio, wynik FROM webhooki")
    con.execute("DROP TABLE webhooki")
    con.execute("ALTER TABLE webhooki_nowe RENAME TO webhooki")


def _migracja_11(con):
    """1.1: rejestr napraw: raporty ZAP spoza panelu, dowód naprawy, czas pracy, data zamknięcia, przypomnienia o terminach."""
    con.execute("""CREATE TABLE IF NOT EXISTS raporty_zewnetrzne (
      rdzen TEXT PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa_pliku TEXT NOT NULL,
      format TEXT NOT NULL, sha256 TEXT NOT NULL, alerty INTEGER NOT NULL, zaimportowal TEXT NOT NULL, zaimportowano TEXT NOT NULL,
      UNIQUE (projekt_id, sha256))""")
    kol = {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}
    for nazwa, typ in (("dowod_naprawy", "TEXT"), ("dowod_plik", "TEXT"), ("dowod_nazwa", "TEXT"),
                       ("czas_min", "INTEGER NOT NULL DEFAULT 0"), ("zamknieto", "TEXT")):
        if nazwa not in kol:
            con.execute("ALTER TABLE rejestr ADD COLUMN %s %s" % (nazwa, typ))
    # pozycje już zamknięte: data zamknięcia = ostatnia zmiana (dokładniejszej nie ma)
    con.execute("UPDATE rejestr SET zamknieto=zmieniono WHERE zamknieto IS NULL AND status IN ('naprawiona','zaakceptowana','zamknięta')")
    con.execute("""CREATE TABLE IF NOT EXISTS przypomnienia_terminow (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), dzien TEXT NOT NULL, pozycje INTEGER NOT NULL)""")


def _migracja_12(con):
    """1.0.0-rc14 (walidacja rynkowa): uzasadnienie odroczenia, akceptacji ryzyka i fałszywego alarmu;
    przy dowodzie naprawy osoba zatwierdzająca, zakres sprawdzenia i data."""
    kol = {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}
    for nazwa in ("uzasadnienie", "dowod_zatwierdzil", "dowod_zakres", "dowod_data"):
        if nazwa not in kol:
            con.execute("ALTER TABLE rejestr ADD COLUMN %s TEXT" % nazwa)


def _migracja_13(con):
    """1.0.0-rc20: rejestr szkoleń z cyberbezpieczeństwa (NIS2 art. 20 ust. 2, art. 21 ust. 2 lit. g)."""
    con.execute("""CREATE TABLE IF NOT EXISTS szkolenia (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), osoba TEXT NOT NULL, grupa TEXT NOT NULL,
      rodzaj TEXT NOT NULL, temat TEXT NOT NULL, data TEXT NOT NULL, waznosc TEXT, prowadzacy TEXT,
      dowod_plik TEXT, dowod_nazwa TEXT, dodal TEXT NOT NULL, dodano TEXT NOT NULL)""")
    con.execute("CREATE INDEX IF NOT EXISTS szkolenia_projekt ON szkolenia(projekt_id, data)")


def _migracja_14(con):
    """1.1.0: monitor WCAG – harmonogram badań, standard listy kontrolnej (2.1/2.2), zadania w rejestrze z naruszeń."""
    con.execute("""CREATE TABLE IF NOT EXISTS harmonogram_wcag (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), cel TEXT NOT NULL, adresy TEXT NOT NULL,
      widok TEXT NOT NULL, dni TEXT NOT NULL, godzina TEXT NOT NULL, zadania INTEGER NOT NULL DEFAULT 1,
      aktywny INTEGER NOT NULL DEFAULT 1, utworzyl TEXT NOT NULL, utworzono TEXT NOT NULL, ostatnio TEXT, wynik TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS wcag_ustawienia (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), standard TEXT NOT NULL, zmienil TEXT, zmieniono TEXT)""")
    kol = {r[1] for r in con.execute("PRAGMA table_info(badania_wcag)")}
    if "harmonogram_id" not in kol:
        con.execute("ALTER TABLE badania_wcag ADD COLUMN harmonogram_id INTEGER")
    kol = {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}
    if "klucz_wcag" not in kol:
        con.execute("ALTER TABLE rejestr ADD COLUMN klucz_wcag TEXT")
    con.execute("CREATE INDEX IF NOT EXISTS rejestr_klucz_wcag ON rejestr(projekt_id, klucz_wcag)")


def _migracja_15(con):
    """1.2.0: SLA projektu (dni od wykrycia do zamknięcia według ryzyka) dla raportu miesięcznego kierownictwa."""
    con.execute("""CREATE TABLE IF NOT EXISTS sla_projekt (
      projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), dni TEXT NOT NULL, zmienil TEXT, zmieniono TEXT)""")


def _migracja_16(con):
    """1.3.0: systemy (zasoby) projektu z typem i właścicielami, rola „właściciel systemu”, akceptacja ryzyka z datą wygaśnięcia."""
    con.execute("""CREATE TABLE IF NOT EXISTS zasoby (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa TEXT NOT NULL,
      typ TEXT NOT NULL CHECK (typ IN ('IT','OT','WWW')), opis TEXT, wlasciciel_biz TEXT, wlasciciel_tech TEXT,
      wzorce TEXT NOT NULL DEFAULT '[]', zmienil TEXT, zmieniono TEXT, UNIQUE (projekt_id, nazwa))""")
    con.execute("""CREATE TABLE IF NOT EXISTS zasoby_wlasciciele (
      zasob_id INTEGER NOT NULL REFERENCES zasoby(id), uzytkownik_id INTEGER NOT NULL REFERENCES uzytkownicy(id),
      PRIMARY KEY (zasob_id, uzytkownik_id))""")
    kol = {r[1] for r in con.execute("PRAGMA table_info(rejestr)")}
    if "zasob_id" not in kol:
        con.execute("ALTER TABLE rejestr ADD COLUMN zasob_id INTEGER")
    if "zasob_reczny" not in kol:
        con.execute("ALTER TABLE rejestr ADD COLUMN zasob_reczny INTEGER NOT NULL DEFAULT 0")
    for nazwa in ("akceptacja_do", "srodki_kompensacyjne", "przyczyna"):  # akceptacja ryzyka; przyczyna „niezweryfikowane”
        if nazwa not in kol:
            con.execute("ALTER TABLE rejestr ADD COLUMN %s TEXT" % nazwa)
    con.execute("""CREATE TABLE IF NOT EXISTS kampanie_phishing (
      id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id), nazwa TEXT NOT NULL, data TEXT, grupa TEXT,
      wyslane INTEGER NOT NULL, otwarte INTEGER NOT NULL, klikniete INTEGER NOT NULL, dane INTEGER NOT NULL, zgloszone INTEGER NOT NULL,
      bledy INTEGER NOT NULL DEFAULT 0, zrodlo TEXT NOT NULL, dodal TEXT NOT NULL, dodano TEXT NOT NULL)""")
    # obserwacje pozycji: każde wykrycie, retest bez wykrycia, niezweryfikowanie i zamknięcie (historia, idempotentny import)
    con.execute("""CREATE TABLE IF NOT EXISTS obserwacje (
      id INTEGER PRIMARY KEY, rejestr_id INTEGER NOT NULL REFERENCES rejestr(id) ON DELETE CASCADE, czas TEXT NOT NULL, raport TEXT NOT NULL,
      wynik TEXT NOT NULL CHECK (wynik IN ('wykryto','nie wykryto','niezweryfikowane','zamknięto','ponownie otwarto')),
      przyczyna TEXT, kto TEXT, UNIQUE (rejestr_id, raport, wynik))""")
    con.execute("CREATE INDEX IF NOT EXISTS obserwacje_rejestr ON obserwacje(rejestr_id, czas)")
    con.execute("""INSERT OR IGNORE INTO obserwacje (rejestr_id, czas, raport, wynik, kto)
      SELECT id, wykryto, COALESCE(raport, 'przed-1.3.0'), 'wykryto', 'migracja' FROM rejestr""")
    kol_p = {r[1] for r in con.execute("PRAGMA table_info(przebiegi)")}
    if "reguly_off" not in kol_p:
        con.execute("ALTER TABLE przebiegi ADD COLUMN reguly_off TEXT")
    con.execute("""CREATE TABLE IF NOT EXISTS siem_stan (id INTEGER PRIMARY KEY CHECK (id=1), kursor INTEGER, ostatnio_ok TEXT,
      blad TEXT, bledy_z_rzedu INTEGER NOT NULL DEFAULT 0, nastepna_proba TEXT, wyslane INTEGER NOT NULL DEFAULT 0)""")
    con.execute("CREATE TABLE IF NOT EXISTS przeglad_akceptacji (projekt_id INTEGER PRIMARY KEY, dzien TEXT NOT NULL, wygasle INTEGER, wygasajace INTEGER)")
    con.execute("CREATE INDEX IF NOT EXISTS rejestr_zasob ON rejestr(projekt_id, zasob_id)")
    sql = con.execute("SELECT sql FROM sqlite_master WHERE name='czlonkowie'").fetchone()[0]
    if "wlasciciel" not in sql:
        con.execute("""CREATE TABLE czlonkowie_n (
          projekt_id INTEGER NOT NULL REFERENCES projekty(id), uzytkownik_id INTEGER NOT NULL REFERENCES uzytkownicy(id),
          rola TEXT NOT NULL CHECK (rola IN ('operator','podglad','wlasciciel')), dodal TEXT NOT NULL, dodano TEXT NOT NULL,
          PRIMARY KEY (projekt_id, uzytkownik_id))""")
        con.execute("INSERT INTO czlonkowie_n SELECT projekt_id, uzytkownik_id, rola, dodal, dodano FROM czlonkowie")
        con.execute("DROP TABLE czlonkowie")
        con.execute("ALTER TABLE czlonkowie_n RENAME TO czlonkowie")


def _migracja_17(con):
    """1.4.0: panel koordynatora – jednostki (węzły z kluczem podpisu) i najnowsze podsumowanie każdego ich projektu."""
    con.execute("""CREATE TABLE IF NOT EXISTS jednostki (id INTEGER PRIMARY KEY, nazwa TEXT NOT NULL UNIQUE, wezel TEXT NOT NULL UNIQUE,
      token TEXT NOT NULL, dodano TEXT NOT NULL, dodal TEXT NOT NULL, ostatnio TEXT, odebrano_razem INTEGER NOT NULL DEFAULT 0)""")
    con.execute("""CREATE TABLE IF NOT EXISTS podsumowania_jednostek (
      jednostka_id INTEGER NOT NULL REFERENCES jednostki(id) ON DELETE CASCADE, projekt_id INTEGER NOT NULL,
      projekt_nazwa TEXT NOT NULL, utworzono TEXT NOT NULL, odebrano TEXT NOT NULL, tresc TEXT NOT NULL,
      PRIMARY KEY (jednostka_id, projekt_id))""")
    # moduł Greenbone: zadania gvmd w projekcie z harmonogramem i stanem ostatniego skanu
    con.execute("""CREATE TABLE IF NOT EXISTS greenbone_zadania (id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id),
      task_id TEXT NOT NULL, nazwa TEXT NOT NULL, hosty TEXT, autoryzacja_id INTEGER NOT NULL, co_dni INTEGER NOT NULL DEFAULT 0,
      godzina TEXT NOT NULL DEFAULT '02:00', nastepny TEXT, stan TEXT NOT NULL DEFAULT 'bezczynne', raport_gvm TEXT, uruchomiono TEXT,
      uruchomil TEXT, ostatni_rdzen TEXT, ostatni_import TEXT, ostatni_wynik TEXT, ostatni_blad TEXT, dodal TEXT NOT NULL,
      dodano TEXT NOT NULL, UNIQUE (projekt_id, task_id))""")


def _migracja_18(con):
    """1.5.0: moduł Skanery sieciowe – zadania (testssl.sh, Nuclei, naabu) i ich harmonogram (monitor certyfikatów)."""
    con.execute("""CREATE TABLE IF NOT EXISTS skanery_zadania (id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id),
      narzedzie TEXT NOT NULL, cele TEXT NOT NULL, porty TEXT, autoryzacja_id INTEGER, uruchomil TEXT NOT NULL, start TEXT NOT NULL,
      stop_o TEXT, koniec TEXT, stan TEXT NOT NULL, opis TEXT, raport TEXT, certyfikaty TEXT, harmonogram_id INTEGER, tagi TEXT,
      propozycja_id INTEGER)""")
    con.execute("""CREATE TABLE IF NOT EXISTS skanery_harmonogram (id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id),
      narzedzie TEXT NOT NULL, cele TEXT NOT NULL, porty TEXT, autoryzacja_id INTEGER NOT NULL, co_dni INTEGER NOT NULL, godzina TEXT NOT NULL,
      nastepny TEXT, ostatni_blad TEXT, dodal TEXT NOT NULL, dodano TEXT NOT NULL)""")


def _migracja_19(con):
    """1.5.0: Asystent AI – ustawienia projektu, analizy wyników, propozycje kroków, dziennik zapytań i oryginały tłumaczeń;
    zadania skanerów z tagami Nuclei i powiązaniem z propozycją."""
    kol = {r[1] for r in con.execute("PRAGMA table_info(skanery_zadania)")}
    for k in ("tagi TEXT", "propozycja_id INTEGER"):
        if k.split()[0] not in kol:
            con.execute("ALTER TABLE skanery_zadania ADD COLUMN %s" % k)  # nosec B608 – stała lista
    con.execute("""CREATE TABLE IF NOT EXISTS llm_ustawienia (projekt_id INTEGER PRIMARY KEY REFERENCES projekty(id), tryb TEXT NOT NULL,
      limit_dzienny INTEGER NOT NULL, glebokosc INTEGER NOT NULL, tlumaczenia INTEGER NOT NULL DEFAULT 1, zmienil TEXT, zmieniono TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS llm_analizy (typ TEXT NOT NULL, zrodlo_id INTEGER NOT NULL, projekt_id INTEGER NOT NULL,
      czas TEXT NOT NULL, model INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (typ, zrodlo_id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS llm_propozycje (id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id),
      zrodlo_typ TEXT NOT NULL, zrodlo_id INTEGER NOT NULL, autor TEXT NOT NULL, narzedzie TEXT NOT NULL, cele TEXT NOT NULL, tagi TEXT,
      porty TEXT, uzasadnienie TEXT, stan TEXT NOT NULL, autoryzacja_id INTEGER, ocena TEXT, glebokosc INTEGER NOT NULL DEFAULT 1,
      utworzono TEXT NOT NULL, decyzja TEXT, decyzja_czas TEXT, zadanie_typ TEXT, zadanie_id INTEGER)""")
    con.execute("""CREATE TABLE IF NOT EXISTS llm_zapytania (id INTEGER PRIMARY KEY, czas TEXT NOT NULL, cel TEXT NOT NULL, model TEXT,
      host TEXT, skrot TEXT, znakow INTEGER, wynik TEXT, ms INTEGER, kto TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS llm_tlumaczenia (rejestr_id INTEGER PRIMARY KEY, opis_oryginal TEXT, rozwiazanie_oryginal TEXT,
      czas TEXT NOT NULL)""")



def _migracja_20(con):
    """1.5.0: Asystent AI – wersje robocze tekstów i ich zatwierdzenie."""
    con.execute("""CREATE TABLE IF NOT EXISTS llm_teksty (id INTEGER PRIMARY KEY, projekt_id INTEGER NOT NULL REFERENCES projekty(id),
      rodzaj TEXT NOT NULL, obiekt INTEGER, temat TEXT, tytul TEXT, tresc TEXT NOT NULL, autor TEXT NOT NULL, utworzono TEXT NOT NULL,
      zatwierdzil TEXT, zatwierdzono TEXT)""")


def _migracja_21(con):
    """1.5.1: teksty asystenta pisane w tle (stan) z uwagami kontroli liczb."""
    kol = {r[1] for r in con.execute("PRAGMA table_info(llm_teksty)")}
    if "stan" not in kol:
        con.execute("ALTER TABLE llm_teksty ADD COLUMN stan TEXT NOT NULL DEFAULT 'gotowy'")
    if "uwagi" not in kol:
        con.execute("ALTER TABLE llm_teksty ADD COLUMN uwagi TEXT")


MIGRACJE = [_migracja_1, _migracja_2, _migracja_3, _migracja_4, _migracja_5, _migracja_6, _migracja_7, _migracja_8,
            _migracja_9, _migracja_10, _migracja_11, _migracja_12, _migracja_13, _migracja_14, _migracja_15, _migracja_16, _migracja_17, _migracja_18, _migracja_19, _migracja_20, _migracja_21]
WERSJA_SCHEMATU = len(MIGRACJE)


def wersja_schematu(con):
    return con.execute("PRAGMA user_version").fetchone()[0]


def _kopia_przed_migracja(od, do):
    """Kopia spójna (API kopii SQLite) w katalogu kopii, zanim migracja zmieni istniejącą bazę."""
    katalog = os.path.join(DANE, "kopie")
    os.makedirs(katalog, exist_ok=True)
    znacznik = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    cel = os.path.join(katalog, "panel-przed-migracja-%d-%d-%s.db" % (od, do, znacznik))
    zrodlo = sqlite3.connect(SCIEZKA)
    try:
        kopia = sqlite3.connect(cel)
        with kopia:
            zrodlo.backup(kopia)
        kopia.close()
    finally:
        zrodlo.close()
    return cel


def inicjuj():
    os.makedirs(DANE, exist_ok=True)
    istniala = os.path.exists(SCIEZKA) and os.path.getsize(SCIEZKA) > 0
    con = polacz()
    try:
        obecna = wersja_schematu(con)
        if obecna > WERSJA_SCHEMATU:
            raise BladSchematu("baza ma schemat w wersji %d, a ta wersja panelu zna najwyżej %d: uruchom nowszą "
                               "wersję panelu albo odtwórz kopię sprzed aktualizacji" % (obecna, WERSJA_SCHEMATU))
        if obecna == WERSJA_SCHEMATU:
            return obecna
        ma_tabele = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0] > 0
    finally:
        con.close()
    if istniala and ma_tabele:
        _kopia_przed_migracja(obecna, WERSJA_SCHEMATU)
    for numer in range(obecna + 1, WERSJA_SCHEMATU + 1):
        with baza() as con:
            MIGRACJE[numer - 1](con)
            con.execute("PRAGMA user_version=%d" % numer)
    return WERSJA_SCHEMATU
