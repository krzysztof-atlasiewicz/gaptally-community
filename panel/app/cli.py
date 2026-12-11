# SPDX-License-Identifier: AGPL-3.0-only
"""Polecenia administracyjne panelu (python -m app.cli ...):

  utworz-admina <login> "<Imię Nazwisko>"   konto administratora; hasło z GTZ_HASLO albo ze standardowego wejścia
  klucz-stan                                plik klucza sekretów, liczba kluczy, sekrety zapisane jawnym tekstem
  rotuj-klucz [--usun-stare]                nowy klucz sekretów i przeszyfrowanie bazy; --usun-stare usuwa stare
                                            klucze (kopie sprzed rotacji stracą wtedy sekrety)
  kopie-klucz-sftp                          klucz panelu do serwera SFTP kopii; wypisuje klucz publiczny
  kopia                                     kopia teraz (z wysyłką poza serwer, gdy skonfigurowana)
  kopie-zdalne                              lista kopii na serwerze zdalnym
  kopie-pobierz <plik>                      pobranie kopii z serwera zdalnego na listę kopii panelu
  kopie-zarejestruj <plik>                  kopia z nośnika (plik i .sha256 w katalogu kopii) na listę kopii
  odtworz <plik>                            odtworzenie danych z kopii bez przeglądarki

Przy pierwszym logowaniu panel wymusza zmianę hasła startowego.
"""
import getpass
import json
import os
import sys

from . import kopie_zdalne, szyfr, uslugi
from .bezpieczenstwo import hash_hasla, ocen_haslo
from .czas import teraz_iso
from .db import baza, inicjuj


def _dziennik(akcja: str, obiekt: str, szczegoly: str = "") -> None:
    with baza() as con:
        con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly) VALUES (?,?,?,?,?)",
                    (teraz_iso(), "cli", akcja, obiekt, szczegoly))


def utworz_admina(login: str, nazwa: str):
    haslo = os.environ.get("GTZ_HASLO") or (getpass.getpass("Hasło startowe: ") if sys.stdin.isatty() else sys.stdin.readline().strip())
    if (b := ocen_haslo(haslo, login)):
        sys.exit(b)
    inicjuj()
    with baza() as con:
        con.execute("INSERT INTO uzytkownicy (login, nazwa, rola, haslo, utworzono) VALUES (?,?,?,?,?)",
                    (login, nazwa, "administrator", hash_hasla(haslo), teraz_iso()))
    _dziennik("użytkownik dodany (administrator)", login)
    print("Utworzono administratora %s." % login)


def klucz_stan():
    inicjuj()
    print(json.dumps(szyfr.stan(), ensure_ascii=False, indent=2))


def rotuj_klucz(usun_stare: bool):
    inicjuj()
    w = szyfr.rotuj(usun_stare)
    _dziennik("rotacja klucza sekretów", "klucz %s" % w["klucz"], json.dumps(w, ensure_ascii=False))
    print("Nowy klucz sekretów %s, przeszyfrowane sekrety: %d, stare klucze w pliku: %d." % (
        w["klucz"], w["przeszyfrowane"], w["stare_klucze"]))


def kopia():
    inicjuj()
    k = uslugi.utworz_kopie("cli")
    _dziennik("kopia utworzona", k["plik"], json.dumps(k))
    print("Kopia %s (%d B, SHA-256 %s)." % (k["plik"], k["rozmiar"], k["sha256"]))
    if kopie_zdalne.rodzaj():
        try:
            gdzie = kopie_zdalne.wyslij(k["plik"])
        except kopie_zdalne.BladKopiiZdalnej as e:
            _dziennik("kopia wysłana poza serwer", k["plik"], str(e))
            sys.exit("Wysyłka poza serwer nieudana: %s" % e)
        _dziennik("kopia wysłana poza serwer", k["plik"], gdzie)
        print("Wysłana: %s." % gdzie)


def kopie_zdalnie(polecenie: str, nazwa: str = ""):
    inicjuj()
    try:
        if polecenie == "kopie-klucz-sftp":
            print(kopie_zdalne.publiczny_sftp(utworz=True))
        elif polecenie == "kopie-zdalne":
            print("\n".join(kopie_zdalne.lista_zdalna()) or "(brak kopii)")
        else:
            k = kopie_zdalne.pobierz(nazwa, "cli")
            _dziennik("kopia pobrana z serwera zdalnego", nazwa, json.dumps(k))
            print("Pobrana %s, suma SHA-256 zgodna; odtwórz ją na stronie Kopie." % nazwa)
    except kopie_zdalne.BladKopiiZdalnej as e:
        sys.exit(str(e))


def kopia_lokalna(polecenie: str, nazwa: str):
    """1.0.0-rc14: wczytanie kopii z nośnika i odtworzenie bez przeglądarki (maszyna offline, nowy serwer)."""
    inicjuj()
    try:
        if polecenie == "kopie-zarejestruj":
            k = uslugi.zarejestruj_kopie(nazwa, "cli")
            _dziennik("kopia wczytana z nośnika", nazwa, json.dumps(k))
            print("Kopia %s na liście kopii, suma SHA-256 zgodna." % nazwa)
        else:
            from .wykonawca import stan_bezpieczny
            st = stan_bezpieczny()
            if st.get("skan") and st["skan"].get("status") == "trwa":
                raise ValueError("Trwa skan – zatrzymaj go przed odtworzeniem kopii.")
            with baza() as con:
                if con.execute("SELECT COUNT(*) FROM kolejka WHERE status IN ('oczekuje','uruchamianie')").fetchone()[0]:
                    raise ValueError("W kolejce czekają starty. Anuluj je przed odtworzeniem kopii.")
            w = uslugi.odtworz_kopie(nazwa, "cli")
            _dziennik("odtworzenie z kopii", nazwa, json.dumps(w, ensure_ascii=False, default=str))
            print("Odtworzono dane z kopii %s." % nazwa)
    except ValueError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "utworz-admina":
        utworz_admina(a[1], a[2])
    elif a == ["klucz-stan"]:
        klucz_stan()
    elif a and a[0] == "rotuj-klucz" and a[1:] in ([], ["--usun-stare"]):
        rotuj_klucz(a[1:] == ["--usun-stare"])
    elif a == ["kopia"]:
        kopia()
    elif a in (["kopie-klucz-sftp"], ["kopie-zdalne"]):
        kopie_zdalnie(a[0])
    elif len(a) == 2 and a[0] == "kopie-pobierz":
        kopie_zdalnie(a[0], a[1])
    elif len(a) == 2 and a[0] in ("kopie-zarejestruj", "odtworz"):
        kopia_lokalna(a[0], a[1])
    else:
        sys.exit(__doc__)
