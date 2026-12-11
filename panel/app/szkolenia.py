# SPDX-License-Identifier: AGPL-3.0-only
"""Rejestr szkoleń z cyberbezpieczeństwa (1.0.0-rc20): dowód dla audytora, że kierownictwo i pracownicy
przeszli szkolenia (NIS2 art. 20 ust. 2 – szkolenia członków organów zarządzających; art. 21 ust. 2 lit. g –
podstawowe praktyki cyberhigieny i szkolenia). Wpis: osoba, grupa, temat, data, ważność, prowadzący i plik
dowodu (certyfikat, lista obecności). Ważność domyślnie 12 miesięcy od daty szkolenia."""
import csv
import datetime as dt
import io
import json
import os
import re

from .czas import STREFA, teraz_iso, teraz_utc
from .db import baza

GRUPY = {"kierownictwo": "Kierownictwo (organ zarządzający)", "it": "Dział IT i administratorzy",
         "programisci": "Programiści i dostawcy", "pracownicy": "Pozostali pracownicy"}
RODZAJE = {"nis2-kierownictwo": "Zarządzanie ryzykiem cyberbezpieczeństwa dla kierownictwa (NIS2 art. 20)",
           "cyberhigiena": "Cyberhigiena: phishing, hasła, MFA, zgłaszanie incydentów",
           "bezpieczne-programowanie": "Bezpieczne programowanie (OWASP Top 10, obsługa podatności)",
           "incydenty": "Obsługa i zgłaszanie incydentów (24 h / 72 h)", "inne": "Inne"}
DNI_OSTRZEZENIA = 30
DOMYSLNA_WAZNOSC_MIES = 12


def dzis() -> str:
    return teraz_utc().astimezone(STREFA).date().isoformat()


def stan(waznosc: str | None, dzien: str | None = None) -> str:
    dzien = dzien or dzis()
    if not waznosc:
        return "bezterminowe"
    if waznosc < dzien:
        return "wygasło"
    if waznosc <= (dt.date.fromisoformat(dzien) + dt.timedelta(days=DNI_OSTRZEZENIA)).isoformat():
        return "wygasa wkrótce"
    return "ważne"


def _plus_miesiace(d: dt.date, m: int) -> dt.date:
    rok, mies = divmod(d.month - 1 + m, 12)
    rok, mies = d.year + rok, mies + 1
    ostatni = ((dt.date(rok + (mies == 12), mies % 12 + 1, 1)) - dt.timedelta(days=1)).day
    return dt.date(rok, mies, min(d.day, ostatni))


def dodaj(projekt: int, osoba: str, grupa: str, rodzaj: str, temat: str, data: str, waznosc: str, prowadzacy: str,
          dowod_plik: str | None, dowod_nazwa: str | None, kto: str) -> int:
    osoba, temat, prowadzacy = osoba.strip()[:120], temat.strip()[:300], prowadzacy.strip()[:200]
    if len(osoba) < 3:
        raise ValueError("Podaj imię i nazwisko (co najmniej 3 znaki).")
    if grupa not in GRUPY:
        raise ValueError("Wybierz grupę.")
    if rodzaj not in RODZAJE:
        raise ValueError("Wybierz rodzaj szkolenia.")
    try:
        d = dt.date.fromisoformat(data)
    except ValueError:
        raise ValueError("Podaj datę szkolenia.")
    if data > dzis():
        raise ValueError("Data szkolenia nie może być z przyszłości (rejestr obejmuje szkolenia, które się odbyły).")
    if waznosc:
        try:
            dt.date.fromisoformat(waznosc)
        except ValueError:
            raise ValueError("Niepoprawna data ważności.")
        if waznosc < data:
            raise ValueError("Ważność nie może kończyć się przed datą szkolenia.")
    else:
        waznosc = _plus_miesiace(d, DOMYSLNA_WAZNOSC_MIES).isoformat()
    if not temat:
        temat = RODZAJE[rodzaj]
    with baza() as con:
        return con.execute("INSERT INTO szkolenia (projekt_id, osoba, grupa, rodzaj, temat, data, waznosc, prowadzacy, "
                           "dowod_plik, dowod_nazwa, dodal, dodano) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           (projekt, osoba, grupa, rodzaj, temat, data, waznosc, prowadzacy or None, dowod_plik, dowod_nazwa,
                            kto, teraz_iso())).lastrowid


def lista(projekt: int) -> list[dict]:
    with baza() as con:
        w = [dict(r) for r in con.execute("SELECT * FROM szkolenia WHERE projekt_id=? ORDER BY data DESC, id DESC", (projekt,))]
    d = dzis()
    for r in w:
        r["stan"] = stan(r["waznosc"], d)
    return w


def podsumowanie(projekt: int) -> dict:
    """Stan na dziś według osób: liczy się najnowsze szkolenie osoby w danej grupie i rodzaju."""
    wpisy = lista(projekt)
    najnowsze: dict[tuple, dict] = {}
    for r in wpisy:
        k = (re.sub(r"\s+", " ", r["osoba"].lower()).strip(), r["rodzaj"])
        if k not in najnowsze or (r["waznosc"] or "9999") > (najnowsze[k]["waznosc"] or "9999"):
            najnowsze[k] = r
    aktualne = list(najnowsze.values())
    grupy = {g: {"osoby": 0, "wazne": 0, "wygasa": 0, "wygaslo": 0} for g in GRUPY}
    osoby_grupy: dict[str, dict[str, str]] = {g: {} for g in GRUPY}
    for r in aktualne:
        o = re.sub(r"\s+", " ", r["osoba"].lower()).strip()
        poprz = osoby_grupy[r["grupa"]].get(o)
        # osoba w grupie: najlepszy stan spośród jej szkoleń
        kolej = {"ważne": 3, "bezterminowe": 3, "wygasa wkrótce": 2, "wygasło": 1}
        if poprz is None or kolej[r["stan"]] > kolej[poprz]:
            osoby_grupy[r["grupa"]][o] = r["stan"]
    for g, osoby in osoby_grupy.items():
        for s in osoby.values():
            grupy[g]["osoby"] += 1
            grupy[g]["wazne" if s in ("ważne", "bezterminowe") else "wygasa" if s == "wygasa wkrótce" else "wygaslo"] += 1
    kier_nis2 = [r for r in aktualne if r["grupa"] == "kierownictwo" and r["rodzaj"] == "nis2-kierownictwo"]
    return {"wpisy": len(wpisy), "grupy": grupy,
            "wygasle": sorted((r for r in aktualne if r["stan"] == "wygasło"), key=lambda r: r["waznosc"] or ""),
            "wygasa": sorted((r for r in aktualne if r["stan"] == "wygasa wkrótce"), key=lambda r: r["waznosc"] or ""),
            "kierownictwo_nis2_wazne": sum(1 for r in kier_nis2 if r["stan"] in ("ważne", "wygasa wkrótce", "bezterminowe")),
            "kierownictwo_nis2_osoby": len({r["osoba"].lower() for r in kier_nis2}),
            "bez_dowodu": sum(1 for r in aktualne if not r["dowod_plik"]),
            "ostatnie": wpisy[:30]}


def usun(projekt: int, sid: int) -> dict | None:
    with baza() as con:
        r = con.execute("SELECT * FROM szkolenia WHERE id=? AND projekt_id=?", (sid, projekt)).fetchone()
        if r:
            con.execute("DELETE FROM szkolenia WHERE id=?", (sid,))
    return dict(r) if r else None


# ------------------------------------------------------------------ 1.3.0: wyniki kampanii phishingowych z GoPhish (zbiorczo)
# Do panelu trafiają tylko liczby kampanii: bez adresów e-mail, nazwisk, adresów IP i stanowisk z pliku.
ETAPY_GOPHISH = {"email sent": 1, "email opened": 2, "clicked link": 3, "submitted data": 4, "email reported": 1}
BEZ_WYSYLKI = {"error", "scheduled", "sending", "queued", "retrying", ""}
MAKS_PLIK_PHISHING = 20 * 1024 * 1024


def _tak(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes", "tak")


def _z_wynikow(wiersze) -> dict:
    """Wyniki adresatów (CSV „Results” albo pole results z API): najdalszy etap każdego adresata i flaga zgłoszenia."""
    lic = {"wyslane": 0, "otwarte": 0, "klikniete": 0, "dane": 0, "zgloszone": 0, "bledy": 0}
    daty = []
    for w in wiersze:
        w = {str(k).strip().lower(): v for k, v in w.items() if k is not None}
        st = str(w.get("status") or "").strip().lower()
        if st == "error":
            lic["bledy"] += 1
            continue
        if st in BEZ_WYSYLKI:
            continue
        etap = ETAPY_GOPHISH.get(st, 1)
        lic["wyslane"] += 1
        lic["otwarte"] += etap >= 2
        lic["klikniete"] += etap >= 3
        lic["dane"] += etap >= 4
        lic["zgloszone"] += _tak(w.get("reported")) or st == "email reported"
        d = str(w.get("send_date") or "")[:10]
        if re.match(r"^\d{4}-\d{2}-\d{2}$", d):
            daty.append(d)
    lic["data"] = min(daty) if daty else None
    return lic


def czytaj_gophish(dane: bytes, nazwa_pliku: str = "") -> dict:
    """CSV wyników kampanii (Export CSV › Results), JSON kampanii z API (/api/campaigns/:id) albo jej podsumowania (/summary)."""
    if len(dane) > MAKS_PLIK_PHISHING:
        raise ValueError("Plik jest większy niż 20 MB.")
    tekst = dane.decode("utf-8-sig", errors="replace").strip()
    if not tekst:
        raise ValueError("Plik jest pusty.")
    if tekst[0] in "{[":
        try:
            obj = json.loads(tekst)
        except ValueError:
            raise ValueError("Niepoprawny JSON.")
        if isinstance(obj, list):
            obj = obj[0] if len(obj) == 1 and isinstance(obj[0], dict) else {"results": obj}
        nazwa = str(obj.get("name") or "")[:200]
        data = str(obj.get("launch_date") or obj.get("created_date") or "")[:10] or None
        if isinstance(obj.get("stats"), dict):
            s = obj["stats"]
            try:
                lic = {"wyslane": int(s.get("sent") or s.get("total") or 0), "otwarte": int(s.get("opened") or 0),
                       "klikniete": int(s.get("clicked") or 0), "dane": int(s.get("submitted_data") or 0),
                       "zgloszone": int(s.get("email_reported") or 0), "bledy": int(s.get("error") or 0), "data": data}
            except (TypeError, ValueError):
                raise ValueError("Pole stats w JSON ma niepoprawne liczby.")
            zrodlo = "gophish-json-podsumowanie"
        elif isinstance(obj.get("results"), list):
            lic = _z_wynikow(r for r in obj["results"] if isinstance(r, dict))
            lic["data"] = data or lic["data"]
            zrodlo = "gophish-json"
        else:
            raise ValueError("JSON nie wygląda na kampanię GoPhish (brak pól stats albo results).")
    else:
        czytnik = csv.DictReader(io.StringIO(tekst))
        kol = {str(k).strip().lower() for k in (czytnik.fieldnames or [])}
        if not {"status", "email"} <= kol and not {"status", "send_date"} <= kol:
            raise ValueError("CSV nie wygląda na wyniki kampanii GoPhish (potrzebne kolumny status i email albo send_date).")
        lic = _z_wynikow(czytnik)
        nazwa, zrodlo = "", "gophish-csv"
    if lic["wyslane"] <= 0:
        raise ValueError("W pliku nie ma wysłanych wiadomości.")
    if not (lic["wyslane"] >= lic["otwarte"] >= 0 and lic["klikniete"] >= lic["dane"] >= 0 and lic["zgloszone"] <= lic["wyslane"]
            and lic["klikniete"] <= lic["wyslane"]):
        raise ValueError("Liczby w pliku są niespójne (np. więcej kliknięć niż wysłanych wiadomości).")
    lic["nazwa"] = nazwa or re.sub(r"\.(csv|json)$", "", os.path.basename(nazwa_pliku or ""), flags=re.I)[:200] or "Kampania"
    lic["zrodlo"] = zrodlo
    return lic


def dodaj_kampanie(projekt: int, lic: dict, nazwa: str, grupa: str, kto: str) -> int:
    if grupa and grupa not in GRUPY:
        raise ValueError("Wybierz grupę.")
    nazwa = (nazwa or "").strip()[:200] or lic["nazwa"]
    with baza() as con:
        return con.execute("INSERT INTO kampanie_phishing (projekt_id, nazwa, data, grupa, wyslane, otwarte, klikniete, dane, zgloszone, "
                           "bledy, zrodlo, dodal, dodano) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (projekt, nazwa, lic.get("data"), grupa or None, lic["wyslane"], lic["otwarte"], lic["klikniete"], lic["dane"],
                            lic["zgloszone"], lic["bledy"], lic["zrodlo"], kto, teraz_iso())).lastrowid


def _proc(a: int, b: int) -> int | None:
    return round(100 * a / b) if b else None


def kampanie(projekt: int) -> list[dict]:
    with baza() as con:
        w = [dict(r) for r in con.execute("SELECT * FROM kampanie_phishing WHERE projekt_id=? ORDER BY COALESCE(data, dodano) DESC, id DESC",
                                          (projekt,))]
    for k in w:
        k.update({"p_otwarte": _proc(k["otwarte"], k["wyslane"]), "p_klikniete": _proc(k["klikniete"], k["wyslane"]),
                  "p_dane": _proc(k["dane"], k["wyslane"]), "p_zgloszone": _proc(k["zgloszone"], k["wyslane"])})
    return w


def usun_kampanie(projekt: int, kid: int) -> dict | None:
    with baza() as con:
        r = con.execute("SELECT * FROM kampanie_phishing WHERE id=? AND projekt_id=?", (kid, projekt)).fetchone()
        if r:
            con.execute("DELETE FROM kampanie_phishing WHERE id=?", (kid,))
    return dict(r) if r else None
