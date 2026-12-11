# SPDX-License-Identifier: AGPL-3.0-only
"""Integracje (0.7): webhooki projektu (Teams, Slack, JSON z podpisem HMAC) i zgłoszenia w Jira.

Panel łączy się tylko z hostami z listy (domyślnie usługi Microsoft, Slack i Atlassian; lista na serwerze,
poza panelem: GTZ_HOSTY_DODATKOWE), wyłącznie przez HTTPS. Zwykłe HTTP tylko dla hostów z GTZ_HOSTY_HTTP
(sieć laboratoryjna). Przekierowania nie są wykonywane. Adres webhooka i token Jira są w bazie panelu
i po zapisie nie są pokazywane w całości.

Powiadomienia webhook mają tę samą treść co e-mail: bez szczegółów podatności. Zgłoszenie w Jira zawiera
opis pozycji rejestru (adres, parametr, skrócony dowód, rozwiązanie), bo służy do naprawy u klienta.
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import szyfr
from .czas import teraz_iso
from .db import baza

DOMYSLNE_HOSTY = ["hooks.slack.com", "*.webhook.office.com", "*.logic.azure.com", "*.powerplatform.com",
                  "*.environment.api.powerplatform.com", "*.atlassian.net", "api.telegram.org"]
RODZAJE = {"teams": "Microsoft Teams (Workflows)", "slack": "Slack", "telegram": "Telegram (bot)", "json": "JSON z podpisem HMAC"}
RE_TELEGRAM_URL = re.compile(r"^https://api\.telegram\.org/bot\d{5,15}:[A-Za-z0-9_-]{30,64}/sendMessage$")
RE_TELEGRAM_CZAT = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")


def waliduj_telegram(url: str, czat: str) -> None:
    """1.1: adres metody sendMessage bota (z tokenem) i identyfikator czatu albo kanału."""
    if not RE_TELEGRAM_URL.match(url):
        raise ValueError("Telegram: adres https://api.telegram.org/bot<token>/sendMessage (token od @BotFather).")
    if not RE_TELEGRAM_CZAT.match(czat.strip()):
        raise ValueError("Telegram: w polu sekretu podaj identyfikator czatu (liczba, np. -1001234567890) albo @nazwa_kanalu.")
ZDARZENIA = {"przebieg": "koniec przebiegu", "harmonogram": "pominięty start z harmonogramu",
             "autoryzacja": "wygasająca autoryzacja", "termin": "pozycje rejestru po terminie naprawy",
             "akceptacja": "akceptacje ryzyka wygasłe i wygasające",
             "monitoring": "alarmy monitoringu (cała instalacja)"}
RYZYKO_JIRA = {"Wysokie": "High", "Średnie": "Medium", "Niskie": "Low", "Informacyjne": "Lowest"}
CZAS_S = 10


def _lista(nazwa: str) -> list[str]:
    return [h.strip().lower() for h in os.environ.get(nazwa, "").split(",") if h.strip()]


def hosty_http() -> list[str]:
    return _lista("GTZ_HOSTY_HTTP")


def hosty_dozwolone() -> list[str]:
    return DOMYSLNE_HOSTY + _lista("GTZ_HOSTY_DODATKOWE") + hosty_http()


def _pasuje(host: str, wzorzec: str) -> bool:
    return host == wzorzec or (wzorzec.startswith("*.") and host.endswith(wzorzec[1:]))


def waliduj_url(url: str, co: str = "Adres") -> str:
    url = (url or "").strip()
    if len(url) > 2000 or re.search(r"[\s'\"<>\\]", url):
        raise ValueError("%s: niepoprawny adres." % co)
    c = urlsplit(url)
    host = (c.hostname or "").lower()
    if c.scheme not in ("https", "http") or not host or c.username or c.password:
        raise ValueError("%s: pełny adres https:// bez loginu i hasła w adresie." % co)
    if not any(_pasuje(host, w) for w in hosty_dozwolone()):
        raise ValueError("%s: host %s nie jest na liście dozwolonych hostów integracji (%s). Listę rozszerza "
                         "administrator serwera zmienną GTZ_HOSTY_DODATKOWE." % (co, host, ", ".join(hosty_dozwolone())))
    if c.scheme == "http" and host not in hosty_http():
        raise ValueError("%s: wymagane https://." % co)
    return url


def maska(url: str) -> str:
    """Adres do pokazania: schemat, host i ostatnie 4 znaki (reszta adresu webhooka jest tajna)."""
    url = szyfr.odszyfruj_lub_brak(url)
    c = urlsplit(url or "")
    return "%s://%s/…%s" % (c.scheme, c.netloc, (url or "")[-4:]) if c.netloc else "—"


class _BezPrzekierowan(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "przekierowanie odrzucone (%s)" % newurl[:80], headers, fp)


_OTWIERACZ = urllib.request.build_opener(_BezPrzekierowan)


def _post(url: str, dane: bytes, naglowki: dict) -> tuple[int, bytes]:
    waliduj_url(url)  # lista hostów mogła się zmienić od zapisu
    zad = urllib.request.Request(url, data=dane, method="POST",
                                 headers=dict({"Content-Type": "application/json", "User-Agent": "GapTally-ZAP-Panel"}, **naglowki))
    try:
        with _OTWIERACZ.open(zad, timeout=CZAS_S) as r:
            return r.status, r.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096) if e.fp else b""


# ------------------------------------------------------------------ webhooki
def tresc_webhooka(rodzaj: str, zdarzenie: str, temat: str, tresc: str, link: str, projekt: str) -> dict:
    if rodzaj == "slack":
        return {"text": "*%s*\n%s\n<%s|Otwórz w panelu>" % (temat, tresc, link)}
    if rodzaj == "telegram":   # zwykły tekst (bez parse_mode), więc treść nie wymaga ucieczki znaków
        return {"text": ("%s\nProjekt: %s\n%s\n%s" % (temat, projekt, tresc, link))[:4000], "disable_web_page_preview": True}
    if rodzaj == "teams":
        karta = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
                 "body": [{"type": "TextBlock", "text": temat, "weight": "Bolder", "wrap": True},
                          {"type": "TextBlock", "text": "Projekt: %s" % projekt, "isSubtle": True, "wrap": True},
                          {"type": "TextBlock", "text": tresc, "wrap": True}],
                 "actions": [{"type": "Action.OpenUrl", "title": "Otwórz w panelu", "url": link}]}
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                    "contentUrl": None, "content": karta}]}
    return {"zrodlo": "gaptally-zap-panel", "zdarzenie": zdarzenie, "projekt": projekt, "temat": temat, "tresc": tresc,
            "link": link, "czas": teraz_iso()}


def wyslij_webhook(w, zdarzenie: str, temat: str, tresc: str, link: str, projekt: str) -> tuple[bool, str]:
    dane = json.dumps(tresc_webhooka(w["rodzaj"], zdarzenie, temat, tresc, link, projekt), ensure_ascii=False).encode()
    naglowki = {}
    try:
        url, sekret = szyfr.odszyfruj(w["url"]), szyfr.odszyfruj(w["sekret"])
    except szyfr.BladKlucza as e:
        return False, str(e)[:200]
    if w["rodzaj"] == "telegram":
        dane = json.dumps(dict(json.loads(dane), chat_id=sekret), ensure_ascii=False).encode()
    if w["rodzaj"] == "json" and sekret:
        naglowki["X-GapTally-Podpis"] = "sha256=" + hmac.new(sekret.encode(), dane, hashlib.sha256).hexdigest()
    try:
        kod, odp = _post(url, dane, naglowki)
    except Exception as e:  # noqa: BLE001 – błąd sieci tylko w wyniku
        return False, str(e)[:200]
    return 200 <= kod < 300, "HTTP %d" % kod


def powiadom_webhooki(projekt_id: int, zdarzenie: str, temat: str, tresc: str, link: str, w_tle: bool = True) -> list:
    """Wysyła zdarzenie do włączonych webhooków projektu; wynik każdego w webhooku i w dzienniku."""
    with baza() as con:
        p = con.execute("SELECT nazwa FROM projekty WHERE id=?", (projekt_id,)).fetchone()
        lista = [w for w in con.execute("SELECT * FROM webhooki WHERE projekt_id=? AND aktywny=1", (projekt_id,)).fetchall()
                 if zdarzenie in json.loads(w["zdarzenia"] or "[]")]
    if not lista:
        return []

    from .uslugi import tresc_wysylki
    tresc = tresc_wysylki(temat, tresc, link)   # rc14: domyślnie bez opisu, tylko temat i link

    def _praca():
        wyniki = []
        for w in lista:
            ok, opis = wyslij_webhook(w, zdarzenie, temat, tresc, link, p["nazwa"] if p else "")
            wyniki.append((w["id"], ok, opis))
            with baza() as con:
                con.execute("UPDATE webhooki SET ostatnio=?, wynik=? WHERE id=?", (teraz_iso(), ("ok, " if ok else "błąd, ") + opis, w["id"]))
                con.execute("INSERT INTO dziennik (czas, uzytkownik, akcja, obiekt, szczegoly, wynik) VALUES (?,?,?,?,?,?)",
                            (teraz_iso(), "system", "powiadomienie webhook", "webhook %d" % w["id"],
                             json.dumps({"zdarzenie": zdarzenie, "temat": temat, "wynik": opis}, ensure_ascii=False),
                             "ok" if ok else "błąd"))
        return wyniki
    if w_tle:
        threading.Thread(target=_praca, daemon=True).start()
        return [w["id"] for w in lista]
    return _praca()


# ------------------------------------------------------------------ Jira
def konfig_jira(projekt_id: int):
    with baza() as con:
        return con.execute("SELECT * FROM jira WHERE projekt_id=?", (projekt_id,)).fetchone()


def waliduj_jira(url: str, klucz: str, typ: str, uwierz: str, login: str) -> dict:
    url = waliduj_url(url, "Adres Jira").rstrip("/")
    if urlsplit(url).path not in ("", "/") and not re.match(r"^/[A-Za-z0-9._/-]*$", urlsplit(url).path):
        raise ValueError("Adres Jira: tylko adres serwera, np. https://firma.atlassian.net.")
    klucz = klucz.strip().upper()
    if not re.match(r"^[A-Z][A-Z0-9_]{1,19}$", klucz):
        raise ValueError("Klucz projektu Jira: 2–20 znaków, wielkie litery i cyfry, np. SEC.")
    typ = typ.strip() or "Bug"
    if not re.match(r"^[\wąćęłńóśźżĄĆĘŁŃÓŚŹŻ -]{2,40}$", typ):
        raise ValueError("Typ zgłoszenia: 2–40 znaków, np. Bug albo Task.")
    if uwierz not in ("cloud", "pat"):
        raise ValueError("Wybierz sposób uwierzytelnienia.")
    login = login.strip()
    if uwierz == "cloud" and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", login):
        raise ValueError("Jira Cloud: podaj adres e-mail konta, do którego należy token API.")
    return {"url": url, "klucz": klucz, "typ": typ, "uwierz": uwierz, "login": login if uwierz == "cloud" else None}


def _skroc(t, n):
    t = (t or "").strip()
    return t if len(t) <= n else t[:n - 1] + "…"


def opis_pozycji(r, panel_url: str) -> str:
    """Opis zgłoszenia (tekst zwykły, Jira REST v2): co, gdzie, jak naprawić, skąd pochodzi."""
    linie = ["Pozycja rejestru GapTally ZAP nr %d (%s, pewność: %s)." % (r["id"], r["ryzyko"] or "?", r["pewnosc"] or "?"), "",
             "Adres: %s" % (r["url"] or "—"), "Metoda: %s" % (r["metoda"] or "—"), "Parametr: %s" % (r["parametr"] or "—")]
    if r["cwe"]:
        linie.append("CWE: %s" % r["cwe"])
    if r["dowod"]:
        linie.append("Dowód (skrócony): %s" % _skroc(r["dowod"], 300))
    linie += ["", "Opis:", _skroc(r["opis"], 3000), "", "Rozwiązanie:", _skroc(r["rozwiazanie"], 3000), "",
              "Wykryto: %s, raport %s, przebieg %s." % (r["wykryto"], r["raport"] or "—", r["przebieg_id"] or "—"),
              "Ocena w panelu: %s, status: %s." % (r["walidacja"], r["status"]),
              "Panel (przez tunel SSH): %s/rejestr/%d" % (panel_url, r["id"])]
    return "\n".join(linie)


def tytul_pozycji(r) -> str:
    sciezka = re.sub(r"^https?://[^/]+", "", r["url"] or "") or "/"
    return _skroc("[ZAP] %s: %s%s" % (r["nazwa"], sciezka, " (%s)" % r["parametr"] if r["parametr"] else ""), 250)


def utworz_zgloszenie(k, r, panel_url: str) -> tuple[str, str]:
    """Tworzy zgłoszenie w Jira (REST API v2, opis tekstem). Zwraca (klucz, adres przeglądania)."""
    if not k or not k["token"]:
        raise ValueError("Projekt nie ma skonfigurowanej Jira (adres, klucz projektu i token).")
    pola = {"project": {"key": k["klucz"]}, "issuetype": {"name": k["typ"]}, "summary": tytul_pozycji(r),
            "description": opis_pozycji(r, panel_url), "labels": ["gaptally-zap"] + (["cwe-%s" % r["cwe"]] if r["cwe"] else [])}
    if k["priorytet"] and r["ryzyko"] in RYZYKO_JIRA:
        pola["priority"] = {"name": RYZYKO_JIRA[r["ryzyko"]]}
    if k["termin"] and r["termin"]:
        pola["duedate"] = r["termin"]
    try:
        token = szyfr.odszyfruj(k["token"])
    except szyfr.BladKlucza as e:
        raise ValueError("Nie można odczytać tokenu Jira: %s Zapisz token ponownie w ustawieniach projektu." % e) from e
    if k["uwierz"] == "cloud":
        auth = "Basic " + base64.b64encode(("%s:%s" % (k["login"], token)).encode()).decode()
    else:
        auth = "Bearer " + token
    kod, odp = _post(k["url"] + "/rest/api/2/issue", json.dumps({"fields": pola}, ensure_ascii=False).encode(),
                     {"Authorization": auth, "Accept": "application/json"})
    try:
        dane = json.loads(odp or b"{}")
    except ValueError:
        dane = {}
    if kod != 201 or not re.match(r"^[A-Z][A-Z0-9_]*-\d+$", str(dane.get("key", ""))):
        bledy = "; ".join(list((dane.get("errors") or {}).values()) + list(dane.get("errorMessages") or []))[:300]
        raise ValueError("Jira odrzuciła zgłoszenie (HTTP %d)%s." % (kod, ": " + bledy if bledy else ""))
    return dane["key"], "%s/browse/%s" % (k["url"], dane["key"])


def jira_csv(lista, panel_url: str) -> bytes:
    """Plik do importu CSV w Jira (Summary, Issue Type, Priority, Description, Labels, Due date)."""
    bufor = io.StringIO()
    w = csv.writer(bufor, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(["Summary", "Issue Type", "Priority", "Description", "Labels", "Due date", "GapTally ID"])

    def bez_formul(t):
        t = str(t or "")
        return "'" + t if t[:1] in ("=", "+", "-", "@") else t
    for r in lista:
        w.writerow([bez_formul(tytul_pozycji(r)), "Bug", RYZYKO_JIRA.get(r["ryzyko"], "Medium"),
                    bez_formul(opis_pozycji(r, panel_url)), "gaptally-zap", r["termin"] or "", r["id"]])
    return bufor.getvalue().encode("utf-8")
