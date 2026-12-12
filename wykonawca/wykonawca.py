#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""GapTally ZAP – wykonawca stałych poleceń.

Mały proces na hoście (konto w grupie docker). Panel www NIE ma dostępu do gniazda
Dockera: wysyła przez gniazdo Unix jedną linię JSON z nazwą polecenia z zamkniętej
listy i kilkoma ściśle sprawdzanymi parametrami. Wykonawca sam składa wywołania
`docker` ze stałych argumentów (bez powłoki) i sam sprawdza:
  * czy plan celuje wyłącznie w adresy z listy dozwolonych celów (plik konfiguracji
    wykonawcy, niezapisywalny dla panelu),
  * czy nie trwa inny skan,
  * twardy limit czasu przebiegu i godzinę obowiązkowego zatrzymania.

Zgodny z Pythonem 3.9 (Oracle Linux 9). Zależności: biblioteka standardowa + PyYAML.
"""
import datetime as dt
import fcntl
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

import yaml

WERSJA = "1.5.2"
KONTENER = "gtz-zap"
KONTENER_SPISU = "gtz-harvester"   # 1.0.0-rc5: bierny spis powierzchni (moduł Harvester), tylko GET/HEAD
KONTENER_WCAG = "gtz-wcag"         # 1.0.0-rc6: badanie dostępności (axe-core w Chromium), tylko GET/HEAD
KONTENER_NARZEDZI = "gtz-narzedzia"  # 1.5.0: moduł Skanery sieciowe (testssl.sh, Nuclei, naabu)
NARZEDZIA = ("testssl", "certyfikaty", "nuclei", "naabu")
#: silnik kontenerów: "docker" albo "podman" (0.10: Podman bez roota, konto wykonawcy bez grupy docker);
#: pełna ścieżka programu ustalana przy starcie, nie zależy od PATH w chwili wywołania
DOCKER = shutil.which("docker") or "/usr/bin/docker"
LOG = logging.getLogger("wykonawca")
RE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
PLANY = ("pasywny", "aktywny")
POLECENIA = (
    "stan", "skan_start", "skan_stop", "obraz_pobierz", "obraz_wersja",
    "obraz_przelacz", "obraz_powrot", "zdrowie", "spis_start", "spis_stop", "wcag_start", "wcag_stop",
    "narzedzia_start", "narzedzia_stop",
)
TYLKO_SKANOWANIE = ("skan_start", "spis_start", "wcag_start", "narzedzia_start", "obraz_pobierz", "obraz_przelacz", "obraz_powrot")
START = time.time()
_ZDROWIE = {"czas": 0.0, "wynik": None}

KONF = {}
BLOKADA = threading.Lock()
STAN = {"skan": None, "aktualizacja": None, "spis": None, "wcag": None, "narzedzia": None}
RE_SCIEZKA_WYL = re.compile(r"^/[A-Za-z0-9._~%/-]{0,200}$")
RE_TEKST_ARG = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")
# 0.14.1: wspólna blokada ciężkich zadań hosta (np. cykl Radaru Podatności na tym samym serwerze)
WSPOLNA = {"fd": None}


# --------------------------------------------------------------------------- narzędzia
def teraz():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds") if t else None


def esc_url(prefiks):
    """Escapowanie znaków specjalnych wyrażeń regularnych (wspólne Java/Python)."""
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", prefiks)


def docker(*argumenty, timeout=60):
    """Wywołanie dockera ze stałą listą argumentów (bez powłoki)."""
    wynik = subprocess.run(
        [DOCKER] + list(argumenty), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, universal_newlines=True,
    )
    return wynik.returncode, wynik.stdout.strip(), wynik.stderr.strip()


def zapisz_stan():
    sciezka = os.path.join(KONF["dane"], "run", "stan.json")
    tmp = sciezka + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(STAN, f, ensure_ascii=False, indent=1)
    os.replace(tmp, sciezka)


def podman():
    return KONF.get("silnik") == "podman"


def log_kontenera():
    """Sterownik logów kontenerów modułów i skanera. Podman bez roota na Debianie domyślnie pisze do dziennika
    journald użytkownika, którego `podman logs` często nie odczyta (logi przebiegu puste, brak postępu zadań);
    plik k8s-file działa wszędzie. Docker: domyślny json-file."""
    return ["--log-driver", "k8s-file"] if podman() else []


def obraz_id(nazwa):
    kod, out, _ = docker("image", "inspect", "--format", "{{.Id}}", nazwa)
    if kod != 0 or not out:
        return None
    return out if out.startswith("sha256:") else "sha256:" + out  # Podman podaje identyfikator bez przedrostka


def obrazy():
    et = KONF["etykieta"]
    return {"biezacy": obraz_id(et + ":biezacy"), "poprzedni": obraz_id(et + ":poprzedni")}


def kontener_istnieje(nazwa=KONTENER):
    kod, out, _ = docker("ps", "-a", "--filter", "name=^/?" + nazwa + "$", "--format", "{{.Names}}")
    return kod == 0 and out == nazwa


def obraz_spisu():
    return KONF.get("harvester_obraz", "localhost/gaptally-harvester:biezacy")


def obraz_wcag():
    return KONF.get("wcag_obraz", "localhost/gaptally-wcag:biezacy")


def obraz_narzedzi():
    return KONF.get("narzedzia_obraz", "localhost/gaptally-narzedzia:biezacy")


def _trwa(klucz, kontener):
    return bool(STAN.get(klucz) and STAN[klucz].get("status") == "trwa") or kontener_istnieje(kontener)


def zajety_modulem():
    """Spis i badanie dostępności wykluczają się wzajemnie i ze skanem (jedno zadanie na celu naraz)."""
    if _trwa("spis", KONTENER_SPISU):
        return "trwa spis powierzchni (Rozpoznanie)"
    if _trwa("wcag", KONTENER_WCAG):
        return "trwa badanie dostępności"
    if _trwa("narzedzia", KONTENER_NARZEDZI):
        return "trwa skan narzędziem sieciowym"
    return None


def sieci_spisu():
    """Sieci prywatne, do których spis może się łączyć (Harvester domyślnie odrzuca adresy niepubliczne).
    "siec_skanera" oznacza podsieć sieci kontenerów skanera (laboratorium); poza tym jawne CIDR administratora."""
    wynik = []
    for s in KONF.get("spis_sieci", []):
        if s == "siec_skanera":
            kod, out, _ = docker("network", "inspect", "--format",
                                 "{{range .Subnets}}{{.Subnet}} {{end}}" if podman() else "{{range .IPAM.Config}}{{.Subnet}} {{end}}",
                                 KONF["siec"])
            wynik += out.split() if kod == 0 else []
        else:
            wynik.append(s)
    return [w for w in wynik if re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", w)]


# --------------------------------------------------------------------------- kontrola planu
class Odmowa(Exception):
    pass


_META = set(".^$*+?()[]{}|\\")

#: dozwolone klucze planu (biała lista): wszystko inne, np. spider.url, report.reportDir poza katalogiem raportów,
#: verification.pollUrl czy zadania script, wykonawca odrzuca bez względu na to, co zapisał panel
_KLUCZE_ZADAN = {
    "passiveScan-config": {"enableTags", "scanOnlyInScope"},
    "spider": {"context", "user", "maxDepth", "maxDuration"},
    "spiderAjax": {"context", "user", "browserId", "inScopeOnly", "logoutAvoidance", "maxCrawlDepth", "maxDuration",
                   "numberOfBrowsers", "scopeCheck"},
    "passiveScan-wait": {"maxDuration"},
    "report": {"template", "reportDir", "reportFile", "reportTitle"},
    "activeScan": {"context", "user", "delayInMs", "handleAntiCSRFTokens", "maxRuleDurationInMins",
                   "maxScanDurationInMins", "threadPerHost"},
    "openapi": {"apiUrl", "targetUrl", "context", "user"},
}
_KLUCZE_KONTEKSTU = {"name", "urls", "includePaths", "excludePaths", "authentication", "sessionManagement", "users"}
_KATALOG_RAPORTOW = "/zap/wrk/raporty"
_REGULY_ZAWSZE_WYLACZONE = (90034, 40028, 100043)  # wysyłały żądania do katalogu głównego hosta (próby L3)
_RE_PLIK_RAPORTU = re.compile(r"^[A-Za-z0-9{}._-]{1,80}$")


def literal_wzorca(wz):
    """Ciąg znaków zapisany wzorcem złożonym wyłącznie z liter i znaków poprzedzonych \\ (tak jak esc_url).
    None, gdy we wzorcu jest jakikolwiek nieescapowany znak specjalny (|, (, ., * ...)."""
    if not isinstance(wz, str):
        return None
    wynik, i = [], 0
    while i < len(wz):
        c = wz[i]
        if c == "\\":
            if i + 1 >= len(wz) or wz[i + 1] not in _META:
                return None
            wynik.append(wz[i + 1])
            i += 2
            continue
        if c in _META:
            return None
        wynik.append(c)
        i += 1
    return "".join(wynik)


def _w_celu(adres, dozwolone):
    return isinstance(adres, str) and any(adres.startswith(p) for p in dozwolone)


def _liczba(w):
    return isinstance(w, int) and not isinstance(w, bool)


def sprawdz_plan(plan):
    """Twarda kontrola zakresu planu: tylko cele z konfiguracji wykonawcy i tylko znane klucze planu."""
    sciezka = os.path.join(KONF["dane"], "konfig", "plan-%s.yaml" % plan)
    try:
        with open(sciezka, encoding="utf-8") as f:
            tekst = f.read()
        dok = yaml.safe_load(tekst)
    except Exception as e:  # noqa: BLE001
        raise Odmowa("nie można odczytać planu %s: %s" % (plan, e))
    if not isinstance(dok, dict) or set(dok) - {"env", "jobs"} or not isinstance(dok.get("env"), dict):
        raise Odmowa("plan musi mieć tylko sekcje env i jobs")
    env = dok["env"]
    if set(env) - {"contexts", "parameters"}:
        raise Odmowa("niedozwolony klucz env: %s" % ", ".join(sorted(set(env) - {"contexts", "parameters"})))
    epar = env.get("parameters") or {}
    if not isinstance(epar, dict) or set(epar) - {"failOnError", "failOnWarning", "progressToStdout"} \
            or not all(isinstance(v, bool) for v in epar.values()):
        raise Odmowa("niedozwolone env.parameters")
    konteksty = env.get("contexts")
    if not isinstance(konteksty, list) or len(konteksty) != 1 or not isinstance(konteksty[0], dict):
        raise Odmowa("plan musi mieć dokładnie jeden kontekst")
    k = konteksty[0]
    if set(k) - _KLUCZE_KONTEKSTU:
        raise Odmowa("niedozwolony klucz kontekstu: %s" % ", ".join(sorted(set(k) - _KLUCZE_KONTEKSTU)))
    urls = k.get("urls") or []
    inc = k.get("includePaths") or []
    exc = k.get("excludePaths") or []
    if not isinstance(urls, list) or not isinstance(inc, list) or not isinstance(exc, list) or not urls or not inc:
        raise Odmowa("plan bez urls lub includePaths")
    if not all(isinstance(e, str) for e in exc):
        raise Odmowa("niepoprawne excludePaths")
    dozwolone = KONF["dozwolone_cele"]
    for u in urls:
        if not _w_celu(u, dozwolone):
            raise Odmowa("adres %s spoza listy dozwolonych celów wykonawcy" % u)
    # includePaths: dokładnie ^<adres dosłowny>.* ; żadnych alternatyw (|) ani grup, które mogłyby poszerzyć zakres
    for wz in inc:
        lit = literal_wzorca(wz[1:-2]) if isinstance(wz, str) and wz.startswith("^") and wz.endswith(".*") else None
        if lit is None or not _w_celu(lit, dozwolone):
            raise Odmowa("includePaths %s spoza dozwolonych celów (wymagane ^<adres w celu>.*)" % wz)
    # obowiązkowa straż: dokładnie ^(?!<adres dosłowny w celu>).*
    if not any(e.startswith("^(?!") and e.endswith(").*") and _w_celu(literal_wzorca(e[4:-3]), dozwolone) for e in exc):
        raise Odmowa("brak obowiązkowego wyłączenia ^(?!<dozwolony adres>).* w excludePaths")
    # logowanie do aplikacji: tylko formularz w zakresie i dane ze zmiennych wstawianych przez wykonawcę
    logowanie = None
    if k.get("authentication") or k.get("users") or k.get("sessionManagement"):
        a = k.get("authentication") or {}
        par = a.get("parameters") or {}
        wer = a.get("verification") or {}
        if not isinstance(a, dict) or a.get("method") != "form" or set(a) - {"method", "parameters", "verification"}:
            raise Odmowa("dozwolone jest tylko logowanie formularzem (method: form)")
        if not isinstance(par, dict) or set(par) - {"loginPageUrl", "loginRequestUrl", "loginRequestBody"} \
                or not isinstance(par.get("loginRequestBody", ""), str):
            raise Odmowa("niedozwolone parametry logowania")
        for pole in ("loginPageUrl", "loginRequestUrl"):
            if not _w_celu(par.get(pole), dozwolone):
                raise Odmowa("%s spoza dozwolonych celów" % pole)
        if not isinstance(wer, dict) or set(wer) - {"method", "loggedInRegex", "loggedOutRegex"} \
                or wer.get("method", "response") != "response":
            raise Odmowa("dozwolona jest tylko weryfikacja logowania po odpowiedzi (bez pollUrl)")
        if k.get("sessionManagement") != {"method": "cookie"}:
            raise Odmowa("dozwolone jest tylko zarządzanie sesją przez cookie")
        users = k.get("users") or []
        if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict) \
                or set(users[0]) - {"name", "credentials"} or not isinstance(users[0].get("name"), str) \
                or users[0].get("credentials") != {"username": "${GTZ_LOGIN}", "password": "${GTZ_HASLO}"}:
            raise Odmowa("plan musi mieć jednego użytkownika z danymi ${GTZ_LOGIN} / ${GTZ_HASLO}")
        logowanie = next(p for p in dozwolone if urls[0].startswith(p))
    uzytkownicy = {u.get("name") for u in (k.get("users") or [])}
    # zmienne środowiska ZAP podstawia w całym planie: żadnych innych odwołań (np. w tytule raportu)
    if tekst.count("${") != (2 if logowanie else 0):
        raise Odmowa("niedozwolone odwołanie do zmiennej środowiska (${...}) w planie")
    zadania = dok.get("jobs")
    if not isinstance(zadania, list) or not zadania:
        raise Odmowa("plan bez zadań")
    for z in zadania:
        typ = z.get("type") if isinstance(z, dict) else None
        if typ not in _KLUCZE_ZADAN:
            raise Odmowa("niedozwolone zadanie planu: %s" % typ)
        if set(z) - ({"type", "parameters", "policyDefinition"} if typ == "activeScan" else {"type", "parameters"}):
            raise Odmowa("niedozwolony klucz zadania %s: %s" % (typ, ", ".join(sorted(set(z) - {"type", "parameters"}))))
        if typ == "activeScan" and plan != "aktywny":
            raise Odmowa("skan aktywny w planie pasywnym")
        par = z.get("parameters") or {}
        if not isinstance(par, dict):
            raise Odmowa("niepoprawne parametry zadania %s" % typ)
        if set(par) - _KLUCZE_ZADAN[typ]:
            raise Odmowa("niedozwolony parametr zadania %s: %s" % (typ, ", ".join(sorted(set(par) - _KLUCZE_ZADAN[typ]))))
        if "context" in _KLUCZE_ZADAN[typ] and par.get("context") != k.get("name"):
            raise Odmowa("zadanie %s musi działać w kontekście planu" % typ)
        if par.get("user") not in (None, *uzytkownicy):
            raise Odmowa("nieznany użytkownik zadania %s" % typ)
        for n, v in par.items():
            if n.startswith("max") or n in ("delayInMs", "threadPerHost", "numberOfBrowsers"):
                if not _liczba(v) or not 0 <= v <= 1000:
                    raise Odmowa("niepoprawna wartość %s zadania %s" % (n, typ))
        if typ == "spiderAjax" and (par.get("inScopeOnly") is not True or par.get("scopeCheck", "Strict") != "Strict"):
            raise Odmowa("spiderAjax musi działać tylko w zakresie (inScopeOnly, scopeCheck Strict)")
        if typ == "passiveScan-config" and par.get("scanOnlyInScope") is not True:
            raise Odmowa("passiveScan-config musi mieć scanOnlyInScope: true")
        if typ == "report":
            # raporty tylko do katalogu raportów, nazwa pliku bez ścieżki
            if par.get("reportDir") != _KATALOG_RAPORTOW:
                raise Odmowa("raport poza katalogiem %s" % _KATALOG_RAPORTOW)
            if not _RE_PLIK_RAPORTU.match(str(par.get("reportFile") or "")) or ".." in str(par.get("reportFile")):
                raise Odmowa("niepoprawna nazwa pliku raportu")
            if not re.match(r"^[a-z0-9-]{1,40}$", str(par.get("template") or "")):
                raise Odmowa("niepoprawny szablon raportu")
        if typ == "activeScan":
            # 0.14: polityka obowiązkowa; domyślna siła i próg tylko z białej listy (profil własny), wątki 1–4,
            # reguły wysyłające żądania do katalogu głównego hosta poza zakresem zawsze wyłączone
            pd = z.get("policyDefinition")
            reguly = pd.get("rules") if isinstance(pd, dict) else None
            if not isinstance(pd, dict) or set(pd) - {"rules", "defaultStrength", "defaultThreshold"} \
                    or str(pd.get("defaultStrength", "medium")).lower() not in ("low", "medium", "high") \
                    or str(pd.get("defaultThreshold", "medium")).lower() not in ("low", "medium", "high") \
                    or not isinstance(reguly, list) or len(reguly) > 60 or not all(
                    isinstance(r, dict) and not set(r) - {"id", "threshold", "strength"} and _liczba(r.get("id"))
                    and str(r.get("threshold", "medium")).lower() in ("off", "low", "medium", "high", "default")
                    and str(r.get("strength", "medium")).lower() in ("low", "medium", "high", "default")
                    for r in reguly):
                raise Odmowa("niedozwolona definicja polityki skanu aktywnego")
            wylaczone = {r["id"] for r in reguly if str(r.get("threshold", "")).lower() == "off"}
            if not set(_REGULY_ZAWSZE_WYLACZONE) <= wylaczone or len({r["id"] for r in reguly}) != len(reguly):
                raise Odmowa("polityka skanu aktywnego musi wyłączać reguły %s (bez powtórzeń identyfikatorów)"
                             % ", ".join(map(str, _REGULY_ZAWSZE_WYLACZONE)))
            if not 1 <= par.get("threadPerHost", 2) <= 4:
                raise Odmowa("threadPerHost skanu aktywnego: od 1 do 4")
        if typ == "openapi":
            # import definicji OpenAPI (profil API): tylko z adresu w dozwolonym celu, żądania na host celu,
            # w kontekście planu (wyłączenia obowiązują); bez plików lokalnych kontenera
            api = str(par.get("apiUrl") or "")
            if not _w_celu(api, dozwolone):
                raise Odmowa("definicja OpenAPI spoza dozwolonych celów: %s" % api)
            cel_url = str(par.get("targetUrl") or "")
            if not cel_url or not any(p.startswith(cel_url.rstrip("/") + "/") for p in dozwolone):
                raise Odmowa("targetUrl zadania openapi musi być hostem dozwolonego celu")
    return urls, logowanie


_RE_NAGLOWEK = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def _wpis_poswiadczen(v):
    """Wpis formularza {"login", "haslo"} albo (0.14) tokenu w nagłówku {"wartosc", "naglowek" (domyślnie Authorization)}."""
    if not isinstance(v, dict):
        return None
    w = {}
    if isinstance(v.get("login"), str) and isinstance(v.get("haslo"), str):
        if any(z in v["login"] + v["haslo"] for z in "\r\n"):
            return None
        w.update(login=v["login"], haslo=v["haslo"])
    if isinstance(v.get("wartosc"), str) and v["wartosc"]:
        n = v.get("naglowek", "Authorization")
        if any(z in v["wartosc"] for z in "\r\n\0") or not isinstance(n, str) or not _RE_NAGLOWEK.match(n):
            return None
        w.update(naglowek=n, wartosc=v["wartosc"])
    return w or None


def poswiadczenia_wszystkie():
    """Dane logowania do badanych aplikacji: {"<dozwolony cel>": {"login": "...", "haslo": "..."}} albo
    {"<dozwolony cel>": {"naglowek": "Authorization", "wartosc": "Bearer ..."}} (0.14, token w nagłówku);
    od 0.14.1 jeden wpis może mieć oba sposoby, a zakres celu wybiera, którego użyć.
    Plik na hoście (właściciel: konto wykonawcy, 0600), poza zasięgiem panelu."""
    sciezka = KONF.get("poswiadczenia", "/etc/gaptally-zap/poswiadczenia.json")
    try:
        with open(sciezka, encoding="utf-8") as f:
            dane = json.load(f)
    except FileNotFoundError:
        return {}
    except Exception as e:  # noqa: BLE001
        LOG.error("plik poświadczeń nieczytelny: %s", e)
        return {}
    return {c: w for c, w in ((c, _wpis_poswiadczen(v)) for c, v in dane.items() if c in KONF["dozwolone_cele"]) if w}


def poswiadczenia():
    """Tylko wpisy logowania formularzem."""
    return {c: v for c, v in poswiadczenia_wszystkie().items() if "login" in v}


def tokeny_naglowka():
    """Tylko wpisy tokenu w nagłówku."""
    return {c: v for c, v in poswiadczenia_wszystkie().items() if "wartosc" in v}


# --------------------------------------------------------------------------- skan
def _nadzor(przebieg, log_sciezka, stop_o):
    """Wątek: zbiera log kontenera, pilnuje godziny zatrzymania, odczytuje kod wyjścia."""
    with open(log_sciezka, "a", encoding="utf-8") as logf:
        logi = subprocess.Popen([DOCKER, "logs", "-f", KONTENER], stdout=logf, stderr=subprocess.STDOUT)
        czekaj = subprocess.Popen([DOCKER, "wait", KONTENER], stdout=subprocess.PIPE, universal_newlines=True)
        zatrzymano_auto = False
        while czekaj.poll() is None:
            if not zatrzymano_auto and teraz() >= stop_o:
                LOG.warning("przebieg %s: osiągnięto godzinę zatrzymania – docker stop", przebieg)
                docker("stop", "-t", "10", KONTENER, timeout=60)
                zatrzymano_auto = True
                with BLOKADA:
                    STAN["skan"]["zatrzymanie"] = "automatyczne (koniec okna lub limit czasu)"
                    zapisz_stan()
            time.sleep(2)
        out = (czekaj.stdout.read() or "").strip()
        try:
            logi.wait(timeout=15)
        except subprocess.TimeoutExpired:
            logi.kill()
    try:
        kod = int(out.splitlines()[-1])
    except (ValueError, IndexError):
        kod = -1
    docker("rm", "-f", KONTENER)
    raporty = os.path.join(KONF["dane"], "raporty")
    with BLOKADA:
        s = STAN["skan"]
        start_ts = dt.datetime.fromisoformat(s["start"]).timestamp()
        nowe = sorted(
            n for n in os.listdir(raporty)
            if os.path.getmtime(os.path.join(raporty, n)) >= start_ts - 1
        )
        s.update({"status": "zakonczony", "koniec": iso(teraz()), "kod": kod, "nowe_pliki": nowe})
        zapisz_stan()
    _zwolnij_wspolna()
    LOG.info("przebieg %s zakończony, kod %s, pliki %s", przebieg, kod, nowe)


def _wez_wspolna():
    """Blokada flock na pliku z konfiguracji "blokada_wspolna" (domyślnie brak). Plik należy do innego systemu:
    wykonawca go nie tworzy i nie zmienia, tylko otwiera do odczytu. Zwraca False, gdy blokadę trzyma inne zadanie."""
    sciezka = KONF.get("blokada_wspolna")
    if not sciezka or WSPOLNA["fd"] is not None:
        return True
    try:
        fd = os.open(sciezka, os.O_RDONLY)
    except OSError as e:
        LOG.warning("blokada wspólna %s niedostępna (%s) – skan bez niej", sciezka, e)
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return False
    WSPOLNA["fd"] = fd
    return True


def _zwolnij_wspolna():
    fd, WSPOLNA["fd"] = WSPOLNA["fd"], None
    if fd is not None:
        os.close(fd)


def skan_start(p):
    plan = p.get("plan")
    if plan not in PLANY:
        raise Odmowa("plan musi być: pasywny lub aktywny")
    przebieg = p.get("przebieg")
    if not isinstance(przebieg, int) or isinstance(przebieg, bool) or przebieg <= 0:
        raise Odmowa("przebieg musi być dodatnią liczbą całkowitą")
    obraz_p = p.get("obraz", "biezacy")
    if obraz_p == "biezacy":
        obraz = KONF["etykieta"] + ":biezacy"
    elif isinstance(obraz_p, str) and RE_DIGEST.match(obraz_p):
        if plan != "pasywny":
            raise Odmowa("przebieg kontrolny nowej wersji tylko z planem pasywnym")
        obraz = KONF["obraz_repo"] + "@" + obraz_p
    else:
        raise Odmowa("niepoprawny obraz")
    if not obraz_id(obraz):
        raise Odmowa("brak obrazu %s" % obraz)
    limit = dt.timedelta(minutes=int(KONF["max_minut"][plan]))
    stop_o = teraz() + limit
    if p.get("stop_o"):
        try:
            zadany = dt.datetime.fromisoformat(p["stop_o"])
        except (TypeError, ValueError):
            raise Odmowa("niepoprawne stop_o")
        if zadany.tzinfo is None:
            raise Odmowa("stop_o musi mieć strefę czasową")
        if zadany <= teraz():
            raise Odmowa("godzina zatrzymania już minęła")
        stop_o = min(stop_o, zadany)
    with BLOKADA:
        if (STAN["skan"] and STAN["skan"].get("status") == "trwa") or kontener_istnieje():
            raise Odmowa("trwa inny skan")
        if zajety_modulem():
            raise Odmowa(zajety_modulem())
        if STAN["aktualizacja"] and STAN["aktualizacja"].get("status") == "trwa":
            raise Odmowa("trwa pobieranie aktualizacji")
        urls, logowanie = sprawdz_plan(plan)
        if not _wez_wspolna():
            raise Odmowa("na serwerze trwa inne ciężkie zadanie (blokada %s); spróbuj za kilkanaście minut"
                         % KONF["blokada_wspolna"])
        dane = KONF["dane"]
        env_args, env_plik, zmienne = [], None, ""
        if p.get("naglowek") not in (None, False, True):
            raise Odmowa("naglowek musi być wartością logiczną")
        if p.get("naglowek"):
            # 0.14: token w nagłówku (ZAP_AUTH_HEADER*), tylko do hosta dozwolonego celu, z którego pochodzi plan
            if logowanie:
                raise Odmowa("logowanie formularzem i tokenem w nagłówku naraz")
            cel = next(c for c in KONF["dozwolone_cele"] if urls[0].startswith(c))
            tk = tokeny_naglowka().get(cel)
            if not tk:
                raise Odmowa("brak tokenu nagłówka dla celu %s w pliku poświadczeń wykonawcy" % cel)
            zmienne = "ZAP_AUTH_HEADER=%s\nZAP_AUTH_HEADER_VALUE=%s\nZAP_AUTH_HEADER_SITE=%s\n" % (
                # ZAP porównuje z nazwą hosta żądania bez portu (HttpSenderAuthHeaderListener: getHostName().contains)
                tk["naglowek"], tk["wartosc"], urlsplit(cel).hostname)
        if logowanie:
            pw = poswiadczenia().get(logowanie)
            if not pw:
                raise Odmowa("brak danych logowania dla celu %s w pliku poświadczeń wykonawcy" % logowanie)
            zmienne = "GTZ_LOGIN=%s\nGTZ_HASLO=%s\n" % (pw["login"], pw["haslo"])
        if zmienne:
            # plik --env-file (nie w argumentach procesu), usuwany po starcie. Podman bez roota czyta go w przestrzeni
            # montowań swojego procesu pauzy, która nie widzi prywatnego /tmp usługi: wtedy katalog uruchomieniowy
            # konta (/run/user/<uid>, tylko dla tego konta), w Dockerze prywatny katalog tymczasowy wykonawcy
            katalog = os.environ.get("XDG_RUNTIME_DIR") if podman() else None
            fd, env_plik = tempfile.mkstemp(prefix="gtz-env-", dir=katalog if katalog and os.path.isdir(katalog) else None)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(zmienne)
            env_args = ["--env-file", env_plik]
        try:
            kod, out, err = docker(
                "run", "-d", "--name", KONTENER, "--network", KONF["siec"], *log_kontenera(),
                "--shm-size=2g", "--stop-timeout", "30", "-e", "TZ=Europe/Warsaw", *env_args,
                # kontener skanera bez uprawnień jądra i z limitami zasobów (0.10)
                # SYS_CHROOT: piaskownica Firefoksa (crawler AJAX, reguła DOM XSS) – bez niej przeglądarka pada (próba 8.12.2026)
                "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT", "--security-opt", "no-new-privileges",
                "--memory", KONF.get("zap_pamiec", "4g"), "--pids-limit", str(int(KONF.get("zap_procesy", 2048))),
                # Podman bez roota: użytkownik zap (1000) w kontenerze = konto wykonawcy na hoście (zapis raportów)
                *(["--userns", "keep-id:uid=1000,gid=1000"] if podman() else []),
                "--label", "gaptally.przebieg=%d" % przebieg,
                "-v", "%s/konfig:/zap/wrk/konfig:ro,z" % dane,
                "-v", "%s/raporty:/zap/wrk/raporty:rw,z" % dane,
                obraz, "zap.sh", "-cmd", "-autorun", "/zap/wrk/konfig/plan-%s.yaml" % plan,
                "-config", "start.checkForUpdates=false", "-config", "start.checkAddonUpdates=false",
                "-config", "start.installAddonUpdates=false", "-config", "start.installScannerRules=false",
                timeout=120,
            )
        finally:
            if env_plik:
                os.unlink(env_plik)
        log_sciezka = os.path.join(dane, "przebiegi", "%d.log" % przebieg)
        STAN["skan"] = {
            "przebieg": przebieg, "plan": plan, "obraz": obraz, "obraz_id": obraz_id(obraz),
            "cel": urls, "start": iso(teraz()), "stop_o": iso(stop_o), "log": log_sciezka,
            "status": "trwa", "kod": None, "koniec": None, "nowe_pliki": [], "zatrzymanie": None,
        }
        if kod != 0:
            _zwolnij_wspolna()
            with open(log_sciezka, "w", encoding="utf-8") as f:
                f.write(err + "\n")
            STAN["skan"].update({"status": "zakonczony", "kod": 125, "koniec": iso(teraz())})
            zapisz_stan()
            return {"uruchomiono": False, "kod": 125, "blad": err[-500:]}
        zapisz_stan()
    threading.Thread(target=_nadzor, args=(przebieg, log_sciezka, stop_o), daemon=True).start()
    return {"uruchomiono": True, "kontener": out[:12], "stop_o": iso(stop_o)}


def skan_stop(_p):
    if not kontener_istnieje():
        raise Odmowa("nie trwa żaden skan")
    with BLOKADA:
        if STAN["skan"]:
            STAN["skan"]["zatrzymanie"] = "ręczne (panel)"
            zapisz_stan()
    kod, _, err = docker("stop", "-t", "10", KONTENER, timeout=60)
    return {"zatrzymano": kod == 0, "blad": err or None}


# --------------------------------------------------------------------------- spis powierzchni (Harvester)
def spis_start(p):
    """Bierny spis celu z listy dozwolonych: tylko GET/HEAD, w obrębie prefiksu celu, z limitami. Wyniki (spis JSON
    i paczka gaptally-import/1) trafiają do dane/spisy. Ta sama autoryzacja co skan pasywny sprawdza panel."""
    cel = p.get("cel")
    if not isinstance(cel, str) or not re.match(r"^https?://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~%/-]{0,300}$", cel) \
            or not any(cel.startswith(c) for c in KONF["dozwolone_cele"]):
        raise Odmowa("cel spisu musi leżeć w dozwolonym celu wykonawcy (prefiks)")
    spis = p.get("spis")
    if not isinstance(spis, int) or isinstance(spis, bool) or spis <= 0:
        raise Odmowa("spis musi być dodatnią liczbą całkowitą")
    wyl = p.get("wylaczenia", [])
    if not isinstance(wyl, list) or len(wyl) > 100 or not all(isinstance(w, str) and RE_SCIEZKA_WYL.match(w) for w in wyl):
        raise Odmowa("niepoprawne wyłączenia (ścieżki zaczynające się od /, najwyżej 100)")
    pid, pnazwa, aut = p.get("projekt_id"), p.get("projekt_nazwa"), p.get("autoryzacja")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise Odmowa("niepoprawny projekt_id")
    if not isinstance(pnazwa, str) or not RE_TEKST_ARG.match(pnazwa):
        raise Odmowa("niepoprawna projekt_nazwa")
    if aut is not None and (not isinstance(aut, str) or not RE_TEKST_ARG.match(aut)):
        raise Odmowa("niepoprawna autoryzacja")
    max_zadan = p.get("max_zadan", 500)
    if not isinstance(max_zadan, int) or isinstance(max_zadan, bool) or not 10 <= max_zadan <= 5000:
        raise Odmowa("max_zadan poza zakresem 10-5000")
    minut = int(KONF["max_minut"].get("spis", KONF["max_minut"]["pasywny"]))
    stop_o = teraz() + dt.timedelta(minutes=minut)
    if p.get("stop_o"):
        try:
            zadany = dt.datetime.fromisoformat(p["stop_o"])
        except (TypeError, ValueError):
            raise Odmowa("niepoprawne stop_o")
        if zadany.tzinfo is None or zadany <= teraz():
            raise Odmowa("niepoprawna godzina zatrzymania")
        stop_o = min(stop_o, zadany)
    obraz = obraz_spisu()
    if not obraz_id(obraz):
        raise Odmowa("brak obrazu modułu Harvester (%s); zaktualizuj instalację" % obraz)
    with BLOKADA:
        if zajety_modulem():
            raise Odmowa(zajety_modulem())
        if (STAN["skan"] and STAN["skan"].get("status") == "trwa") or kontener_istnieje():
            raise Odmowa("trwa skan")
        katalog = os.path.join(KONF["dane"], "spisy")
        os.makedirs(katalog, exist_ok=True)
        port = urlsplit(cel).port
        sekundy = max(60, int((stop_o - teraz()).total_seconds()) - 30)
        argumenty = ["spis", cel, "--wyjscie", "/wyniki/spis-%d.json" % spis, "--paczka", "/wyniki/spis-%d.zip" % spis,
                     "--projekt-id", str(pid), "--projekt-nazwa=" + pnazwa, "--max-zadan", str(max_zadan),
                     "--max-czas", str(sekundy), "--odstep-ms", str(int(KONF.get("spis_odstep_ms", 250)))]
        if aut:
            argumenty.append("--autoryzacja=" + aut)
        if port:
            argumenty += ["--port", str(port)]
        for w in wyl:
            argumenty.append("--wylacz=" + w)
        for s in sieci_spisu():
            argumenty += ["--siec", s]
        kod, out, err = docker(
            "run", "-d", "--name", KONTENER_SPISU, "--network", KONF["siec"], *log_kontenera(),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:size=16m",  # nosec B108: tmpfs wewnątrz kontenera, nie katalog hosta
            "--memory", "512m", "--pids-limit", "128", "-e", "TZ=Europe/Warsaw",
            *(["--userns", "keep-id:uid=10001,gid=10001"] if podman() else ["--user", "%d:%d" % (os.getuid(), os.getgid())]),
            "--label", "gaptally.spis=%d" % spis,
            "-v", "%s:/wyniki:rw,z" % katalog,
            obraz, *argumenty, timeout=120)
        log_sciezka = os.path.join(katalog, "spis-%d.log" % spis)
        STAN["spis"] = {"spis": spis, "cel": cel, "obraz_id": obraz_id(obraz), "start": iso(teraz()), "stop_o": iso(stop_o),
                        "status": "trwa", "kod": None, "koniec": None, "pliki": [], "zatrzymanie": None}
        if kod != 0:
            with open(log_sciezka, "w", encoding="utf-8") as f:
                f.write(err + "\n")
            STAN["spis"].update({"status": "zakonczony", "kod": 125, "koniec": iso(teraz())})
            zapisz_stan()
            return {"uruchomiono": False, "kod": 125, "blad": err[-500:]}
        zapisz_stan()
    threading.Thread(target=_nadzor_spisu, args=(spis, log_sciezka, stop_o), daemon=True).start()
    return {"uruchomiono": True, "stop_o": iso(stop_o)}


def _czekaj_na_kontener(klucz, kontener, log_sciezka, stop_o):
    """Loguje wyjście kontenera modułu, zatrzymuje go o stop_o, zwraca kod wyjścia i usuwa kontener."""
    with open(log_sciezka, "a", encoding="utf-8") as logf:
        logi = subprocess.Popen([DOCKER, "logs", "-f", kontener], stdout=logf, stderr=subprocess.STDOUT)
        czekaj = subprocess.Popen([DOCKER, "wait", kontener], stdout=subprocess.PIPE, universal_newlines=True)
        zatrzymano = False
        while czekaj.poll() is None:
            if not zatrzymano and teraz() >= stop_o:
                docker("stop", "-t", "10", kontener, timeout=60)
                zatrzymano = True
                with BLOKADA:
                    STAN[klucz]["zatrzymanie"] = "automatyczne (koniec okna lub limit czasu)"
                    zapisz_stan()
            time.sleep(2)
        out = (czekaj.stdout.read() or "").strip()
        try:
            logi.wait(timeout=15)
        except subprocess.TimeoutExpired:
            logi.kill()
    try:
        kod = int(out.splitlines()[-1])
    except (ValueError, IndexError):
        kod = -1
    docker("rm", "-f", kontener)
    return kod


def _nadzor_wcag(nr, log_sciezka, stop_o):
    kod = _czekaj_na_kontener("wcag", KONTENER_WCAG, log_sciezka, stop_o)
    katalog = os.path.join(KONF["dane"], "dostepnosc", "badanie-%d" % nr)
    pliki = [n for n in ("wynik.json", "MANIFEST.sha256") if os.path.exists(os.path.join(katalog, n))]
    with BLOKADA:
        STAN["wcag"].update({"status": "zakonczony", "koniec": iso(teraz()), "kod": kod, "pliki": pliki})
        zapisz_stan()
    LOG.info("badanie dostępności %s zakończone, kod %s", nr, kod)


def wcag_start(p):
    """Badanie dostępności stron z próby: Chromium z axe-core, tylko GET/HEAD, wyłącznie adresy w obrębie dozwolonego
    celu, bez wysyłania formularzy. Wynik i dowody (zrzut, DOM, sumy SHA-256) trafiają do dane/dostepnosc/badanie-N.
    Autoryzację (pasywną, z oknem) sprawdza panel."""
    cel = p.get("cel")
    if not isinstance(cel, str) or not re.match(r"^https?://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~%/-]{0,300}$", cel) \
            or not any(cel.startswith(c) for c in KONF["dozwolone_cele"]):
        raise Odmowa("cel badania musi leżeć w dozwolonym celu wykonawcy (prefiks)")
    nr = p.get("badanie")
    if not isinstance(nr, int) or isinstance(nr, bool) or nr <= 0:
        raise Odmowa("badanie musi być dodatnią liczbą całkowitą")
    adresy = p.get("adresy")
    if not isinstance(adresy, list) or not 1 <= len(adresy) <= 200 or not all(
            isinstance(a, str) and len(a) <= 600 and a.startswith(cel) and not re.search(r"[\x00-\x20\x7f\\]", a)
            for a in adresy):
        raise Odmowa("adresy: od 1 do 200 adresów w obrębie celu badania")
    widok = p.get("widok", "komputer")
    if widok not in ("komputer", "telefon"):
        raise Odmowa("niepoprawny widok")
    minut = int(KONF["max_minut"].get("wcag", 60))
    stop_o = teraz() + dt.timedelta(minutes=minut)
    if p.get("stop_o"):
        try:
            zadany = dt.datetime.fromisoformat(p["stop_o"])
        except (TypeError, ValueError):
            raise Odmowa("niepoprawne stop_o")
        if zadany.tzinfo is None or zadany <= teraz():
            raise Odmowa("niepoprawna godzina zatrzymania")
        stop_o = min(stop_o, zadany)
    obraz = obraz_wcag()
    if not obraz_id(obraz):
        raise Odmowa("brak obrazu modułu WCAG (%s); zaktualizuj instalację" % obraz)
    with BLOKADA:
        if zajety_modulem():
            raise Odmowa(zajety_modulem())
        if (STAN["skan"] and STAN["skan"].get("status") == "trwa") or kontener_istnieje():
            raise Odmowa("trwa skan")
        katalog = os.path.join(KONF["dane"], "dostepnosc")
        os.makedirs(katalog, exist_ok=True)
        if os.path.exists(os.path.join(katalog, "badanie-%d" % nr)):
            raise Odmowa("badanie %d już istnieje" % nr)
        kod, out, err = docker(
            "run", "-d", "--name", KONTENER_WCAG, "--network", KONF["siec"], *log_kontenera(),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
            "--tmpfs", "/tmp:size=512m", "--shm-size", "256m",  # nosec B108: tmpfs wewnątrz kontenera, nie katalog hosta
            "--memory", "1536m", "--pids-limit", "512", "-e", "TZ=Europe/Warsaw", "-e", "HOME=/tmp",
            *(["--userns", "keep-id:uid=10001,gid=10001"] if podman() else ["--user", "%d:%d" % (os.getuid(), os.getgid())]),
            "--label", "gaptally.wcag=%d" % nr,
            "-v", "%s:/wyniki:rw,z" % katalog,
            obraz, "zbadaj", "--prefiks", cel, "--wyjscie", "/wyniki/badanie-%d" % nr, "--widok", widok, "--", *adresy,
            timeout=120)
        log_sciezka = os.path.join(katalog, "badanie-%d.log" % nr)
        STAN["wcag"] = {"badanie": nr, "cel": cel, "obraz_id": obraz_id(obraz), "start": iso(teraz()), "stop_o": iso(stop_o),
                        "status": "trwa", "kod": None, "koniec": None, "pliki": [], "zatrzymanie": None, "stron": len(adresy)}
        if kod != 0:
            with open(log_sciezka, "w", encoding="utf-8") as f:
                f.write(err + "\n")
            STAN["wcag"].update({"status": "zakonczony", "kod": 125, "koniec": iso(teraz())})
            zapisz_stan()
            return {"uruchomiono": False, "kod": 125, "blad": err[-500:]}
        zapisz_stan()
    threading.Thread(target=_nadzor_wcag, args=(nr, log_sciezka, stop_o), daemon=True).start()
    return {"uruchomiono": True, "stop_o": iso(stop_o)}


def wcag_stop(_p):
    if not kontener_istnieje(KONTENER_WCAG):
        raise Odmowa("nie trwa żadne badanie dostępności")
    with BLOKADA:
        if STAN.get("wcag"):
            STAN["wcag"]["zatrzymanie"] = "ręczne (panel)"
            zapisz_stan()
    kod, _, err = docker("stop", "-t", "10", KONTENER_WCAG, timeout=60)
    return {"zatrzymano": kod == 0, "blad": err or None}


def _nadzor_spisu(spis, log_sciezka, stop_o):
    kod = _czekaj_na_kontener("spis", KONTENER_SPISU, log_sciezka, stop_o)
    katalog = os.path.join(KONF["dane"], "spisy")
    pliki = [n for n in ("spis-%d.json" % spis, "spis-%d.zip" % spis) if os.path.exists(os.path.join(katalog, n))]
    with BLOKADA:
        STAN["spis"].update({"status": "zakonczony", "koniec": iso(teraz()), "kod": kod, "pliki": pliki})
        zapisz_stan()
    LOG.info("spis %s zakończony, kod %s, pliki %s", spis, kod, pliki)


def spis_stop(_p):
    if not kontener_istnieje(KONTENER_SPISU):
        raise Odmowa("nie trwa żaden spis")
    with BLOKADA:
        if STAN.get("spis"):
            STAN["spis"]["zatrzymanie"] = "ręczne (panel)"
            zapisz_stan()
    kod, _, err = docker("stop", "-t", "10", KONTENER_SPISU, timeout=60)
    return {"zatrzymano": kod == 0, "blad": err or None}


# --------------------------------------------------------------------------- obrazy
def _pobierz():
    repo = KONF["obraz_repo"] + ":" + KONF.get("obraz_tag", "stable")
    kod, out, err = docker("pull", repo, timeout=3600)
    wynik = {"status": "zakonczony", "koniec": iso(teraz()), "kod": kod}
    if kod == 0:
        _, dig, _ = docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", repo)
        nid = obraz_id(repo)
        wynik.update({
            "digest": dig.split("@", 1)[-1] if "@" in dig else None, "id": nid,
            "nowa_wersja": nid != obrazy()["biezacy"],
        })
    else:
        wynik["blad"] = err[-800:]
    with BLOKADA:
        STAN["aktualizacja"].update(wynik)
        zapisz_stan()


def obraz_pobierz(_p):
    with BLOKADA:
        if STAN["aktualizacja"] and STAN["aktualizacja"].get("status") == "trwa":
            raise Odmowa("pobieranie już trwa")
        if STAN["skan"] and STAN["skan"].get("status") == "trwa":
            raise Odmowa("trwa skan")
        STAN["aktualizacja"] = {"status": "trwa", "start": iso(teraz())}
        zapisz_stan()
    threading.Thread(target=_pobierz, daemon=True).start()
    return {"rozpoczeto": True}


def _nazwa_obrazu(p):
    o = p.get("obraz", "biezacy")
    if o in ("biezacy", "poprzedni"):
        return KONF["etykieta"] + ":" + o
    if isinstance(o, str) and RE_DIGEST.match(o):
        return KONF["obraz_repo"] + "@" + o
    raise Odmowa("niepoprawny obraz")


def obraz_wersja(p):
    nazwa = _nazwa_obrazu(p)
    if not obraz_id(nazwa):
        raise Odmowa("brak obrazu")
    kod, out, err = docker("run", "--rm", "--network", "none", nazwa, "zap.sh", "-cmd", "-version", timeout=300)
    linie = [l for l in out.splitlines() if re.match(r"^\d+\.\d+\.\d+", l.strip())]
    return {"kod": kod, "wersja": linie[-1].strip() if linie else None, "id": obraz_id(nazwa)}


def obraz_przelacz(p):
    dig = p.get("digest")
    if not isinstance(dig, str) or not RE_DIGEST.match(dig):
        raise Odmowa("niepoprawny digest")
    nowy = KONF["obraz_repo"] + "@" + dig
    if not obraz_id(nowy):
        raise Odmowa("brak pobranego obrazu o tym digeście")
    et = KONF["etykieta"]
    with BLOKADA:
        if STAN["skan"] and STAN["skan"].get("status") == "trwa":
            raise Odmowa("trwa skan")
        przed = obrazy()
        if przed["biezacy"] == obraz_id(nowy):
            raise Odmowa("ten obraz jest już bieżący")
        docker("tag", et + ":biezacy", et + ":poprzedni")
        kod, _, err = docker("tag", nowy, et + ":biezacy")
    return {"kod": kod, "blad": err or None, "przed": przed, "po": obrazy()}


def obraz_powrot(_p):
    et = KONF["etykieta"]
    with BLOKADA:
        if STAN["skan"] and STAN["skan"].get("status") == "trwa":
            raise Odmowa("trwa skan")
        przed = obrazy()
        if not przed["poprzedni"]:
            raise Odmowa("brak wersji poprzedniej")
        if przed["poprzedni"] == przed["biezacy"]:
            raise Odmowa("wersja poprzednia jest taka sama jak bieżąca")
        kod, _, err = docker("tag", et + ":poprzedni", et + ":biezacy")
    return {"kod": kod, "blad": err or None, "przed": przed, "po": obrazy()}


def stan(_p):
    with BLOKADA:
        s = json.loads(json.dumps(STAN))
    s["obrazy"] = obrazy()
    s["wersja_wykonawcy"] = WERSJA
    s["dozwolone_cele"] = KONF["dozwolone_cele"]
    s["logowanie_cele"] = sorted(poswiadczenia().keys())  # tylko cele, bez danych
    s["naglowek_cele"] = sorted(tokeny_naglowka().keys())
    s["blokada_wspolna"] = KONF.get("blokada_wspolna")
    s["max_minut"] = KONF["max_minut"]
    s["obraz_zrodlo"] = KONF["obraz_repo"] + ":" + KONF.get("obraz_tag", "stable")
    s["silnik"] = KONF.get("silnik", "docker")
    s["siec"] = KONF["siec"]  # 0.17: kreator rozpoznaje laboratorium i maszynę audytu
    s["spis_obraz"] = obraz_id(obraz_spisu())  # 1.0.0-rc5: moduł Harvester zainstalowany
    s["wcag_obraz"] = obraz_id(obraz_wcag())   # 1.0.0-rc6: moduł WCAG zainstalowany
    s["narzedzia_obraz"] = obraz_id(obraz_narzedzi())   # 1.5.0: moduł Skanery sieciowe zainstalowany
    s["dozwolone_sieci"] = KONF.get("dozwolone_sieci", [])
    return s


def _dysk(sciezka):
    try:
        u = shutil.disk_usage(sciezka)
        return {"sciezka": sciezka, "razem": u.total, "wolne": u.free}
    except OSError as e:
        return {"sciezka": sciezka, "blad": type(e).__name__}


def zdrowie(_p):
    """0.9: stan hosta do monitoringu (tylko odczyt, bez parametrów; wynik z pamięci przez 30 s)."""
    with BLOKADA:
        if _ZDROWIE["wynik"] and time.time() - _ZDROWIE["czas"] < 30:
            return dict(_ZDROWIE["wynik"], dziala_s=int(time.time() - START))
    try:
        kod, out, err = docker("info", "--format", "{{.Version.Version}}|{{.Store.GraphRoot}}" if podman()
                               else "{{.ServerVersion}}|{{.DockerRootDir}}", timeout=20)
    except subprocess.TimeoutExpired:
        kod, out, err = 1, "", "przekroczony czas"
    wersja, _, root = out.partition("|")
    pamiec = {}
    try:
        with open("/proc/meminfo") as f:
            for linia in f:
                k, _, v = linia.partition(":")
                if k in ("MemTotal", "MemAvailable"):
                    pamiec[k] = int(v.split()[0]) * 1024
    except OSError:
        pass
    w = {"wersja_wykonawcy": WERSJA, "dziala_s": int(time.time() - START),
         "docker": {"ok": kod == 0, "wersja": wersja if kod == 0 else None, "blad": None if kod == 0 else err[:200],
                    "silnik": "Podman (bez roota)" if podman() else "Docker"},
         "dysk_dane": _dysk(KONF["dane"]), "dysk_docker": _dysk(root) if kod == 0 and root else None,
         "pamiec": {"razem": pamiec.get("MemTotal"), "dostepna": pamiec.get("MemAvailable")},
         "obciazenie": list(os.getloadavg()), "obrazy": obrazy()}
    with BLOKADA:
        _ZDROWIE.update(czas=time.time(), wynik=w)
    return w


# --------------------------------------------------------------------------- 1.5.0: moduł Skanery sieciowe
RE_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


def dozwolone_hosty():
    """Hosty z dozwolonych celów (prefiksów URL) i jawne sieci administratora („dozwolone_sieci”, CIDR)."""
    hosty = {(urlsplit(c).hostname or "").lower() for c in KONF["dozwolone_cele"]} - {""}
    sieci = []
    for s in KONF.get("dozwolone_sieci", []):
        try:
            sieci.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return hosty, sieci


def cel_hosta_dozwolony(cel):
    """„host” albo „host:port”; host z dozwolonych celów albo adres IP w dozwolonej sieci."""
    if not isinstance(cel, str) or len(cel) > 260:
        return False
    host, _, port = cel.rpartition(":") if cel.count(":") == 1 else (cel, "", "")
    if port and (not port.isdigit() or not 0 < int(port) < 65536):
        return False
    hosty, sieci = dozwolone_hosty()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return bool(RE_HOST.match(host)) and host.lower() in hosty
    return host in hosty or any(ip in s for s in sieci)


def _nadzor_narzedzi(nr, log_sciezka, stop_o):
    kod = _czekaj_na_kontener("narzedzia", KONTENER_NARZEDZI, log_sciezka, stop_o)
    katalog = os.path.join(KONF["dane"], "narzedzia", "zadanie-%d" % nr)
    pliki = sorted(n for n in os.listdir(katalog) if re.match(r"^[a-z0-9-]+\.jsonl?$", n)) if os.path.isdir(katalog) else []
    with BLOKADA:
        STAN["narzedzia"].update({"status": "zakonczony", "koniec": iso(teraz()), "kod": kod, "pliki": pliki})
        zapisz_stan()
    LOG.info("zadanie narzędzia %s zakończone, kod %s", nr, kod)


def narzedzia_start(p):
    """testssl.sh, sprawdzenie certyfikatu, Nuclei (bezpieczne szablony) albo naabu (skan połączeniowy) na celach
    w obrębie dozwolonych celów wykonawcy. Autoryzację (z oknem i trybem) sprawdza panel."""
    narz = p.get("narzedzie")
    if narz not in NARZEDZIA:
        raise Odmowa("nieznane narzędzie")
    nr = p.get("zadanie")
    if not _liczba(nr) or nr <= 0:
        raise Odmowa("zadanie musi być dodatnią liczbą całkowitą")
    cele = p.get("cele")
    if not isinstance(cele, list) or not 1 <= len(cele) <= 256 or len(set(cele)) != len(cele):
        raise Odmowa("cele: od 1 do 256 różnych celów")
    if narz == "nuclei":
        zle = [c for c in cele if not (isinstance(c, str) and re.match(r"^https?://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9._~%/-]{0,300})?$", c)
                                       and _w_celu(c, KONF["dozwolone_cele"]))]
    else:
        zle = [c for c in cele if not cel_hosta_dozwolony(c)]
    if zle:
        raise Odmowa("cele spoza dozwolonych celów wykonawcy: %s" % ", ".join(str(z)[:80] for z in zle[:5]))
    porty = p.get("porty", "top100")
    if porty not in ("top100", "top1000", "pelne"):
        raise Odmowa("porty: top100, top1000 albo pelne")
    tagi = p.get("tagi") or []   # 1.5.0: zawężenie szablonów Nuclei do technologii (wykluczenia niebezpiecznych tagów zostają)
    if not isinstance(tagi, list) or len(tagi) > 12 or not all(isinstance(x, str) and re.match(r"^[a-z0-9][a-z0-9-]{0,29}$", x) for x in tagi):
        raise Odmowa("tagi: najwyżej 12 tagów z małych liter, cyfr i myślników")
    minut = int(KONF["max_minut"].get("narzedzia", 120))
    stop_o = teraz() + dt.timedelta(minutes=minut)
    if p.get("stop_o"):
        try:
            zadany = dt.datetime.fromisoformat(p["stop_o"])
        except (TypeError, ValueError):
            raise Odmowa("niepoprawne stop_o")
        if zadany.tzinfo is None or zadany <= teraz():
            raise Odmowa("niepoprawna godzina zatrzymania")
        stop_o = min(stop_o, zadany)
    obraz = obraz_narzedzi()
    if not obraz_id(obraz):
        raise Odmowa("brak obrazu modułu Skanery sieciowe (%s); zaktualizuj instalację" % obraz)
    with BLOKADA:
        if zajety_modulem():
            raise Odmowa(zajety_modulem())
        if (STAN["skan"] and STAN["skan"].get("status") == "trwa") or kontener_istnieje():
            raise Odmowa("trwa skan")
        katalog = os.path.join(KONF["dane"], "narzedzia")
        os.makedirs(katalog, exist_ok=True)
        if os.path.exists(os.path.join(katalog, "zadanie-%d" % nr)):
            raise Odmowa("zadanie %d już istnieje" % nr)
        kod, out, err = docker(
            "run", "-d", "--name", KONTENER_NARZEDZI, "--network", KONF["siec"], *log_kontenera(),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
            "--tmpfs", "/tmp:size=512m",  # nosec B108: tmpfs wewnątrz kontenera, nie katalog hosta
            "--memory", "1g", "--pids-limit", "512", "-e", "TZ=Europe/Warsaw",
            *(["--userns", "keep-id:uid=10001,gid=10001"] if podman() else ["--user", "%d:%d" % (os.getuid(), os.getgid())]),
            "--label", "gaptally.narzedzia=%d" % nr,
            "-v", "%s:/wyniki:rw,z" % katalog,
            obraz, narz, "/wyniki/zadanie-%d" % nr, "--porty", porty, *(["--tagi", ",".join(tagi)] if tagi and narz == "nuclei" else []), "--", *cele,
            timeout=120)
        log_sciezka = os.path.join(katalog, "zadanie-%d.log" % nr)
        STAN["narzedzia"] = {"zadanie": nr, "narzedzie": narz, "cele": len(cele), "obraz_id": obraz_id(obraz), "start": iso(teraz()),
                             "stop_o": iso(stop_o), "status": "trwa", "kod": None, "koniec": None, "pliki": [], "zatrzymanie": None}
        if kod != 0:
            with open(log_sciezka, "w", encoding="utf-8") as f:
                f.write(err + "\n")
            STAN["narzedzia"].update({"status": "zakonczony", "kod": 125, "koniec": iso(teraz())})
            zapisz_stan()
            return {"uruchomiono": False, "kod": 125, "blad": err[-500:]}
        zapisz_stan()
    threading.Thread(target=_nadzor_narzedzi, args=(nr, log_sciezka, stop_o), daemon=True).start()
    return {"uruchomiono": True, "stop_o": iso(stop_o)}


def narzedzia_stop(_p):
    if not kontener_istnieje(KONTENER_NARZEDZI):
        raise Odmowa("nie trwa żaden skan narzędziem sieciowym")
    with BLOKADA:
        if STAN.get("narzedzia"):
            STAN["narzedzia"]["zatrzymanie"] = "ręczne (panel)"
            zapisz_stan()
    kod, _, err = docker("stop", "-t", "10", KONTENER_NARZEDZI, timeout=60)
    return {"zatrzymano": kod == 0, "blad": err or None}


OBSLUGA = {
    "stan": stan, "zdrowie": zdrowie, "skan_start": skan_start, "skan_stop": skan_stop,
    "obraz_pobierz": obraz_pobierz, "obraz_wersja": obraz_wersja,
    "obraz_przelacz": obraz_przelacz, "obraz_powrot": obraz_powrot,
    "spis_start": spis_start, "spis_stop": spis_stop, "wcag_start": wcag_start, "wcag_stop": wcag_stop,
    "narzedzia_start": narzedzia_start, "narzedzia_stop": narzedzia_stop,
}


class Obsluga(socketserver.StreamRequestHandler):
    def handle(self):
        linia = self.rfile.readline(16384)
        try:
            zad = json.loads(linia.decode("utf-8"))
            pol = zad.get("polecenie")
            par = zad.get("parametry") or {}
            if pol not in OBSLUGA or not isinstance(par, dict):
                raise Odmowa("nieznane polecenie")
            # 1.1: instalacja w trybie „rejestr” (bez skanowania) – wykonawca nie uruchamia żadnych kontenerów
            if KONF.get("tryb") == "rejestr" and pol in TYLKO_SKANOWANIE:
                raise Odmowa("instalacja w trybie Rejestr: skanowanie, spis i badanie dostępności są wyłączone")
            if pol not in ("stan", "zdrowie"):
                LOG.info("polecenie %s %s", pol, json.dumps(par, ensure_ascii=False))
            odp = {"ok": True, "wynik": OBSLUGA[pol](par)}
        except Odmowa as e:
            LOG.warning("odmowa: %s", e)
            odp = {"ok": False, "blad": str(e)}
        except Exception as e:  # noqa: BLE001
            LOG.exception("błąd")
            odp = {"ok": False, "blad": "błąd wewnętrzny wykonawcy: %s" % type(e).__name__}
        self.wfile.write((json.dumps(odp, ensure_ascii=False) + "\n").encode("utf-8"))


class Serwer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def odtworz_stan():
    """Po restarcie wykonawcy: wczytaj stan i podłącz nadzór do trwającego kontenera."""
    sciezka = os.path.join(KONF["dane"], "run", "stan.json")
    if os.path.exists(sciezka):
        with open(sciezka, encoding="utf-8") as f:
            STAN.update(json.load(f))
    if STAN.get("aktualizacja") and STAN["aktualizacja"].get("status") == "trwa":
        STAN["aktualizacja"].update({"status": "przerwany", "blad": "restart wykonawcy"})
    sp = STAN.get("spis")
    if sp and sp.get("status") == "trwa":
        if kontener_istnieje(KONTENER_SPISU):
            sciezka_logu = os.path.join(KONF["dane"], "spisy", "spis-%d.log" % sp["spis"])
            threading.Thread(target=_nadzor_spisu, args=(sp["spis"], sciezka_logu, dt.datetime.fromisoformat(sp["stop_o"])),
                             daemon=True).start()
        else:
            sp.update({"status": "zakonczony", "kod": -1, "koniec": iso(teraz()), "zatrzymanie": "utracony po restarcie"})
    w = STAN.get("wcag")
    if w and w.get("status") == "trwa":
        if kontener_istnieje(KONTENER_WCAG):
            sciezka_logu = os.path.join(KONF["dane"], "dostepnosc", "badanie-%d.log" % w["badanie"])
            threading.Thread(target=_nadzor_wcag, args=(w["badanie"], sciezka_logu, dt.datetime.fromisoformat(w["stop_o"])),
                             daemon=True).start()
        else:
            w.update({"status": "zakonczony", "kod": -1, "koniec": iso(teraz()), "zatrzymanie": "utracony po restarcie"})
    n = STAN.get("narzedzia")
    if n and n.get("status") == "trwa":
        if kontener_istnieje(KONTENER_NARZEDZI):
            sciezka_logu = os.path.join(KONF["dane"], "narzedzia", "zadanie-%d.log" % n["zadanie"])
            threading.Thread(target=_nadzor_narzedzi, args=(n["zadanie"], sciezka_logu, dt.datetime.fromisoformat(n["stop_o"])),
                             daemon=True).start()
        else:
            n.update({"status": "zakonczony", "kod": -1, "koniec": iso(teraz()), "zatrzymanie": "utracony po restarcie"})
    s = STAN.get("skan")
    if s and s.get("status") == "trwa":
        if kontener_istnieje():
            if not _wez_wspolna():      # blokada przepadła z procesem; trwający skan dokończy się bez niej
                LOG.warning("przebieg %s trwa, ale blokadę wspólną trzyma inne zadanie", s["przebieg"])
            stop_o = dt.datetime.fromisoformat(s["stop_o"])
            threading.Thread(target=_nadzor, args=(s["przebieg"], s["log"], stop_o), daemon=True).start()
        else:
            s.update({"status": "zakonczony", "kod": -1, "koniec": iso(teraz()), "zatrzymanie": "utracony po restarcie"})
    zapisz_stan()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    konf = sys.argv[1] if len(sys.argv) > 1 else "/etc/gaptally-zap/wykonawca.json"
    with open(konf, encoding="utf-8") as f:
        KONF.update(json.load(f))
    for k in ("dane", "gniazdo", "siec", "obraz_repo", "etykieta", "dozwolone_cele", "max_minut"):
        if k not in KONF:
            sys.exit("brak klucza %s w konfiguracji" % k)
    for p in KONF["dozwolone_cele"]:
        if not re.match(r"^https?://[A-Za-z0-9.-]+(:\d+)?/([^?#]*/)?$", p):
            sys.exit("niepoprawny dozwolony cel: %s" % p)
    global DOCKER
    if KONF.get("silnik", "docker") not in ("docker", "podman"):
        sys.exit("silnik musi być docker albo podman")
    DOCKER = shutil.which(KONF.get("silnik", "docker")) or "/usr/bin/" + KONF.get("silnik", "docker")
    if not re.match(r"^\d{1,5}[mg]$", str(KONF.get("zap_pamiec", "4g"))):
        sys.exit("niepoprawne zap_pamiec (np. 4g)")
    if not 64 <= int(KONF.get("zap_procesy", 2048)) <= 65536:
        sys.exit("niepoprawne zap_procesy")
    if not re.match(r"^[A-Za-z0-9._-]{1,64}$", KONF.get("obraz_tag", "stable")):
        sys.exit("niepoprawny obraz_tag")
    if KONF.get("blokada_wspolna") is not None and not re.match(r"^/[A-Za-z0-9._/-]{1,200}$", str(KONF["blokada_wspolna"])):
        sys.exit("niepoprawna blokada_wspolna (ścieżka bezwzględna)")
    os.makedirs(os.path.join(KONF["dane"], "run"), exist_ok=True)
    os.makedirs(os.path.join(KONF["dane"], "przebiegi"), exist_ok=True)
    for s in KONF.get("spis_sieci", []):
        if s != "siec_skanera" and not re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", str(s)):
            sys.exit("niepoprawna sieć spisu: %s (CIDR albo siec_skanera)" % s)
    odtworz_stan()
    if os.path.exists(KONF["gniazdo"]):
        os.unlink(KONF["gniazdo"])
    os.umask(0o007)
    srv = Serwer(KONF["gniazdo"], Obsluga)
    LOG.info("wykonawca %s nasłuchuje na %s, dozwolone cele: %s", WERSJA, KONF["gniazdo"], KONF["dozwolone_cele"])
    srv.serve_forever()


if __name__ == "__main__":
    main()
