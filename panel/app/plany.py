# SPDX-License-Identifier: AGPL-3.0-only
"""Zakres skanu: walidacja i zapis sekcji env do OBU planów Automation Framework.

Część `jobs` planów pochodzi z szablonów (bez zmian, z komentarzami). Panel generuje
tylko sekcję `env` – identyczną w obu plikach – i zawsze dopisuje obowiązkowe
wyłączenie '^(?!<dozwolony adres>).*'.
"""
import hashlib
import os
import re
from urllib.parse import urlsplit

import yaml

from .db import DANE

SZABLONY = os.path.join(os.path.dirname(__file__), "szablony_planow")
KONFIG = os.path.join(DANE, "konfig")
PLANY = ("pasywny", "aktywny")
KONTEKST = "zakres"
# maksymalny czas przebiegu z limitów zadań planu + start/raporty (README v1.1, rozdz. 3.4)
MAKS_MINUT = {"pasywny": 27, "aktywny": 92}
#: profile planów (0.5): ten sam podział pasywny/aktywny, inne zadania i limity czasu.
#: Każdy profil mieści się w twardych limitach wykonawcy (30/95 min).
PROFILE = {
    "standardowy": {"nazwa": "Standardowy", "plik": "",
                    "opis": "Crawler klasyczny i AJAX (po 10 min), analiza pasywna; w aktywnym skan do 60 min.",
                    "maks": {"pasywny": 27, "aktywny": 92}},
    "szybki": {"nazwa": "Szybki", "plik": "-szybki",
               "opis": "Tylko crawler klasyczny (3 min, głębokość 3), krótka analiza pasywna; w aktywnym skan do 15 min. "
                       "Do codziennej kontroli po wdrożeniu.",
               "maks": {"pasywny": 9, "aktywny": 27}},
    "api": {"nazwa": "API (OpenAPI)", "plik": "-api",
            "opis": "Import definicji OpenAPI celu zamiast crawlera, analiza pasywna; w aktywnym skan punktów API do 30 min.",
            "maks": {"pasywny": 10, "aktywny": 45}},
    "wlasny": {"nazwa": "Własny", "plik": "",
               "opis": "Ustawienia zapisane przy celu: crawlery, czasy, wątki, przerwa, siła ataku, próg i reguły skanu aktywnego, "
                       "w granicach sprawdzanych też przez wykonawcę.",
               "maks": {"pasywny": 27, "aktywny": 92}},
}
DOMYSLNY_PROFIL = "standardowy"
#: 0.14 profil własny: reguły zawsze wyłączone (w próbach L3 wysyłały żądania do katalogu głównego hosta poza
#: ścieżką w zakresie); wykonawca odrzuca skan aktywny bez nich
REGULY_ZAWSZE_WYLACZONE = (90034, 40028, 100043)
POZIOMY = ("low", "medium", "high")
WLASNY_DOMYSLNY = {"spider": True, "spider_min": 10, "spider_glebokosc": 5, "ajax": True, "ajax_min": 10, "pasywna_min": 5,
                   "aktywny_min": 60, "regula_min": 5, "watki": 2, "opoznienie_ms": 100, "sila": "medium", "prog": "medium",
                   "reguly": []}
#: (pole, najmniej, najwięcej, opis do komunikatu)
GRANICE_WLASNEGO = (("spider_min", 1, 10, "czas crawlera klasycznego (min)"), ("spider_glebokosc", 1, 10, "głębokość crawlera"),
                    ("ajax_min", 1, 10, "czas crawlera AJAX (min)"), ("pasywna_min", 1, 5, "czas analizy pasywnej (min)"),
                    ("aktywny_min", 5, 60, "czas skanu aktywnego (min)"), ("regula_min", 1, 10, "czas jednej reguły (min)"),
                    ("watki", 1, 4, "wątki na host"), ("opoznienie_ms", 0, 1000, "przerwa między żądaniami (ms)"))
MAKS_REGUL = 50
ZAPAS_MINUT = 15
RE_HOST = re.compile(r"^[A-Za-z0-9.-]+$")


class BladZakresu(ValueError):
    pass


def esc_url(prefiks: str) -> str:
    """Escapowanie znaków specjalnych regex (zgodne z Javą i Pythonem)."""
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", prefiks)


def _sprawdz_url(u: str, pole: str):
    if any(c in u for c in "'\"\n\r\t <>\\"):
        raise BladZakresu("%s zawiera niedozwolone znaki." % pole)
    cz = urlsplit(u)
    if cz.scheme not in ("http", "https"):
        raise BladZakresu("%s musi zaczynać się od http:// lub https://." % pole)
    if not cz.hostname or not RE_HOST.match(cz.hostname):
        raise BladZakresu("%s: niepoprawna nazwa hosta." % pole)
    if cz.query or cz.fragment:
        raise BladZakresu("%s nie może zawierać parametrów zapytania ani fragmentu (#)." % pole)
    if not cz.path.endswith("/"):
        raise BladZakresu("%s musi kończyć się ukośnikiem / (adres katalogu)." % pole)


def sprawdz_cel_sieciowy(c: str):
    """1.5.0: cel autoryzacji skanerów sieciowych (Greenbone, naabu, testssl.sh): nazwa hosta, adres IP albo sieć CIDR
    (IPv4 najwyżej /16, IPv6 najwyżej /48). Nie dotyczy skanów ZAP, które wymagają adresu URL."""
    import ipaddress
    if not c or any(ch in c for ch in "'\"\n\r\t <>\\,;"):
        raise BladZakresu("Cel: podaj adres URL, nazwę hosta, adres IP albo sieć CIDR.")
    if "/" in c:
        try:
            s = ipaddress.ip_network(c, strict=True)
        except ValueError:
            raise BladZakresu("Cel: niepoprawna sieć CIDR (adres sieci i długość prefiksu, np. 10.20.0.0/24).")
        if s.prefixlen < (16 if s.version == 4 else 48):
            raise BladZakresu("Cel: sieć jest za duża (najwyżej /16 dla IPv4 i /48 dla IPv6).")
        return
    try:
        ipaddress.ip_address(c)
        return
    except ValueError:
        pass
    if not RE_HOST.match(c):
        raise BladZakresu("Cel: niepoprawna nazwa hosta.")


#: gotowe wyłączenia: (etykieta, wzorzec ścieżki po prefiksie). Wielkość liter: warianty wpisane wprost,
#: bo flagi (?i) w środku wzorca Java i Python traktują różnie.
SZABLONY_WYLACZEN = {
    "wylogowanie": ("Wylogowanie", r".*([Ll]ogout|[Ll]og-out|[Ss]ignout|[Ss]ign-out|[Ww]yloguj).*"),
    "usuwanie": ("Usuwanie danych", r".*([Dd]elete|[Rr]emove|[Dd]estroy|[Uu]sun|[Kk]asuj).*"),
    "haslo": ("Zmiana i reset hasła", r".*([Pp]assword|[Hh]aslo|[Rr]eset).*"),
}
RE_NAZWA = re.compile(r"^[A-Za-z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ ._-]{2,40}$")


def wylaczenia_z_szablonow(prefiks: str, klucze) -> list[str]:
    return ["^" + esc_url(prefiks) + SZABLONY_WYLACZEN[k][1] for k in SZABLONY_WYLACZEN if k in klucze]


def nazwa_celu(nazwa: str, url: str) -> str:
    nazwa = (nazwa or "").strip() or (urlsplit(url.strip()).hostname or "")
    if not RE_NAZWA.match(nazwa):
        raise BladZakresu("Nazwa celu: 2–40 znaków (litery, cyfry, spacja, . _ -).")
    return nazwa


def wylaczenie_ze_sciezki(prefiks: str, sciezka: str) -> str:
    """0.14: '/aplikacja/usun*' -> '^http://host:port/aplikacja/usun.*' (ścieżka na hoście zakresu; * = dowolny ciąg)."""
    cz = urlsplit(prefiks)
    if any(c in sciezka for c in " \t\\"):
        raise BladZakresu("Ścieżka wyłączenia %s zawiera spację albo ukośnik wsteczny." % sciezka)
    czesci = ("%s://%s%s" % (cz.scheme, cz.netloc, sciezka.rstrip("*"))).split("*")
    return "^" + ".*".join(esc_url(c) for c in czesci) + ".*"


def waliduj(url: str, prefiks: str, wylaczenia_tekst: str, szablony=()) -> dict:
    url, prefiks = url.strip(), (prefiks.strip() or url.strip())
    _sprawdz_url(url, "Adres startowy")
    _sprawdz_url(prefiks, "Dozwolony zakres")
    if not url.startswith(prefiks):
        raise BladZakresu("Adres startowy musi leżeć w dozwolonym zakresie (zaczynać się od niego).")
    dodatkowe = [w for w in wylaczenia_z_szablonow(prefiks, szablony) if w not in wylaczenia_tekst.splitlines()]
    if dodatkowe:
        wylaczenia_tekst = wylaczenia_tekst.rstrip("\n") + "\n" + "\n".join(dodatkowe)
    wyl = []
    for i, linia in enumerate(wylaczenia_tekst.splitlines(), 1):
        linia = linia.strip()
        if not linia:
            continue
        if "'" in linia:
            raise BladZakresu("Wyłączenie w linii %d zawiera apostrof." % i)
        if linia.startswith("/"):
            linia = wylaczenie_ze_sciezki(prefiks, linia)
        if not linia.startswith("^"):
            raise BladZakresu("Wyłączenie w linii %d musi zaczynać się od ^ (wyrażenie regularne od początku adresu)." % i)
        try:
            re.compile(linia)
        except re.error as e:
            raise BladZakresu("Wyłączenie w linii %d nie jest poprawnym wyrażeniem regularnym: %s." % (i, e))
        if re.match(linia, url):
            raise BladZakresu("Wyłączenie w linii %d wyklucza adres startowy." % i)
        wyl.append(linia)
    straz = "^(?!%s).*" % esc_url(prefiks)
    if straz in wyl:
        wyl.remove(straz)
    return {
        "url": url, "prefiks": prefiks, "wylaczenia": wyl,
        "include": "^%s.*" % esc_url(prefiks), "straz": straz,
    }


UZYTKOWNIK = "gtz"  # nazwa użytkownika w planie; dane logowania wstawia wykonawca ze zmiennych środowiska


def profil_lub_domyslny(profil) -> str:
    return profil if profil in PROFILE else DOMYSLNY_PROFIL


def maks_minut(plan: str, profil: str | None = None) -> int:
    return PROFILE[profil_lub_domyslny(profil)]["maks"][plan]


def profile_celu(z) -> list[str]:
    """Profile dostępne dla celu (API tylko z adresem definicji, własny tylko z zapisanymi ustawieniami)."""
    return [k for k in PROFILE if (k != "api" or (z and z["api_url"])) and (k != "wlasny" or (z and _pole(z, "wlasny")))]


def _pole(z, nazwa):
    try:
        return z[nazwa]
    except (KeyError, IndexError):
        return None


def minuty_wlasnego(w: dict) -> dict:
    """Najdłuższy czas przebiegu profilu własnego z limitów zadań (+2 min na start i raporty)."""
    pas = (w["spider_min"] if w["spider"] else 0) + (w["ajax_min"] if w["ajax"] else 0) + w["pasywna_min"] + 2
    return {"pasywny": pas, "aktywny": pas + w["aktywny_min"] + 5}


def waliduj_wlasny(pola: dict) -> dict:
    """Ustawienia profilu własnego z formularza (albo JSON) -> słownik w granicach; BladZakresu przy błędzie."""
    w = dict(WLASNY_DOMYSLNY)
    w["spider"] = pola.get("spider") in (True, "1", "on")
    w["ajax"] = pola.get("ajax") in (True, "1", "on")
    for pole, od, do, opis in GRANICE_WLASNEGO:
        try:
            w[pole] = int(pola.get(pole, w[pole]))
        except (TypeError, ValueError):
            raise BladZakresu("Podaj liczbę: %s." % opis)
        if not od <= w[pole] <= do:
            raise BladZakresu("Dozwolone %s: od %d do %d." % (opis, od, do))
    for pole, opis in (("sila", "siła ataku"), ("prog", "próg alertów")):
        w[pole] = str(pola.get(pole) or w[pole]).lower()
        if w[pole] not in POZIOMY:
            raise BladZakresu("Dozwolona %s: low, medium albo high." % opis)
    if not (w["spider"] or w["ajax"]):
        raise BladZakresu("Włącz co najmniej jeden crawler (klasyczny albo AJAX).")
    reguly, widziane = [], set()
    tekst = pola.get("reguly", "")
    linie = tekst if isinstance(tekst, list) else str(tekst).splitlines()
    for nr, linia in enumerate(linie, 1):
        if isinstance(linia, dict):
            czesci = [str(linia.get("id", "")), str(linia.get("prog", ""))] + ([str(linia["sila"])] if linia.get("sila") else [])
        else:
            czesci = linia.split("#", 1)[0].split()
        if not czesci:
            continue
        if not czesci[0].isdigit() or not 1 <= int(czesci[0]) <= 999999 or len(czesci) not in (2, 3):
            raise BladZakresu("Reguła w wierszu %d: zapis „<identyfikator> <próg off|low|medium|high> [siła low|medium|high]”." % nr)
        rid, prog = int(czesci[0]), czesci[1].lower()
        sila = czesci[2].lower() if len(czesci) == 3 else None
        if prog not in ("off",) + POZIOMY or (sila and sila not in POZIOMY):
            raise BladZakresu("Reguła %d: próg off, low, medium albo high; siła low, medium albo high." % rid)
        if rid in REGULY_ZAWSZE_WYLACZONE and prog != "off":
            raise BladZakresu("Reguła %d jest zawsze wyłączona: wysyła żądania do katalogu głównego hosta poza zakresem." % rid)
        if rid in widziane:
            raise BladZakresu("Reguła %d wpisana dwa razy." % rid)
        widziane.add(rid)
        reguly.append({"id": rid, "prog": prog, **({"sila": sila} if sila else {})})
    if len(reguly) > MAKS_REGUL:
        raise BladZakresu("Najwyżej %d reguł w profilu własnym." % MAKS_REGUL)
    w["reguly"] = reguly
    m = minuty_wlasnego(w)
    for plan, mm in m.items():
        if mm > PROFILE["wlasny"]["maks"][plan]:
            raise BladZakresu("Przebieg %s trwałby do %d min, a limit to %d min. Skróć czasy zadań."
                              % (plan, mm, PROFILE["wlasny"]["maks"][plan]))
    return w


def reguly_tekst(w: dict | None) -> str:
    return "\n".join("%d %s%s" % (r["id"], r["prog"], " " + r["sila"] if r.get("sila") else "") for r in (w or {}).get("reguly", []))


def _zastosuj_wlasny(tekst: str, plan: str, w: dict) -> str:
    """Plan standardowy przerobiony według ustawień profilu własnego (bez komentarzy szablonu)."""
    dok = yaml.safe_load(tekst)
    zadania, czekanie = [], 0
    for j in dok["jobs"]:
        par = j.setdefault("parameters", {})
        if j["type"] == "spider":
            if not w["spider"]:
                continue
            par.update(maxDuration=w["spider_min"], maxDepth=w["spider_glebokosc"])
        elif j["type"] == "spiderAjax":
            if not w["ajax"]:
                continue
            par["maxDuration"] = w["ajax_min"]
        elif j["type"] == "passiveScan-wait":
            czekanie += 1
            if czekanie == 1:
                par["maxDuration"] = w["pasywna_min"]
        elif j["type"] == "activeScan":
            par.update(maxScanDurationInMins=w["aktywny_min"], maxRuleDurationInMins=w["regula_min"],
                       threadPerHost=w["watki"], delayInMs=w["opoznienie_ms"])
            reguly = [{"id": r, "threshold": "off"} for r in REGULY_ZAWSZE_WYLACZONE]
            reguly += [{"id": r["id"], "threshold": r["prog"], **({"strength": r["sila"]} if r.get("sila") else {})}
                       for r in w["reguly"] if r["id"] not in REGULY_ZAWSZE_WYLACZONE]
            j["policyDefinition"] = {"defaultStrength": w["sila"], "defaultThreshold": w["prog"], "rules": reguly}
        elif j["type"] == "report":
            par["reportTitle"] = "ZAP – przebieg %s (GapTally, profil własny)" % plan
        zadania.append(j)
    dok["jobs"] = zadania
    naglowek = ("# ZAP Automation Framework – przebieg %s, PROFIL WŁASNY celu (wygenerował GapTally ZAP Panel).\n"
                "# Zadania i limity z ustawień celu; reguły %s zawsze wyłączone. Nie edytować ręcznie.\n"
                % (plan.upper(), ", ".join(map(str, REGULY_ZAWSZE_WYLACZONE))))
    return naglowek + yaml.safe_dump(dok, allow_unicode=True, sort_keys=False, width=1000)


def waliduj_api(z: dict, api_url: str) -> str | None:
    """Adres definicji OpenAPI: w dozwolonym zakresie i nie wyłączony (ZAP pobiera go w kontekście celu)."""
    api_url = (api_url or "").strip()
    if not api_url:
        return None
    if any(c in api_url for c in "'\"\n\r\t <>\\#") or "${" in api_url:
        raise BladZakresu("Adres definicji OpenAPI zawiera niedozwolone znaki.")
    cz = urlsplit(api_url)
    if cz.scheme not in ("http", "https") or not cz.hostname or not RE_HOST.match(cz.hostname):
        raise BladZakresu("Adres definicji OpenAPI musi być pełnym adresem http(s).")
    if not api_url.startswith(z["prefiks"]):
        raise BladZakresu("Adres definicji OpenAPI musi leżeć w dozwolonym zakresie (%s)." % z["prefiks"])
    for w in z["wylaczenia"]:
        if re.match(w, api_url):
            raise BladZakresu("Adres definicji OpenAPI jest wyłączony wzorcem %s." % w)
    return api_url


def reguly_wylaczone(tekst: str) -> list[int]:
    """1.3.0: reguły skanu aktywnego wyłączone w planie (próg off); zapisywane z przebiegiem, żeby retest wiedział,
    których testów skan nie wykonał."""
    wynik = set()
    for j in yaml.safe_load(tekst).get("jobs") or []:
        if j.get("type") == "activeScan":
            for reg in ((j.get("policyDefinition") or {}).get("rules") or []):
                if str(reg.get("threshold", "")).lower() == "off" and str(reg.get("id", "")).isdigit():
                    wynik.add(int(reg["id"]))
    return sorted(wynik)


def zadania(tekst: str) -> list[str]:
    """Kolejność zadań planu (do postępu i oceny przebiegu)."""
    return [j.get("type") for j in (yaml.safe_load(tekst).get("jobs") or [])]


def waliduj_logowanie(z: dict, strona: str, wysylka: str, tresc: str, zalogowany: str, wylogowany: str) -> dict | None:
    """Logowanie formularzem do badanej aplikacji. Panel zna tylko adresy i wzorce; login i hasło
    trzyma wykonawca na hoście i przekazuje kontenerowi ZAP jako ${GTZ_LOGIN} / ${GTZ_HASLO}."""
    strona, wysylka, tresc = strona.strip(), wysylka.strip(), tresc.strip()
    zalogowany, wylogowany = zalogowany.strip(), wylogowany.strip()
    if not (strona or wysylka or tresc or zalogowany or wylogowany):
        return None
    for adres, pole in ((strona, "Strona logowania"), (wysylka or strona, "Adres wysyłki formularza")):
        if any(c in adres for c in "'\"\n\r\t <>\\#"):
            raise BladZakresu("%s zawiera niedozwolone znaki." % pole)
        if not adres.startswith(z["prefiks"]):
            raise BladZakresu("%s musi leżeć w dozwolonym zakresie (%s)." % (pole, z["prefiks"]))
        for w in z["wylaczenia"]:
            if re.match(w, adres):
                raise BladZakresu("%s jest wyłączona wzorcem %s – ZAP nie mógłby się zalogować." % (pole, w))
    if "{%username%}" not in tresc or "{%password%}" not in tresc:
        raise BladZakresu("Treść żądania logowania musi zawierać {%username%} i {%password%}, "
                          "np. login={%username%}&haslo={%password%}.")
    if any(c in tresc for c in "'\"\n\r\\") or "${" in tresc:
        raise BladZakresu("Treść żądania logowania zawiera niedozwolone znaki.")
    if not (zalogowany or wylogowany):
        raise BladZakresu("Podaj wzorzec strony po zalogowaniu albo po wylogowaniu (np. Wyloguj), "
                          "aby ZAP wiedział, czy sesja trwa.")
    for w, pole in ((zalogowany, "Wzorzec zalogowania"), (wylogowany, "Wzorzec wylogowania")):
        if w:
            if any(c in w for c in "'\n\r") or "${" in w:
                raise BladZakresu("%s zawiera niedozwolone znaki." % pole)
            try:
                re.compile(w)
            except re.error as e:
                raise BladZakresu("%s nie jest poprawnym wyrażeniem regularnym: %s." % (pole, e))
    return {"strona": strona, "wysylka": wysylka or strona, "tresc": tresc,
            "zalogowany": zalogowany, "wylogowany": wylogowany}


def _env_yaml(z: dict) -> str:
    q = lambda s: "'" + s + "'"  # noqa: E731 – wartości sprawdzone: bez apostrofów
    linie = [
        "env:",
        "  contexts:",
        '    - name: "%s"' % KONTEKST,
        "      urls:",
        '        - "%s"' % z["url"],
        "      includePaths:",
        "        - " + q(z["include"]),
        "      excludePaths:",
    ]
    for w in z["wylaczenia"]:
        linie.append("        - " + q(w))
    linie += [
        "        # Obowiązkowe (dopisuje panel): wszystko spoza dozwolonego adresu jest wyłączone.",
        "        - " + q(z["straz"]),
    ]
    lg = z.get("logowanie")
    if lg:
        linie += [
            "      authentication:",
            '        method: "form"',
            "        parameters:",
            "          loginPageUrl: " + q(lg["strona"]),
            "          loginRequestUrl: " + q(lg["wysylka"]),
            "          loginRequestBody: " + q(lg["tresc"]),
            "        verification:",
            '          method: "response"',
        ]
        if lg["zalogowany"]:
            linie.append("          loggedInRegex: " + q(lg["zalogowany"]))
        if lg["wylogowany"]:
            linie.append("          loggedOutRegex: " + q(lg["wylogowany"]))
        linie += [
            "      sessionManagement:",
            '        method: "cookie"',
            "      users:",
            '        - name: "%s"' % UZYTKOWNIK,
            "          credentials:",
            "            # wartości wstawia wykonawca z pliku na hoście; panel ich nie zna",
            '            username: "${GTZ_LOGIN}"',
            '            password: "${GTZ_HASLO}"',
        ]
    linie += [
        "  parameters:",
        "    failOnError: true",
        "    failOnWarning: false",
        "    progressToStdout: true",
    ]
    return "\n".join(linie) + "\n"


def zbuduj(plan: str, z: dict, profil: str | None = None) -> str:
    profil = profil_lub_domyslny(profil)
    if profil == "wlasny":
        if not z.get("wlasny"):
            raise BladZakresu("Profil własny wymaga zapisanych ustawień przy celu.")
        return _zastosuj_wlasny(zbuduj(plan, z, DOMYSLNY_PROFIL), plan, z["wlasny"])
    with open(os.path.join(SZABLONY, "plan-%s%s.szablon.yaml" % (plan, PROFILE[profil]["plik"])), encoding="utf-8") as f:
        szablon = f.read()
    if "{{ENV}}" not in szablon:
        raise RuntimeError("szablon planu bez znacznika {{ENV}}")
    tekst = szablon.replace("{{ENV}}\n", _env_yaml(z))
    if profil == "api":
        if not z.get("api_url"):
            raise BladZakresu("Profil API wymaga adresu definicji OpenAPI w zakresie celu.")
        cz = urlsplit(z["prefiks"])
        # ZAP kieruje żądania z definicji na host celu (nie na serwery wpisane w definicji)
        tekst = tekst.replace("{{API_URL}}", z["api_url"]).replace("{{CEL_HOST}}", "%s://%s" % (cz.scheme, cz.netloc))
    if z.get("logowanie"):
        # crawlery i skan aktywny działają jako zalogowany użytkownik
        tekst = tekst.replace('      context: "%s"\n' % KONTEKST,
                              '      context: "%s"\n      user: "%s"\n' % (KONTEKST, UZYTKOWNIK))
    return tekst


def sha(tekst: str) -> str:
    return hashlib.sha256(tekst.encode("utf-8")).hexdigest()


def zapisz(z: dict, profil: str | None = None) -> dict:
    """Zapis obu planów (atomowo) i kontrola: poprawny YAML, identyczne env."""
    teksty = {p: zbuduj(p, z, profil) for p in PLANY}
    envy = [yaml.safe_load(t)["env"] for t in teksty.values()]
    if envy[0] != envy[1]:
        raise RuntimeError("sekcje env planów różnią się")
    for t in teksty.values():
        dok = yaml.safe_load(t)
        if any(j.get("type") == "script" for j in dok["jobs"]):
            raise RuntimeError("zadanie script w planie")
    os.makedirs(KONFIG, exist_ok=True)
    for p, t in teksty.items():
        sciezka = os.path.join(KONFIG, "plan-%s.yaml" % p)
        tmp = sciezka + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(t)
        os.chmod(tmp, 0o640)
        os.replace(tmp, sciezka)
    return {p: sha(t) for p, t in teksty.items()}


def odczytaj() -> dict:
    """Stan plików na dysku: env obu planów, sumy i zgodność."""
    wynik = {"pliki": {}, "zgodne": False}
    envy = []
    for p in PLANY:
        sciezka = os.path.join(KONFIG, "plan-%s.yaml" % p)
        if not os.path.exists(sciezka):
            wynik["pliki"][p] = None
            continue
        with open(sciezka, encoding="utf-8") as f:
            t = f.read()
        try:
            env = yaml.safe_load(t).get("env")
        except Exception:  # noqa: BLE001
            env = None
        envy.append(env)
        wynik["pliki"][p] = {"sha": sha(t), "tekst": t}
    wynik["zgodne"] = len(envy) == 2 and envy[0] == envy[1] and envy[0] is not None
    return wynik
