# SPDX-License-Identifier: AGPL-3.0-only
"""1.0.0-rc16: raporty innych skanerów w kształcie raportu JSON ZAP, żeby rejestr, porównanie, retest i eksport
działały bez zmian. SARIF 2.1.0 (GitHub code scanning, Semgrep, Trivy, CodeQL, Snyk…), Nuclei (JSON i JSONL)
oraz Burp Suite (eksport „Report selected issues” w XML).

Reguła w rejestrze dostaje przedrostek narzędzia (np. „semgrep:python.lang.security…”, „nuclei:CVE-2021-44228”,
„burp:2097920”), żeby pozycje różnych skanerów nie zlewały się w jedną."""
import base64
import json
import re


class BladRaportu(ValueError):
    pass


def t(v, maks=20000) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        v = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
    return v[:maks]


def _cwe(*teksty) -> str:
    for x in teksty:
        m = re.search(r"cwe[-_/ ]?0*(\d{1,5})", t(x), re.I)
        if m:
            return m.group(1)
    return ""


def _ryzyko_cvss(v) -> str | None:
    try:
        w = float(v)
    except (TypeError, ValueError):
        return None
    return "3" if w >= 7 else "2" if w >= 4 else "1" if w > 0 else "0"


def _dok(narzedzie: str, wersja: str, wygenerowano: str, strony: dict) -> dict:
    """strony: {cel: {klucz_alertu: alert}} -> raport JSON ZAP z polami @narzedzie i @narzedzie_nazwa."""
    dok = {"@version": t(wersja, 40), "@generated": t(wygenerowano, 60), "@narzedzie_nazwa": t(narzedzie, 60),
           "@narzedzie": t(("%s %s" % (narzedzie, wersja)).strip(), 120), "site": []}
    for cel, alerty in strony.items():
        lista = []
        for a in alerty.values():
            # klucz unikalności rejestru to (reguła, adres, metoda, parametr): powtórki w jednym miejscu numerujemy
            widziane = {}
            for i in a["instances"]:
                k = (i["uri"], i["method"], i["param"])
                if k in widziane:
                    widziane[k] += 1
                    i["param"] = t(("%s #%d" % (i["param"], widziane[k])).strip(), 4000)
                else:
                    widziane[k] = 1
            a["count"] = str(len(a["instances"]))
            lista.append(a)
        dok["site"].append({"@name": t(cel, 500), "@host": "", "@port": "", "@ssl": "", "alerts": lista})
    return dok


def _alert(plugin, nazwa, ryzyko, pewnosc, opis, rozwiazanie, odnosniki, cwe) -> dict:
    return {"pluginid": t(plugin, 300), "alertRef": "", "alert": t(nazwa, 300), "name": t(nazwa, 300),
            "riskcode": ryzyko if ryzyko in ("0", "1", "2", "3") else "0", "confidence": pewnosc,
            "desc": t(opis), "solution": t(rozwiazanie), "otherinfo": "", "reference": t(odnosniki),
            "cweid": t(cwe, 10), "wascid": "", "instances": []}


def _wystapienie(uri, metoda="", param="", dowod="", info="") -> dict:
    return {"uri": t(uri, 4000), "method": t(metoda, 20), "param": t(param, 4000), "attack": "",
            "evidence": t(dowod, 4000), "otherinfo": t(info, 4000)}


def _przedrostek(narzedzie: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", narzedzie.lower()).strip("-")[:30] or "sarif"


# ------------------------------------------------------------------ SARIF 2.1.0
POZIOM_SARIF = {"error": "3", "warning": "2", "note": "1", "none": "0"}


def z_sarif(dok: dict) -> dict:
    runs = dok.get("runs")
    if not isinstance(runs, list) or not runs:
        raise BladRaportu("Plik SARIF nie ma listy „runs”.")
    strony, narzedzia, wersje = {}, [], []
    for run in runs:
        if not isinstance(run, dict):
            raise BladRaportu("Niepoprawny element listy „runs”.")
        driver = ((run.get("tool") or {}).get("driver") or {})
        narzedzie = t(driver.get("name"), 60) or "SARIF"
        narzedzia.append(narzedzie)
        wersje.append(t(driver.get("semanticVersion") or driver.get("version"), 40))
        reguly = {}
        for zrodlo in [driver] + [e for e in ((run.get("tool") or {}).get("extensions") or []) if isinstance(e, dict)]:
            for r in zrodlo.get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    reguly[r["id"]] = r
        repo = next((v.get("repositoryUri") for v in run.get("versionControlProvenance") or [] if isinstance(v, dict)), None)
        cel = t(repo, 500) or narzedzie
        alerty = strony.setdefault(cel, {})
        lista_regul = driver.get("rules") or []
        for w in run.get("results") or []:
            if not isinstance(w, dict):
                continue
            rid = w.get("ruleId") or (w.get("rule") or {}).get("id")
            if rid is None and isinstance(w.get("ruleIndex"), int) and 0 <= w["ruleIndex"] < len(lista_regul):
                rid = lista_regul[w["ruleIndex"]].get("id")
            rid = t(rid, 250) or "bez-reguly"
            r = reguly.get(rid, {})
            wl = r.get("properties") or {}
            ryzyko = _ryzyko_cvss(wl.get("security-severity")) or POZIOM_SARIF.get(
                w.get("level") or (r.get("defaultConfiguration") or {}).get("level") or "warning", "2")
            tekst = t((w.get("message") or {}).get("text"), 4000)
            klucz = _przedrostek(narzedzie) + ":" + rid
            if klucz not in alerty:
                nazwa = ((r.get("shortDescription") or {}).get("text") or r.get("name") or rid)
                pomoc = (r.get("help") or {}).get("text") or ""
                alerty[klucz] = _alert(klucz, nazwa, ryzyko, "2",
                                       (r.get("fullDescription") or {}).get("text") or nazwa, pomoc,
                                       " ".join(x for x in (rid, t(r.get("helpUri"), 500)) if x),
                                       _cwe(*(wl.get("tags") or []), *(wl.get("cwe") if isinstance(wl.get("cwe"), list) else [wl.get("cwe")])))
            elif int(ryzyko) > int(alerty[klucz]["riskcode"]):
                alerty[klucz]["riskcode"] = ryzyko
            for loc in w.get("locations") or [{}]:
                fiz = (loc or {}).get("physicalLocation") or {}
                plik = t((fiz.get("artifactLocation") or {}).get("uri"), 3000)
                linia = (fiz.get("region") or {}).get("startLine")
                miejsce = ("%s:%s" % (plik, linia) if plik and linia else plik) or cel
                alerty[klucz]["instances"].append(_wystapienie(miejsce, dowod=tekst, info=tekst))
    nazwa = narzedzia[0] if len(set(narzedzia)) == 1 else "SARIF (%s)" % ", ".join(sorted(set(narzedzia)))[:100]
    return _dok(nazwa, wersje[0] if len(set(narzedzia)) == 1 else "", "", strony)


# ------------------------------------------------------------------ Nuclei
RYZYKO_NUCLEI = {"critical": "3", "high": "3", "medium": "2", "low": "1", "info": "0", "unknown": "0"}


def czy_nuclei(o) -> bool:
    return isinstance(o, dict) and "template-id" in o and isinstance(o.get("info"), dict)


def z_nuclei(wyniki: list) -> dict:
    strony, czas = {}, ""
    for w in wyniki:
        if not czy_nuclei(w):
            raise BladRaportu("Niepoprawny wynik Nuclei (brak „template-id” albo „info”).")
        info = w["info"]
        kl = info.get("classification") or {}
        host = t(w.get("host"), 500) or "nieznany cel"
        tid = t(w["template-id"], 250)
        klucz = "nuclei:" + tid
        alerty = strony.setdefault(host, {})
        cve = kl.get("cve-id") or []
        cve = cve if isinstance(cve, list) else [cve]
        if klucz not in alerty:
            ref = info.get("reference") or []
            ref = ref if isinstance(ref, list) else [ref]
            cwe = kl.get("cwe-id") or []
            alerty[klucz] = _alert(klucz, info.get("name") or tid, RYZYKO_NUCLEI.get(t(info.get("severity"), 20).lower(), "0"), "2",
                                   info.get("description") or info.get("name") or tid, info.get("remediation") or "",
                                   " ".join([tid] + [t(c, 40) for c in cve if c] + [t(x, 500) for x in ref if x]),
                                   _cwe(*(cwe if isinstance(cwe, list) else [cwe])))
        zadanie = t(w.get("request"), 200)
        metoda = zadanie.split(" ", 1)[0] if re.match(r"^[A-Z]{3,7} ", zadanie) else ""
        wyciag = w.get("extracted-results") or []
        alerty[klucz]["instances"].append(_wystapienie(
            w.get("matched-at") or w.get("url") or host, metoda, w.get("matcher-name") or "",
            ", ".join(t(x, 300) for x in wyciag) if isinstance(wyciag, list) else t(wyciag, 1000),
            " ".join(t(c, 40) for c in cve if c)))
        czas = max(czas, t(w.get("timestamp"), 40))
    if not strony:
        raise BladRaportu("Plik Nuclei nie zawiera wyników.")
    return _dok("Nuclei", "", czas, strony)


def wczytaj_jsonl(tekst: str) -> list | None:
    """JSONL Nuclei (jedna linia = jeden wynik); None, gdy to nie JSONL."""
    wyniki = []
    for linia in tekst.splitlines():
        if not linia.strip():
            continue
        try:
            wyniki.append(json.loads(linia))
        except json.JSONDecodeError:
            return None
    return wyniki if wyniki and all(czy_nuclei(w) for w in wyniki) else None


# ------------------------------------------------------------------ Burp Suite (XML)
RYZYKO_BURP = {"high": "3", "medium": "2", "low": "1", "information": "0", "info": "0"}
PEWNOSC_BURP = {"certain": "3", "firm": "2", "tentative": "1"}


def _bez_html(x: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", x or "")).strip()


def z_burp(korzen) -> dict:
    def tx(el, nazwa, maks=20000):
        x = el.find(nazwa)
        return ((x.text or "") if x is not None else "")[:maks]
    strony = {}
    for i in korzen.findall("issue"):
        host = tx(i, "host", 500).rstrip("/") or "nieznany cel"
        typ = tx(i, "type", 40) or tx(i, "name", 200)
        klucz = "burp:" + typ
        alerty = strony.setdefault(host, {})
        if klucz not in alerty:
            klas = tx(i, "vulnerabilityClassifications")
            alerty[klucz] = _alert(klucz, tx(i, "name", 300), RYZYKO_BURP.get(tx(i, "severity", 20).lower(), "0"),
                                   PEWNOSC_BURP.get(tx(i, "confidence", 20).lower(), "2"),
                                   _bez_html(tx(i, "issueBackground")) or tx(i, "name", 300),
                                   _bez_html(tx(i, "remediationBackground")),
                                   " ".join(re.findall(r'href="(https?://[^"]{1,400})"', tx(i, "references") + klas)), _cwe(klas))
        lokacja = tx(i, "location", 4000)
        m = re.search(r"\[([^\]]+?)\s+(?:URL |cookie |body |JSON |XML |multipart )?parameter\]", lokacja)
        metoda = ""
        zad = i.find("requestresponse/request")
        if zad is not None:
            metoda = (zad.get("method") or "")[:20]
            if not metoda and zad.text:
                try:
                    surowe = base64.b64decode(zad.text) if zad.get("base64") == "true" else zad.text.encode()
                    metoda = surowe[:10].split(b" ", 1)[0].decode("ascii", "ignore")[:20]
                except ValueError:
                    metoda = ""
        alerty[klucz]["instances"].append(_wystapienie(host + tx(i, "path", 3000), metoda, m.group(1) if m else "",
                                                       _bez_html(tx(i, "issueDetail"))[:4000]))
    return _dok("Burp Suite", korzen.get("burpVersion", ""), korzen.get("exportTime", ""), strony)


# ------------------------------------------------------------------ 1.2.0: Greenbone / OpenVAS (raport XML z GMP albo GSA, CSV Results)
ZAGROZENIE_GB = {"critical": "3", "high": "3", "medium": "2", "low": "1", "log": "0"}
POMIJANE_GB = ("false positive", "debug")
# wyniki NVT mówiące, że skan z poświadczeniami nie zalogował się na host (wtedy brak podatności niczego nie dowodzi)
RE_LOGOWANIE_GB = re.compile(r"(login|authentication|logon)\s+(failed|failure)|nieudane\s+logowanie", re.I)


def _pewnosc_qod(qod) -> str:
    try:
        q = int(float(qod))
    except (TypeError, ValueError):
        return "2"
    return "3" if q >= 70 else "2" if q >= 50 else "1"


def _tagi_gb(tekst: str) -> dict:
    """Pole <tags> NVT: „summary=…|insight=…|solution=…” -> słownik."""
    wynik = {}
    for kawalek in (tekst or "").split("|"):
        k, _, v = kawalek.partition("=")
        if k and v:
            wynik[k.strip()] = v.strip()
    return wynik


def _alert_gb(oid, nazwa, ryzyko, qod, tagi, rozw, odnosniki) -> dict:
    opis = "\n\n".join(x for x in (tagi.get("summary"), tagi.get("insight"), tagi.get("impact"), tagi.get("affected")) if x)
    return _alert("greenbone:" + (oid or nazwa), nazwa, ryzyko, _pewnosc_qod(qod), opis or nazwa, rozw or tagi.get("solution", ""),
                  odnosniki, _cwe(odnosniki))


def _ryzyko_gb(zagrozenie: str, wynik) -> str | None:
    z = (zagrozenie or "").strip().lower()
    if z in POMIJANE_GB:
        return None
    return ZAGROZENIE_GB.get(z) or _ryzyko_cvss(wynik) or "0"


def z_greenbone_xml(korzen) -> dict:
    """Raport XML Greenbone (get_reports_response, <report> z GSA albo zagnieżdżony <report>)."""
    rap = korzen.find("report") if korzen.tag == "get_reports_response" else korzen
    while rap is not None and rap.find("results") is None and rap.find("report") is not None:
        rap = rap.find("report")
    if rap is None or rap.find("results") is None:
        raise BladRaportu("Raport XML Greenbone nie zawiera wyników (<results>).")
    strony, bledy = {}, {}
    for r in rap.findall("results/result"):
        el_host = r.find("host")
        ip = t((el_host.text or "").strip() if el_host is not None else "", 300) or "nieznany host"
        nazwa_hosta = t(r.findtext("host/hostname") or "", 300)
        nvt = r.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        nazwa = t(r.findtext("name") or (nvt.findtext("name") if nvt is not None else "") or oid, 300)
        ryzyko = _ryzyko_gb(r.findtext("threat"), r.findtext("severity"))
        opis_wyniku = (r.findtext("description") or "").strip()
        if RE_LOGOWANIE_GB.search(nazwa + " " + opis_wyniku[:500]):
            bledy[ip] = "błąd logowania skanu z poświadczeniami (%s)" % nazwa[:120]
        if ryzyko is None:
            continue
        tagi = _tagi_gb(nvt.findtext("tags") if nvt is not None else "")
        odn = []
        if nvt is not None:
            odn += [x.get("id", "") for x in nvt.findall("refs/ref") if x.get("type") in ("cve", "url", "cert-bund", "dfn-cert")]
            odn += [c.strip() for c in (nvt.findtext("cve") or "").split(",") if c.strip() and c.strip() != "NOCVE"]
            odn += [x.strip()[4:] for x in (nvt.findtext("xref") or "").split(",") if x.strip().startswith("URL:")]
        klucz = "greenbone:" + (oid or nazwa)
        alerty = strony.setdefault(ip, {})
        if klucz not in alerty:
            rozw = (nvt.findtext("solution") if nvt is not None else "") or ""
            alerty[klucz] = _alert_gb(oid, nazwa, ryzyko, r.findtext("qod/value"), tagi, rozw.strip(), " ".join(o for o in odn if o))
        port = t(r.findtext("port") or "general", 60)
        info = "Wynik %s, QoD %s%%%s" % (r.findtext("severity") or "?", r.findtext("qod/value") or "?",
                                         ", host %s" % nazwa_hosta if nazwa_hosta else "")
        alerty[klucz]["instances"].append(_wystapienie("%s %s" % (ip, port), "", "", opis_wyniku[:4000], info))
    for e in rap.findall("errors/error"):
        el = e.find("host")
        ip = ((el.text or "").strip() if el is not None else "")[:300]
        if ip:
            bledy.setdefault(ip, "błąd skanu: %s" % t(e.findtext("description") or "bez opisu", 200))
    hosty = sorted({t((h.findtext("ip") or "").strip(), 300) for h in rap.findall("host")} - {""})
    status = (rap.findtext("scan_run_status") or "").strip()
    wersja = (korzen.findtext("gmp/version") or rap.findtext("gmp/version") or "").strip()
    dok = _dok("Greenbone", wersja, rap.findtext("scan_start") or rap.findtext("timestamp") or "", strony)
    if status and status.lower() not in ("done", "zakończony"):
        dok["@niepelny"] = "skan Greenbone w stanie „%s” (przerwany albo zatrzymany)" % t(status, 40)
    if hosty:
        dok["@hosty"] = hosty
    if bledy:
        dok["@hosty_bledy"] = bledy
    return dok


KOLUMNY_GB_CSV = {"IP", "Port", "NVT OID", "NVT Name"}


def czy_greenbone_csv(tekst: str) -> bool:
    pierwsza = tekst.lstrip("﻿").split("\n", 1)[0]
    return all(k in pierwsza for k in KOLUMNY_GB_CSV)


def z_greenbone_csv(tekst: str) -> dict:
    """Eksport „CSV Results” z Greenbone Security Assistant (bez stanu skanu: kompletność ocenia audytor)."""
    import csv
    import io
    czytnik = csv.DictReader(io.StringIO(tekst.lstrip("﻿")))
    if not KOLUMNY_GB_CSV <= set(czytnik.fieldnames or []):
        raise BladRaportu("Plik CSV nie jest eksportem wyników Greenbone (brak kolumn IP, Port, NVT OID, NVT Name).")
    strony, czasy, bledy = {}, [], {}
    for w in czytnik:
        g = lambda k, maks=20000: t((w.get(k) or "").strip(), maks)  # noqa: E731
        ip = g("IP", 300) or "nieznany host"
        nazwa = g("NVT Name", 300) or g("NVT OID", 120)
        if RE_LOGOWANIE_GB.search(nazwa + " " + g("Specific Result", 500)):
            bledy[ip] = "błąd logowania skanu z poświadczeniami (%s)" % nazwa[:120]
        ryzyko = _ryzyko_gb(g("Severity", 40), g("CVSS", 10))
        if ryzyko is None:
            continue
        if g("Timestamp", 40):
            czasy.append(g("Timestamp", 40))
        klucz = "greenbone:" + (g("NVT OID", 120) or nazwa)
        alerty = strony.setdefault(ip, {})
        if klucz not in alerty:
            odn = " ".join(x for x in (g("CVEs"), g("CERTs"), g("Other References")) if x)
            tagi = {"summary": g("Summary"), "insight": g("Vulnerability Insight"), "impact": g("Impact"),
                    "affected": g("Affected Software/OS")}
            alerty[klucz] = _alert_gb(g("NVT OID", 120), nazwa, ryzyko, g("QoD", 10), tagi, g("Solution"), odn)
        port = ("%s/%s" % (g("Port", 20), g("Port Protocol", 10))) if g("Port", 20) else "general/%s" % (g("Port Protocol", 10) or "tcp")
        info = "Wynik %s, QoD %s%%%s" % (g("CVSS", 10) or "?", g("QoD", 10) or "?",
                                         ", host %s" % g("Hostname", 300) if g("Hostname", 300) else "")
        alerty[klucz]["instances"].append(_wystapienie("%s %s" % (ip, port), "", "", g("Specific Result", 4000), info))
    if not strony and not bledy:
        raise BladRaportu("Eksport CSV Greenbone nie zawiera wyników.")
    dok = _dok("Greenbone", "", max(czasy) if czasy else "", strony)
    if bledy:
        dok["@hosty_bledy"] = bledy
    return dok
