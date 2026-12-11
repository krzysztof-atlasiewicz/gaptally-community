#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SBOM (CycloneDX 1.6, JSON) obrazu panelu: pakiety Pythona z interpretera obrazu, obraz bazowy i obraz ZAP.
# Użycie: tools/sbom.sh <obraz> <plik-wyjściowy>   np. tools/sbom.sh gaptally-panel:0.14.0 sbom/gaptally-panel-0.14.0.cdx.json
# Silnik: docker albo podman (zmienna SILNIK, domyślnie docker). Narzędzie cyclonedx-py działa w osobnym venv
# w kontenerze tymczasowym, więc nie trafia do listy komponentów.
set -euo pipefail
obraz=${1:?obraz}; wyjscie=${2:?plik wyjściowy}
silnik=${SILNIK:-docker}
mkdir -p "$(dirname "$wyjscie")"
"$silnik" run --rm -u 0 --entrypoint sh "$obraz" -c '
  python -m venv /tmp/sbom >/dev/null && /tmp/sbom/bin/pip install -q cyclonedx-bom==9.0.2 >/dev/null &&
  /tmp/sbom/bin/cyclonedx-py environment --spec-version 1.6 --output-format JSON --output-reproducible \
    --mc-type application /usr/local/bin/python' > "$wyjscie.tmp"
# obraz bazowy i skaner ZAP jako komponenty zewnętrzne (ZAP: osobny obraz pobierany przy instalacji, przypięty sumą)
python3 - "$wyjscie.tmp" "$wyjscie" "$obraz" <<'PY'
import json, re, subprocess, sys
src, dst, obraz = sys.argv[1:4]
b = json.load(open(src))
dockerfile = open("panel/Dockerfile").read()
baza = re.search(r"^FROM\s+(\S+)", dockerfile, re.M).group(1)
gaptally = open("deploy/gaptally").read()
zap = re.search(r'OBRAZ_ZAP="\$\{GTZ_OBRAZ_ZAP:-([^}]+)\}"', gaptally).group(1)
wersja = re.search(r'^WERSJA = "([^"]+)"', open("panel/app/wersja.py").read(), re.M).group(1)
b["metadata"]["component"] = {"type": "application", "bom-ref": "gaptally-zap-panel", "name": "gaptally-zap-panel",
                              "version": wersja, "description": "GapTally ZAP Panel (obraz panelu)"}
b.setdefault("components", []).extend([
    {"type": "container", "bom-ref": "obraz-bazowy", "name": baza.split(":")[0], "version": baza.split(":")[1] if ":" in baza else "",
     "description": "obraz bazowy panelu"},
    {"type": "container", "bom-ref": "zaproxy", "name": "ghcr.io/zaproxy/zaproxy", "version": zap.split("@")[1],
     "description": "skaner OWASP ZAP (osobny kontener, pobierany przy instalacji)",
     "licenses": [{"license": {"id": "Apache-2.0"}}]},
])
json.dump(b, open(dst, "w"), indent=2, ensure_ascii=False)
print("SBOM: %d komponentów -> %s" % (len(b["components"]), dst))
PY
rm -f "$wyjscie.tmp"
