#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# GapTally ZAP Panel – instalacja prototypu na serwerze z Dockerem (Oracle Linux 9 / RHEL / Debian).
# Uruchamiać z katalogu kompletu: sudo ./deploy/instaluj.sh <konto-wykonawcy>
#   GTZ_SILNIK=docker (domyślnie): konto wykonawcy w grupie docker.
#   GTZ_SILNIK=podman: wykonawca i skaner ZAP w Podmanie bez roota na osobnym koncie systemowym (tworzonym, gdy brak),
#                      konto bez grupy docker; panel i usługi laboratoryjne panelu nadal w Dockerze.
# Nie dotyka innych kontenerów ani katalogów. Panel nasłuchuje tylko na 127.0.0.1:${PORT}.
set -euo pipefail
KONTO="${1:?podaj konto systemowe wykonawcy}"
SILNIK="${GTZ_SILNIK:-docker}"
PORT="${GTZ_PORT:-8095}"
BAZA=/opt/gaptally-zap
OBRAZ_ZAP="${GTZ_OBRAZ_ZAP:-ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c}"
if [ "$SILNIK" = podman ]; then
  command -v podman >/dev/null || { echo "brak programu podman"; exit 1; }
  id "$KONTO" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/var/lib/$KONTO" --shell /sbin/nologin "$KONTO"
  if grep -qw docker <<<"$(id -nG "$KONTO")"; then echo "w trybie podman konto $KONTO nie może należeć do grupy docker"; exit 1; fi
  if ! grep -q "^$KONTO:" /etc/subuid; then
    OD=$(awk -F: 'BEGIN{m=200000} {e=$2+$3; if (e>m) m=e} END{print m}' /etc/subuid /etc/subgid)
    usermod --add-subuids "$OD-$((OD + 65535))" --add-subgids "$OD-$((OD + 65535))" "$KONTO"
  fi
  loginctl enable-linger "$KONTO"
  UIDK=$(id -u "$KONTO"); GIDK=$(id -g "$KONTO"); DOMK=$(getent passwd "$KONTO" | cut -d: -f6)
  for _ in $(seq 30); do [ -S "/run/user/$UIDK/bus" ] && break; sleep 1; done
  S() { (cd / && runuser -u "$KONTO" -- env XDG_RUNTIME_DIR="/run/user/$UIDK" \
         DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDK/bus" podman "$@"); }
  # kontenery z --restart wracają po restarcie serwera
  (cd / && runuser -u "$KONTO" -- env XDG_RUNTIME_DIR="/run/user/$UIDK" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDK/bus" \
     systemctl --user enable podman-restart.service >/dev/null 2>&1) || true
else
  UIDK=$(id -u "$KONTO"); GIDK=$(id -g "$KONTO")
  grep -qw docker <<<"$(id -nG "$KONTO")" || { echo "konto $KONTO nie jest w grupie docker"; exit 1; }
  S() { docker "$@"; }
fi

install -d -m 0750 -o "$KONTO" -g "$GIDK" $BAZA $BAZA/dane $BAZA/run $BAZA/wykonawca
install -d -m 0750 -o "$KONTO" -g "$GIDK" $BAZA/dane/{konfig,raporty,przebiegi,kopie}
install -m 0750 -o "$KONTO" -g "$GIDK" wykonawca/wykonawca.py $BAZA/wykonawca/
# zmiana konta lub silnika: dane, raporty i gniazdo należą do konta wykonawcy (panel działa z tym samym UID)
chown -R "$KONTO:$GIDK" $BAZA/dane $BAZA/run
install -d -m 0755 /etc/gaptally-zap
[ -f /etc/gaptally-zap/wykonawca.json ] || install -m 0644 wykonawca/wykonawca.json.przyklad /etc/gaptally-zap/wykonawca.json
python3 - "$SILNIK" <<'PY'
import json, sys
p = "/etc/gaptally-zap/wykonawca.json"
k = json.load(open(p, encoding="utf-8"))
k["silnik"] = sys.argv[1]
json.dump(k, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
JEDN=/etc/systemd/system/gaptally-wykonawca.service
sed "s/^User=.*/User=$KONTO/" wykonawca/gaptally-wykonawca.service > $JEDN
if [ "$SILNIK" = podman ]; then
  # Podman bez roota: menedżer użytkownika (linger) zamiast docker.service; newuidmap wymaga zezwolenia na
  # podniesienie uprawnień (NoNewPrivileges=no), konto i tak nie ma uprawnień roota ani dostępu do Dockera
  sed -i -e "s/^After=docker.service/After=user@$UIDK.service network-online.target/" -e "s/^Requires=docker.service/Wants=user@$UIDK.service/" \
    -e "s/^Group=.*/Group=$GIDK/" -e "s/^NoNewPrivileges=yes/NoNewPrivileges=no/" \
    -e "s#^ReadWritePaths=.*#& $DOMK#" \
    -e "s#^ExecStart=#Environment=XDG_RUNTIME_DIR=/run/user/$UIDK DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$UIDK/bus\nExecStart=#" $JEDN
  # ProtectHome=yes ukrywa też /run/user: katalogi domowe zastępuje pusty tmpfs, a do środka wraca tylko katalog
  # uruchomieniowy konta wykonawcy (gniazdo Podmana) i jego katalog domowy, jeśli leży w /home
  sed -i "s#^ProtectHome=yes#ProtectHome=tmpfs\nBindPaths=/run/user/$UIDK#" $JEDN
  case "$DOMK" in /home/*|/root*) sed -i "s#^BindPaths=.*#& $DOMK#" $JEDN ;; esac
else
  sed -i "s#^ExecStart=#Environment=DOCKER_CONFIG=$BAZA/run/docker\nExecStart=#" $JEDN
fi

# obraz ZAP: lokalna etykieta bieżącej wersji (bez pobierania, jeśli obraz już jest)
S image inspect "$OBRAZ_ZAP" >/dev/null 2>&1 || S pull "$OBRAZ_ZAP"
S image inspect gaptally-zap:biezacy >/dev/null 2>&1 || S tag "$OBRAZ_ZAP" gaptally-zap:biezacy

# izolowana sieć laboratoryjna (bez wyjścia do Internetu) i cel laboratoryjny – w silniku wykonawcy
docker build -t gaptally-panel:0.11.0 -f panel/Dockerfile .
if [ "$SILNIK" = podman ]; then
  docker rm -f gtz-lab-cel >/dev/null 2>&1 || true
  docker save gaptally-panel:0.11.0 | S load -q >/dev/null
fi
S network inspect gtz-lab >/dev/null 2>&1 || S network create --internal gtz-lab
S rm -f gtz-lab-cel >/dev/null 2>&1 || true
S run -d --name gtz-lab-cel --restart unless-stopped --no-healthcheck --network gtz-lab --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 128m gaptally-panel:0.11.0 python -u lab/cel.py
# laboratoryjny odbiornik poczty (powiadomienia e-mail w teście; nic nie wysyła dalej): GTZ_LAB_POCZTA=0 wyłącza
if [ "${GTZ_LAB_POCZTA:-1}" = 1 ]; then
  docker network inspect gtz-lab-poczta >/dev/null 2>&1 || docker network create --internal gtz-lab-poczta
  docker rm -f gtz-lab-poczta >/dev/null 2>&1 || true
  docker run -d --name gtz-lab-poczta --restart unless-stopped --no-healthcheck --network gtz-lab-poczta --read-only \
    --cap-drop ALL --security-opt no-new-privileges --memory 64m gaptally-panel:0.11.0 python -u lab/poczta.py 2525
fi

# laboratoryjny odbiornik webhooków i atrapa API Jira (test integracji; nic nie wysyła dalej): GTZ_LAB_HAK=0 wyłącza
if [ "${GTZ_LAB_HAK:-1}" = 1 ]; then
  docker network inspect gtz-lab-hak >/dev/null 2>&1 || docker network create --internal gtz-lab-hak
  docker rm -f gtz-lab-hak >/dev/null 2>&1 || true
  docker run -d --name gtz-lab-hak --restart unless-stopped --no-healthcheck --network gtz-lab-hak --read-only     --cap-drop ALL --security-opt no-new-privileges --memory 64m gaptally-panel:0.11.0 python -u lab/hak.py 8080
fi

# laboratoryjny dostawca tożsamości OpenID Connect (test logowania SSO): GTZ_LAB_IDP=0 wyłącza.
# Port tylko na 127.0.0.1 serwera (przeglądarka przez tunel SSH: -L 8096:127.0.0.1:8096); panel łączy się po nazwie gtz-lab-idp.
IDP_PORT="${GTZ_LAB_IDP_PORT:-8096}"
if [ "${GTZ_LAB_IDP:-1}" = 1 ]; then
  docker network inspect gtz-lab-idp >/dev/null 2>&1 || docker network create gtz-lab-idp
  [ -f /etc/gaptally-zap/lab-idp.sekret ] || (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > /etc/gaptally-zap/lab-idp.sekret)
  docker rm -f gtz-lab-idp >/dev/null 2>&1 || true
  docker run -d --name gtz-lab-idp --restart unless-stopped --no-healthcheck --network gtz-lab-idp --read-only \
    --cap-drop ALL --security-opt no-new-privileges --memory 96m -p 127.0.0.1:${IDP_PORT}:8080 \
    -e IDP_ISSUER=http://gtz-lab-idp:8080 -e IDP_PUBLICZNY="http://127.0.0.1:${IDP_PORT}" -e IDP_KLIENT=gtz-panel-lab \
    -e IDP_SEKRET="$(cat /etc/gaptally-zap/lab-idp.sekret)" -e IDP_POWROT="http://127.0.0.1:${PORT}/sso/powrot" \
    -e IDP_PO_WYLOGOWANIU="http://127.0.0.1:${PORT}/logowanie" gaptally-panel:0.11.0 python -u lab/idp.py 8080
fi

systemctl daemon-reload
systemctl enable --now gaptally-wykonawca
systemctl restart gaptally-wykonawca

# ustawienia panelu (SMTP, polityka TOTP): plik tylko dla roota, przekazywany jako --env-file
ENV_ARG=()
if [ -f /etc/gaptally-zap/panel.env ]; then chmod 0600 /etc/gaptally-zap/panel.env; ENV_ARG=(--env-file /etc/gaptally-zap/panel.env); fi

# laboratorium: integracje panelu mogą łączyć się z gtz-lab-hak zwykłym HTTP (tylko ten host)
HAK_ARG=""
if docker network inspect gtz-lab-hak >/dev/null 2>&1; then HAK_ARG="-e GTZ_HOSTY_HTTP=gtz-lab-hak"; fi

# laboratorium: SSO z gtz-lab-idp, gdy panel.env nie ustawia własnego dostawcy (GTZ_OIDC_ISSUER)
IDP_ARG=()
if docker inspect gtz-lab-idp >/dev/null 2>&1 && ! grep -qs '^GTZ_OIDC_ISSUER=' /etc/gaptally-zap/panel.env; then
  IDP_ARG=(-e GTZ_OIDC_ISSUER=http://gtz-lab-idp:8080 -e GTZ_OIDC_KLIENT=gtz-panel-lab
           -e GTZ_OIDC_SEKRET="$(cat /etc/gaptally-zap/lab-idp.sekret)" -e "GTZ_OIDC_NAZWA=Lab IdP" -e GTZ_OIDC_HTTP=1
           -e GTZ_OIDC_ADMIN=gtz-admin -e GTZ_OIDC_OPERATOR=gtz-operator -e GTZ_OIDC_PODGLAD=gtz-podglad -e GTZ_OIDC_MFA=1)
fi

# panel: bez gniazda Dockera, bez uprawnień, system plików tylko do odczytu, nasłuch tylko localhost
docker rm -f gtz-panel >/dev/null 2>&1 || true
docker run -d --name gtz-panel --restart unless-stopped --user "$UIDK:$GIDK" --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges --memory 512m --pids-limit 200 \
  -p 127.0.0.1:${PORT}:8000 -e GTZ_HOST=0.0.0.0 ${HAK_ARG} -e GTZ_PANEL_URL="http://127.0.0.1:${PORT}" "${ENV_ARG[@]}" "${IDP_ARG[@]}" \
  -v $BAZA/dane:/dane:z -v $BAZA/run:/run/gtz:z \
  gaptally-panel:0.11.0 uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-server-header
if docker network inspect gtz-lab-poczta >/dev/null 2>&1; then docker network connect gtz-lab-poczta gtz-panel; fi
if docker network inspect gtz-lab-hak >/dev/null 2>&1; then docker network connect gtz-lab-hak gtz-panel; fi
if docker inspect gtz-lab-idp >/dev/null 2>&1; then docker network connect gtz-lab-idp gtz-panel; fi
echo "Panel: http://127.0.0.1:${PORT}/ (dostęp przez tunel SSH: ssh -L ${PORT}:127.0.0.1:${PORT} <serwer>)"
if [ -f /etc/gaptally-zap/poswiadczenia.json ]; then chown "$KONTO:$KONTO" /etc/gaptally-zap/poswiadczenia.json; chmod 0600 /etc/gaptally-zap/poswiadczenia.json; fi
echo "Logowanie skanu do aplikacji: dane konta testowego w /etc/gaptally-zap/poswiadczenia.json (właściciel $KONTO, chmod 0600)"
echo "Pierwszy administrator: docker exec -it gtz-panel python -m app.cli utworz-admina <login> \"Imię Nazwisko\""
