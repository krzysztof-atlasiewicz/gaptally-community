#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Paczka offline (0.16): komplet z gotowymi obrazami panelu i skanera ZAP, do instalacji na maszynie bez dostępu
# do Internetu (np. maszyna audytu w sieci klienta). Uruchamiać na komputerze z Dockerem albo Podmanem i siecią:
#
#   bash tools/paczka-offline.sh [amd64|arm64] [katalog-wyjściowy] [rejestr]
#   trzeci argument „rejestr” (1.1): sam obraz panelu, bez skanera ZAP i modułów (instalacja GTZ_PROFIL=rejestr)
#   GTZ_PANEL_TAR=panel.tar … – gotowy obraz panelu (np. zbudowany natywnie na arm64) zamiast budowania
#
# Wynik: gaptally-zap-panel-<wersja>-offline-<arch>.tar z katalogiem obrazy/ (panel.tar, zap.tar, SHA256SUMS).
# Na maszynie docelowej: tar -xf …tar && cd gaptally-zap-panel-<wersja>-offline-<arch> &&
#   sudo GTZ_PROFIL=wezel ./deploy/gaptally instaluj      (albo: sudo gaptally aktualizuj <ten katalog>)
set -euo pipefail
ARCH="${1:-amd64}"
WYJ="$(cd "${2:-.}" && pwd)"
case "$ARCH" in amd64|arm64) ;; *) echo "architektura: amd64 albo arm64" >&2; exit 2 ;; esac
TRYB="${3:-pelny}"
case "$TRYB" in pelny|rejestr) ;; *) echo "trzeci argument: rejestr (albo brak)" >&2; exit 2 ;; esac
cd "$(dirname "$0")/.."
SILNIK="$(command -v podman || command -v docker)" || { echo "brak Podmana i Dockera" >&2; exit 1; }
WER="$(sed -n 's/^WERSJA = "\(.*\)"/\1/p' panel/app/main.py | head -1)"
ZAP="$(sed -n 's/^OBRAZ_ZAP="\${GTZ_OBRAZ_ZAP:-\(.*\)}"$/\1/p' deploy/gaptally)"
[ -n "$WER" ] && [ -n "$ZAP" ] || { echo "nie rozpoznano wersji albo obrazu ZAP" >&2; exit 1; }
NAZWA="gaptally-zap-panel-$WER-offline-$ARCH"
[ "$TRYB" = rejestr ] && NAZWA="gaptally-zap-panel-$WER-rejestr-$ARCH"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
git archive --prefix="$NAZWA/" HEAD | tar -x -C "$T"
mkdir -p "$T/$NAZWA/obrazy"
echo "== obraz panelu $WER ($ARCH)"
if [ -n "${GTZ_PANEL_TAR:-}" ]; then
  # obraz panelu zbudowany natywnie na maszynie docelowej architektury (bez emulacji QEMU na komputerze budującym):
  #   na maszynie arm64: podman build -t localhost/gaptally-panel:<wersja> -f panel/Dockerfile . && podman save -o panel.tar …
  "$SILNIK" load -q -i "$GTZ_PANEL_TAR" >/dev/null
else
  "$SILNIK" build -q --platform "linux/$ARCH" -t "localhost/gaptally-panel:$WER" -f "$T/$NAZWA/panel/Dockerfile" "$T/$NAZWA" >/dev/null  # z archiwum git, nie z kopii roboczej
fi
# Docker z magazynem containerd trzyma pod jedną nazwą indeks wieloplatformowy: inspect i save potrzebują --platform
PLAT=()
if "$SILNIK" image save --help 2>/dev/null | grep -q -- '--platform'; then PLAT=(--platform "linux/$ARCH"); fi
A="$("$SILNIK" image inspect "${PLAT[@]}" -f '{{.Architecture}}' "localhost/gaptally-panel:$WER")"
[ "$A" = "$ARCH" ] || { echo "obraz panelu ma architekturę $A, oczekiwano $ARCH" >&2; exit 1; }
"$SILNIK" save "${PLAT[@]}" -o "$T/$NAZWA/obrazy/panel.tar" "localhost/gaptally-panel:$WER"
if [ "$TRYB" = pelny ]; then
echo "== obraz skanera ZAP ($ARCH)"
"$SILNIK" pull -q --platform "linux/$ARCH" "$ZAP" >/dev/null
"$SILNIK" tag "$ZAP" localhost/gaptally-zap:offline
A="$("$SILNIK" image inspect "${PLAT[@]}" -f '{{.Architecture}}' localhost/gaptally-zap:offline)"
[ "$A" = "$ARCH" ] || { echo "obraz ZAP ma architekturę $A, oczekiwano $ARCH" >&2; exit 1; }
"$SILNIK" save "${PLAT[@]}" -o "$T/$NAZWA/obrazy/zap.tar" localhost/gaptally-zap:offline
for M in harvester wcag narzedzia; do
  [ -f "$T/$NAZWA/moduly/$M/Dockerfile" ] || continue
  "$SILNIK" build -q --platform "linux/$ARCH" -t "localhost/gaptally-$M:$WER" "$T/$NAZWA/moduly/$M" >/dev/null
  "$SILNIK" save "${PLAT[@]}" -o "$T/$NAZWA/obrazy/$M.tar" "localhost/gaptally-$M:$WER"
done
fi
# Podman zapisuje warstwy bez kompresji (paczka arm64 miała 3,7 GB): gzip w miejscu, nazwy plików bez zmian;
# podman load i docker load same rozpoznają archiwum skompresowane
for P in "$T/$NAZWA/obrazy/"*.tar; do
  if [ "$(head -c 2 "$P" | od -An -tx1 | tr -d ' ')" != 1f8b ]; then gzip -6 -c "$P" > "$P.gz" && mv "$P.gz" "$P"; fi
done
(cd "$T/$NAZWA/obrazy" && sha256sum $(ls panel.tar zap.tar harvester.tar wcag.tar narzedzia.tar 2>/dev/null) > SHA256SUMS && printf '%s\n' "$ARCH" > ARCH && printf '%s\n' "$TRYB" > TRYB && { [ "$TRYB" = rejestr ] || printf '%s\n' "$ZAP" > ZAP; })
tar -C "$T" -cf "$WYJ/$NAZWA.tar" "$NAZWA"
( cd "$WYJ" && sha256sum "$NAZWA.tar" | tee "$NAZWA.tar.sha256" )
