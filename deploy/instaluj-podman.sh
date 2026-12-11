#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# GapTally ZAP Panel – instalacja tylko z Podmanem (zalecana od 0.12). Odpowiednik: sudo ./deploy/gaptally instaluj [konto]
exec "$(dirname "$0")/gaptally" instaluj "$@"
