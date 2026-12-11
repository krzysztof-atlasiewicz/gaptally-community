# SPDX-License-Identifier: AGPL-3.0-only
"""Kontrola zdrowia kontenera panelu: python -m app.zdrowie (kod 0, gdy /zdrowie odpowiada „ok”)."""
import sys
import urllib.request

try:
    with urllib.request.urlopen("http://127.0.0.1:8000/zdrowie", timeout=3) as o:  # nosec B310 – stały adres lokalny
        sys.exit(0 if o.read().strip() == b"ok" else 1)
except OSError:
    sys.exit(1)
