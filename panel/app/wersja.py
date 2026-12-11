# SPDX-License-Identifier: AGPL-3.0-only
"""Wersja panelu (jedno źródło dla aplikacji; deploy/gaptally czyta ją stąd albo z main.py)."""
import os

WERSJA = "1.5.0"
# AGPL-3.0 art. 13: odnośnik do kodu źródłowego rdzenia w stopce. Kto udostępnia zmieniony rdzeń przez sieć,
# ustawia GTZ_ZRODLO_URL na adres kodu swojej wersji.
ZRODLO = os.environ.get("GTZ_ZRODLO_URL", "").strip() or "https://github.com/krzysztof-atlasiewicz/gaptally-community"
