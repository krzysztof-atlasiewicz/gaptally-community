# SPDX-License-Identifier: AGPL-3.0-only
"""Tryb instalacji (1.1): „pelny” (skaner ZAP, spis, dostępność) albo „rejestr” – sam rejestr napraw bez skanowania.

W trybie Rejestr panel przyjmuje raporty ZAP zrobione poza nim (import JSON/XML) i listy z innych narzędzi,
prowadzi pozycje, dowody, terminy i czas pracy. Strony uruchamiające skaner są niedostępne (404 z wyjaśnieniem),
a wykonawca odmawia poleceń startu kontenerów. Tryb ustawia instalator (GTZ_PROFIL=rejestr → GTZ_TRYB=rejestr).
"""
import os

# strony i API, które wymagają skanera, modułów albo zakresu skanowania
TYLKO_SKANOWANIE = ("/skan", "/przebiegi", "/dostepnosc", "/rozpoznanie", "/zakres", "/autoryzacje", "/harmonogram",
                    "/wersje", "/kolejka", "/zgoda", "/start", "/api/v1/przebiegi")


def rejestr() -> bool:
    return os.environ.get("GTZ_TRYB", "").strip().lower() == "rejestr"


def zablokowana(sciezka: str) -> bool:
    if not rejestr():
        return False
    return any(sciezka == p or sciezka.startswith(p + "/") or sciezka.startswith(p + ".") for p in TYLKO_SKANOWANIE)
