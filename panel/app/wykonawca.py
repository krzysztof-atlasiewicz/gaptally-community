# SPDX-License-Identifier: AGPL-3.0-only
"""Klient wykonawcy poleceń (gniazdo Unix, jedna linia JSON w każdą stronę)."""
import json
import os
import socket

GNIAZDO = os.environ.get("GTZ_GNIAZDO", "/run/gtz/wykonawca.sock")


class BladWykonawcy(RuntimeError):
    pass


def wywolaj(polecenie: str, timeout: float = 30, **parametry):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(GNIAZDO)
            s.sendall((json.dumps({"polecenie": polecenie, "parametry": parametry}) + "\n").encode())
            bufor = b""
            while not bufor.endswith(b"\n"):
                kawalek = s.recv(65536)
                if not kawalek:
                    break
                bufor += kawalek
    except (OSError, socket.timeout) as e:
        raise BladWykonawcy("Brak połączenia z wykonawcą poleceń (%s)." % e) from e
    try:
        odp = json.loads(bufor.decode())
    except ValueError as e:
        raise BladWykonawcy("Niepoprawna odpowiedź wykonawcy.") from e
    if not odp.get("ok"):
        raise BladWykonawcy(odp.get("blad", "odmowa wykonawcy"))
    return odp["wynik"]


def stan_bezpieczny() -> dict:
    try:
        return wywolaj("stan", timeout=10)
    except BladWykonawcy as e:
        return {"blad": str(e), "skan": None, "aktualizacja": None, "obrazy": {}}
