# SPDX-License-Identifier: AGPL-3.0-only
"""Budowa obrazu: statyczne TTF Manrope (400 i 700) do raportu PDF z dołączonych plików woff2
(podzbiory latin i latin-ext tej samej czcionki zmiennej, SIL OFL 1.1). Uruchamiane w etapie budowania."""
import os
import sys

from fontTools import merge
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

zrodlo, cel = sys.argv[1], sys.argv[2]
os.makedirs(cel, exist_ok=True)
for waga, nazwa in ((400, "Regular"), (700, "Bold")):
    czesci = []
    for podzbior in ("latin", "latin-ext"):
        f = TTFont(os.path.join(zrodlo, "manrope-%s-wght-normal.woff2" % podzbior))
        f = instancer.instantiateVariableFont(f, {"wght": waga})
        f.flavor = None
        p = os.path.join(cel, "_%s-%s.ttf" % (podzbior, nazwa))
        f.save(p)
        czesci.append(p)
    wynik = merge.Merger().merge(czesci)
    wynik.save(os.path.join(cel, "Manrope-%s.ttf" % nazwa))
    for p in czesci:
        os.remove(p)
    f = TTFont(os.path.join(cel, "Manrope-%s.ttf" % nazwa))
    brak = [z for z in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ–„”" if ord(z) not in f.getBestCmap()]
    assert not brak, brak
    print("Manrope-%s.ttf" % nazwa, len(f.getGlyphOrder()), "glifów")
