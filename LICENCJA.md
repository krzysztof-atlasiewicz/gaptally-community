# GapTally ZAP Panel – licencje

Od 11.12.2026 (decyzja licencjodawcy) GapTally składa się z dwóch części na różnych licencjach. Licencjodawcą obu jest
Rekenaar Krzysztof Atłasiewicz.

| Część | Licencja | Pełny tekst |
| --- | --- | --- |
| Rdzeń (GapTally Community): rejestr podatności, importy, skan ZAP z autoryzacjami i harmonogramem, raporty, API, konta i role, integracje, szkolenia, instalacja i kopie | GNU AGPL-3.0 (`SPDX-License-Identifier: AGPL-3.0-only`) | [LICENSE](LICENSE) |
| Moduły: Dostępność z monitorem WCAG, raport KSC/NIS2 z lekcjami, priorytety CVE z Radaru, Rozpoznanie (Harvester) | jedna instalacja (`LicenseRef-GapTally-Jedna-Instalacja`) | LICENCJA-MODULY.md (dostarczana z modułami) |

Każdy plik źródłowy ma w nagłówku identyfikator SPDX swojej licencji. Plik bez nagłówka (szablon, styl, test)
dzieli licencję obszaru, do którego należy (podział w dokumentacji: docs/licencje.md).

Zgodnie z art. 13 AGPL-3.0 wydanie Community pokazuje w stopce panelu odnośnik do kodu źródłowego rdzenia. Kto udostępnia
zmodyfikowany rdzeń użytkownikom przez sieć, musi im udostępnić także kod źródłowy swoich zmian.

„GapTally” jest oznaczeniem Rekenaar. AGPL-3.0 nie daje prawa do tej nazwy: wersje zmodyfikowane rozpowszechniane
przez inne podmioty muszą nosić inną nazwę.

Komponenty stron trzecich mają własne licencje; wykaz z wersjami zawiera SBOM (CycloneDX) w katalogu `sbom/`.
Wkład w rdzeń: [CONTRIBUTING.md](CONTRIBUTING.md).
