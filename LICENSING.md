# Licensing

Copyright (c) 2026 Daniel Schwerdtfeger, DS-SolutionLab.

DS LogPort is source-available software, not open source. It is published under the unmodified [PolyForm Strict License 1.0.0](LICENSE) (official text: https://polyformproject.org/licenses/strict/1.0.0). The license text is binding; this page is a plain-language summary.

| Use | Licence needed? |
|---|---|
| Personal use, home lab, hobby, private study, testing | No, free under PolyForm Strict |
| Charitable organisations, schools and universities, public research, public safety or health organisations, environmental protection, government institutions | No, free under PolyForm Strict |
| Companies, freelancers, managed service providers, any use for a commercial purpose | Yes, a commercial licence from DS-SolutionLab |
| Modifying the software, redistributing it or offering it as a service to others | Only with a separate written agreement |

Commercial licences: info@ds-solutionlab.de · https://ds-solutionlab.de/

Third-party components keep their own licences. The container image contains their notices in `/THIRD_PARTY.txt`. Every CI build creates a CycloneDX SBOM per architecture and fails if a component has no licence or one outside the allowed list in `scripts/sbom.py`.

The build verifies `LICENSE` against `LICENSE.sha256` and embeds the text; the running application serves it at `/license`. Older revisions of this repository have their own terms.

## Deutsch

DS LogPort ist quelloffen einsehbar, aber keine Open-Source-Software. Es gilt die unveränderte PolyForm Strict License 1.0.0; verbindlich ist der Lizenztext, dies ist eine Zusammenfassung.

- **Kostenlos:** private Nutzung (Heimnetz, Hobby, Lernen, Testen) sowie gemeinnützige Organisationen, Schulen und Hochschulen, öffentliche Forschung, Behörden und öffentliche Einrichtungen.
- **Lizenzpflichtig:** jede Nutzung durch Unternehmen, Selbstständige und Dienstleister oder zu einem kommerziellen Zweck. Kontakt: info@ds-solutionlab.de · https://ds-solutionlab.de/
- **Nur mit gesonderter Vereinbarung:** Änderungen, Weitergabe und Betrieb als Dienst für Dritte.

Fremdkomponenten behalten ihre eigenen Lizenzen; siehe `/THIRD_PARTY.txt` im Image und die SBOM aus dem CI-Build.
