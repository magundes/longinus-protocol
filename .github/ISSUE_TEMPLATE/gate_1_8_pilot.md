---
name: Gate 1.8 Pilot Feedback
about: Report installation time, packet resolution, and sanitizer edge cases
title: "[Gate 1.8] "
labels: pilot-gate-1.8
assignees: ''
---

<!--
Gate 1.8 closed pilot feedback — Longinus Protocol v2.6.1-freeze.

PRIVACY RULE: report only the TYPE/CATEGORY of a sanitizer pattern.
NEVER paste real credentials, ID numbers, personal names, addresses, vault content, or any sensitive value.
-->

## Environment
- **Operating System:** <!-- Windows / macOS / Linux + version -->
- **Python version:** <!-- e.g. Python 3.12.4 -->
- **Longinus version:** `v2.6.1-freeze`
- **Release SHA-256 verified?** <!-- yes / no -->

## Time to first sync
- **Total time from download/extraction to first completed `sync`:** ___ min (target: `<= 15 min`)
- **Did it require intervention from the author?** <!-- yes / no; if yes, briefly why -->

## Per-package resolution rate
- **Packets generated:** ___
- **Packets that answered MCP queries without opening the original note:** ___ of ___
- **Resolution rate:** ___ %

## Sanitizer edge cases

### False positives (clean notes wrongly blocked/redacted)
- **Count:** ___
- **Pattern type reported:** <!-- e.g. CNPJ, CARTAO, CAMINHO_LOCAL, NOME_PROPRIO -->
- **Brief description (NO real values):**

### False negatives (sensitive data that passed without redaction)
- **Count:** ___
- **Category of the data:** <!-- e.g. internal code, postal address, unlisted name -->
- **Brief description (NO real value):**

## Weekly retention
- **Did you use it again the following week?** <!-- Yes / No -->
- **Why?** <!-- free text -->

## Other notes
<!-- Optional: setup friction, portal/MCP experience, confusion points. No sensitive data. -->
