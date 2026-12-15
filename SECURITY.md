# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v2.6.1-freeze` | ✅ Current pre-pilot release |
| Earlier snapshots / drafts | ❌ Not supported |

## Reporting a Vulnerability

**Use GitHub Security Advisories exclusively** — open the repository's **Security** tab and choose **Report a vulnerability** (private advisory). **Do not open a public issue** for sanitization bypasses, network egress leaks, or any report that includes sensitive data.

Never include real credentials, ID numbers, vault content, or personal data in the report. Use synthetic examples that reproduce the behavior.

A useful report includes:
* Affected version (`v2.6.1-freeze`) and operating system;
* Minimal reproduction (command, note content or synthetic input, expected vs. observed);
* Impact and whether it is reachable in `--offline` or only with `--live`;
* Any proposed fix, if available.

## Scope and Declared Limits

**Sanitization model.** Redaction is deterministic: regular expressions + check-digit validation (CPF, CNPJ, Luhn for credit cards) + the local `nomes_proprios` list from `config/node_config.json`. It uses no NLP/NER. False negatives on arbitrary internal codes, free-text postal addresses, unlisted names/nicknames, or indirect contextual data are **known limitations**, not critical vulnerabilities — unless a **declared pattern** (documented in the README / White Paper) fails to match or is bypassed.

**Single Egress Gateway (high priority).** The only permitted network egress is `core/sanitizador_e_roteador.py` (`invocar_motor_externo()` / `RoteadorStateless.executar()`), which sanitizes input and output and fails closed on residual sensitive data. Any of the following is treated as a **high-priority vulnerability**:
* an external network call made outside `core/sanitizador_e_roteador.py` (the AST test enforces this by construction);
* sensitive data that is not redacted being sent in `--live` mode;
* a way to make `offline=True` perform a network call or to skip the residual check;
* a response from an external engine delivered back to the pipeline without passing the gateway's response sanitization.

**Integrity seals.** Packets use a local `HMAC-SHA256` seal (`config/node_key.pem`) for tamper-evidence on disk. It is **not** a peer-to-peer signature and does not authenticate a packet to third parties. Asymmetric peer signatures (`Ed25519`) are planned for future multi-node releases and are not implemented in `v2.6.1-freeze`.

**Out of scope:** missing features or planned work (federation, `Ed25519`, on-chain settlement), social engineering, physical access to the operator's machine, denial of service against the local HTTP portal, and vulnerabilities in third-party LLM providers or models.

## Disclosure

Please allow a reasonable window for investigation and a fix before any public disclosure. Findings and fixes will be credited as agreed in the advisory.
