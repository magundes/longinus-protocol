# Longinus Protocol — v2.8

Autonomous local node of the Longinus Protocol (**Adam**, **Lilith**, **Eve** + **The Roots / The Tree / The Fruit** + **Merit Ledger** + read-only MCP over `brain_publico/`).

## Quickstart (3 Steps)

1. **Initialize the node**:
   ```bash
   # On Windows (Python / py launcher):
   python init_node.py --nomes "Name1,Name2"
   # or: py init_node.py
   ```
   *(Pressing Enter on empty input preserves existing custom names).*

2. **Credentials & Mode (`--offline` vs `--live`)**:
   - **Offline Mode (`--offline`)**: Runs fully local and deterministic without external API calls or outbound network requests.
   - **Live Mode (`--live`)**: Copy `.env.example` to `.env` and fill in your LLM API keys (Gemini, etc.).

3. **Test and Run CLI**:
   ```bash
   python longinus_cli.py processar "My sovereign knowledge" --dominio notes --offline
   python longinus_cli.py status
   ```

## Init: `longinus_cli.py init` vs `init_node.py`

There is a single initialization entry point depending on how you are running the project:

- **Running from the release bundle / `dist/longinus-singleplayer/`**: use `python init_node.py` (creates folders, HMAC key, merit ledger, updates `node_config.json` and prints the MCP config). This is the only `init` step needed before using `longinus_cli.py`.
- **Running from the source repository root**: use `python longinus_cli.py init --modo novo-vault` (or `--modo carregar-vault --vault-path "<dir>"`) to configure the vault mount.
- **Do not run both as two separate required steps.** `init_node.py` is the standalone bootstrap for the release folder; `longinus_cli.py init` is the vault-mount setup for the repository/CLI workflow.

## Architecture Layers & Sovereignty Boundaries

### Internal Pipeline (`Adam` → `Lilith` → `Eve`)

- **`Adam`** (`core/ingestor_vault.py`): ingestion and input sanitization of notes from the mounted vault.
- **`Lilith`** (`core/balanca_auditoria.py`): fail-closed audit/scale that blocks residual PII or secrets before approving content.
- **`Eve`** (`core/promotor_brain.py`): promotion and cryptographic sealing to `brain_publico/` enforcing state, `score_balanca >= 0.7`, and sanitization gates.

### Sovereignty Boundaries (`The Roots` → `The Tree` → `The Fruit`)

- **`The Roots`**: private local vault and raw operator notes; never leaves the machine.
- **`The Tree`**: living node memory and ADRs versioned in Git under `docs/the-three/`.
- **`The Fruit`**: signed `.lngf` packages (`Ed25519`, ADR-007 schema `1.0-fruit`) with fail-closed *anti-poisoning* checks and mandatory quarantine via `fruit keygen / export / verify / import`.

### Merit Ledger

The **Merit Ledger** is the local HMAC-protected record of validated node operations and contributions (publications, consultations, and integrity events).

## v2.8 CLI Additions

- `--dry-run`: inspects notes in memory without writing packages, quarantine files, or updating `ingest_state.json`.
- `--tokenize-session`: opt-in ephemeral in-memory reversible entity tokenization (`VaultSessionTokenizer`) with guaranteed cleanup (`tokenizer.clear()`).
- `reidratar --strict`: rehydrates LLM response tokens back to original entities in ephemeral RAM, failing on unknown/hallucinated tokens under `--strict` with zero plaintext leakage.
- `fruit keygen / export / verify / import`: creates Ed25519 keys (restrictive ACL via `icacls` on Windows), signs `.lngf` Fruits, verifies schema/signature/anti-poisoning, and imports them into quarantine without overwrite.

## Requirements

- Python 3.10+ with zero external dependencies for the core node.
- `cryptography` is an **optional** dependency required only for `Ed25519` / The Fruit operations; its absence raises an explicit error with no silent HMAC fallback.

## Language Standard

- Test suite: **111/111 tests passing**. CLI messages, logs, and error messages are English-only.

## Security Notice

- **MCP Config**: Do not paste raw initialization output with absolute local paths into public issues/repos without redacting user paths and local identifiers.
- **Privacy Gate**: Local PII sanitization (CPF, CNPJ, SSN, IBAN, dev secrets, custom names) runs fail-closed before any processing or external egress.
