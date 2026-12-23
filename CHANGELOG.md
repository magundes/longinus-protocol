# Changelog

## [v2.8] - 2026-12-23
### Added
- **The Roots / The Tree / The Fruit:** `docs/the-three/` living memory and `core/the_fruit.py` implementing ADR-007 schema `1.0-fruit` with `Ed25519` signing/verification, strict JSON loading, anti-poisoning, and quarantine import.
- **The Fruit CLI:** `fruit keygen`, `fruit export`, `fruit verify`, and `fruit import` with mandatory quarantine, exclusive atomic writes, overwrite protection, and Windows restrictive ACL via `icacls` (POSIX `chmod 0o600`).
- **Security hardening:** strict `fruit_id` validation against path traversal and reserved Windows names; strict JSON rejection of `NaN`/`Infinity`/duplicate keys; atomic import; `keygen` overwrite guard; `--force`; strict expected-pubkey validation.
- **Fail-closed gates:** Lilith blocks pre-existing residual PII/secrets before audit; Eve requires `estado="auditado"`, `score_balanca >= 0.7`, and clean sanitization before promotion.
- **Documentation:** ADR-007 marked **Implemented (feat/the-fruit-ed25519)**.
- **Tests:** `111/111` tests passing.

## [v2.8.0] — Checkpoint (Loop 3D, 92/92 OK) — 2026-12-23
### Added
- **`docs/the-three/` created:** single source of truth and living node memory (`00_INDEX.md`, `01_FOUNDATION.md`, `02_EVOLUTION_LOG.md`, `03_DECISIONS_ADR.md`).
- **`docs/ip-seal/WHITEPAPER_LONGINUS_v2_8.md`:** bilingual white paper update (`The Roots / The Tree / The Fruit` layers, nominal normalization to `Eve`, version `2.8.0 Draft` based on `2.6.1`).
- **Reversible Tokenization (Loops 3A/3B/3C):** in-memory `VaultSessionTokenizer`, `--tokenize-session` opt-in flag, and `reidratar` CLI subcommand with `--strict` mode and guaranteed cleanup (`finally: tokenizer.clear()`).
- **Post-Mortem Hardening (Loop 3D):** numeric lookarounds (`(?<!\d)` / `(?!\d)`) for CPF/CNPJ in paths/tags with `_` and prior sanitization before log/state/slug; normalization of zero-width spaces (`\u200b`–`\u200f`, `\u2060`, `\ufeff`) and null bytes (`\x00`); malformed tag guards classifying into `unknown_tokens` with `ValueError` under `--strict`; exact literal round-trip of `<CATEGORY_NN>` tokens.
- **Tests:** 92/92 tests passing (88 legacy + 4 post-mortem hardening tests in `tests/test_postmortem_hardening.py`).

## [v2.7] — v2.7-freeze (2026-12-22)
### Added
- **International Data Coverage (Loop 2A/2B):** global PII validators (SG NRIC/FIN, US SSN, US EIN, Canada SIN, EU/Global IBAN, E.164 phones, passport/MRZ TD3), crypto pattern redaction (EVM, BTC, Solana, privkeys, BIP-39 seeds, API keys, JWT, connection strings), and finance-anchored international currencies.
- **Onboarding & Safety:** `examples/sample_vault/`, `SECURITY.md`, and `--dry-run` inspection flag.
- **Multi-OS CI:** hardened GitHub Actions workflow for Ubuntu, Windows, and macOS (`PYTHONUTF8=1`).



## [v2.6.3] — 2026-12-22

### Alterado
- Logs, mensagens de CLI, mensagens de erro, textos de argparse e retornos textuais padronizados exclusivamente em inglês em `longinus_cli.py`, `init_node.py` (e template `INIT_NODE_PY` em `build_release.py`), `core/*.py` e nos módulos auxiliares do protocolo — sem novo módulo de i18n.

### Verificação
- Suíte completa executada no repositório raiz e em `dist/longinus-singleplayer/`.

## [v2.6.3] — 2026-12-22 (EN)

### Changed
- Logs, CLI messages, error messages, argparse text, and user-facing textual returns standardized to English-only across `longinus_cli.py`, `init_node.py` (and the `INIT_NODE_PY` template in `build_release.py`), `core/*.py`, and auxiliary protocol modules — with no new i18n module.

### Verification
- Full test suite executed in both the root repo and `dist/longinus-singleplayer/`.

## [v2.6.2] — 2026-12-22

### Alterado
- Novo formato de `ingest_state.json` (`core/ingestor_vault.py`): passa a armazenar `config_hash` (cobrindo `nomes_proprios`, `versao_protocolo` e `motores`) e, por nota, `{sha256, package_id}`.
- Reprocessamento automático por configuração: alterações em `config_hash` (como atualizações em `nomes_proprios`) disparam reprocessamento das notas afetadas.
- Compatibilidade legada: `_carregar_estado_ingestao` mantém leitura do formato antigo `rel_posix -> sha256`.

### Corrigido
- Poda de pacotes órfãos: `_remover_pacote_publicado` remove artefatos anteriores (`.lng`, `.md` em `brain_publico` e entradas no `indice_semantico.json`) em edição, exclusão do cofre ou mudança de `config_hash`. Em caso de rejeição no reprocessamento, `package_id` é gravado como `None`.
- Template `INIT_NODE_PY` (`build_release.py`): atualizado para a versão que preserva `nomes_proprios`, evitando regressão em próximos builds.
- Documentação de inicialização (`README.md` / `build_release.py`): adicionada a seção "Init: `longinus_cli.py init` vs `init_node.py`", esclarecendo que o release bundle (`dist/longinus-singleplayer/`) usa `python init_node.py` (bootstrap único) e o repositório raiz usa `python longinus_cli.py init --modo ...`, sem necessidade de rodar os dois em sequência.

### Adicionado
- Testes (`tests/test_v2_6_2_hardening.py`):
  - `test_9_ingest_state_lifecycle_edit_delete_and_nomes_proprios` (edição, exclusão e mudança em `nomes_proprios`).
  - `test_10_legacy_ingest_state_format_readable` (leitura de `ingest_state.json` legado).

### Verificação
- Suíte completa aprovada: 43/43 testes no repositório raiz e em `dist/longinus-singleplayer/`.

## [v2.6.2] — 2026-12-22 (EN)

### Changed
- New `ingest_state.json` schema (`core/ingestor_vault.py`): now tracks `config_hash` (covering `nomes_proprios`, `versao_protocolo`, and `motores`) and per-note `{sha256, package_id}` entries.
- Config-driven reprocessing: changes to `config_hash` (such as updates to `nomes_proprios`) trigger reprocessing of affected notes.
- Legacy compatibility: `_carregar_estado_ingestao` remains backward-compatible with the legacy `rel_posix -> sha256` format.

### Fixed
- Orphaned package pruning: `_remover_pacote_publicado` removes previous published artifacts (`.lng`, `.md` under `brain_publico`, and entries in `indice_semantico.json`) on note edit, vault deletion, or `config_hash` change. Rejected reprocessing sets `package_id` to `None`.
- `INIT_NODE_PY` template (`build_release.py`): updated to the version that preserves `nomes_proprios`, preventing regressions on future release builds.
- Init documentation (`README.md` / `build_release.py`): added the "Init: `longinus_cli.py init` vs `init_node.py`" section clarifying that the release bundle (`dist/longinus-singleplayer/`) uses `python init_node.py` (single bootstrap), while the root repo uses `python longinus_cli.py init --modo ...` — not two mandatory sequential steps.

### Added
- Tests (`tests/test_v2_6_2_hardening.py`):
  - `test_9_ingest_state_lifecycle_edit_delete_and_nomes_proprios` (edit cleanup, deletion pruning, and `nomes_proprios` reprocessing).
  - `test_10_legacy_ingest_state_format_readable` (legacy `ingest_state.json` parsing).

### Verification
- Full test suite passing: 43/43 tests in both the root repo and `dist/longinus-singleplayer/`.
