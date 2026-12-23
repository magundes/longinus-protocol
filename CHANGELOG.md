# Changelog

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
