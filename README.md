# Longinus Protocol — Singleplayer Release v2.6.3

Autonomous local node of the Longinus Protocol (Adam, Lilith, Eva + Merit Ledger + Read-Only MCP over `brain_publico/`).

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
- **Do not run both as two separate required steps.** `init_node.py` is the standalone bootstrap for the release folder; `longinus_cli.py init` is the vault-mount setup for the repository/CLI workflow. In the release bundle, the vault mount can be created with `longinus_cli.py init --modo carregar-vault --vault-path ...` or `longinus_cli.py sincronizar-vault --vault-path ...` after `init_node.py`.

## Language Standard

- CLI messages, logs, and error messages are English-only (standard since v2.6.3).

## Security Notice

- **MCP Config**: Do not paste raw initialization output with absolute local paths into public issues/repos without redacting user paths and local identifiers.
- **Privacy Gate**: Local PII sanitization (CPF, CNPJ, SSN, IBAN, dev secrets, custom names) runs fail-closed before any processing or external egress.
