# Contributing to Longinus Protocol

Thanks for your interest. Longinus is a small, standard-library-only Python project; contributions should keep it that way.

## Frozen source during Gate 1.8

The main source code is **frozen at `v2.6.1-freeze`** while the closed external pilot (Gate 1.8) runs. Until the pilot closes, please **open an issue or a GitHub Security Advisory first** instead of sending pull requests that change `core/`, `longinus_cli.py`, `longinus_mcp.py`, `longinus_portal.py`, or the sanitizer patterns. Contributions are welcome and will be reviewed for the next release after the freeze.

## Development setup

No runtime dependencies — **Python 3.10+ standard library only**. Do not add third-party packages to the runtime.

```bash
python -m unittest discover -s tests -v
```

The suite has **33 tests**, including the static AST check that proves the single egress gateway. Run it before proposing any change; all tests must pass.

## The Single Egress Gateway invariant (mandatory)

All network egress goes through one file: **`core/sanitizador_e_roteador.py`** (`invocar_motor_externo()` / `RoteadorStateless.executar()`). That gateway sanitizes the prompt, checks for residual sensitive data, fails closed with `RuntimeError` when `offline=True`, and sanitizes the engine response before returning it to the pipeline.

**No module outside `core/sanitizador_e_roteador.py` may import network libraries** — `urllib`, `http.client`, `requests`, `httpx`, `socket`. This is enforced automatically by `tests/test_v2_6_1_freeze.py` via `ast` scanning of every `.py` file in the package. A pull request that adds such an import elsewhere will fail CI/tests by construction.

If you need a new external call, add it inside the gateway. Never bypass `sanitizar()` or the residual check.

## Welcome contribution areas

* **New deterministic regional patterns with check-digit validation** (e.g., other national IDs, tax numbers, document formats), always with checksum/algorithm validation to avoid false positives on ordinary numeric sequences. Follow the existing `PADROES_VALIDADOS` pattern (regex + validator function) and add synthetic test fixtures only.
* **Evasion / sanitization test cases**: synthetic examples of sensitive-data patterns that should be redacted (or should not, when the checksum fails). Never use real personal data.
* **Cross-platform ergonomics**: improvements for Windows, macOS, and Linux (paths, shell instructions, setup friction), keeping zero external runtime dependencies.

## Style and tests

* Keep code pure Python 3.10+ with the standard library.
* Add a test for every behavior change.
* Use synthetic data only in tests and issues: fake CPFs/CNPJs that pass the check-digit math, `@example.com` / `@exemplo.com` e-mails, fake keys generated at runtime.
* Do not paste real credentials, personal data, or vault content in issues, pull requests, or advisories.

## Reporting security issues

Do **not** open a public issue for sanitization bypasses, network egress leaks, or anything involving sensitive data. Follow [SECURITY.md](SECURITY.md) — use GitHub Security Advisories.
