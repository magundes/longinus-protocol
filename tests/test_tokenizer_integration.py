"""Opt-in tokenizer integration tests — Longinus Protocol v2.8 (Loop 3B)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "longinus_cli.py"
SAMPLE_VAULT = ROOT / "examples" / "sample_vault"


def _snapshot(root: Path) -> tuple[list[str], dict[str, tuple[str, int]]]:
    dirs: list[str] = []
    files: dict[str, tuple[str, int]] = {}
    if not root.exists():
        return dirs, files
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_dir():
            dirs.append(rel)
        elif path.is_file():
            st = path.stat()
            files[rel] = (hashlib.sha256(path.read_bytes()).hexdigest(), st.st_mtime_ns)
    return dirs, files


def _run_cli(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )


class TestTokenizerIntegration(unittest.TestCase):
    def test_processar_without_flag_matches_v27_behavior(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            (base / "config").mkdir(parents=True)
            (base / "config" / "ingest_state.json").write_text('{"sentinel": true}\n', encoding="utf-8")
            before = _snapshot(base)
            out = _run_cli([
                "processar", "--dry-run", "--offline",
                "--vault-path", str(SAMPLE_VAULT),
                "--base-dir", str(base),
            ])
            after = _snapshot(base)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after)
            self.assertIn("[DRY-RUN] 01_clean_architecture_note.md -> PASS", out.stdout)
            self.assertIn("[DRY-RUN] 02_global_pii_synthetic.md -> PASS", out.stdout)
            self.assertIn("[DRY-RUN] 03_secret_and_pem_blocked.md -> BLOCK", out.stdout)
            self.assertIn("[REDACTED:SG_NRIC]: 1", out.stdout)
            self.assertIn("[BLOCKED:RSA_PEM]: 1", out.stdout)
            self.assertIn("4 files inspected, 3 would pass, 1 would be blocked", out.stdout)
            self.assertNotIn("[TOKENIZER]", out.stdout)
            self.assertNotIn("[TOKENS]", out.stdout)

    def test_dry_run_tokenize_session_sample_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "workspace"
            workspace.mkdir()
            base = workspace / "node"
            (base / "config").mkdir(parents=True)
            (base / "config" / "ingest_state.json").write_text('{"sentinel": true}\n', encoding="utf-8")
            before = _snapshot(workspace)

            out = _run_cli([
                "processar", "--dry-run", "--offline", "--tokenize-session",
                "--vault-path", str(SAMPLE_VAULT),
                "--base-dir", str(base),
            ], cwd=workspace)
            after = _snapshot(workspace)

            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after, "tokenizer must not write any map/session file to disk")
            stdout = out.stdout
            self.assertIn("[DRY-RUN] 01_clean_architecture_note.md -> PASS", stdout)
            self.assertIn("[DRY-RUN] 02_global_pii_synthetic.md -> PASS", stdout)
            self.assertIn("[DRY-RUN] 03_secret_and_pem_blocked.md -> BLOCK", stdout)
            self.assertIn("[DRY-RUN] 04_code_snippet_note.md -> PASS", stdout)

            for token in ("<CPF_01>", "<CNPJ_01>", "<SG_NRIC_01>", "<US_SSN_01>",
                          "<CA_SIN_01>", "<IBAN_01>", "<PHONE_E164_01>"):
                self.assertIn(token, stdout, f"expected token missing: {token}")
            self.assertIn("[TOKENS]", stdout)
            self.assertIn("[TOKENIZER]", stdout)

            # Blocked file must stay fail-closed and never emit tokens for secrets.
            block_section = stdout.split("03_secret_and_pem_blocked.md")[1].split("04_code_snippet_note.md")[0]
            self.assertIn("BLOCK", block_section)
            self.assertIn("[BLOCKED:RSA_PEM]: 1", block_section)
            self.assertIn("[BLOCKED:API_KEY]: 1", block_section)
            self.assertNotIn("[TOKENS]", block_section)

            # No original synthetic PII value may appear anywhere in output.
            for raw in ("111.444.777-35", "11.222.333/0001-81", "S1234567D",
                        "123-45-6789", "130-692-544",
                        "GB82 WEST 1234 5698 7654 32", "+55 11 98765 4321",
                        "8,500.00", "7,200.00"):
                self.assertNotIn(raw, stdout, f"raw PII leaked in stdout: {raw}")
            # No PEM/API secret content may appear in output.
            self.assertNotIn("BEGIN PRIVATE KEY", stdout)
            self.assertNotIn("sk-proj-", stdout)

            # Tokenizer summary must contain only aggregate counts.
            summary_line = [ln for ln in stdout.splitlines() if ln.startswith("[TOKENIZER]")][0]
            summary = json.loads(summary_line[len("[TOKENIZER] "):])
            self.assertIn("total_tokens_emitted", summary)
            self.assertIn("category_counts", summary)
            self.assertGreater(summary["total_tokens_emitted"], 0)
            self.assertNotIn("111.444.777-35", summary_line)
            self.assertNotIn("S1234567D", summary_line)

    def test_tokenize_session_consistency_and_secret_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            base.mkdir()
            out = _run_cli([
                "processar", "--dry-run", "--tokenize-session", "--offline",
                "CPF 111.444.777-35 again 111.444.777-35",
                "--base-dir", str(base),
            ])
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("[TOKENS] <CPF_01>", out.stdout)
            summary_line = [ln for ln in out.stdout.splitlines() if ln.startswith("[TOKENIZER]")][0]
            summary = json.loads(summary_line[len("[TOKENIZER] "):])
            self.assertEqual(summary["category_counts"].get("CPF"), 1)
            self.assertEqual(summary["total_tokens_emitted"], 1)

            # Critical secrets must fail closed even with --tokenize-session.
            blocked = _run_cli([
                "processar", "--dry-run", "--tokenize-session", "--offline",
                "API key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
                "--base-dir", str(base),
            ])
            self.assertEqual(blocked.returncode, 0, blocked.stderr)
            self.assertIn("-> BLOCK", blocked.stdout)
            self.assertIn("[BLOCKED:API_KEY]: 1", blocked.stdout)
            self.assertNotIn("[TOKENS]", blocked.stdout.splitlines()[0])

    def test_normal_processar_tokenize_session_prints_summary_and_no_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            base.mkdir()
            out = _run_cli([
                "processar", "--offline", "--tokenize-session",
                "Contact person at 111.444.777-35 for details.",
                "--base-dir", str(base),
            ])
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("[TOKENIZER]", out.stdout)
            self.assertNotIn("111.444.777-35", out.stdout)
            # Package content must contain the token, never the original PII value.
            lng_files = list((base / "quarentena").glob("*.lng"))
            self.assertEqual(len(lng_files), 1)
            package_text = lng_files[0].read_text(encoding="utf-8")
            self.assertIn("<CPF_01>", package_text)
            self.assertNotIn("111.444.777-35", package_text)

            blocked = _run_cli([
                "processar", "--offline", "--tokenize-session",
                "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
                "--base-dir", str(base),
            ])
            self.assertEqual(blocked.returncode, 1, blocked.stdout)
            self.assertIn("BLOCKED BY PRIVACY POLICY", blocked.stdout)
            self.assertIn("[TOKENIZER]", blocked.stdout)


if __name__ == "__main__":
    unittest.main()
