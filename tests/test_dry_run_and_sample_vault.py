"""Dry-run and sample vault tests — Longinus Protocol v2.7 (Loop 2B)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "longinus_cli.py"
SAMPLE_VAULT = ROOT / "examples" / "sample_vault"

sys.path.insert(0, str(ROOT / "core"))
import sanitizador_e_roteador as sr  # noqa: E402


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
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            files[rel] = (digest, st.st_mtime_ns)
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


class TestDryRunAndSampleVault(unittest.TestCase):
    def test_cli_dry_run_has_no_disk_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            (base / "config").mkdir(parents=True)
            (base / "brain_publico").mkdir(parents=True)
            (base / "quarentena").mkdir(parents=True)
            state = base / "config" / "ingest_state.json"
            state.write_text('{"sentinel": true}\n', encoding="utf-8")
            (base / "brain_publico" / "existing.md").write_text("keep\n", encoding="utf-8")
            (base / "quarentena" / "existing.lng").write_text("keep\n", encoding="utf-8")

            before = _snapshot(base)
            out = _run_cli([
                "processar", "--dry-run", "--offline",
                "--vault-path", str(SAMPLE_VAULT),
                "--base-dir", str(base),
            ])
            after = _snapshot(base)

            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after, "dry-run must not create or modify files in node dirs")
            self.assertEqual(state.read_text(encoding="utf-8"), '{"sentinel": true}\n')

    def test_sample_vault_verdicts_and_redactions(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            base.mkdir()
            before = _snapshot(base)
            out = _run_cli([
                "processar", "--dry-run", "--offline",
                "--vault-path", str(SAMPLE_VAULT),
                "--base-dir", str(base),
            ])
            after = _snapshot(base)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after)

        stdout = out.stdout
        self.assertIn("[DRY-RUN] 01_clean_architecture_note.md -> PASS", stdout)
        self.assertIn("[DRY-RUN] 04_code_snippet_note.md -> PASS", stdout)

        self.assertIn("[DRY-RUN] 02_global_pii_synthetic.md -> PASS", stdout)
        for category in ("SG_NRIC", "IBAN", "PHONE_E164", "US_SSN", "CA_SIN",
                         "CPF", "CNPJ", "CURRENCY_FINANCIAL"):
            self.assertIn(f"[REDACTED:{category}]:", stdout, stdout)

        self.assertIn("[DRY-RUN] 03_secret_and_pem_blocked.md -> BLOCK", stdout)
        self.assertIn("[BLOCKED:RSA_PEM]: 1", stdout)
        self.assertIn("[BLOCKED:API_KEY]: 1", stdout)
        self.assertIn("[DRY-RUN] 4 files inspected, 3 would pass, 1 would be blocked", stdout)

        # The dry-run report must not echo raw synthetic PII values.
        for raw in ("111.444.777-35", "S1234567D", "123-45-6789",
                    "GB82 WEST 1234 5698 7654 32", "+55 11 98765 4321"):
            self.assertNotIn(raw, stdout)

        # Sanitizing note 02 directly must remove every synthetic PII value.
        pii_note = (SAMPLE_VAULT / "02_global_pii_synthetic.md").read_text(encoding="utf-8")
        limpo, rel = sr.sanitizar(pii_note, [])
        self.assertEqual(rel["limpo"], True)
        for raw in ("111.444.777-35", "11.222.333/0001-81", "S1234567D",
                    "123-45-6789", "130-692-544",
                    "GB82 WEST 1234 5698 7654 32", "+55 11 98765 4321",
                    "8,500.00", "7,200.00"):
            self.assertNotIn(raw, limpo)

    def test_dry_run_direct_prompt_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "node"
            base.mkdir()
            before = _snapshot(base)
            out = _run_cli([
                "processar", "--dry-run", "--offline",
                "Salary: USD 8,500.00; CPF 111.444.777-35",
                "--base-dir", str(base),
            ])
            after = _snapshot(base)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after)
            self.assertIn("[DRY-RUN] <prompt> -> PASS", out.stdout)
            self.assertIn("[REDACTED:CURRENCY_FINANCIAL]:", out.stdout)
            self.assertIn("[REDACTED:CPF]:", out.stdout)
            self.assertIn("1 files inspected, 1 would pass, 0 would be blocked", out.stdout)

    def test_sample_vault_files_are_synthetic(self):
        expected = [
            "01_clean_architecture_note.md",
            "02_global_pii_synthetic.md",
            "03_secret_and_pem_blocked.md",
            "04_code_snippet_note.md",
        ]
        self.assertEqual(sorted(p.name for p in SAMPLE_VAULT.glob("*.md")), expected)
        combined = "\n".join((SAMPLE_VAULT / name).read_text(encoding="utf-8").lower() for name in expected)
        self.assertIn("synthetic", combined)
        self.assertIn("test data", combined)


if __name__ == "__main__":
    unittest.main()
