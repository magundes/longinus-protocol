"""Post-mortem hardening regression tests — Longinus Protocol v2.8 (Loop 3D)."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import ingestor_vault  # noqa: E402
import sanitizador_e_roteador as sr  # noqa: E402
import validadores_pii as vp  # noqa: E402
from tokenizador_reversivel import VaultSessionTokenizer  # noqa: E402


class TestPostmortemHardening(unittest.TestCase):
    def test_cpf_filename_path_tag_no_pii_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vault = base / "vault"
            vault.mkdir()
            fname = "relatorio_cpf_12345678909.md"
            (vault / fname).write_text("Nota técnica limpa sem PII no corpo.", encoding="utf-8")
            ingestor_vault.inicializar_no(base, modo="carregar-vault", vault_path=str(vault))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = ingestor_vault.sincronizar_vault(base, offline=True, verbose=True)
            self.assertEqual(res["processadas"], 1)
            self.assertEqual(res["bloqueadas"], 0)

            stdout = buf.getvalue()
            self.assertNotIn("12345678909", stdout)

            state = (base / "config" / "ingest_state.json").read_text(encoding="utf-8")
            self.assertNotIn("12345678909", state)
            self.assertIn("REDIGIDO:CPF", state)

            for p in (base / "brain_publico").rglob("*"):
                if p.is_file():
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("12345678909", text, f"PII leaked in public artifact {p.name}")
                    self.assertNotIn("12345678909", str(p))

    def test_zero_width_and_null_byte_bypass_closed(self):
        samples = {
            "CPF: 111.444.\u200b777-35": None,
            "SSN: 123-45-\u200b6789": None,
            "key: sk-proj-abcdefghijklmno\u200bpqrstuvwxyz0123456789": None,
            "CPF: 111.444.\x00777-35": None,
            "SSN: 123-45-\x006789": None,
            "key: sk-proj-abcdefghijklmno\x00pqrstuvwxyz0123456789": None,
        }
        for raw in samples:
            limpo, rel = sr.sanitizar(raw, [])
            self.assertTrue(rel["categorias"], f"not detected: {raw!r}")
            self.assertNotIn("111.444", limpo)
            self.assertNotIn("777-35", limpo)
            self.assertNotIn("6789", limpo)
            self.assertNotIn("pqrstuvwxyz", limpo)
            self.assertNotIn("sk-proj-", limpo)

        # validadores_pii public entrypoint must normalize invisibles as well.
        clean, cats = vp.redigir_globais("SSN: 123-45-\u200b6789")
        self.assertIn("US_SSN", cats)
        self.assertNotIn("6789", clean)

    def test_malformed_tokens_reported_and_strict_rejected(self):
        tok = VaultSessionTokenizer()
        tok.tokenize("Ana", [("PERSON", "Ana")])
        for malformed in ("<<PERSON_01>>", "<PERSON_01"):
            restored, report = tok.detokenize(malformed)
            self.assertEqual(restored, malformed)
            self.assertIn(malformed, report["unknown_tokens"])
            with self.assertRaises(ValueError) as ctx:
                tok.detokenize(malformed, strict=True)
            self.assertNotIn("Ana", str(ctx.exception))

        # Valid token remains restorable.
        restored, report = tok.detokenize("<PERSON_01>")
        self.assertEqual(restored, "Ana")
        self.assertEqual(report["unknown_tokens"], [])

    def test_literal_token_collision_roundtrip(self):
        tok = VaultSessionTokenizer()
        original = "Original literal <PERSON_01> plus Ana."
        tokenized = tok.tokenize(original, [("PERSON", "Ana")])
        restored, report = tok.detokenize(tokenized)
        self.assertEqual(restored, original)
        self.assertEqual(report["unknown_tokens"], [])


if __name__ == "__main__":
    unittest.main()
