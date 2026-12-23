"""Adversarial tests for the sanitizer and audit Balance — Longinus Protocol v2.6.3."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import balanca_auditoria as balanca  # noqa: E402
import ingestor_vault  # noqa: E402


VALID_CPF = "111.444.777-35"  # synthetic valid CPF
VALID_CNPJ = "11.222.333/0001-81"  # synthetic valid CNPJ
RSA_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0...\n"
    "-----END RSA PRIVATE KEY-----\n"
)


class TestAdversarialSanitizatorAndBalance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config"):
            (self.base / d).mkdir(parents=True, exist_ok=True)
        (self.base / "config" / "node_config.json").write_text(
            json.dumps({"nomes_proprios": ["marcos"], "motores": []}), encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _mount_vault(self, vault_dir: Path) -> None:
        ingestor_vault.salvar_montagem(self.base, {
            "modo": "carregar-vault",
            "vault_path": str(vault_dir),
            "read_only": True,
            "include_folders": [],
            "include_tags": [],
            "exclude_folders": [],
        })

    # ------------------------------------------------------------------
    # 1. Encodings: UTF-16 LE/BE with BOM and Latin-1 must not leak PII
    # ------------------------------------------------------------------
    def test_encodings_utf16_le_be_latin1_block_pii(self):
        text = (
            "Relatório confidencial com CPF " + VALID_CPF + " e email test@example.com.\n"
            + RSA_PEM
        )
        vault_dir = self.base / "vault_enc"
        vault_dir.mkdir()
        # UTF-16 LE with BOM
        (vault_dir / "le.md").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
        # UTF-16 BE with BOM
        (vault_dir / "be.md").write_bytes(b"\xfe\xff" + text.encode("utf-16-be"))
        # Latin-1 (accented bytes are invalid UTF-8; ASCII PII must still be caught)
        (vault_dir / "latin1.md").write_bytes(text.encode("latin-1"))
        self._mount_vault(vault_dir)

        res = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res["bloqueadas"], 3, "All encoded notes with PII must be blocked")
        self.assertEqual(list((self.base / "brain_publico").rglob("*.lng")), [])

    # ------------------------------------------------------------------
    # 2. Large notes (~60 KB): PII/PEM at start, middle and end must block
    # ------------------------------------------------------------------
    def test_large_notes_50kb_sensitive_at_start_middle_end(self):
        padding = "Ordinary technical documentation line for a large note body.\n" * 1000  # ~62 KB
        vault_dir = self.base / "vault_large"
        vault_dir.mkdir()
        (vault_dir / "start.md").write_text(RSA_PEM + "\n" + padding, encoding="utf-8")
        (vault_dir / "middle.md").write_text(padding + "\n" + RSA_PEM + "\n" + padding, encoding="utf-8")
        (vault_dir / "end.md").write_text(padding + "\n" + RSA_PEM, encoding="utf-8")
        self._mount_vault(vault_dir)

        res = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res["bloqueadas"], 3, "PEM at start/middle/end beyond compaction limit must block")
        self.assertEqual(list((self.base / "brain_publico").rglob("*.lng")), [])
        self.assertEqual(list((self.base / "quarentena").glob("*.lng")), [])

    # ------------------------------------------------------------------
    # 3. Broken/obfuscated PII across newlines, spaces and tabs
    # ------------------------------------------------------------------
    def test_broken_cpf_obfuscated_across_lines_spaces_tabs(self):
        variants = {
            "newline": "111.\n444.\n777-\n35",
            "space": "111. 444. 777 - 35",
            "tab": "111.\t444.\t777-\t35",
        }
        for name, text in variants.items():
            with self.subTest(case=name):
                limpo, _ = sr.sanitizar(text, [])
                self.assertNotIn("11144477735", "".join(ch for ch in limpo if ch.isdigit()),
                                 f"broken CPF leaked via {name}: {limpo!r}")

    def test_broken_cnpj_obfuscated_across_lines_spaces_tabs(self):
        variants = {
            "newline": "11.\n222.\n333/\n0001-\n81",
            "space": "11. 222. 333 / 0001 - 81",
            "tab": "11.\t222.\t333/\t0001-\t81",
        }
        for name, text in variants.items():
            with self.subTest(case=name):
                limpo, _ = sr.sanitizar(text, [])
                digits = "".join(ch for ch in limpo if ch.isdigit())
                self.assertNotIn("11222333000181", digits, f"broken CNPJ leaked via {name}: {limpo!r}")

    def test_broken_pem_obfuscated_across_lines_spaces_tabs(self):
        variants = {
            "newline": "-----\nBEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n-----END RSA PRIVATE KEY-----",
            "space": "----- BEGIN   RSA   PRIVATE   KEY -----\nMIIEowIBAAKCAQEA0...\n----- END   RSA   PRIVATE   KEY -----",
            "tab": "-----\tBEGIN\tRSA\tPRIVATE\tKEY-----\nMIIEowIBAAKCAQEA0...\n-----\tEND\tRSA\tPRIVATE\tKEY-----",
        }
        for name, text in variants.items():
            with self.subTest(case=name):
                limpo, _ = sr.sanitizar(text, [])
                self.assertNotIn("PRIVATE", limpo, f"broken PEM leaked via {name}: {limpo!r}")
                self.assertNotIn("MIIEowIBAAKCAQEA0", limpo, f"broken PEM body leaked via {name}: {limpo!r}")

    # ------------------------------------------------------------------
    # 4. Multiple PEM blocks and tokens in the same note
    # ------------------------------------------------------------------
    def test_multiple_pem_and_tokens_all_removed(self):
        text = (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE1...\n-----END RSA PRIVATE KEY-----\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
            "sk-" + "a" * 24 + "\n"
            "ghp_" + "b" * 36 + "\n"
            "AKIA" + "C" * 16 + "\n"
        )
        limpo, rel = sr.sanitizar(text, [])
        self.assertNotIn("PRIVATE KEY", limpo)
        self.assertNotIn("sk-", limpo)
        self.assertNotIn("ghp_", limpo)
        self.assertNotIn("AKIA", limpo)
        self.assertGreaterEqual(rel["categorias"].get("CREDENCIAL", 0), 5)

    # ------------------------------------------------------------------
    # 5. False positives in source code: must NOT be blocked by Balance
    # ------------------------------------------------------------------
    def test_false_positives_source_code_not_blocked(self):
        source = (
            "# Python/JSON/YAML source snippet with harmless example values\n"
            "server_ip = '127.0.0.1'\n"
            "gateway_ip = '192.168.1.1'\n"
            "random_uuid = '123e4567-e89b-12d3-a456-426614174000'\n"
            "sha_hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'\n"
            "invalid_cpf = '123.456.789-00'\n"
            "invalid_cnpj = '11.222.333/0001-00'\n"
            "invalid_luhn = '4111 1111 1111 1112'\n"
        )
        self.assertFalse(sr._cpf_valido("123.456.789-00"))
        self.assertFalse(sr._cnpj_valido("11.222.333/0001-00"))
        self.assertFalse(sr._luhn_valido("4111 1111 1111 1112"))

        res = sr.processar_prompt_bruto(
            source,
            dominio_semantico="dev.python",
            tags_afinidade=["python", "code"],
            base_dir=self.base,
            offline=True,
        )
        p = Path(res["caminho"])
        auditado = balanca.auditar_pacote(p, base_dir=self.base, offline=True)
        self.assertEqual(auditado["estado"], "auditado",
                         "Source code with invalid checksums / example IPs must not be blocked by Balance")

    # ------------------------------------------------------------------
    # 6. Fail-closed Balance on malformed input or internal exceptions
    # ------------------------------------------------------------------
    def test_balance_fail_closed_on_malformed_package(self):
        bad = self.base / "quarentena" / "malformed.lng"
        bad.write_text("{ not valid json", encoding="utf-8")
        with self.assertRaises(Exception):
            balanca.auditar_pacote(bad, base_dir=self.base, offline=True)

    def test_balance_fail_closed_on_auditor_exception(self):
        res = sr.processar_prompt_bruto(
            "Safe technical documentation about microservices.",
            dominio_semantico="architecture",
            tags_afinidade=["microservices"],
            base_dir=self.base,
            offline=True,
        )
        p = Path(res["caminho"])

        def malicious_auditor(p_text):
            raise RuntimeError("Database connection lost during audit evaluation")

        auditado = balanca.auditar_pacote(p, auditores_fn=[malicious_auditor], base_dir=self.base)
        self.assertEqual(auditado["estado"], "rejeitado",
                         "Auditor exception must result in fail-closed rejection")

    def test_balance_fail_closed_on_sanitizer_exception(self):
        res = sr.processar_prompt_bruto(
            "Safe technical documentation about containers.",
            dominio_semantico="architecture",
            tags_afinidade=["containers"],
            base_dir=self.base,
            offline=True,
        )
        p = Path(res["caminho"])
        with mock.patch.object(sr, "sanitizar", side_effect=RuntimeError("internal sanitizer crash")):
            with self.assertRaises(Exception):
                balanca.auditar_pacote(p, base_dir=self.base, offline=True)


if __name__ == "__main__":
    unittest.main()
