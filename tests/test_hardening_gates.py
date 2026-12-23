"""Regression tests for fail-closed gates: Lilith PII check, Eve promotion gates, and Fruit key ACL."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import balanca_auditoria as balanca  # noqa: E402
import crivo_deterministico as crivo  # noqa: E402
import promotor_brain as promotor  # noqa: E402


class TestHardeningGates(unittest.TestCase):
    def _base(self, root_tmp: Path) -> Path:
        base = root_tmp / "node"
        for d in ("brain_privado", "brain_publico", "quarentena", "config", "core"):
            (base / d).mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "core" / "schema_lng.json", base / "core" / "schema_lng.json")
        (base / "config" / "node_config.json").write_text(json.dumps({
            "versao_protocolo": "0.1.5-fase1.5",
            "no": {"nome": "sandbox"},
            "nomes_proprios": ["Maria Silva"],
            "motores": [
                {"nome": "m1", "tipo": "openai", "url": "http://x", "modelo": "m", "chave_env": "K1"},
                {"nome": "m2", "tipo": "openai", "url": "http://x", "modelo": "m", "chave_env": "K2"},
            ],
        }), encoding="utf-8")
        return base

    def _new_pkg(self, base: Path) -> Path:
        res = sr.processar_prompt_bruto(
            "Safe technical documentation about microservices.",
            dominio_semantico="architecture",
            tags_afinidade=["arch"],
            base_dir=base,
            offline=True,
        )
        return Path(res["caminho"])

    def test_lilith_blocks_preexisting_cpf_and_secret(self):
        for injected in ("CPF 111.444.777-35", "key sk-proj-abcdefghijklmno1234567890"):
            with tempfile.TemporaryDirectory() as tmp:
                base = self._base(Path(tmp))
                p = self._new_pkg(base)
                d = json.loads(p.read_text(encoding="utf-8"))
                d["conteudo_destilado"]["markdown"] = injected
                p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
                with self.assertRaises(RuntimeError) as ctx:
                    balanca.auditar_pacote(p, base_dir=base, offline=True)
                self.assertIn("sensitive", str(ctx.exception).lower())
                self.assertNotIn(injected, str(ctx.exception))
                self.assertNotIn("111.444.777-35", str(ctx.exception))
                after = json.loads(p.read_text(encoding="utf-8"))
                self.assertNotEqual(after.get("estado"), "auditado")

    def test_eve_rejects_unaudited_low_score_and_contaminated(self):
        cases = ("unaudited", "low_score", "contaminated")
        for case in cases:
            with tempfile.TemporaryDirectory() as tmp:
                base = self._base(Path(tmp))
                p = self._new_pkg(base)
                audited = balanca.auditar_pacote(p, base_dir=base, offline=True)
                sealed = crivo.aplicar_crivo(audited, base_dir=base)
                if case == "unaudited":
                    sealed["estado"] = "quarentena"
                elif case == "low_score":
                    sealed["score_balanca"] = {"consenso": 0.1, "divergencia": 0.9, "motores": []}
                else:
                    sealed["conteudo_destilado"]["markdown"] = "CPF 111.444.777-35"
                with self.assertRaises(Exception) as ctx:
                    promotor.promover_pacote(sealed, base_dir=base)
                self.assertNotIn("111.444.777-35", str(ctx.exception))
                self.assertEqual(sealed.get("estado") != "publicado", True)
                public_files = list((base / "brain_publico").rglob("*"))
                self.assertEqual([x for x in public_files if x.is_file()], [])

    def test_fruit_keygen_private_key_restrictive(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "keys"
            r = subprocess.run(
                [sys.executable, str(ROOT / "longinus_cli.py"), "fruit", "keygen", "--out-dir", str(out_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            priv = out_dir / "fruit_ed25519_private.pem"
            self.assertTrue(priv.is_file())
            if os.name == "nt":
                check = subprocess.run(
                    ["icacls", str(priv)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="ignore",
                )
                self.assertEqual(check.returncode, 0)
                out = check.stdout + check.stderr
                user = (os.environ.get("USERNAME") or os.environ.get("USER") or "").upper()
                self.assertIn(user, out.upper())
                self.assertNotIn("(I)", out)
            else:
                self.assertEqual(stat.S_IMODE(os.stat(priv).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
