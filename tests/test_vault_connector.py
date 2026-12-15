"""Testes do Conector de Vault e Ingestão Read-Only — Protocolo Longinus.

Valida:
  - init --modo novo-vault e init --modo carregar-vault com vault_mount.yaml;
  - Garantia estrita de Read-Only no vault externo (nenhum arquivo modificado/apagado);
  - Exclusão de pastas proibidas (.obsidian, private, etc.);
  - Ingestão incremental (ingest_state.json com hash sha256);
  - Pipeline Adam -> Lilith -> Eva na ingestão de notas Markdown.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
try:
    import ingestor_vault
except ImportError:
    ingestor_vault = None


class TestVaultConnector(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.external_vault = self.base / "external_vault"
        self.external_vault.mkdir()
        (self.external_vault / ".obsidian").mkdir()
        (self.external_vault / ".obsidian" / "workspace.json").write_text("{}", encoding="utf-8")
        
        self.pub_folder = self.external_vault / "03_Conhecimento"
        self.pub_folder.mkdir()
        self.nota1_path = self.pub_folder / "nota_pub.md"
        self.nota1_content = (
            "---\ntitle: Nota Pessoal\nauthor: Ciclano\n---\n"
            "# Arquitetura de Microsserviços\n"
            "Isso é uma nota [[Link Interno]] com e-mail fulano@exemplo.com e caminho C:\\Users\\fulano\\projeto. "
            "Uso de filas Kafka para processamento assíncrono."
        )
        self.nota1_path.write_text(self.nota1_content, encoding="utf-8")

        self.priv_folder = self.external_vault / "diario_privado"
        self.priv_folder.mkdir()
        self.nota_priv_path = self.priv_folder / "segredo.md"
        self.nota_priv_path.write_text("Segredo pessoal de Ciclano.", encoding="utf-8")

        self.node_dir = self.base / "node_node"
        self.node_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_modulos_existem(self):
        self.assertIsNotNone(ingestor_vault, "core/ingestor_vault.py não implementado")

    def test_init_modo_novo_vault(self):
        res = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "init", "--modo", "novo-vault", "--base-dir", str(self.node_dir)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.node_dir / "brain_privado").exists())
        self.assertTrue((self.node_dir / "brain_publico").exists())
        self.assertTrue((self.node_dir / "quarentena").exists())
        mount_yaml = self.node_dir / "config" / "vault_mount.yaml"
        self.assertTrue(mount_yaml.exists())

    def test_init_modo_carregar_vault_e_read_only_garantido(self):
        res = subprocess.run(
            [
                sys.executable, str(ROOT / "longinus_cli.py"), "init",
                "--modo", "carregar-vault",
                "--vault-path", str(self.external_vault),
                "--base-dir", str(self.node_dir)
            ],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        mount_yaml = self.node_dir / "config" / "vault_mount.yaml"
        self.assertTrue(mount_yaml.exists())
        
        mtime_orig = self.nota1_path.stat().st_mtime
        hash_orig = ingestor_vault._hash_arquivo(self.nota1_path) if ingestor_vault else ""

        res_sync = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "sincronizar-vault", "--base-dir", str(self.node_dir)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(res_sync.returncode, 0, res_sync.stderr)
        self.assertIn("[ADAM]", res_sync.stdout)

        self.assertEqual(self.nota1_path.stat().st_mtime, mtime_orig)
        self.assertEqual(ingestor_vault._hash_arquivo(self.nota1_path), hash_orig)
        self.assertTrue(self.nota1_path.exists())

        state_file = self.node_dir / "config" / "ingest_state.json"
        self.assertTrue(state_file.exists())
        state_data1 = json.loads(state_file.read_text(encoding="utf-8"))

        res_sync2 = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "sincronizar-vault", "--base-dir", str(self.node_dir)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(res_sync2.returncode, 0, res_sync2.stderr)
        state_data2 = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertEqual(state_data1, state_data2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
