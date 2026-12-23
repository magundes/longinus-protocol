"""Testes da Arquitetura de Três Agentes (Adam, Lilith, Eva) — Protocolo Longinus."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestTresAgentesCLI(unittest.TestCase):
    def test_agents_yaml_existe_e_define_tres_agentes(self):
        agents_yaml = ROOT / "config" / "agents.yaml"
        self.assertTrue(agents_yaml.exists(), "config/agents.yaml ausente")
        conteudo = agents_yaml.read_text(encoding="utf-8").lower()
        self.assertIn("adam:", conteudo)
        self.assertIn("lilith:", conteudo)
        self.assertIn("eva:", conteudo)
        self.assertIn("brain_privado", conteudo)
        self.assertIn("brain_publico", conteudo)
        self.assertIn("quarentena", conteudo)

    def test_cli_exibe_logs_identificados_por_agente(self):
        tmp = tempfile.TemporaryDirectory()
        base = Path(tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config", "core"):
            (base / d).mkdir(parents=True, exist_ok=True)
        shutil.copy(str(ROOT / "core" / "schema_lng.json"), str(base / "core" / "schema_lng.json"))
        shutil.copy(str(ROOT / "config" / "node_config.json"), str(base / "config" / "node_config.json"))
        shutil.copy(str(ROOT / "config" / "agents.yaml"), str(base / "config" / "agents.yaml"))

        out_proc = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "processar",
             "Teste técnico de fila de mensagens com Kafka em arquitetura distribuída.",
             "--dominio", "sistemas_distribuidos", "--tags", "kafka,fila", "--offline",
             "--base-dir", str(base)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(out_proc.returncode, 0, out_proc.stderr)
        self.assertIn("[ADAM]", out_proc.stdout)

        out_aud = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "auditar", "--limiar", "0.80",
             "--offline", "--base-dir", str(base)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(out_aud.returncode, 0, out_aud.stderr)
        self.assertIn("[LILITH]", out_aud.stdout)
        self.assertIn("[EVA]", out_aud.stdout)

        out_stat = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "status", "--base-dir", str(base)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(out_stat.returncode, 0, out_stat.stderr)
        self.assertIn("Longinus Protocol", out_stat.stdout)

        tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
