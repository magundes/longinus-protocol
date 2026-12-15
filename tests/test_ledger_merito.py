"""Testes do Livro-Razão Local de Mérito — Protocolo Longinus.

Valida:
  - Registro append-only encadeado por SHA-256 (cadeia de hashes);
  - Crédito automático de PUBLICACAO_LNG proporcional ao score_balanca após promoção pela Eva;
  - Distribuição 60/25/15 (Eva, Lilith, Adam) em CONSULTA_SHARD com débito/crédito;
  - Verificação de integridade da cadeia e detecção de adulteração no ledger_merito.json;
  - Comando CLI 'merito'.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import crivo_deterministico as crivo
import promotor_brain as promotor
try:
    import ledger_recompensas as ledger
except ImportError:
    ledger = None


class TestLedgerMerito(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config", "core"):
            (self.base / d).mkdir(parents=True, exist_ok=True)
        (self.base / "core" / "schema_lng.json").write_text(
            (ROOT / "core" / "schema_lng.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.base / "config" / "node_config.json").write_text(
            (ROOT / "config" / "node_config.json").read_text(encoding="utf-8"), encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_modulo_existe(self):
        self.assertIsNotNone(ledger, "core/ledger_recompensas.py não implementado")

    def test_ledger_append_only_e_integridade(self):
        if ledger is None:
            self.skipTest("Ledger não implementado")

        ledger.inicializar_ledger(self.base)
        ledger.registrar_evento(self.base, "EVENTO_GENESIS", {"info": "inicio"})
        ledger.registrar_evento(self.base, "TESTE_REG", {"valor": 100})

        valido, errs = ledger.verificar_integridade_ledger(self.base)
        self.assertTrue(valido, f"Integridade falhou: {errs}")

        ledger_path = self.base / "config" / "ledger_merito.json"
        dados = json.loads(ledger_path.read_text(encoding="utf-8"))
        dados["eventos"][1]["dados"]["valor"] = 9999
        ledger_path.write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")

        valido2, errs2 = ledger.verificar_integridade_ledger(self.base)
        self.assertFalse(valido2)
        self.assertTrue(any("hash" in e.lower() for e in errs2))

    def test_credito_publicacao_pela_eva(self):
        if ledger is None:
            self.skipTest("Ledger não implementado")

        res = sr.processar_prompt_bruto(
            "Otimização de índices B-tree.",
            dominio_semantico="banco_de_dados",
            tags_afinidade=["sql"],
            base_dir=self.base,
            offline=True
        )
        p = json.loads(Path(res["caminho"]).read_text(encoding="utf-8"))
        p["estado"] = "auditado"
        p["score_balanca"] = {"consenso": 0.90, "divergencia": 0.10, "motores": ["m1", "m2"]}
        p_selado = crivo.aplicar_crivo(p, base_dir=self.base)

        promotor.promover_pacote(p_selado, caminho_origem=Path(res["caminho"]), base_dir=self.base)

        resumo = ledger.obter_resumo_merito(self.base)
        self.assertGreater(resumo["saldo_creditos"], 0.0)
        self.assertEqual(resumo["total_publicacoes"], 1)

    def test_consulta_shard_split_60_25_15(self):
        if ledger is None:
            self.skipTest("Ledger não implementado")

        ledger.inicializar_ledger(self.base)
        ledger.registrar_credito(self.base, 100.0, "INICIAL")

        ev = ledger.registrar_consulta_shard(self.base, "lng-teste-123", custo=1.0)
        dados = ev["dados"]
        self.assertEqual(dados["custo"], 1.0)
        self.assertAlmostEqual(dados["split"]["eva_producao_60"], 0.60)
        self.assertAlmostEqual(dados["split"]["lilith_auditoria_25"], 0.25)
        self.assertAlmostEqual(dados["split"]["adam_roteamento_15"], 0.15)

        resumo = ledger.obter_resumo_merito(self.base)
        self.assertEqual(resumo["total_consultas"], 1)

    def test_cli_merito(self):
        res = subprocess.run(
            [sys.executable, str(ROOT / "longinus_cli.py"), "merito", "--base-dir", str(self.base)],
            capture_output=True, text=True, encoding="utf-8"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("saldo_creditos_merito", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
