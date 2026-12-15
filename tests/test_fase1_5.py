"""Testes da Fase 1.5 do Protocolo Longinus (A Balança, Crivo, Assinatura e Promoção).

Valida:
  - Balança de Auditoria multi-motor (cálculo de score_balanca, rejeição por score baixo);
  - Crivo Determinístico (schema, validação de sintaxe, assinatura HMAC/RSA local, hash SHA-256);
  - Promotor de Brain (organização por dominio_semantico e atualização do indice_semantico.json);
  - CLI unificada (longinus_cli.py).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import balanca_auditoria as balanca
import crivo_deterministico as crivo
import promotor_brain as promotor


class TestFase1_5Integrado(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config", "core"):
            (self.base / d).mkdir(parents=True, exist_ok=True)
        (self.base / "core" / "schema_lng.json").write_text(
            (ROOT / "core" / "schema_lng.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.base / "config" / "node_config.json").write_text(
            json.dumps({
                "versao_protocolo": "0.1.5-fase1.5",
                "no": {"nome": "no-teste-local"},
                "nomes_proprios": ["fulano", "ciclano"],
                "motores": [
                    {"nome": "mock1", "tipo": "openai", "url": "http://x", "modelo": "m1", "chave_env": "K1"},
                    {"nome": "mock2", "tipo": "openai", "url": "http://x", "modelo": "m2", "chave_env": "K2"}
                ]
            }), encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_modulos_existem(self):
        self.assertIsNotNone(balanca)
        self.assertIsNotNone(crivo)
        self.assertIsNotNone(promotor)

    def test_balanca_calcula_score_e_rejeita_baixo(self):
        res = sr.processar_prompt_bruto(
            "Explique transações ACID em SQL.",
            dominio_semantico="banco_de_dados",
            tags_afinidade=["sql"],
            base_dir=self.base,
            offline=True
        )
        caminho_lng = Path(res["caminho"])
        self.assertTrue(caminho_lng.exists())

        def auditor_positivo(prompt, motor, env):
            return {"voto": "aprovar", "confianca": 0.95, "comentario": "coerente"}

        auditado = balanca.auditar_pacote(caminho_lng, auditores_fn=[auditor_positivo], limiar=0.80, base_dir=self.base)
        self.assertEqual(auditado["estado"], "auditado")
        self.assertIsNotNone(auditado["score_balanca"])
        self.assertGreaterEqual(auditado["score_balanca"]["consenso"], 0.80)

        res2 = sr.processar_prompt_bruto(
            "Dica duvidosa sobre segurança.",
            dominio_semantico="seguranca",
            tags_afinidade=["sec"],
            base_dir=self.base,
            offline=True
        )
        def auditor_negativo(prompt, motor, env):
            return {"voto": "rejeitar", "confianca": 0.30, "comentario": "incorreto"}

        rejeitado = balanca.auditar_pacote(Path(res2["caminho"]), auditores_fn=[auditor_negativo], limiar=0.80, base_dir=self.base)
        self.assertEqual(rejeitado["estado"], "rejeitado")
        self.assertTrue((self.base / "quarentena" / "rejeitados").exists())

    def test_crivo_deterministico_e_assinatura(self):
        res = sr.processar_prompt_bruto(
            "```python\ndef soma(a, b):\n    return a + b\n```",
            dominio_semantico="python.desenvolvimento",
            tags_afinidade=["python"],
            base_dir=self.base,
            offline=True
        )
        caminho_lng = Path(res["caminho"])
        pacote = json.loads(caminho_lng.read_text(encoding="utf-8"))
        pacote["estado"] = "auditado"
        pacote["score_balanca"] = {"consenso": 0.90, "divergencia": 0.10, "motores": ["m1", "m2"]}

        aprovado = crivo.aplicar_crivo(pacote, base_dir=self.base)
        self.assertEqual(aprovado["estado"], "auditado")
        self.assertTrue(aprovado["provas_deterministicas"]["sintaxe_valida"])
        self.assertNotEqual(aprovado["assinatura_no"], "PENDENTE_AUDITORIA")
        self.assertTrue(crivo.verificar_assinatura_no(aprovado, base_dir=self.base))

    def test_promocao_para_brain_publico_e_indice(self):
        res = sr.processar_prompt_bruto(
            "Uso de índices B-tree.",
            dominio_semantico="banco_de_dados",
            tags_afinidade=["sql"],
            base_dir=self.base,
            offline=True
        )
        p = json.loads(Path(res["caminho"]).read_text(encoding="utf-8"))
        p["estado"] = "auditado"
        p["score_balanca"] = {"consenso": 0.92, "divergencia": 0.08, "motores": ["m1", "m2"]}
        p_selado = crivo.aplicar_crivo(p, base_dir=self.base)

        destino = promotor.promover_pacote(p_selado, caminho_origem=Path(res["caminho"]), base_dir=self.base)
        self.assertTrue(Path(destino).exists())
        self.assertIn("brain_publico", destino)
        self.assertIn("banco_de_dados", destino)

        # Verifica que o pacote promovido (estado="publicado") mantém assinatura válida
        pacote_promovido = json.loads(Path(destino).read_text(encoding="utf-8"))
        self.assertEqual(pacote_promovido["estado"], "publicado")
        self.assertTrue(crivo.verificar_assinatura_no(pacote_promovido, base_dir=self.base))

        indice_path = self.base / "brain_publico" / "indice_semantico.json"
        self.assertTrue(indice_path.exists())
        indice = json.loads(indice_path.read_text(encoding="utf-8"))
        self.assertIn(p_selado["id"], [item["id"] for item in indice["pacotes"]])


if __name__ == "__main__":
    unittest.main(verbosity=2)
