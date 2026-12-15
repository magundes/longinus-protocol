"""Testes de regressão v2.6.1 — gateway único de egresso, padrões globais e lote."""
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


class TestGatewayEgresso(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config"):
            (self.base / d).mkdir(parents=True, exist_ok=True)
        (self.base / "config" / "node_config.json").write_text(
            json.dumps({"nomes_proprios": ["fulano"]}), encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _pacote_quarentena(self, markdown):
        res = sr.processar_prompt_bruto(
            "Nota técnica sobre filas Kafka e idempotência de consumidores.",
            dominio_semantico="teste", base_dir=self.base, offline=True,
        )
        p = Path(res["caminho"])
        dados = json.loads(p.read_text(encoding="utf-8"))
        dados["conteudo_destilado"]["markdown"] = markdown
        p.write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
        return p

    def test_lilith_bloqueia_dado_sensivel_residual_falha_fechada(self):
        chamou = {"auditor": False}

        def auditor(p, nome, env):
            chamou["auditor"] = True
            return {"voto": "aprovar", "confianca": 1.0, "comentario": "ok"}

        p = self._pacote_quarentena("Texto sem redação suficiente: fulano@exemplo.com")
        with mock.patch.object(
            sr, "sanitizar",
            side_effect=lambda texto, nomes=None: (texto, {"redacoes": 0, "categorias": {}, "limpo": False}),
        ):
            with self.assertRaises(RuntimeError):
                balanca.auditar_pacote(p, auditores_fn=[auditor], base_dir=self.base)
        self.assertFalse(chamou["auditor"], "auditor não pode ser chamado após residual")

    def test_offline_true_garante_zero_chamadas_de_rede(self):
        def post_que_falha(*args, **kwargs):
            raise AssertionError("chamada HTTP proibida em offline=True")

        motores = [{"nome": "gemini", "tipo": "gemini", "url": "https://g.example/{modelo}",
                    "modelo": "m", "chave_env": "GEMINI_API_KEY", "timeout_s": 5}]
        with mock.patch.object(sr, "_http_post_real", side_effect=AssertionError("rede!")) as http_mock:
            res = sr.processar_prompt_bruto(
                "Explicação técnica sobre replicação lógica no PostgreSQL.",
                dominio_semantico="banco", base_dir=self.base, offline=True,
            )
            auditado = balanca.auditar_pacote(Path(res["caminho"]), base_dir=self.base, offline=True)
            with self.assertRaises(RuntimeError):
                sr.invocar_motor_externo(motores, "Qualquer texto", env={}, offline=True,
                                         http_post=post_que_falha)
        self.assertEqual(auditado["estado"], "auditado")
        self.assertFalse(http_mock.called)

    def test_redacao_ssn_e_iban(self):
        texto = (
            "SSN: 123-45-6789; IBAN: DE89370400440532013000; "
            "UUID PIX: 123e4567-e89b-12d3-a456-426614174000; "
            "IPv6: 2001:db8::1; caminho /Users/fulano/nota.md e /home/fulano/x.txt."
        )
        limpo, rel = sr.sanitizar(texto, ["fulano"])
        for proibido in ("123-45-6789", "DE89370400440532013000",
                         "123e4567-e89b-12d3-a456-426614174000", "2001:db8::1",
                         "/Users/fulano", "/home/fulano"):
            self.assertNotIn(proibido, limpo, f"vazou: {proibido}")
        self.assertFalse(sr.contem_dados_sensiveis(limpo, ["fulano"]))
        self.assertGreaterEqual(rel["redacoes"], 5)

    def test_redacao_cnpj_sk_e_akia_e_cnj(self):
        chave_sk = "sk-" + "a" * 24
        chave_akia = "AKIA" + "A" * 16
        texto = (
            "CNPJ 11.222.333/0001-81; chave " + chave_sk + "; "
            + chave_akia + "; processo 1234567-89.2024.8.26.0100; "
            "cartão 4111 1111 1111 1111."
        )
        limpo, rel = sr.sanitizar(texto, [])
        for proibido in ("11.222.333/0001-81", chave_sk,
                         chave_akia, "1234567-89.2024.8.26.0100",
                         "4111 1111 1111 1111"):
            self.assertNotIn(proibido, limpo, f"vazou: {proibido}")
        self.assertGreaterEqual(rel["redacoes"], 5)

    def test_lote_contaminado_nao_interrompe_pacote_limpo(self):
        vault = self.base / "vault"
        vault.mkdir()
        (vault / "contaminado.md").write_text(
            "Nota tinta CONTAMINADO sobre arquitetura de banco de dados relacional.", encoding="utf-8"
        )
        (vault / "limpa.md").write_text(
            "Nota técnica limpa sobre índices parciais no PostgreSQL e consultas GIN.", encoding="utf-8"
        )
        ingestor_vault.inicializar_no(self.base, modo="carregar-vault", vault_path=str(vault))
        (self.base / "config" / "node_config.json").write_text(
            json.dumps({"nomes_proprios": ["fulano"]}), encoding="utf-8"
        )
        original = sr.processar_prompt_bruto

        def processar_com_bloqueio(prompt, *args, **kwargs):
            if "CONTAMINADO" in prompt:
                raise RuntimeError("sanitização incompleta: envio bloqueado")
            return original(prompt, *args, **kwargs)

        with mock.patch.object(sr, "processar_prompt_bruto", side_effect=processar_com_bloqueio):
            rel = ingestor_vault.sincronizar_vault(self.base, offline=True, verbose=False)
        self.assertEqual(rel["bloqueadas"], 1)
        self.assertEqual(rel["processadas"], 1)
        publicos = list((self.base / "brain_publico").glob("**/*.lng"))
        self.assertEqual(len(publicos), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
