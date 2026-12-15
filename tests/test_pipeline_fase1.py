"""Testes da Fase 1 do Protocolo Longinus (bancada local).

Valida:
  - sanitização (nenhum dado sensível vaza para o fragmento enviado à API);
  - empacotamento .lng e conformidade com core/schema_lng.json;
  - integridade SHA-256;
  - isolamento brain_privado / brain_publico / quarentena;
  - roteamento stateless (sem histórico, sem persona, sem estado).

Rodar:  python -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHAVE_GOOGLE_SINTETICA = "AIza" + "S" * 35
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402

SCHEMA_PATH = ROOT / "core" / "schema_lng.json"


def _schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


class TestSanitizador(unittest.TestCase):
    def test_remove_dados_pessoais_caminhos_e_credenciais(self):
        bruto = (
            "Ciclano Teste, usuário fulano, arquivo em "
            "C:\\Users\\fulano\\Documents\\projeto\\plano.md e /c/Users/fulano/Scripts/x.py. "
            "Contato: ciclano.teste@exemplo.com, CPF 529.982.247-25, tel (11) 98877-6655. "
            "Chave «redacted:AIza…» e «redacted:sk-…». "
            "API_KEY=s3cr3tvalue123. Quero otimizar consultas SQL em PostgreSQL."
        )
        nomes = ["fulano", "ciclano", "teste", "beltrano"]
        limpo, rel = sr.sanitizar(bruto, nomes_proprios=nomes)

        for proibido in [
            "fulano", "Ciclano", "Teste", "C:\\Users", "/c/Users",
            "ciclano.teste@exemplo.com", "529.982.247-25", "98877",
            "AIzaSy", "sk-1234", "s3cr3tvalue123",
        ]:
            self.assertNotIn(proibido, limpo, f"vazou: {proibido}")
        self.assertIn("[REDIGIDO:", limpo)
        self.assertFalse(sr.contem_dados_sensiveis(limpo, nomes_proprios=nomes))
        self.assertGreater(rel["redacoes"], 0)
        self.assertIn("CAMINHO_LOCAL", rel["categorias"])
        self.assertIn("CREDENCIAL", rel["categorias"])
        # conteúdo técnico preservado
        self.assertIn("PostgreSQL", limpo)

    def test_texto_tecnico_limpo_nao_e_alterado(self):
        texto = "Explique o algoritmo de consenso Raft em três parágrafos."
        limpo, rel = sr.sanitizar(texto, nomes_proprios=["fulano", "ciclano", "teste", "beltrano"])
        self.assertEqual(limpo, texto)
        self.assertEqual(rel["redacoes"], 0)
        self.assertFalse(sr.contem_dados_sensiveis(limpo, nomes_proprios=["fulano", "ciclano", "teste", "beltrano"]))

    def test_detecta_dados_sensiveis_em_texto_cru(self):
        nomes = ["fulano", "ciclano", "teste", "beltrano"]
        self.assertTrue(sr.contem_dados_sensiveis("C:\\Users\\fulano\\x.txt", nomes_proprios=nomes))
        self.assertTrue(sr.contem_dados_sensiveis(CHAVE_GOOGLE_SINTETICA, nomes_proprios=nomes))
        self.assertTrue(sr.contem_dados_sensiveis("a@b.com", nomes_proprios=nomes))
        self.assertTrue(sr.contem_dados_sensiveis("usuário fulano", nomes_proprios=nomes))
        self.assertFalse(sr.contem_dados_sensiveis("Use índices B-tree em UUIDs.", nomes_proprios=nomes))


class TestPacoteLng(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("brain_privado", "brain_publico", "quarentena", "config"):
            (self.base / d).mkdir(parents=True, exist_ok=True)
        (self.base / "config" / "node_config.json").write_text(
            json.dumps({"nomes_proprios": ["fulano", "ciclano", "teste", "beltrano"]}), encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _processar(self, prompt, domin="engenharia_de_dados", tags=None):
        return sr.processar_prompt_bruto(
            prompt,
            dominio_semantico=domin,
            tags_afinidade=tags or ["sql", "postgresql"],
            base_dir=self.base,
            offline=True,
        )

    def test_pacote_gerado_respeita_schema_em_quarentena(self):
        res = self._processar(
            "Ciclano rodou em C:\\Users\\fulano: como criar índice parcial no Postgres?"
        )
        caminho = Path(res["caminho"])
        self.assertEqual(caminho.parent, self.base / "quarentena")
        self.assertEqual(caminho.suffix, ".lng")

        pacote = json.loads(caminho.read_text(encoding="utf-8"))
        erros = sr.validar_pacote(pacote, _schema())
        self.assertEqual(erros, [], f"schema violado: {erros}")

        for campo in [
            "id", "versao_protocolo", "dominio_semantico", "tags_afinidade",
            "conteudo_destilado", "hash_sha256", "score_balanca",
            "provas_deterministicas", "assinatura_no",
        ]:
            self.assertIn(campo, pacote)
        self.assertEqual(pacote["estado"], "quarentena")
        self.assertIsNone(pacote["score_balanca"])
        self.assertEqual(len(pacote["hash_sha256"]), 64)
        self.assertEqual(pacote["hash_sha256"], sr.calcular_hash(pacote))
        self.assertEqual(pacote["dominio_semantico"], "engenharia_de_dados")
        # nenhum vestígio pessoal dentro do pacote (inclusive metadados)
        serializado = json.dumps(pacote, ensure_ascii=False)
        self.assertNotIn("fulano", serializado.lower())
        self.assertNotIn("C:\\\\Users", serializado)
        # versão markdown legível ao lado
        md = caminho.with_suffix(".md")
        self.assertTrue(md.exists())

    def test_hash_detecta_adulteracao(self):
        res = self._processar("Explicação genérica sobre filas de mensagens.")
        pacote = json.loads(Path(res["caminho"]).read_text(encoding="utf-8"))
        self.assertTrue(sr.verificar_integridade(pacote))
        pacote["conteudo_destilado"]["markdown"] += "\nconteúdo injetado"
        self.assertFalse(sr.verificar_integridade(pacote))
        self.assertIsNotNone(sr.validar_pacote(pacote, _schema()))

    def test_isolamento_entre_brains(self):
        self._processar("Como configurar replicação lógica no PostgreSQL?")
        self.assertEqual(list((self.base / "brain_publico").iterdir()), [])
        self.assertEqual(list((self.base / "brain_privado").iterdir()), [])
        self.assertTrue(list((self.base / "quarentena").glob("*.lng")))

    def test_saida_do_motor_e_ressanitizada(self):
        # motor malicioso/descuidado devolve segredo na resposta
        def post_falso(url, headers, body, timeout):
            return {
                "texto": "Resposta técnica. Chave do autor: " + CHAVE_GOOGLE_SINTETICA + " e caminho C:\\Users\\fulano\\segredo.txt",
                "tokens": 42,
            }

        roteador = sr.RoteadorStateless(
            [{"nome": "falso", "tipo": "openai", "url": "http://x", "modelo": "m",
              "chave_env": "X", "timeout_s": 5}],
            http_post=post_falso,
            env={"X": "k"},
        )
        res = sr.processar_prompt_bruto(
            "Como funciona um índice composto?",
            dominio_semantico="banco_de_dados",
            tags_afinidade=["indice"],
            base_dir=self.base,
            roteador=roteador,
        )
        texto = Path(res["caminho"]).read_text(encoding="utf-8")
        self.assertNotIn("AIzaSy", texto)
        self.assertNotIn("fulano", texto.lower())
        pacote = json.loads(texto)
        self.assertEqual(sr.validar_pacote(pacote, _schema()), [])
        self.assertEqual(pacote["provas_deterministicas"]["motor"], "falso")
        self.assertEqual(pacote["provas_deterministicas"]["tokens"], 42)


class TestRoteadorStateless(unittest.TestCase):
    def setUp(self):
        self.estado = {"chamadas": []}
        self.motores = [
            {"nome": "gemini", "tipo": "gemini",
             "url": "https://g.example/v1beta/models/{modelo}:generateContent",
             "modelo": "gemini-teste", "chave_env": "GEMINI_API_KEY", "timeout_s": 10},
            {"nome": "deepseek", "tipo": "openai",
             "url": "https://d.example/chat/completions",
             "modelo": "deepseek-teste", "chave_env": "DEEPSEEK_API_KEY", "timeout_s": 10},
        ]
        self.env = {"GEMINI_API_KEY": "k1", "DEEPSEEK_API_KEY": "k2"}

    def test_requisicao_deepseek_sem_historico_e_sem_system(self):
        req = sr.montar_requisicao(self.motores[1], "Fragmento técnico limpo.", self.env)
        body = req["json"]
        self.assertEqual(req["url"], "https://d.example/chat/completions")
        self.assertEqual(len(body["messages"]), 1)
        self.assertEqual(body["messages"][0]["role"], "user")
        self.assertFalse(body.get("store", False))
        self.assertNotIn("history", json.dumps(body).lower())
        self.assertNotIn("system", json.dumps(body).lower())
        self.assertEqual(req["headers"]["Authorization"], "Bearer k2")

    def test_requisicao_gemini_sem_system_instruction_e_sem_contexto(self):
        req = sr.montar_requisicao(self.motores[0], "Fragmento técnico limpo.", self.env)
        body = req["json"]
        self.assertIn("gemini-teste:generateContent", req["url"])
        self.assertEqual(len(body["contents"]), 1)
        self.assertEqual(body["contents"][0]["role"], "user")
        self.assertNotIn("systemInstruction", body)
        self.assertNotIn("history", body)
        self.assertIn("key=", req["url"] + json.dumps(req["headers"]))

    def test_fallback_quando_primeiro_motor_falha(self):
        def post(url, headers, body, timeout):
            if "g.example" in url:
                raise RuntimeError("503 indisponível")
            return {"texto": "ok deepseek", "tokens": 7}

        roteador = sr.RoteadorStateless(self.motores, http_post=post, env=self.env)
        saida = roteador.executar("Fragmento técnico limpo.")
        self.assertEqual(saida["motor"], "deepseek")
        self.assertEqual(saida["texto"], "ok deepseek")
        self.assertEqual(len(saida["tentativas"]), 2)
        self.assertTrue(saida["tentativas"][0]["ok"] is False)
        self.assertTrue(saida["tentativas"][1]["ok"] is True)

    def test_prompt_enviado_e_sempre_o_sanitizado(self):
        recebidos = []

        def post(url, headers, body, timeout):
            recebidos.append(body)
            return {"texto": "resposta", "tokens": 1}

        roteador = sr.RoteadorStateless(self.motores[:1], http_post=post, env=self.env)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for d in ("brain_privado", "brain_publico", "quarentena", "config"):
                (base / d).mkdir(parents=True, exist_ok=True)
            (base / "config" / "node_config.json").write_text(
                json.dumps({"nomes_proprios": ["fulano", "ciclano", "teste", "beltrano"]}), encoding="utf-8"
            )
            sr.processar_prompt_bruto(
                "Ciclano em C:\\Users\\fulano quer saber de índices GIN no Postgres.",
                dominio_semantico="banco_de_dados",
                tags_afinidade=["gin"],
                base_dir=base,
                roteador=roteador,
            )
        corpo = json.dumps(recebidos[0], ensure_ascii=False)
        self.assertNotIn("fulano", corpo.lower())
        self.assertNotIn("C:\\\\Users", corpo)
        self.assertIn("GIN", corpo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
