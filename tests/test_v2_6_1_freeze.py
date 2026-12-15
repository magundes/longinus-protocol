"""Testes de congelamento v2.6.1-freeze — AST de rede, gateway bidirecional, Luhn."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402

GATEWAY = ROOT / "core" / "sanitizador_e_roteador.py"
PROIBIDOS = {"urllib", "requests", "httpx", "socket"}


class TestGatewayUnicoPorConstrucao(unittest.TestCase):
    def test_nenhum_import_de_rede_fora_do_gateway(self):
        violacoes = []
        for py in sorted(ROOT.rglob("*.py")):
            if "__pycache__" in py.parts or "dist" in py.parts:
                continue
            if py.resolve() == GATEWAY.resolve():
                continue
            arvore = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(arvore):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in PROIBIDOS or alias.name == "http.client":
                            violacoes.append((str(py.relative_to(ROOT)), alias.name))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in PROIBIDOS or node.module == "http.client" or node.module.startswith("http.client"):
                        violacoes.append((str(py.relative_to(ROOT)), node.module))
        self.assertEqual(violacoes, [], f"import de rede fora do gateway: {violacoes}")


class TestGatewayBidirecional(unittest.TestCase):
    def test_resposta_de_motor_com_dado_sensivel_e_redigida_no_gateway(self):
        cpf_valido = "529.982.247-25"
        chave = "sk-" + "b" * 24

        def post(url, headers, body, timeout):
            return {"texto": f"Resposta do motor: CPF {cpf_valido} chave {chave}", "tokens": 3}

        motores = [{"nome": "mock", "tipo": "openai", "url": "https://m.example/chat",
                    "modelo": "m", "chave_env": "K", "timeout_s": 5}]
        saida = sr.invocar_motor_externo(
            motores, "Pergunta técnica limpa sobre filas.", env={"K": "x"}, http_post=post
        )
        self.assertNotIn(cpf_valido, saida["texto"])
        self.assertNotIn(chave, saida["texto"])
        self.assertIn("[REDIGIDO:", saida["texto"])


class TestLuhn(unittest.TestCase):
    def test_16_digitos_invalido_nao_e_cartao_mas_valido_e_redigido(self):
        invalido, rel_inv = sr.sanitizar("Número de referência 1234 5678 9012 3456 fim.", [])
        self.assertIn("1234 5678 9012 3456", invalido)
        self.assertNotIn("CARTAO", rel_inv["categorias"])

        valido, rel_val = sr.sanitizar("Cartão 4111 1111 1111 1111 fim.", [])
        self.assertNotIn("4111 1111 1111 1111", valido)
        self.assertIn("CARTAO", rel_val["categorias"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
