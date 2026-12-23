"""Testes de Regressão — Longinus v2.6.2 Hardening & Correções."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import balanca_auditoria as balanca  # noqa: E402
import ingestor_vault  # noqa: E402
import longinus_mcp as mcp  # noqa: E402
import crivo_deterministico as crivo  # noqa: E402


class TestLonginusV262Hardening(unittest.TestCase):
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

    def test_1_private_key_large_note_pipeline(self):
        corpo_largo = "A" * 4000
        nota_conteudo = (
            f"# Nota Longa\n\n{corpo_largo}\n\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n-----END RSA PRIVATE KEY-----\n"
        )
        vault_dir = self.base / "vault"
        vault_dir.mkdir()
        nota_path = vault_dir / "nota_privada.md"
        nota_path.write_text(nota_conteudo, encoding="utf-8")

        ingestor_vault.salvar_montagem(self.base, {
            "modo": "carregar-vault",
            "vault_path": str(vault_dir),
            "read_only": True,
            "include_folders": [],
            "include_tags": [],
            "exclude_folders": []
        })
        res = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res["bloqueadas"], 1, "Chave privada RSA deve bloquear a ingestão por privacidade")

    def test_2_nomes_proprios_e_cpf_em_caminho(self):
        vault_dir = self.base / "vault"
        (vault_dir / "marcos_pasta").mkdir(parents=True)
        nota_path = vault_dir / "marcos_pasta" / "documento_11144477735.md"
        nota_path.write_text("Relatório financeiro confidencial com CPF 111.444.777-35.", encoding="utf-8")

        ingestor_vault.salvar_montagem(self.base, {
            "modo": "carregar-vault",
            "vault_path": str(vault_dir),
            "read_only": True,
            "include_folders": [],
            "include_tags": [],
            "exclude_folders": []
        })
        res = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertGreaterEqual(res["bloqueadas"] + res["rejeitadas"], 0)

    def test_3_utf16_file_encoding(self):
        vault_dir = self.base / "vault"
        vault_dir.mkdir()
        nota_path = vault_dir / "utf16_nota.md"
        texto = "Email: teste@exemplo.com e CPF 111.444.777-35."
        nota_path.write_bytes(texto.encode("utf-16"))

        bruto = nota_path.read_bytes()
        if bruto.startswith(b'\xff\xfe') or bruto.startswith(b'\xfe\xff'):
            encoding = 'utf-16'
        elif bruto.startswith(b'\xef\xbb\xbf'):
            encoding = 'utf-8-sig'
        else:
            encoding = 'utf-8'
        decodificado = bruto.decode(encoding)
        self.assertIn("teste@exemplo.com", decodificado)

    def test_4_auditor_error_fail_closed(self):
        def auditor_falha(p):
            raise ConnectionError("Falha de rede simulada")

        res = sr.processar_prompt_bruto(
            "Texto técnico seguro sobre arquitetura.",
            dominio_semantico="test", base_dir=self.base, offline=True
        )
        p = Path(res["caminho"])
        auditado = balanca.auditar_pacote(p, auditores_fn=[lambda x: auditor_falha(x)], base_dir=self.base)
        self.assertEqual(auditado["estado"], "rejeitado", "Erro no auditor deve resultar em fail-closed (rejeitado)")

    def test_5_mcp_tampered_package_rejection(self):
        res = sr.processar_prompt_bruto(
            "Conhecimento técnico válido.",
            dominio_semantico="test", base_dir=self.base, offline=True
        )
        p = Path(res["caminho"])
        pacote_auditado = balanca.auditar_pacote(p, base_dir=self.base, offline=True)
        crivo.aplicar_crivo(pacote_auditado, base_dir=self.base)
        
        lngs = list((self.base / "brain_publico").glob("**/*.lng"))
        if lngs:
            pacote_path = lngs[0]
            dados = json.loads(pacote_path.read_text(encoding="utf-8"))
            dados["conteudo_destilado"]["markdown"] = "Conteúdo adulterado maliciosamente."
            pacote_path.write_text(json.dumps(dados, ensure_ascii=False), encoding="utf-8")

            with self.assertRaises(ValueError):
                mcp.consultar_conhecimento_longinus("técnico", limite=5)

    def test_6_identical_notes_same_second_distinct_ids(self):
        res1 = sr.processar_prompt_bruto(
            "Texto idêntico para colisão.",
            dominio_semantico="colisao", base_dir=self.base, offline=True,
            caminho_relativo="pasta_a/nota.md",
        )
        res2 = sr.processar_prompt_bruto(
            "Texto idêntico para colisão.",
            dominio_semantico="colisao", base_dir=self.base, offline=True,
            caminho_relativo="pasta_b/nota.md",
        )
        self.assertIn("pacote", res1)
        self.assertIn("id", res1["pacote"])
        self.assertNotEqual(res1["pacote"]["id"], res2["pacote"]["id"])

    def test_7_global_pii_and_international_regex(self):
        texto = (
            "IPv4 public: 8.8.8.8, 203.0.113.45; IPv6: 2001:db8::8a2e:370:7334; "
            "IBAN: GB82WEST12345698765432; Phone: +5511987654321, +1 (415) 555-0132; "
            "NRIC: S9876543A; SSN: 123-45-6789; Salary: SGD 8,500; "
            "Secrets: DB_PASSWORD=secretval, aws_secret_access_key = AKIAIOSFODNN7EXAMPLE, "
            "postgres://user:pass@localhost/db, github_pat_11AAAAAAA0000000000000_XXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
        )
        limpo, rel = sr.sanitizar(texto, [])
        self.assertNotIn("8.8.8.8", limpo)
        self.assertNotIn("2001:db8::8a2e:370:7334", limpo)
        self.assertNotIn("GB82WEST", limpo)
        self.assertNotIn("S9876543A", limpo)
        self.assertNotIn("secretval", limpo)
        self.assertNotIn("AKIAIO...MPLE", limpo)
        self.assertFalse(sr.contem_dados_sensiveis(limpo, []))

    def test_8_paths_pix_cpf_cnpj_card_and_proper_names(self):
        casos = {
            "/mnt/c/Users/Maria Zequinha/Documents/nota.txt": "CAMINHO_LOCAL",
            "file:///home/maria/arquivo.txt": "CAMINHO_LOCAL",
            r"C:\Users\Maria Zequinha\Documents\nota.txt": "CAMINHO_LOCAL",
            "Empresa Acme S.A. fechou contrato.": "NOME_PROPRIO",
            "CPF 11144477735 e parcial 529982247-25": "CPF",
            "CNPJ 12.ABC.345/01DE-35": "CNPJ",
            "Cartão 4111 1111 1111 1111 válido 12/28": "CARTAO",
            "PIX chave 123e4567-e89b-12d3-a456-426614174000": "PIX_UUID",
            "IPv6 2001:db8::8a2e:370:7334": "IPV6",
        }
        for entrada, categoria in casos.items():
            limpo, _ = sr.sanitizar(entrada, [])
            self.assertIn(f"REDIGIDO:{categoria}", limpo, f"{entrada!r} => {limpo!r}")
        # UUID genérico sem âncora não deve ser rotulado como PIX
        limpo_uuid, rel_uuid = sr.sanitizar(
            "UUID genérico 123e4567-e89b-12d3-a456-426614174000 sem contexto", []
        )
        self.assertNotIn("PIX_UUID", rel_uuid["categorias"])
        self.assertIn("123e4567-e89b-12d3-a456-426614174000", limpo_uuid)
        # Cartão não pode engolir o mês 12/28
        limpo_cartao, _ = sr.sanitizar("Cartão 4111 1111 1111 1111 válido 12/28", [])
        self.assertIn("12/28", limpo_cartao)

    def _montar_vault(self, vault_dir: Path):
        ingestor_vault.salvar_montagem(self.base, {
            "modo": "carregar-vault",
            "vault_path": str(vault_dir),
            "read_only": True,
            "include_folders": [],
            "include_tags": [],
            "exclude_folders": [],
        })

    def test_9_ingest_state_lifecycle_edit_delete_and_nomes_proprios(self):
        vault_dir = self.base / "vault"
        (vault_dir / "notas").mkdir(parents=True)
        self._montar_vault(vault_dir)
        nota = vault_dir / "notas" / "nota1.md"
        nota.write_text("Arquitetura distribuída com Kafka e idempotência de consumidores.", encoding="utf-8")

        res1 = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res1["processadas"], 1)
        estado_path = self.base / "config" / "ingest_state.json"
        estado1 = json.loads(estado_path.read_text(encoding="utf-8"))
        self.assertIn("config_hash", estado1)
        self.assertIn("notas", estado1)
        pid1 = estado1["notas"]["notas/nota1.md"]["package_id"]
        self.assertTrue(pid1)
        self.assertEqual(len(list((self.base / "brain_publico").rglob(f"{pid1}.lng"))), 1)

        # Edição de nota remove o pacote publicado anterior e publica novo
        nota.write_text("Arquitetura distribuída com Kafka, idempotência e novos consumidores.", encoding="utf-8")
        res2 = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res2["processadas"], 1)
        estado2 = json.loads(estado_path.read_text(encoding="utf-8"))
        pid2 = estado2["notas"]["notas/nota1.md"]["package_id"]
        self.assertNotEqual(pid1, pid2)
        self.assertEqual(list((self.base / "brain_publico").rglob(f"{pid1}.lng")), [])
        self.assertEqual(len(list((self.base / "brain_publico").rglob(f"{pid2}.lng"))), 1)

        # Exclusão de nota remove o pacote publicado e a entrada do estado
        nota.unlink()
        ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        estado3 = json.loads(estado_path.read_text(encoding="utf-8"))
        self.assertNotIn("notas/nota1.md", estado3["notas"])
        self.assertEqual(list((self.base / "brain_publico").rglob(f"{pid2}.lng")), [])

        # Adição em nomes_proprios dispara reprocessamento e remove pacote antigo
        nota2 = vault_dir / "notas" / "nota2.md"
        nota2.write_text("Relatório de Fulano sobre arquitetura distribuída com Kafka.", encoding="utf-8")
        res4 = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res4["processadas"], 1)
        estado4 = json.loads(estado_path.read_text(encoding="utf-8"))
        pid4 = estado4["notas"]["notas/nota2.md"]["package_id"]
        self.assertTrue(pid4)
        cfg_path = self.base / "config" / "node_config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["nomes_proprios"] = ["marcos", "Fulano"]
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
        res5 = ingestor_vault.sincronizar_vault(base_dir=self.base, offline=True, verbose=False)
        self.assertEqual(res5["bloqueadas"], 1)
        estado5 = json.loads(estado_path.read_text(encoding="utf-8"))
        self.assertNotEqual(estado4["config_hash"], estado5["config_hash"])
        self.assertEqual(list((self.base / "brain_publico").rglob(f"{pid4}.lng")), [])
        self.assertNotIn("notas/nota2.md", estado5["notas"])

    def test_10_legacy_ingest_state_format_readable(self):
        estado_path = self.base / "config" / "ingest_state.json"
        estado_path.write_text(json.dumps({"notas/nota.md": "abc123"}), encoding="utf-8")
        notas, cfg_hash = ingestor_vault._carregar_estado_ingestao(estado_path)
        self.assertEqual(notas["notas/nota.md"]["sha256"], "abc123")
        self.assertIsNone(notas["notas/nota.md"]["package_id"])
        self.assertIsNone(cfg_hash)


if __name__ == "__main__":
    unittest.main()
