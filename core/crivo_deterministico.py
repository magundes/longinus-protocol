"""Deterministic Screening and Signature — Longinus Protocol Phase 1.5.

Validates schema, tests code block syntax deterministically,
generates/loads a local private key, and signs the package (.lng).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sanitizador_e_roteador as sr


def _obter_ou_criar_chave_privada(base_dir: Path) -> bytes:
    config_dir = base_dir / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    key_path = config_dir / "node_key.pem"
    if key_path.exists():
        return key_path.read_bytes()
    import secrets
    chave = secrets.token_bytes(32)
    key_path.write_bytes(chave)
    return chave


def assinar_pacote(pacote: dict, chave_privada: bytes) -> str:
    hash_conteudo = sr.calcular_hash(pacote)
    assinatura = hmac.new(chave_privada, hash_conteudo.encode("utf-8"), hashlib.sha256).hexdigest()
    return assinatura


def verificar_assinatura_no(pacote: dict, base_dir: Path | str | None = None) -> bool:
    base = Path(base_dir) if base_dir else ROOT
    chave = _obter_ou_criar_chave_privada(base)
    assinatura_gravada = pacote.get("assinatura_no", "")
    if not assinatura_gravada or assinatura_gravada == "PENDENTE_AUDITORIA":
        return False
    esperada = assinar_pacote(pacote, chave)
    return hmac.compare_digest(assinatura_gravada, esperada)


def aplicar_crivo(pacote: dict, base_dir: Path | str | None = None) -> dict:
    """Validates schema and deterministic syntax, recalculates hash, and signs the package."""
    base = Path(base_dir) if base_dir else ROOT

    # Ensures a valid schema state ("auditado") before computing the hash
    pacote["estado"] = "auditado"
    pacote["hash_sha256"] = sr.calcular_hash(pacote)

    # 1. Schema validation
    erros_schema = sr.validar_pacote(pacote)
    if erros_schema:
        raise ValueError(f"Package failed schema validation: {erros_schema}")

    # 2. Deterministic syntax verification (code in markdown)
    markdown = pacote["conteudo_destilado"]["markdown"]
    sintaxe_ok, problemas_sintaxe = sr.verificar_sintaxe(markdown)
    pacote["provas_deterministicas"]["sintaxe_valida"] = sintaxe_ok
    pacote["provas_deterministicas"]["problemas_sintaxe"] = problemas_sintaxe

    if not sintaxe_ok:
        raise ValueError(f"Package failed deterministic syntax verification: {problemas_sintaxe}")

    # 3. Updates definitive canonical hash
    pacote["hash_sha256"] = sr.calcular_hash(pacote)
    pacote["provas_deterministicas"]["hash_valido"] = sr.verificar_integridade(pacote)

    # 4. Node signature (final step)
    chave = _obter_ou_criar_chave_privada(base)
    pacote["assinatura_no"] = assinar_pacote(pacote, chave)

    return pacote
