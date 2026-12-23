"""Brain Promoter and Indexer — Longinus Protocol Phase 1.5/1.6.

Moves audited and signed packages to brain_publico/<dominio_semantico>/,
updates indice_semantico.json, and records the merit credit in Eva (ledger).
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sanitizador_e_roteador as sr
import crivo_deterministico as crivo
import ledger_recompensas as ledger

LIMIAR_MINIMO_PROMOCAO = 0.7
_CATEGORIAS_BLOQUEIO_PII = {
    "CPF", "CNPJ", "EMAIL", "SSN", "IBAN", "CARTAO", "PIX_UUID",
    "PROCESSO_CNJ", "CREDENCIAL", "CAMINHO_LOCAL", "NOME_PROPRIO", "TELEFONE",
}


def _validar_gates_promocao(pacote: dict, base: Path) -> None:
    """Fail-closed promotion gates before any write to brain_publico/."""
    if not isinstance(pacote, dict):
        raise ValueError("Promotion blocked: package must be a dict")
    if pacote.get("estado") != "auditado":
        raise ValueError("Promotion blocked: package is not in 'auditado' state")

    score = pacote.get("score_balanca")
    if not isinstance(score, dict):
        raise ValueError("Promotion blocked: missing score_balanca")
    consenso = score.get("consenso")
    if isinstance(consenso, bool) or not isinstance(consenso, (int, float)):
        raise ValueError("Promotion blocked: invalid score_balanca consensus")
    if consenso < LIMIAR_MINIMO_PROMOCAO:
        raise ValueError(
            f"Promotion blocked: score_balanca consensus below {LIMIAR_MINIMO_PROMOCAO}"
        )

    try:
        config = sr.carregar_config(base)
        nomes = config.get("nomes_proprios", sr.NOMES_PADRAO)
    except Exception:
        nomes = []
    conteudo = pacote.get("conteudo_destilado", {})
    textos: list[str] = []
    if isinstance(conteudo, dict):
        for key in ("markdown", "resumo"):
            value = conteudo.get(key)
            if isinstance(value, str):
                textos.append(value)
    for key in ("titulo", "resumo_destilado"):
        value = pacote.get(key)
        if isinstance(value, str):
            textos.append(value)
    for text in textos:
        tipos = [t for t in sr.detectar_tipos(text, nomes) if t in _CATEGORIAS_BLOQUEIO_PII]
        if tipos:
            raise sr.BloqueioPrivacidadeError(
                "Promotion blocked: residual sensitive data in package content",
                tipo=tipos[0],
            )


def promover_pacote(pacote: dict, caminho_origem: Path | str | None = None, base_dir: Path | str | None = None) -> str:
    """Moves the approved .lng and .md package to brain_publico/<dominio_semantico>/, updates the index, and credits merit (Eva)."""
    base = Path(base_dir) if base_dir else ROOT
    _validar_gates_promocao(pacote, base)
    dominio = pacote.get("dominio_semantico", "geral")
    
    shard_dir = base / "brain_publico" / dominio
    shard_dir.mkdir(parents=True, exist_ok=True)

    # Ensures "publicado" state before final hash calculation and HMAC signature
    pacote["estado"] = "publicado"
    pacote["hash_sha256"] = sr.calcular_hash(pacote)
    pacote["provas_deterministicas"]["hash_valido"] = sr.verificar_integridade(pacote)
    chave = crivo._obter_ou_criar_chave_privada(base)
    pacote["assinatura_no"] = crivo.assinar_pacote(pacote, chave)
    
    if caminho_origem:
        origem_path = Path(caminho_origem)
        if origem_path.exists():
            origem_path.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")

    destino_lng = shard_dir / f"{pacote['id']}.lng"
    destino_lng.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")

    if caminho_origem:
        origem_path = Path(caminho_origem)
        if origem_path.exists():
            shutil.copy(str(origem_path), str(destino_lng))
            md_src = origem_path.with_suffix(".md")
            if md_src.exists():
                shutil.copy(str(md_src), str(shard_dir / md_src.name))
            if origem_path.parent.name == "quarentena":
                origem_path.unlink()
                if md_src.exists():
                    md_src.unlink()

    # Updates local semantic index
    _atualizar_indice_semantico(pacote, base)

    # Eva records the publication in the Merit Ledger
    ledger.registrar_publicacao_lng(base, pacote)

    return str(destino_lng)


def _atualizar_indice_semantico(pacote: dict, base: Path) -> None:
    indice_path = base / "brain_publico" / "indice_semantico.json"
    if indice_path.exists():
        try:
            indice = json.loads(indice_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            indice = {"versao": "0.1.5", "pacotes": []}
    else:
        indice = {"versao": "0.1.5", "pacotes": []}

    pacotes = [p for p in indice.get("pacotes", []) if p.get("id") != pacote["id"]]
    pacotes.append({
        "id": pacote["id"],
        "dominio_semantico": pacote["dominio_semantico"],
        "tags_afinidade": pacote["tags_afinidade"],
        "hash_sha256": pacote["hash_sha256"],
        "score_balanca": pacote.get("score_balanca", {}).get("consenso", 0.0),
        "criado_em": pacote.get("criado_em"),
    })
    indice["pacotes"] = pacotes
    indice_path.write_text(json.dumps(indice, ensure_ascii=False, indent=2), encoding="utf-8")
