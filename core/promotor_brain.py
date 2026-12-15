"""Promotor e Indexador de Brain — Protocolo Longinus Fase 1.5/1.6.

Move pacotes auditados e assinados para brain_publico/<dominio_semantico>/,
atualiza o indice_semantico.json e registra o crédito de mérito na Eva (ledger).
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sanitizador_e_roteador as sr
import crivo_deterministico as crivo
import ledger_recompensas as ledger


def promover_pacote(pacote: dict, caminho_origem: Path | str | None = None, base_dir: Path | str | None = None) -> str:
    """Move o pacote .lng e .md aprovado para brain_publico/<dominio_semantico>/, atualiza índice e credita mérito (Eva)."""
    base = Path(base_dir) if base_dir else ROOT
    dominio = pacote.get("dominio_semantico", "geral")
    
    shard_dir = base / "brain_publico" / dominio
    shard_dir.mkdir(parents=True, exist_ok=True)

    # Garante estado "publicado" antes do cálculo final de hash e assinatura HMAC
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

    # Atualiza índice semântico local
    _atualizar_indice_semantico(pacote, base)

    # Eva registra a publicação no Livro-Razão de Mérito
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
