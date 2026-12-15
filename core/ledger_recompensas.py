"""Livro-Razão Local de Mérito (Ledger de Recompensas) — Protocolo Longinus.

Registra créditos de escambo cognitivo (Day-1 Cognitive Barter) e histórico
auditável append-only encadeado por hash SHA-256 (hash_evento_anterior -> hash_atual).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def _caminho_ledger(base_dir: Path | str) -> Path:
    return Path(base_dir) / "config" / "ledger_merito.json"


def carregar_ledger(base_dir: Path | str) -> dict:
    caminho = _caminho_ledger(base_dir)
    if not caminho.exists():
        return inicializar_ledger(base_dir)
    try:
        dados = json.loads(caminho.read_text(encoding="utf-8"))
        if not isinstance(dados, dict) or "eventos" not in dados:
            return inicializar_ledger(base_dir)
        return dados
    except Exception:  # noqa: BLE001
        return inicializar_ledger(base_dir)


def salvar_ledger(base_dir: Path | str, dados: dict) -> None:
    caminho = _caminho_ledger(base_dir)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(dados, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")


def inicializar_ledger(base_dir: Path | str) -> dict:
    agora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    genesis = {
        "id": "ev-genesis",
        "tipo": "GENESIS",
        "timestamp": agora,
        "dados": {"mensagem": "Gênesis do Livro-Razão de Mérito Longinus"},
        "hash_anterior": "0" * 64,
    }
    genesis["hash_atual"] = _calcular_hash_evento(genesis)
    dados = {
        "versao": "0.1.6",
        "saldo_creditos": 0.0,
        "total_publicacoes": 0,
        "total_consultas": 0,
        "eventos": [genesis],
    }
    salvar_ledger(base_dir, dados)
    return dados


def _calcular_hash_evento(evento: dict) -> str:
    base = {
        "id": evento.get("id"),
        "tipo": evento.get("tipo"),
        "timestamp": evento.get("timestamp"),
        "dados": evento.get("dados"),
        "hash_anterior": evento.get("hash_anterior"),
    }
    canonico = json.dumps(base, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonico.encode("utf-8")).hexdigest()


def registrar_evento(base_dir: Path | str, tipo: str, dados_evento: dict) -> dict:
    ledger = carregar_ledger(base_dir)
    eventos = ledger.get("eventos", [])
    ultimo_hash = eventos[-1]["hash_atual"] if eventos else ("0" * 64)

    agora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    semente = f"{tipo}|{agora}|{json.dumps(dados_evento, sort_keys=True)}|{ultimo_hash}"
    ev_id = "ev-" + hashlib.sha256(semente.encode("utf-8")).hexdigest()[:16]

    evento = {
        "id": ev_id,
        "tipo": tipo,
        "timestamp": agora,
        "dados": dados_evento,
        "hash_anterior": ultimo_hash,
    }
    evento["hash_atual"] = _calcular_hash_evento(evento)
    eventos.append(evento)
    ledger["eventos"] = eventos
    salvar_ledger(base_dir, ledger)
    return evento


def verificar_integridade_ledger(base_dir: Path | str) -> tuple[bool, list[str]]:
    ledger = carregar_ledger(base_dir)
    eventos = ledger.get("eventos", [])
    erros: list[str] = []

    if not eventos:
        return False, ["Ledger sem eventos"]

    for i, ev in enumerate(eventos):
        esperado_hash = _calcular_hash_evento(ev)
        if ev.get("hash_atual") != esperado_hash:
            erros.append(f"Evento #{i} ({ev.get('id')}): hash_atual adulterado")
        if i == 0:
            if ev.get("hash_anterior") != "0" * 64:
                erros.append(f"Evento Gênesis #{i} com hash_anterior inválido")
        else:
            anterior = eventos[i - 1]
            if ev.get("hash_anterior") != anterior.get("hash_atual"):
                erros.append(f"Quebra de cadeia no evento #{i} ({ev.get('id')})")

    return (not erros), erros


def registrar_credito(base_dir: Path | str, valor: float, motivo: str) -> dict:
    ledger = carregar_ledger(base_dir)
    ledger["saldo_creditos"] = round(float(ledger.get("saldo_creditos", 0.0)) + float(valor), 4)
    salvar_ledger(base_dir, ledger)
    return registrar_evento(base_dir, "CREDITO_MANUAL", {"valor": float(valor), "motivo": motivo, "novo_saldo": ledger["saldo_creditos"]})


def registrar_publicacao_lng(base_dir: Path | str, pacote: dict) -> dict:
    """Credita pontos de contribuição proporcionalmente ao score_balanca (Eva)."""
    score = (pacote.get("score_balanca") or {}).get("consenso", 0.80)
    creditos = round(10.0 * float(score), 4)

    ledger = carregar_ledger(base_dir)
    ledger["saldo_creditos"] = round(float(ledger.get("saldo_creditos", 0.0)) + creditos, 4)
    ledger["total_publicacoes"] = int(ledger.get("total_publicacoes", 0)) + 1
    salvar_ledger(base_dir, ledger)

    return registrar_evento(
        base_dir,
        "PUBLICACAO_LNG",
        {
            "pacote_id": pacote.get("id"),
            "dominio": pacote.get("dominio_semantico"),
            "score_balanca": score,
            "creditos_atribuidos": creditos,
            "novo_saldo": ledger["saldo_creditos"],
        },
    )


def registrar_consulta_shard(base_dir: Path | str, pacote_id: str, custo: float = 1.0) -> dict:
    """Distribui mérito de consulta: 60% Produtor (Eva), 25% Auditor (Lilith), 15% Roteador (Adam)."""
    custo_f = float(custo)
    eva_60 = round(custo_f * 0.60, 4)
    lilith_25 = round(custo_f * 0.25, 4)
    adam_15 = round(custo_f * 0.15, 4)

    ledger = carregar_ledger(base_dir)
    # Acumula mérito no saldo do nó pelas parcelas recebidas
    ganho_liquido = round(eva_60 + lilith_25 + adam_15, 4)
    ledger["saldo_creditos"] = round(float(ledger.get("saldo_creditos", 0.0)) + ganho_liquido, 4)
    ledger["total_consultas"] = int(ledger.get("total_consultas", 0)) + 1
    salvar_ledger(base_dir, ledger)

    return registrar_evento(
        base_dir,
        "CONSULTA_SHARD",
        {
            "pacote_id": pacote_id,
            "custo": custo_f,
            "split": {
                "eva_producao_60": eva_60,
                "lilith_auditoria_25": lilith_25,
                "adam_roteamento_15": adam_15,
            },
            "ganho_liquido": ganho_liquido,
            "novo_saldo": ledger["saldo_creditos"],
        },
    )


def obter_resumo_merito(base_dir: Path | str) -> dict:
    ledger = carregar_ledger(base_dir)
    valido, erros = verificar_integridade_ledger(base_dir)
    return {
        "saldo_creditos": ledger.get("saldo_creditos", 0.0),
        "total_publicacoes": ledger.get("total_publicacoes", 0),
        "total_consultas": ledger.get("total_consultas", 0),
        "total_eventos": len(ledger.get("eventos", [])),
        "ledger_integro": valido,
        "erros_integridade": erros,
    }
