"""Algoritmo Determinístico de Apuração de Pioneiros — Protocolo Longinus Fase 1.8.

Calcula a alocação gênese e peso de mérito dos operadores pioneiros a partir
do Livro-Razão de Mérito (ledger_merito.json), sem dependências externas
nem dados pessoais hardcoded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def calcular_alocacao_pioneiros(base_dir: Path | str | None = None) -> dict:
    base = Path(base_dir) if base_dir else ROOT
    ledger_path = base / "config" / "ledger_merito.json"
    if not ledger_path.exists():
        ledger_path = base / "ledger_merito.json"
    
    if not ledger_path.exists():
        return {"erro": "ledger_merito.json não encontrado", "pioneiros": []}

    try:
        dados = json.loads(ledger_path.read_text(encoding="utf-8"))
    except Exception as e:
        return {"erro": f"falha ao ler ledger: {e}", "pioneiros": []}

    eventos = dados.get("eventos", []) if isinstance(dados, dict) else dados
    
    estatisticas: dict[str, dict] = {}
    for ev in eventos:
        if ev.get("tipo") == "PUBLICACAO_LNG":
            d = ev.get("dados", {})
            dominio = d.get("dominio", "geral")
            creditos = float(d.get("creditos_atribuidos", 0.0))
            score = float(d.get("score_balanca", 0.80))
            
            stat = estatisticas.setdefault(dominio, {"domínio": dominio, "publicacoes": 0, "creditos_totais": 0.0, "score_ponderado": 0.0})
            stat["publicacoes"] += 1
            stat["creditos_totais"] = round(stat["creditos_totais"] + creditos, 4)
            stat["score_ponderado"] += score

    pioneiros = []
    for dom, stat in sorted(estatisticas.items(), key=lambda x: x[1]["creditos_totais"], reverse=True):
        pubs = stat["publicacoes"]
        score_medio = round(stat["score_ponderado"] / pubs, 4) if pubs > 0 else 0.80
        peso_genesis = round(stat["creditos_totais"] * score_medio * 1.15, 4)
        pioneiros.append({
            "operador_ou_shard": dom,
            "publicacoes": pubs,
            "creditos_base": stat["creditos_totais"],
            "score_medio": score_medio,
            "peso_alocacao_genesis_lng": peso_genesis,
        })

    return {
        "versao_algoritmo": "1.8-genesis",
        "total_operadores": len(pioneiros),
        "saldo_global_ledger": dados.get("saldo_creditos", sum(p["creditos_base"] for p in pioneiros)),
        "pioneiros": pioneiros,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Apuração Determinística de Pioneiros — Protocolo Longinus")
    parser.add_argument("--base-dir", default=str(ROOT), help="Diretório raiz do nó")
    parser.add_argument("--json", action="store_true", help="Saída estritamente em JSON")
    args = parser.parse_args()

    res = calcular_alocacao_pioneiros(args.base_dir)
    
    script_bytes = Path(__file__).read_bytes()
    script_sha = hashlib.sha256(script_bytes).hexdigest()
    res["hash_script_sha256"] = script_sha

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print("=== APURAÇÃO DETERMINÍSTICA DE PIONEIROS (FASE 1.8) ===")
        print(f"Script SHA-256: {script_sha}")
        print(f"Total de shards/operadores: {res['total_operadores']}")
        print(f"Saldo global de mérito: {res['saldo_global_ledger']}")
        print("\nAlocação por Operador / Shard:")
        for p in res["pioneiros"]:
            print(f" - [{p['operador_ou_shard']}] Pubs: {p['publicacoes']} | Créditos: {p['creditos_base']} | Peso Gênese LNG: {p['peso_alocacao_genesis_lng']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
