"""Script de Inicialização do Nó Singleplayer — Protocolo Longinus."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "core"))

import crivo_deterministico as crivo
import ledger_recompensas as ledger


def main() -> int:
    parser = argparse.ArgumentParser(description="Inicializa o nó Longinus Singleplayer")
    parser.add_argument("--nomes", default=None, help="Nomes próprios separados por vírgula para sanitização")
    args = parser.parse_args()

    print("[LONGINUS] Inicializando estrutura do nó singleplayer...")
    for d in ("brain_privado", "brain_publico", "quarentena", "config"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)

    chave = crivo._obter_ou_criar_chave_privada(ROOT)
    print(f"[LONGINUS] Chave HMAC gerada/validada em config/node_key.pem ({len(chave)} bytes)")

    ledger_path = ROOT / "config" / "ledger_merito.json"
    if ledger_path.exists():
        print("[LONGINUS] Livro-Razão de Mérito já existente preservado.")
    else:
        ledger.inicializar_ledger(ROOT)
        print("[LONGINUS] Livro-Razão de Mérito inicializado.")

    nomes = []
    if args.nomes is not None:
        nomes = [n.strip() for n in args.nomes.split(",") if n.strip()]
    else:
        try:
            resp = input("Digite nomes próprios adicionais para sanitização (separados por vírgula, ou Enter para pular): ").strip()
            if resp:
                nomes = [n.strip() for n in resp.split(",") if n.strip()]
        except Exception:
            pass

    cfg_path = ROOT / "config" / "node_config.json"
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["env_fallback"] = str((ROOT / ".env").resolve())
        cfg["nomes_proprios"] = nomes
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[LONGINUS] node_config.json atualizado (nomes_proprios={nomes})")

    py_abs = sys.executable
    mcp_config = {
        "mcpServers": {
            "longinus-local": {
                "command": py_abs,
                "args": [str((ROOT / "longinus_mcp.py").resolve())],
            }
        }
    }
    print("\n[LONGINUS] Nó inicializado com sucesso!")
    print("Configuração MCP (stdio) para o seu cliente:")
    print(json.dumps(mcp_config, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
