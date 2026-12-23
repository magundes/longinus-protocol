"""Singleplayer Node Initialization Script — Longinus Protocol."""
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
    parser = argparse.ArgumentParser(description="Initializes the Longinus Singleplayer node")
    parser.add_argument("--nomes", default=None, help="Comma-separated proper names for sanitization")
    args = parser.parse_args()

    print("[LONGINUS] Initializing singleplayer node structure...")
    for d in ("brain_privado", "brain_publico", "quarentena", "config"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)

    chave = crivo._obter_ou_criar_chave_privada(ROOT)
    print(f"[LONGINUS] HMAC key generated/validated at config/node_key.pem ({len(chave)} bytes)")

    ledger_path = ROOT / "config" / "ledger_merito.json"
    if ledger_path.exists():
        print("[LONGINUS] Existing Merit Ledger preserved.")
    else:
        ledger.inicializar_ledger(ROOT)
        print("[LONGINUS] Merit Ledger initialized.")

    cfg_path = ROOT / "config" / "node_config.json"
    cfg = {}
    if cfg_path.exists():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    nomes = []
    if args.nomes is not None:
        nomes = [n.strip() for n in args.nomes.split(",") if n.strip()]
    else:
        try:
            resp = input("Enter additional proper names for sanitization (comma-separated, or Enter to skip): ").strip()
            if resp:
                nomes = [n.strip() for n in resp.split(",") if n.strip()]
            else:
                nomes = cfg.get("nomes_proprios", [])
        except Exception:
            nomes = cfg.get("nomes_proprios", [])

    cfg["env_fallback"] = str((ROOT / ".env").resolve())
    cfg["nomes_proprios"] = nomes
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[LONGINUS] node_config.json updated (nomes_proprios={nomes})")

    py_abs = sys.executable
    mcp_config = {
        "mcpServers": {
            "longinus-local": {
                "command": py_abs,
                "args": [str((ROOT / "longinus_mcp.py").resolve())],
            }
        }
    }
    print("\n[LONGINUS] Node initialized successfully!")
    print("SECURITY WARNING: The MCP configuration below contains local absolute paths.")
    print("DO NOT paste this raw output into public issues, public chats, or repositories without redacting usernames and paths!")
    print("MCP configuration (stdio) for your client:")
    print(json.dumps(mcp_config, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
