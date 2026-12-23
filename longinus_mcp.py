"""Native JSON-RPC (Stdio) MCP Server of the Longinus Protocol (Read-Only over brain_publico)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BRAIN_PUBLICO = ROOT / "brain_publico"
sys.path.insert(0, str(ROOT / "core"))
import crivo_deterministico as crivo


def status_no_longinus() -> dict:
    """Returns the count of sealed .lng packages and checks whether the cryptographic signature is active and valid."""
    if not BRAIN_PUBLICO.exists():
        return {"pacotes_selados": 0, "assinaturas_ativas": False, "shards": [], "detalhes": []}

    shards = [d.name for d in BRAIN_PUBLICO.iterdir() if d.is_dir()]
    pacotes = list(BRAIN_PUBLICO.glob("**/*.lng"))
    
    total = len(pacotes)
    assinaturas_ativas = True
    detalhes = []

    for p in pacotes:
        try:
            dados = json.loads(p.read_text(encoding="utf-8"))
            is_active = crivo.verificar_assinatura_no(dados, base_dir=ROOT)
            if not is_active:
                assinaturas_ativas = False
            detalhes.append({
                "id": dados.get("id"),
                "dominio": dados.get("dominio_semantico"),
                "assinatura_ativa": is_active,
            })
        except Exception:
            assinaturas_ativas = False

    return {
        "pacotes_selados": total,
        "assinaturas_ativas": assinaturas_ativas if total > 0 else True,
        "shards": shards,
        "detalhes": detalhes,
    }


def consultar_conhecimento_longinus(termo: str, limite: int = 5) -> list:
    """Searches by keyword in brain_publico/ .lng packages without ever accessing the private vault."""
    if not BRAIN_PUBLICO.exists() or not termo:
        return []

    termo_lower = termo.lower()
    resultados = []
    pacotes = sorted(BRAIN_PUBLICO.glob("**/*.lng"), key=lambda x: x.stat().st_mtime, reverse=True)

    for p in pacotes:
        if len(resultados) >= limite:
            break
        try:
            dados = json.loads(p.read_text(encoding="utf-8"))
            if not crivo.verificar_assinatura_no(dados, base_dir=ROOT):
                raise ValueError(f"Tampered package detected: {p.name}")
            conteudo_md = dados.get("conteudo_destilado", {}).get("markdown", "")
            dominio = dados.get("dominio_semantico", "")
            tags = " ".join(dados.get("tags_afinidade", []))
            
            texto_busca = f"{dominio} {tags} {conteudo_md}".lower()
            if termo_lower in texto_busca:
                resultados.append({
                    "id": dados.get("id"),
                    "dominio_semantico": dominio,
                    "tags_afinidade": dados.get("tags_afinidade"),
                    "resumo": dados.get("conteudo_destilado", {}).get("resumo", ""),
                    "markdown_trecho": conteudo_md[:500] + ("..." if len(conteudo_md) > 500 else ""),
                    "arquivo": str(p.relative_to(ROOT)),
                })
        except Exception:
            continue

    return resultados


TOOLS = {
    "status_no_longinus": {
        "description": "Returns the count of sealed .lng packages and checks the real cryptographic assinatura_no.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "consultar_conhecimento_longinus": {
        "description": "Searches by keyword in brain_publico/ .lng packages without accessing the private vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "termo": {"type": "string", "description": "Search term"},
                "limite": {"type": "integer", "description": "Result limit", "default": 5},
            },
            "required": ["termo"],
        },
    },
}


def handle_request(req: dict) -> dict | None:
    method = req.get("method")
    msg_id = req.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "longinus-local", "version": "1.0.0"},
            },
        }
    elif method == "notifications/initialized":
        return None
    elif method == "tools/list":
        tools_list = [
            {"name": name, "description": info["description"], "inputSchema": info["inputSchema"]}
            for name, info in TOOLS.items()
        ]
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools_list}}
    elif method == "tools/call":
        params = req.get("params", {})
        tool_name = params.get("name")
        arguments = params.get("arguments", {})

        try:
            if tool_name == "status_no_longinus":
                res = status_no_longinus()
            elif tool_name == "consultar_conhecimento_longinus":
                termo = arguments.get("termo", "")
                limite = int(arguments.get("limite", 5))
                res = consultar_conhecimento_longinus(termo, limite)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Tool not found: {tool_name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": str(e)},
            }
    else:
        if msg_id is not None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        res = handle_request(req)
        if res is not None:
            sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
