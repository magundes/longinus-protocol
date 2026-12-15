#!/usr/bin/env python3
"""Longinus Portal Tester — servidor HTTP local estritamente read-only.

Expõe em JSON apenas:
  * GET /api/status                 — integridade do nó (assinaturas verificadas ao vivo)
  * GET /api/pacotes?shard=&q=      — explorador do brain_publico/
  * GET /api/ledger                 — resumo do ledger + projeção de alocação gênese LNG (ERC-20)
  * GET /download/singleplayer      — distribuição longinus-singleplayer-v2.6.zip
  * GET /                           — portal/index.html

Nunca lê nem serve brain_privado/, config/node_key.pem ou .env.
Uso: python longinus_portal.py [--port 8765] [--host 127.0.0.1]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BRAIN_PUBLICO = ROOT / "brain_publico"
LEDGER_PATH = ROOT / "config" / "ledger_merito.json"
PORTAL_INDEX = ROOT / "portal" / "index.html"
ZIP_PATH = ROOT / "dist" / "longinus-singleplayer-v2.6.zip"

sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT))

import crivo_deterministico as crivo  # noqa: E402
import ledger_recompensas as ledger_mod  # noqa: E402
import calcular_pioneiros  # noqa: E402


def _hash_genese() -> str:
    script = ROOT / "calcular_pioneiros.py"
    if not script.exists():
        return ""
    return hashlib.sha256(script.read_bytes()).hexdigest()


def _pacotes_lng() -> list[Path]:
    if not BRAIN_PUBLICO.exists():
        return []
    return sorted(BRAIN_PUBLICO.glob("**/*.lng"))


def _ler_pacote(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def api_status() -> dict:
    pacotes = _pacotes_lng()
    validas = 0
    invalidas = 0
    shards = set()
    for p in pacotes:
        shards.add(p.parent.name)
        try:
            dados = _ler_pacote(p)
            ok = crivo.verificar_assinatura_no(dados, base_dir=ROOT)
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            validas += 1
        else:
            invalidas += 1
    return {
        "protocolo": "longinus-v2.6",
        "nucleo": "Adam-Lilith-Eva",
        "pacotes_selados": len(pacotes),
        "assinaturas_validas": validas,
        "assinaturas_invalidas": invalidas,
        "assinaturas_ativas": bool(pacotes) and invalidas == 0,
        "shards": sorted(shards),
        "total_shards": len(shards),
        "trava_genese": {
            "arquivo": "calcular_pioneiros.py",
            "algoritmo": "SHA-256",
            "hash_sha256": _hash_genese(),
            "fase": "1.8",
        },
        "modo": "read-only",
        "gerado_em": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def api_pacotes(params: dict) -> dict:
    shard = (params.get("shard") or [""])[0].strip()
    q = (params.get("q") or [""])[0].strip().lower()

    resultados = []
    for p in _pacotes_lng():
        try:
            dados = _ler_pacote(p)
        except Exception:  # noqa: BLE001
            continue

        shard_do_pacote = p.parent.name
        dominio = dados.get("dominio_semantico", "")
        if shard and shard not in (shard_do_pacote, dominio):
            continue

        conteudo = dados.get("conteudo_destilado") or {}
        resumo = conteudo.get("resumo", "")
        markdown = conteudo.get("markdown", "")
        tags = dados.get("tags_afinidade") or []
        chaves = " ".join(str(t) for t in tags)
        alvo = " ".join([str(dados.get("id", "")), str(dominio), str(shard_do_pacote), chaves, str(resumo), str(markdown)]).lower()
        if q and q not in alvo:
            continue

        ok = crivo.verificar_assinatura_no(dados, base_dir=ROOT)
        provas = dados.get("provas_deterministicas") or {}
        resultados.append({
            "id": dados.get("id"),
            "shard": shard_do_pacote,
            "dominio_semantico": dominio,
            "estado": dados.get("estado"),
            "tags_afinidade": tags,
            "hash_sha256": dados.get("hash_sha256"),
            "assinatura_ok": ok,
            "assinatura_status": "valida" if ok else "invalida",
            "assinatura_detalhe": "HMAC-SHA256 válida" if ok else "HMAC-SHA256 inválida",
            "motor": provas.get("motor"),
            "modelo": provas.get("modelo"),
            "criado_em": dados.get("criado_em"),
            "resumo": resumo,
            "markdown": markdown,
            "conteudo_destilado": conteudo,
        })

    resultados.sort(key=lambda x: (x["shard"], str(x["id"])))
    return {
        "total": len(resultados),
        "filtro": {"shard": shard, "q": q},
        "pacotes": resultados,
    }


def api_ledger() -> dict:
    if LEDGER_PATH.exists():
        try:
            bruto = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            bruto = {}
    else:
        bruto = {}

    try:
        integro, erros = ledger_mod.verificar_integridade_ledger(ROOT)
    except Exception as exc:  # noqa: BLE001
        integro, erros = False, [str(exc)]

    eventos = bruto.get("eventos", []) if isinstance(bruto, dict) else []
    resumo = {
        "versao": bruto.get("versao"),
        "saldo_creditos": bruto.get("saldo_creditos", 0.0),
        "total_publicacoes": bruto.get("total_publicacoes", 0),
        "total_consultas": bruto.get("total_consultas", 0),
        "total_eventos": len(eventos),
        "ledger_integro": bool(integro),
        "erros_integridade": erros,
    }

    projecao = calcular_pioneiros.calcular_alocacao_pioneiros(ROOT)
    projecao["trava_genese_sha256"] = _hash_genese()

    return {
        "ledger": resumo,
        "token_lng": {
            "nome": "LNG",
            "padrao": "ERC-20",
            "rede": "EVM L2 (deploy futuro — v1.1 / Bloco IV)",
            "lastro": "Proof-of-Distillation (hash_sha256 + HMAC-SHA256 dos pacotes .lng selados)",
            "conversao": "1:1 do mérito gênese auditado para o contrato ERC-20 (LNG)",
            "status": "projecao genesis — contrato ainda não implantado",
        },
        "projecao_alocacao_genese_lng": projecao,
    }


def _dividir_url(caminho: str) -> tuple[str, dict]:
    """Separa path e query string sem importar urllib (o gateway de rede é único)."""
    partes = caminho.split("?", 1)
    path = partes[0] or "/"
    params: dict[str, list[str]] = {}
    if len(partes) > 1:
        for par in partes[1].split("&"):
            if not par:
                continue
            if "=" in par:
                chave, valor = par.split("=", 1)
            else:
                chave, valor = par, ""
            params.setdefault(chave, []).append(valor.replace("+", " ").replace("%20", " "))
    return path, params


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "LonginusPortal/1.0"

    def log_message(self, fmt: str, *args) -> None:  # silencia log por linha
        return

    def _respond(self, code: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._respond(code, body, "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        path, params = _dividir_url(self.path)
        path = path.rstrip("/") or "/"

        if path in ("/", "/index.html", "/portal/index.html"):
            if not PORTAL_INDEX.exists():
                self._json(404, {"erro": "portal/index.html não encontrado"})
                return
            self._respond(200, PORTAL_INDEX.read_bytes(), "text/html; charset=utf-8")
            return

        if path == "/api/status":
            self._json(200, api_status())
            return

        if path == "/api/pacotes":
            self._json(200, api_pacotes(params))
            return

        if path == "/api/ledger":
            self._json(200, api_ledger())
            return

        if path == "/download/singleplayer":
            if not ZIP_PATH.exists():
                self._json(404, {"erro": "dist/longinus-singleplayer-v2.6.zip não encontrado"})
                return
            body = ZIP_PATH.read_bytes()
            self._respond(
                200,
                body,
                "application/zip",
                extra={"Content-Disposition": 'attachment; filename="longinus-singleplayer-v2.6.zip"'},
            )
            return

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        self._json(404, {"erro": "rota não encontrada", "rotas": ["/api/status", "/api/pacotes", "/api/ledger", "/download/singleplayer"]})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Portal Tester do Protocolo Longinus (HTTP read-only)")
    parser.add_argument("--port", type=int, default=8765, help="porta HTTP local (padrão 8765)")
    parser.add_argument("--host", default="127.0.0.1", help="endereço de bind (padrão 127.0.0.1)")
    args = parser.parse_args(argv)

    server = ThreadingHTTPServer((args.host, args.port), PortalHandler)
    print(f"[PORTAL] Longinus Portal Tester em http://{args.host}:{args.port}")
    print("[PORTAL] Modo estritamente read-only: brain_publico/ + config/ledger_merito.json")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
