"""CLI Unificada com Agentes (Adam, Lilith, Eva) e Ledger de Mérito — Protocolo Longinus.

Comandos:
  python longinus_cli.py init --modo novo-vault [--base-dir DIR]
  python longinus_cli.py init --modo carregar-vault --vault-path "<dir>" [--tags ...] [--pastas ...]
  python longinus_cli.py sincronizar-vault (ou sync) [--limite N] [--base-dir DIR]
  python longinus_cli.py processar "<prompt>" --dominio X --tags a,b [--offline] [--base-dir DIR]
  python longinus_cli.py auditar [--limiar 0.80] [--base-dir DIR]
  python longinus_cli.py merito [--base-dir DIR]
  python longinus_cli.py status [--base-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve()
sys.path.insert(0, str(ROOT.parent / "core"))

import sanitizador_e_roteador as sr
import balanca_auditoria as balanca
import crivo_deterministico as crivo
import promotor_brain as promotor
import ingestor_vault
import ledger_recompensas as ledger


def _base_dir(args) -> Path:
    return Path(args.base_dir).resolve() if getattr(args, "base_dir", None) else ROOT.parent


def cmd_init(args) -> int:
    base = _base_dir(args)
    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    pastas = [p.strip() for p in (args.pastas or "").split(",") if p.strip()]
    res = ingestor_vault.inicializar_no(
        base_dir=base,
        modo=args.modo,
        vault_path=args.vault_path,
        tags=tags,
        pastas=pastas,
    )
    ledger.inicializar_ledger(base)
    print(f"[ADAM] Nó inicializado no modo '{res['modo']}' (read_only={res['read_only']}).")
    if res["vault_path"]:
        print(f"[ADAM] Vault externo montado em modo ESTRITAMENTE READ-ONLY: {res['vault_path']}")
    print(json.dumps({"agente": "ADAM", "init": res}, ensure_ascii=False, indent=2))
    return 0


def cmd_sincronizar_vault(args) -> int:
    base = _base_dir(args)
    if getattr(args, "vault_path", None):
        ingestor_vault.inicializar_no(
            base_dir=base,
            modo="carregar-vault",
            vault_path=args.vault_path,
            tags=[t.strip() for t in (getattr(args, "tags", "") or "").split(",") if t.strip()],
            pastas=[p.strip() for p in (getattr(args, "pastas", "") or "").split(",") if p.strip()],
        )
    res = ingestor_vault.sincronizar_vault(
        base_dir=base,
        limite=args.limite,
        offline=not getattr(args, "live", False),
        limiar_balanca=args.limiar,
    )
    print(json.dumps({
        "agente": "ADAM/LILITH/EVA",
        "sincronizacao_vault": res,
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_processar(args) -> int:
    base = _base_dir(args)
    print("[ADAM] Iniciando soberania e roteamento stateless...")
    print("[ADAM] Aplicando sanitização de entrada e filtragem PII no prompt...")
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    try:
        res = sr.processar_prompt_bruto(
            prompt=args.prompt,
            dominio_semantico=args.dominio,
            tags_afinidade=tags,
            base_dir=base,
            offline=args.offline,
        )
    except RuntimeError as exc:
        print(f"[ADAM] BLOQUEADO POR PRIVACIDADE: {exc}")
        return 1
    print("[ADAM] Fragmento sanitizado despachado com sucesso. Pacote estacionado em quarentena.")
    print(json.dumps({
        "agente": "ADAM",
        "status": "sucesso_quarentena",
        "id": res["pacote"]["id"],
        "caminho": res["caminho"],
        "redacoes_sanitizacao": res["sanitizacao"]["redacoes"],
        "hash": res["pacote"]["hash_sha256"],
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_auditar(args) -> int:
    base = _base_dir(args)
    quarentena_dir = base / "quarentena"
    if not quarentena_dir.exists():
        print("[LILITH] Diretório quarentena/ vazio ou ausente.")
        return 0

    arquivos = list(quarentena_dir.glob("*.lng"))
    if not arquivos:
        print("[LILITH] Nenhum pacote .lng pendente em quarentena/ para auditoria.")
        return 0

    promovidos = 0
    rejeitados = 0
    bloqueados = 0
    bloqueios: list[str] = []

    for lng_path in arquivos:
        print(f"\n[LILITH] Iniciando crivo adversarial e auditoria cruzada para {lng_path.name}...")
        try:
            pacote_auditado = balanca.auditar_pacote(
                lng_path, limiar=args.limiar, base_dir=base, offline=args.offline
            )
        except RuntimeError as exc:
            aviso = f"{lng_path.name} -> tipo: {getattr(exc, 'tipo', 'DESCONHECIDO')}"
            print(f"[LILITH] BLOQUEADO POR PRIVACIDADE: {aviso}")
            bloqueios.append(aviso)
            bloqueados += 1
            continue
        if pacote_auditado["estado"] == "rejeitado":
            score = pacote_auditado.get("score_balanca", {}).get("consenso", 0.0)
            print(f"[LILITH] VETO APLICADO: Score de consenso ({score}) abaixo do limiar ({args.limiar}). Movido para rejeitados/")
            rejeitados += 1
            continue

        print(f"[LILITH] Aprovado na Balança (Score: {pacote_auditado['score_balanca']['consenso']}). Iniciando validação determinística (AST)...")

        try:
            pacote_selado = crivo.aplicar_crivo(pacote_auditado, base_dir=base)
        except Exception as exc:  # noqa: BLE001
            print(f"[LILITH] VETO DETERMINÍSTICO: Reprovado no crivo de sintaxe/schema: {exc}")
            pacote_auditado["estado"] = "rejeitado"
            lng_path.write_text(json.dumps(pacote_auditado, ensure_ascii=False, indent=2), encoding="utf-8")
            rejeitados += 1
            continue

        print("[LILITH] Validação determinística concluída com sucesso.")

        print("[EVA] Iniciando destilação, selagem criptográfica, indexação semântica e crédito de mérito...")
        destino = promotor.promover_pacote(pacote_selado, caminho_origem=lng_path, base_dir=base)
        print(f"[EVA] Pacote promovido, indexado e mérito creditado no ledger: {destino}")
        promovidos += 1

    print("\n" + json.dumps({
        "auditoria_concluida": {
            "auditados_total": len(arquivos),
            "promovidos_por_eva": promovidos,
            "rejeitados_por_lilith": rejeitados,
            "bloqueados_por_privacidade": bloqueados,
            "bloqueios": bloqueios,
        }
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_merito(args) -> int:
    base = _base_dir(args)
    resumo = ledger.obter_resumo_merito(base)
    print(json.dumps({
        "agente": "EVA/LEDGER",
        "saldo_creditos_merito": resumo["saldo_creditos"],
        "total_publicacoes": resumo["total_publicacoes"],
        "total_consultas_servidas": resumo["total_consultas"],
        "total_eventos_ledger": resumo["total_eventos"],
        "ledger_integro": resumo["ledger_integro"],
        "erros_integridade": resumo["erros_integridade"],
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args) -> int:
    base = _base_dir(args)
    q = len(list((base / "quarentena").glob("*.lng"))) if (base / "quarentena").exists() else 0
    q_rej = len(list((base / "quarentena" / "rejeitados").glob("*.lng"))) if (base / "quarentena" / "rejeitados").exists() else 0

    pub_dir = base / "brain_publico"
    shards = [d.name for d in pub_dir.iterdir() if d.is_dir()] if pub_dir.exists() else []

    indice_path = pub_dir / "indice_semantico.json"
    total_pub = 0
    if indice_path.exists():
        try:
            indice = json.loads(indice_path.read_text(encoding="utf-8"))
            total_pub = len(indice.get("pacotes", []))
        except Exception:  # noqa: BLE001
            pass

    montagem = ingestor_vault.carregar_montagem(base)
    resumo_merito = ledger.obter_resumo_merito(base)

    print(json.dumps({
        "nucleo": "Protocolo Longinus — Três Agentes (Adam, Lilith, Eva) + Ledger de Mérito",
        "no": "no-estacionario-local",
        "modo_vault": montagem.get("modo", "nao-inicializado"),
        "saldo_creditos_merito": resumo_merito["saldo_creditos"],
        "quarentena_adam_pendentes": q,
        "quarentena_rejeitados_lilith": q_rej,
        "brain_publico_shards": shards,
        "total_pacotes_publicados_eva": total_pub,
        "ledger_integro": resumo_merito["ledger_integro"],
    }, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CLI do Protocolo Longinus com Núcleo Tri-Agente e Ledger")
    subparsers = parser.add_subparsers(dest="comando", required=True)

    p_init = subparsers.add_parser("init", help="Adam: inicializa nó (novo-vault ou carregar-vault Read-Only)")
    p_init.add_argument("--modo", required=True, choices=["novo-vault", "carregar-vault", "novo", "carregar"])
    p_init.add_argument("--vault-path", default=None, help="Caminho do vault Markdown externo (modo carregar-vault)")
    p_init.add_argument("--tags", default="", help="Tags permitidas para ingestão (separadas por vírgula)")
    p_init.add_argument("--pastas", default="", help="Pastas permitidas para ingestão (separadas por vírgula)")
    p_init.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
    p_init.set_defaults(func=cmd_init)

    for nome_cmd in ["sincronizar-vault", "sync"]:
        p_sync = subparsers.add_parser(nome_cmd, help="Adam/Lilith/EVA: ingestão incremental do vault montado")
        p_sync.add_argument("--vault-path", default=None, help="Caminho opcional do vault externo")
        p_sync.add_argument("--tags", default="", help="Tags permitidas")
        p_sync.add_argument("--pastas", default="", help="Pastas permitidas")
        p_sync.add_argument("--limite", type=int, default=None, help="Máximo de notas a processar nesta execução")
        p_sync.add_argument("--limiar", type=float, default=0.80, help="Limiar mínimo de consenso da Balança")
        p_sync.add_argument("--live", action="store_true", help="Usa motores externos reais em vez do modo offline")
        p_sync.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
        p_sync.set_defaults(func=cmd_sincronizar_vault)

    p_proc = subparsers.add_parser("processar", help="Adam: Processa prompt bruto e envia para quarentena")
    p_proc.add_argument("prompt", help="Prompt bruto")
    p_proc.add_argument("--dominio", default="geral", help="Domínio semântico")
    p_proc.add_argument("--tags", default="geral", help="Tags separadas por vírgula")
    p_proc.add_argument("--offline", action="store_true", help="Usa motor determinístico offline")
    p_proc.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
    p_proc.set_defaults(func=cmd_processar)

    p_aud = subparsers.add_parser("auditar", help="Lilith & Eva: Audita, valida, assina e promove pacotes de quarentena")
    p_aud.add_argument("--limiar", type=float, default=0.80, help="Limiar mínimo de consenso (0.0 a 1.0)")
    p_aud.add_argument("--offline", action="store_true", help="Usa auditores determinísticos locais (sem chamada externa)")
    p_aud.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
    p_aud.set_defaults(func=cmd_auditar)

    p_mer = subparsers.add_parser("merito", help="Eva: Exibe saldo de créditos de escambo cognitivo e integridade do ledger")
    p_mer.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
    p_mer.set_defaults(func=cmd_merito)

    p_stat = subparsers.add_parser("status", help="Exibe status dos agentes, brains, créditos e quarentena")
    p_stat.add_argument("--base-dir", default=None, help="Diretório raiz do nó")
    p_stat.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
