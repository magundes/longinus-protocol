"""Unified CLI with Agents (Adam, Lilith, Eva) and Merit Ledger — Longinus Protocol.

Commands:
  python longinus_cli.py init --modo novo-vault [--base-dir DIR]
  python longinus_cli.py init --modo carregar-vault --vault-path "<dir>" [--tags ...] [--pastas ...]
  python longinus_cli.py sincronizar-vault (or sync) [--limite N] [--base-dir DIR]
  python longinus_cli.py processar "<prompt>" --dominio X --tags a,b [--offline] [--base-dir DIR]
  python longinus_cli.py auditar [--limiar 0.80] [--base-dir DIR]
  python longinus_cli.py merito [--base-dir DIR]
  python longinus_cli.py status [--base-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import re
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
    print(f"[ADAM] Node initialized in mode '{res['modo']}' (read_only={res['read_only']}).")
    if res["vault_path"]:
        print(f"[ADAM] External vault mounted in STRICTLY READ-ONLY mode: {res['vault_path']}")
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


_SECRET_BLOCK_CATEGORIES = {"CREDENCIAL", "CRYPTO_PRIVKEY", "CRYPTO_SEED"}
_DRY_RUN_PEM_RE = re.compile(r"-----[\s]*BEGIN[\s]+[A-Z\s]*PRIVATE[\s]+KEY[\s]*-----")
_DRY_RUN_API_KEY_RES = [
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,48}\b"),
]


def _ler_nota_texto(path: Path) -> str:
    bruto = path.read_bytes()
    if bruto.startswith(b"\xff\xfe") or bruto.startswith(b"\xfe\xff"):
        encoding = "utf-16"
    elif bruto.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    else:
        encoding = "utf-8"
    try:
        return bruto.decode(encoding)
    except Exception:
        return bruto.decode("utf-8", errors="replace")


def _dry_run_bloqueios_contagem(texto: str, pre_tipos: list[str]) -> dict[str, int]:
    bloqueios: dict[str, int] = {}
    pem_count = len(_DRY_RUN_PEM_RE.findall(texto))
    if pem_count:
        bloqueios["RSA_PEM"] = pem_count
    api_count = len({
        m.span()
        for pat in _DRY_RUN_API_KEY_RES
        for m in pat.finditer(texto)
    })
    if api_count:
        bloqueios["API_KEY"] = api_count
    if not bloqueios:
        for cat in pre_tipos:
            bloqueios[cat] = bloqueios.get(cat, 0) + 1
    return bloqueios


def _dry_run_arquivo(
    nome: str,
    texto: str,
    nomes: list[str],
    config: dict,
    limiar: float = 0.80,
) -> dict:
    """Runs normalization, sanitization and in-memory Balance evaluation without writes."""
    texto_limpo = ingestor_vault.limpar_nota_markdown(texto)
    if not texto_limpo.strip():
        return {"arquivo": nome, "veredito": "QUARANTINE", "redacoes": {}, "bloqueios": {"EMPTY": 1}}

    pre_tipos = sr.detectar_tipos(texto_limpo, nomes)
    if any(t in _SECRET_BLOCK_CATEGORIES for t in pre_tipos):
        return {
            "arquivo": nome,
            "veredito": "BLOCK",
            "redacoes": {},
            "bloqueios": _dry_run_bloqueios_contagem(texto_limpo, pre_tipos),
        }

    limpo, rel = sr.sanitizar(texto_limpo, nomes)
    residuais = sr.detectar_tipos(limpo, nomes)
    if residuais:
        return {
            "arquivo": nome,
            "veredito": "BLOCK",
            "redacoes": rel["categorias"],
            "bloqueios": {cat: 1 for cat in residuais},
        }

    # Balance evaluation in memory: deterministic offline bench scores 0.90.
    motor_saida = sr._motor_offline(limpo, rel)
    texto_motor, _ = sr.sanitizar(motor_saida["texto"], nomes)
    tipos_saida = sr.detectar_tipos(texto_motor, nomes)
    if tipos_saida:
        return {
            "arquivo": nome,
            "veredito": "BLOCK",
            "redacoes": rel["categorias"],
            "bloqueios": {cat: 1 for cat in tipos_saida},
        }
    resumo, _ = sr.sanitizar(
        motor_saida.get("resumo") or texto_motor.strip().splitlines()[0][:160], nomes
    )
    conteudo = {"resumo": resumo or "synthesis", "markdown": texto_motor}
    meta_motor = dict(motor_saida)
    if isinstance(meta_motor.get("tentativas"), list):
        meta_motor["tentativas"] = len(meta_motor["tentativas"])
    pacote = sr.montar_pacote_lng(
        conteudo_destilado=conteudo,
        dominio_semantico="dry_run",
        tags_afinidade=["dry_run"],
        motor=meta_motor,
        sanitizacao={"redacoes": rel["redacoes"], "categorias": rel["categorias"]},
        versao_protocolo=config.get("versao_protocolo", "0.1.0-fase1"),
        caminho_relativo=nome,
    )
    if sr.validar_pacote(pacote):
        return {"arquivo": nome, "veredito": "QUARANTINE", "redacoes": rel["categorias"], "bloqueios": {"VALIDATION": 1}}
    consenso = 0.90  # offline-auditor-1 + offline-auditor-2 deterministic approval
    veredito = "PASS" if consenso >= limiar else "QUARANTINE"
    return {"arquivo": nome, "veredito": veredito, "redacoes": rel["categorias"], "bloqueios": {}}


def _executar_dry_run(args) -> int:
    base = _base_dir(args)
    config = sr.carregar_config(base if (base / "config" / "node_config.json").exists() else None)
    nomes = config.get("nomes_proprios", sr.NOMES_PADRAO)
    limiar = 0.80

    target = getattr(args, "vault_path", None)
    prompt = getattr(args, "prompt", None)
    if not target and prompt:
        target = prompt

    itens: list[tuple[str, str]] = []
    if target:
        alvo = Path(target)
        if alvo.exists():
            if alvo.is_dir():
                arquivos = sorted(alvo.rglob("*.md"))
                for arq in arquivos:
                    itens.append((arq.relative_to(alvo).as_posix(), _ler_nota_texto(arq)))
            elif alvo.is_file():
                itens.append((alvo.name, _ler_nota_texto(alvo)))
            else:
                print(f"[DRY-RUN] ERROR: unsupported input path: {target}")
                return 2
        elif getattr(args, "vault_path", None):
            print(f"[DRY-RUN] ERROR: input path not found: {target}")
            return 2
        else:
            itens.append(("<prompt>", str(prompt)))
    else:
        print("[DRY-RUN] ERROR: provide a prompt, a file, or --vault-path.")
        return 2

    resultados = [_dry_run_arquivo(nome, texto, nomes, config, limiar) for nome, texto in itens]
    for res in resultados:
        print(f"[DRY-RUN] {res['arquivo']} -> {res['veredito']}")
        for cat in sorted(res["redacoes"]):
            print(f"  [REDACTED:{cat}]: {res['redacoes'][cat]}")
        for cat in sorted(res["bloqueios"]):
            print(f"  [BLOCKED:{cat}]: {res['bloqueios'][cat]}")

    total = len(resultados)
    pass_count = sum(1 for r in resultados if r["veredito"] == "PASS")
    blocked_count = total - pass_count
    print(f"[DRY-RUN] {total} files inspected, {pass_count} would pass, {blocked_count} would be blocked")
    print("[DRY-RUN] No files were written (brain_publico/, quarentena/, config/ingest_state.json untouched).")
    return 0


def cmd_processar(args) -> int:
    if getattr(args, "dry_run", False):
        return _executar_dry_run(args)
    if not getattr(args, "prompt", None):
        print("[ADAM] ERROR: prompt is required (or use --dry-run with --vault-path).")
        return 2
    base = _base_dir(args)
    print("[ADAM] Starting sovereignty and stateless routing...")
    print("[ADAM] Applying input sanitization and PII filtering on prompt...")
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
        print(f"[ADAM] BLOCKED BY PRIVACY POLICY: {exc}")
        return 1
    print("[ADAM] Sanitized fragment dispatched successfully. Package placed in quarantine.")
    print(json.dumps({
        "agente": "ADAM",
        "status": "quarantine_success",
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
        print("[LILITH] Quarantine directory empty or missing.")
        return 0

    arquivos = list(quarentena_dir.glob("*.lng"))
    if not arquivos:
        print("[LILITH] No pending .lng packages in quarantine for audit.")
        return 0

    promovidos = 0
    rejeitados = 0
    bloqueados = 0
    bloqueios: list[str] = []

    for lng_path in arquivos:
        print(f"\n[LILITH] Starting adversarial screening and cross-audit for {lng_path.name}...")
        try:
            pacote_auditado = balanca.auditar_pacote(
                lng_path, limiar=args.limiar, base_dir=base, offline=args.offline
            )
        except RuntimeError as exc:
            aviso = f"{lng_path.name} -> type: {getattr(exc, 'tipo', 'UNKNOWN')}"
            print(f"[LILITH] BLOCKED BY PRIVACY POLICY: {aviso}")
            bloqueios.append(aviso)
            bloqueados += 1
            continue
        if pacote_auditado["estado"] == "rejeitado":
            score = pacote_auditado.get("score_balanca", {}).get("consenso", 0.0)
            print(f"[LILITH] VETO APPLIED: Consensus score ({score}) below threshold ({args.limiar}). Moved to rejected/")
            rejeitados += 1
            continue

        print(f"[LILITH] Approved by Balance (Score: {pacote_auditado['score_balanca']['consenso']}). Starting deterministic validation (AST)...")

        try:
            pacote_selado = crivo.aplicar_crivo(pacote_auditado, base_dir=base)
        except Exception as exc:  # noqa: BLE001
            print(f"[LILITH] DETERMINISTIC VETO: Failed syntax/schema screening: {exc}")
            pacote_auditado["estado"] = "rejeitado"
            lng_path.write_text(json.dumps(pacote_auditado, ensure_ascii=False, indent=2), encoding="utf-8")
            rejeitados += 1
            continue

        print("[LILITH] Deterministic validation completed successfully.")

        print("[EVA] Starting distillation, cryptographic sealing, semantic indexing, and merit credit...")
        destino = promotor.promover_pacote(pacote_selado, caminho_origem=lng_path, base_dir=base)
        print(f"[EVA] Package promoted, indexed, and merit credited in ledger: {destino}")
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
        "nucleo": "Longinus Protocol — Three Agents (Adam, Lilith, Eva) + Merit Ledger",
        "no": "no-estacionario-local",
        "modo_vault": montagem.get("modo", "not-initialized"),
        "saldo_creditos_merito": resumo_merito["saldo_creditos"],
        "quarentena_adam_pendentes": q,
        "quarentena_rejeitados_lilith": q_rej,
        "brain_publico_shards": shards,
        "total_pacotes_publicados_eva": total_pub,
        "ledger_integro": resumo_merito["ledger_integro"],
    }, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Longinus Protocol CLI with Tri-Agent Core and Ledger")
    subparsers = parser.add_subparsers(dest="comando", required=True)

    p_init = subparsers.add_parser("init", help="Adam: initializes node (novo-vault or carregar-vault Read-Only)")
    p_init.add_argument("--modo", required=True, choices=["novo-vault", "carregar-vault", "novo", "carregar"])
    p_init.add_argument("--vault-path", default=None, help="Path to external Markdown vault (carregar-vault mode)")
    p_init.add_argument("--tags", default="", help="Allowed tags for ingestion (comma-separated)")
    p_init.add_argument("--pastas", default="", help="Allowed folders for ingestion (comma-separated)")
    p_init.add_argument("--base-dir", default=None, help="Node root directory")
    p_init.set_defaults(func=cmd_init)

    for nome_cmd in ["sincronizar-vault", "sync"]:
        p_sync = subparsers.add_parser(nome_cmd, help="Adam/Lilith/EVA: incremental ingestion of mounted vault")
        p_sync.add_argument("--vault-path", default=None, help="Optional external vault path")
        p_sync.add_argument("--tags", default="", help="Allowed tags")
        p_sync.add_argument("--pastas", default="", help="Allowed folders")
        p_sync.add_argument("--limite", type=int, default=None, help="Maximum notes to process in this run")
        p_sync.add_argument("--limiar", type=float, default=0.80, help="Minimum Balance consensus threshold")
        p_sync.add_argument("--live", action="store_true", help="Use real external engines instead of offline mode")
        p_sync.add_argument("--base-dir", default=None, help="Node root directory")
        p_sync.set_defaults(func=cmd_sincronizar_vault)

    p_proc = subparsers.add_parser("processar", help="Adam: processes raw prompt and sends to quarantine")
    p_proc.add_argument("prompt", nargs="?", default=None, help="Raw prompt (optional with --dry-run --vault-path)")
    p_proc.add_argument("--dominio", default="geral", help="Semantic domain")
    p_proc.add_argument("--tags", default="geral", help="Comma-separated tags")
    p_proc.add_argument("--offline", action="store_true", help="Use deterministic offline engine")
    p_proc.add_argument("--dry-run", action="store_true", help="Inspect in memory only; never writes packages or ingest state")
    p_proc.add_argument("--vault-path", default=None, help="Vault directory or file to inspect in --dry-run mode")
    p_proc.add_argument("--base-dir", default=None, help="Node root directory")
    p_proc.set_defaults(func=cmd_processar)

    p_aud = subparsers.add_parser("auditar", help="Lilith & Eva: audits, validates, signs, and promotes quarantine packages")
    p_aud.add_argument("--limiar", type=float, default=0.80, help="Minimum consensus threshold (0.0 to 1.0)")
    p_aud.add_argument("--offline", action="store_true", help="Use local deterministic auditors (no external call)")
    p_aud.add_argument("--base-dir", default=None, help="Node root directory")
    p_aud.set_defaults(func=cmd_auditar)

    p_mer = subparsers.add_parser("merito", help="Eva: shows cognitive barter credit balance and ledger integrity")
    p_mer.add_argument("--base-dir", default=None, help="Node root directory")
    p_mer.set_defaults(func=cmd_merito)

    p_stat = subparsers.add_parser("status", help="Shows status of agents, brains, credits, and quarantine")
    p_stat.add_argument("--base-dir", default=None, help="Node root directory")
    p_stat.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
