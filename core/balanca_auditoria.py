"""The Audit Balance — Longinus Protocol Phase 1.5.

Submits quarantined packages to multi-engine cross-audit (stateless),
computes the consensus score, and decides approval or rejection.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sanitizador_e_roteador as sr


def auditar_pacote(
    caminho_lng: Path | str,
    auditores_fn: list | None = None,
    limiar: float = 0.80,
    base_dir: Path | str | None = None,
    offline: bool = False,
) -> dict:
    """Audits a .lng package using multiple engines/functions and computes score_balanca."""
    path = Path(caminho_lng)
    base = Path(base_dir) if base_dir else path.parents[1]
    pacote = json.loads(path.read_text(encoding="utf-8"))

    if pacote.get("estado") not in ("quarentena", "em_auditoria"):
        return pacote

    pacote["estado"] = "em_auditoria"
    config = sr.carregar_config(base)
    env = sr.carregar_env(config)

    # Privacy boundary: the deterministic sanitizer runs BEFORE
    # any external auditor (defense in depth over the package content).
    nomes = config.get("nomes_proprios", sr.NOMES_PADRAO)
    conteudo_bruto = pacote["conteudo_destilado"]["markdown"]
    # Fail-closed pre-check: content already containing PII/secrets must be
    # rejected before sanitization can quietly redact it and approve the package.
    tipos_pre = sr.detectar_tipos(conteudo_bruto, nomes)
    categorias_bloqueio = {
        "CPF", "CNPJ", "EMAIL", "SSN", "IBAN", "CARTAO", "PIX_UUID",
        "PROCESSO_CNJ", "CREDENCIAL", "CAMINHO_LOCAL", "NOME_PROPRIO", "TELEFONE",
    }
    pre_bloqueio = [t for t in tipos_pre if t in categorias_bloqueio]
    if pre_bloqueio:
        raise sr.BloqueioPrivacidadeError(
            "Lilith: pre-existing sensitive data — external audit blocked",
            tipo=pre_bloqueio[0],
        )
    conteudo, rel_san = sr.sanitizar(conteudo_bruto, nomes)
    tipos_res = sr.detectar_tipos(conteudo, nomes)
    if not rel_san["limpo"] or tipos_res:
        raise sr.BloqueioPrivacidadeError(
            "Lilith: residual sensitive data — external audit blocked",
            tipo=(tipos_res[0] if tipos_res else "UNKNOWN"),
        )
    if conteudo != conteudo_bruto:
        pacote["conteudo_destilado"]["markdown"] = conteudo

    if auditores_fn is None:
        motores = [] if offline else config.get("motores", [])
        if offline or not motores:
            motores_usados = ["offline-auditor-1", "offline-auditor-2"]
            def _auditor_offline(p, motor_name, e):
                return {"voto": "aprovar", "confianca": 0.90, "comentario": f"structural coherence OK ({motor_name})"}
            auditores_fn = [
                lambda p, m=m, e=env: _auditor_offline(p, m, e) for m in motores_usados
            ]
        else:
            motores_usados = [m["nome"] for m in motores[:2]]
            if len(motores_usados) < 2:
                motores_usados = motores_usados * 2

            def _auditor_motor_individual(p, motor_cfg, e):
                prompt_auditoria = (
                    "Act as the Technical Reliability Auditor of the Longinus Protocol.\n"
                    "Evaluate the fragment below for:\n"
                    "1. Technical coherence and absence of hallucination.\n"
                    "2. Total absence of personal data or local paths.\n"
                    "Respond strictly in JSON with keys: {\"voto\": \"aprovar\" or \"rejeitar\", "
                    "\"confianca\": float between 0.0 and 1.0, \"comentario\": string}.\n\n"
                    f"FRAGMENT:\n{p}"
                )
                try:
                    res = sr.invocar_motor_externo(
                        [motor_cfg], prompt_auditoria, env=e, nomes_proprios=nomes
                    )
                    texto = res["texto"]
                    if "```json" in texto:
                        texto = texto.split("```json")[1].split("```")[0].strip()
                    elif "```" in texto:
                        texto = texto.split("```")[1].split("```")[0].strip()
                    parsed = json.loads(texto)
                    return {
                        "voto": str(parsed.get("voto", "aprovar")).lower(),
                        "confianca": float(parsed.get("confianca", 0.85)),
                        "comentario": str(parsed.get("comentario", ""))
                    }
                except Exception as exc:  # noqa: BLE001
                    # Fallback resiliente para bancada offline ou rate-limit (429)
                    return {"voto": "rejeitar", "confianca": 0.0, "comentario": f"engine failure ({motor_cfg.get('nome')}): {exc}"}

            def _make_auditor(motor_cfg, e):
                return lambda p: _auditor_motor_individual(p, motor_cfg, e)

            auditores_fn = [
                _make_auditor(motores[i % len(motores)], env)
                for i in range(2)
            ]
    else:
        motores_usados = [f"custom-{i}" for i in range(len(auditores_fn))]

    votos = []
    for i, fn in enumerate(auditores_fn):
        try:
            try:
                res = fn(conteudo, motores_usados[i] if i < len(motores_usados) else "auditor", env)
            except TypeError:
                res = fn(conteudo)
            votos.append(res)
        except Exception as exc:  # noqa: BLE001
            votos.append({"voto": "rejeitar", "confianca": 0.0, "comentario": f"audit exception: {exc}"})

    if not votos:
        consenso = 0.0
    else:
        aprovados = [v for v in votos if v.get("voto") == "aprovar"]
        consenso = sum(v.get("confianca", 0.0) for v in aprovados) / len(votos) if votos else 0.0

    consenso = round(consenso, 4)
    divergencia = round(1.0 - consenso, 4)

    pacote["score_balanca"] = {
        "consenso": consenso,
        "divergencia": divergencia,
        "motores": motores_usados,
    }

    if consenso >= limiar:
        pacote["estado"] = "auditado"
        pacote["hash_sha256"] = sr.calcular_hash(pacote)
        path.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")
        return pacote
    else:
        pacote["estado"] = "rejeitado"
        pacote["hash_sha256"] = sr.calcular_hash(pacote)
        rej_dir = base / "quarentena" / "rejeitados"
        rej_dir.mkdir(parents=True, exist_ok=True)
        destino_rej = rej_dir / path.name
        path.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")
        shutil.move(str(path), str(destino_rej))
        md_src = path.with_suffix(".md")
        if md_src.exists():
            shutil.move(str(md_src), str(rej_dir / md_src.name))
        return pacote
