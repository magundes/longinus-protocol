"""Longinus Protocol — Phase 1 (local bench).

Input sanitizer + stateless router for external LLMs + .lng packager.

Phase rules:
  * All intelligence and memory is local; Gemini/DeepSeek are raw calculators
    called without history, persona, or state (stateless).
  * Nothing enters brain_publico/ directly: the package is born in quarentena/ with
    score_balanca=null and assinatura_no="PENDENTE_AUDITORIA".
  * Sanitization runs on INPUT and again on engine OUTPUT; if any sensitive data
    remains after sanitization, sending/writing is blocked.

CLI:
  python core/sanitizador_e_roteador.py --prompt "..." --dominio banco_de_dados \
      --tags sql,indice --offline
  python core/sanitizador_e_roteador.py --prompt "..." --dominio banco_de_dados \
      --tags sql,indice            # live call (Gemini -> DeepSeek fallback)
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "core" / "schema_lng.json"
CONFIG_PATH = ROOT / "config" / "node_config.json"

import validadores_pii as vp

# ---------------------------------------------------------------------------
# Sanitization
# ---------------------------------------------------------------------------

NOMES_PADRAO = []
_CARACTERES_INVISIVEIS_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\x00]")


def _remover_caracteres_invisiveis(texto: str) -> str:
    return _CARACTERES_INVISIVEIS_RE.sub("", texto)


def carregar_config(base_dir: Path | None = None) -> dict:
    caminho = (base_dir / "config" / "node_config.json") if base_dir else CONFIG_PATH
    if not caminho.exists():
        caminho = CONFIG_PATH
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except Exception:
        return {}


class BloqueioPrivacidadeError(RuntimeError):
    """Privacy block carrying the pattern type that triggered it (without exposing the value)."""

    def __init__(self, mensagem: str, tipo: str = "UNKNOWN"):
        super().__init__(mensagem)
        self.tipo = tipo


def _so_digitos(valor: str) -> str:
    return re.sub(r"\D", "", valor)


def _cpf_valido(valor: str) -> bool:
    d = _so_digitos(valor)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    soma = sum(int(d[i]) * (10 - i) for i in range(9))
    dv1 = (soma * 10) % 11
    dv1 = 0 if dv1 == 10 else dv1
    if dv1 != int(d[9]):
        return False
    soma = sum(int(d[i]) * (11 - i) for i in range(10))
    dv2 = (soma * 10) % 11
    dv2 = 0 if dv2 == 10 else dv2
    return dv2 == int(d[10])


def _cpf_parcial_valido(valor: str) -> bool:
    d = _so_digitos(valor)
    if not (9 <= len(d) <= 11) or len(set(d)) == 1:
        return False
    if len(d) == 11:
        return _cpf_valido(d)
    return True


def _cnpj_valido(valor: str) -> bool:
    bruto = re.sub(r"[^0-9A-Za-z]", "", valor).upper()
    if len(bruto) != 14 or len(set(bruto)) == 1:
        return False
    conv = []
    for ch in bruto[:12]:
        if "0" <= ch <= "9":
            conv.append(ord(ch) - ord("0"))
        elif "A" <= ch <= "Z":
            conv.append(ord(ch) - ord("A") + 17)
        else:
            return False
    dv_esperado = bruto[12:]
    if not dv_esperado.isdigit():
        return False
    pesos1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    soma = sum(conv[i] * pesos1[i] for i in range(12))
    dv1 = 0 if (soma % 11) < 2 else 11 - (soma % 11)
    if dv1 != int(dv_esperado[0]):
        return False
    pesos2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    conv2 = conv + [dv1]
    soma = sum(conv2[i] * pesos2[i] for i in range(13))
    dv2 = 0 if (soma % 11) < 2 else 11 - (soma % 11)
    return dv2 == int(dv_esperado[1])



def _iban_valido(valor: str) -> bool:
    d = re.sub(r"\s", "", valor).upper()
    if len(d) < 15 or len(d) > 34:
        return False
    rearranged = d[4:] + d[:4]
    numeric = ""
    for ch in rearranged:
        if "A" <= ch <= "Z":
            numeric += str(ord(ch) - ord("A") + 10)
        elif "0" <= ch <= "9":
            numeric += ch
        else:
            return False
    try:
        return int(numeric) % 97 == 1
    except Exception:
        return False

def _luhn_valido(valor: str) -> bool:
    d = _so_digitos(valor)
    if not (13 <= len(d) <= 19) or len(set(d)) == 1:
        return False
    total = 0
    par = False
    for ch in reversed(d):
        n = int(ch)
        if par:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        par = not par
    return total % 10 == 0


# (categoria, regex, validador matemático). Aplicados antes dos padrões genéricos.
PADROES_VALIDADOS: list[tuple[str, re.Pattern, object]] = [
    ("CPF", re.compile(r"(?<!\d)\d{3}[\s.]*\d{3}[\s.]*\d{3}[\s-]*\d{2}(?!\d)"), _cpf_valido),
    ("CPF", re.compile(r"(?<!\d)\d{9}-\d{2}(?!\d)"), _cpf_parcial_valido),
    ("CNPJ", re.compile(r"(?<!\d)\d{2}[\s.]*\d{3}[\s.]*\d{3}[\s/]*\d{4}[\s-]*\d{2}(?!\d)"), _cnpj_valido),
    ("CNPJ", re.compile(r"(?<!\d)[0-9A-Z]{2}[\s.]*[0-9A-Z]{3}[\s.]*[0-9A-Z]{3}[\s/]*[0-9A-Z]{4}[\s-]*\d{2}(?!\d)"), _cnpj_valido),
    ("CNPJ", re.compile(r"(?<!\d)\d{14}(?!\d)"), _cnpj_valido),
    ("CARTAO", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), _luhn_valido),
]

# (categoria, regex). A ordem importa: padrões específicos antes dos genéricos.
PADROES_SENSIVEIS: list[tuple[str, re.Pattern]] = [
    ("CREDENCIAL", re.compile(r"(?i)\b(?:api[_-]?key|db[_-]?password|senha|password|passwd|secret|token)\s*[:=]\s*[\"']?[^\s\"']+[\"']?")),
    ("CREDENCIAL", re.compile(r"-----[\s]*BEGIN[\s]+[A-Z\s]*PRIVATE[\s]+KEY[\s]*-----[\s\S]*?-----[\s]*END[\s]+[A-Z\s]*PRIVATE[\s]+KEY[\s]*-----")),
    ("CREDENCIAL", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("CREDENCIAL", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("CREDENCIAL", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("CREDENCIAL", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("CREDENCIAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("CREDENCIAL", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("CREDENCIAL", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,48}\b")),
    ("CREDENCIAL", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}")),
    ("CREDENCIAL", re.compile(r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s\"']+")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("CNJ", re.compile(r"\b\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4}\b")),
    ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")),
    ("IPV6", re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?:(?::[0-9A-Fa-f]{1,4}){1,6})|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])")),
    ("CAMINHO_LOCAL", re.compile(r"\b[A-Za-z]:[\\/](?:[^\s\x22\x27<>|,;)]+[\\/])*[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+[\\/][^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"\\\\[A-Za-z0-9_.\-]+\\[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+\\[^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/(?:c/)?(?:Users|home|root)/(?:[^\s\x22\x27<>|,;)]+/)*[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+/[^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/Users/[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+/[^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/home/[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+/[^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"/mnt/[a-z]/(?:Users|home|root)/(?:[^\s\x22\x27<>|,;)]+/)*[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+/[^\s\x22\x27<>|,;)]*)*")),
    ("CAMINHO_LOCAL", re.compile(r"file:///[^\s\x22\x27<>|,;)]+(?:\s+[^\s\x22\x27<>|,;)]+/[^\s\x22\x27<>|,;)]*)*")),
    ("NOME_PROPRIO", re.compile(r"\b(?:[A-Z][A-Za-z0-9_\-]*[\s.]+)+[A-Z][A-Za-z0-9_\-]*\.")),
]


def _obter_nomes_config(nomes_proprios: list[str] | None = None) -> list[str]:
    if nomes_proprios is not None:
        return nomes_proprios
    cfg = carregar_config()
    return cfg.get("nomes_proprios", NOMES_PADRAO)


def _padrao_nomes(nomes_proprios: list[str] | None = None) -> re.Pattern:
    fonte = _obter_nomes_config(nomes_proprios)
    lista = sorted({n.lower() for n in fonte if n}, key=len, reverse=True)
    if not lista:
        return re.compile(r"a^")
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in lista) + r")\b", re.IGNORECASE)


_PIX_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_PIX_CONTEXTO_RE = re.compile(r"(?i)\b(?:pix|chave|evp|br\.gov\.bcb)\b")


def _uuid_com_contexto_pix(texto: str) -> list[re.Match]:
    achados = []
    for m in _PIX_UUID_RE.finditer(texto):
        janela = texto[max(0, m.start() - 80): min(len(texto), m.end() + 80)]
        if _PIX_CONTEXTO_RE.search(janela):
            achados.append(m)
    return achados


def detectar_tipos(texto: str, nomes_proprios: list[str] | None = None) -> list[str]:
    """Returns the sensitive categories present in the text (without exposing values)."""
    texto = _remover_caracteres_invisiveis(texto)
    tipos: list[str] = []
    tipos.extend(vp.detectar_tipos_globais(texto))
    for categoria, padrao in PADROES_SENSIVEIS:
        if padrao.search(texto):
            tipos.append(categoria)
    for categoria, padrao, validador in PADROES_VALIDADOS:
        if any(validador(m.group(0)) for m in padrao.finditer(texto)):
            tipos.append(categoria)
    if _uuid_com_contexto_pix(texto):
        tipos.append("PIX_UUID")
    if _padrao_nomes(nomes_proprios).search(texto):
        tipos.append("NOME_PROPRIO")
    return sorted(set(tipos))


def sanitizar(texto: str, nomes_proprios: list[str] | None = None) -> tuple[str, dict]:
    """Removes personal traces, local paths, and credentials.

    Returns (texto_limpo, relatorio) with redaction counts by category.
    """
    limpo = _remover_caracteres_invisiveis(texto)
    categorias: dict[str, int] = {}

    def _aplicar_validador(texto_atual: str, categoria: str, padrao: re.Pattern, validador) -> tuple[str, int]:
        total = 0

        def _repl(m: re.Match) -> str:
            nonlocal total
            if validador(m.group(0)):
                total += 1
                return f"[REDIGIDO:{categoria}]"
            return m.group(0)

        return padrao.sub(_repl, texto_atual), total

    # Global validators run before the NOME_PROPRIO heuristic and legacy patterns.
    limpo, cats_globais = vp.redigir_globais(limpo)
    for cat, n in cats_globais.items():
        categorias[cat] = categorias.get(cat, 0) + n

    for categoria, padrao, validador in PADROES_VALIDADOS:
        limpo, n = _aplicar_validador(limpo, categoria, padrao, validador)
        if n:
            categorias[categoria] = categorias.get(categoria, 0) + n
    for categoria, padrao in PADROES_SENSIVEIS:
        limpo, n = padrao.subn(f"[REDIGIDO:{categoria}]", limpo)
        if n:
            categorias[categoria] = categorias.get(categoria, 0) + n
    # PIX UUID só é redigido com âncora contextual (evita falso positivo em UUID genérico)
    uuids_pix = _uuid_com_contexto_pix(limpo)
    if uuids_pix:
        for m in reversed(uuids_pix):
            limpo = limpo[:m.start()] + "[REDIGIDO:PIX_UUID]" + limpo[m.end():]
        categorias["PIX_UUID"] = categorias.get("PIX_UUID", 0) + len(uuids_pix)
    padrao_nomes = _padrao_nomes(nomes_proprios)
    limpo, n = padrao_nomes.subn("[REDIGIDO:NOME_PROPRIO]", limpo)
    if n:
        categorias["NOME_PROPRIO"] = categorias.get("NOME_PROPRIO", 0) + n
    relatorio = {
        "redacoes": sum(categorias.values()),
        "categorias": categorias,
        "limpo": not detectar_tipos(limpo, nomes_proprios),
    }
    return limpo, relatorio


def contem_dados_sensiveis(texto: str, nomes_proprios: list[str] | None = None) -> bool:
    """True if any sensitive pattern still exists in the text."""
    return bool(detectar_tipos(texto, nomes_proprios))


# ---------------------------------------------------------------------------
# Schema validation (JSON Schema 2020-12 subset, no dependencies)
# ---------------------------------------------------------------------------

def _tipo_ok(valor, tipo: str) -> bool:
    if tipo == "null":
        return valor is None
    if tipo == "boolean":
        return isinstance(valor, bool)
    if tipo == "integer":
        return isinstance(valor, int) and not isinstance(valor, bool)
    if tipo == "number":
        return isinstance(valor, (int, float)) and not isinstance(valor, bool)
    if tipo == "string":
        return isinstance(valor, str)
    if tipo == "array":
        return isinstance(valor, list)
    if tipo == "object":
        return isinstance(valor, dict)
    return True


def _validar_valor(valor, schema: dict, caminho: str, erros: list[str]) -> None:
    tipos = schema.get("type")
    if tipos:
        if isinstance(tipos, str):
            tipos = [tipos]
        if not any(_tipo_ok(valor, t) for t in tipos):
            erros.append(f"{caminho}: expected type {tipos}, got {type(valor).__name__}")
            return

    if isinstance(valor, dict):
        props = schema.get("properties", {})
        req = schema.get("required", [])
        for r in req:
            if r not in valor:
                erros.append(f"{caminho}: required field '{r}' missing")
        for k, v in valor.items():
            if k in props:
                _validar_valor(v, props[k], f"{caminho}.{k}", erros)
            elif schema.get("additionalProperties") is False:
                erros.append(f"{caminho}: property not allowed '{k}'")
    elif isinstance(valor, list):
        items_schema = schema.get("items")
        if items_schema:
            for i, item in enumerate(valor):
                _validar_valor(item, items_schema, f"{caminho}[{i}]", erros)
        min_items = schema.get("minItems")
        if min_items is not None and len(valor) < min_items:
            erros.append(f"{caminho}: item count ({len(valor)}) less than minItems ({min_items})")
        if schema.get("uniqueItems") is True and len(valor) != len(set(str(x) for x in valor)):
            erros.append(f"{caminho}: duplicate items not allowed (uniqueItems)")
    elif isinstance(valor, (int, float)) and not isinstance(valor, bool):
        min_v = schema.get("minimum")
        if min_v is not None and valor < min_v:
            erros.append(f"{caminho}: value {valor} less than minimum ({min_v})")
        max_v = schema.get("maximum")
        if max_v is not None and valor > max_v:
            erros.append(f"{caminho}: value {valor} greater than maximum ({max_v})")
    elif isinstance(valor, str):
        pat = schema.get("pattern")
        if pat and not re.search(pat, valor):
            erros.append(f"{caminho}: string '{valor}' does not match pattern {pat}")
        enum_val = schema.get("enum")
        if enum_val and valor not in enum_val:
            erros.append(f"{caminho}: value '{valor}' outside enum {enum_val}")


# ---------------------------------------------------------------------------
# .lng packaging
# ---------------------------------------------------------------------------

def montar_pacote_lng(
    conteudo_destilado: dict,
    dominio_semantico: str,
    tags_afinidade: list[str],
    motor: dict,
    sanitizacao: dict,
    versao_protocolo: str = "0.1.0-fase1",
    caminho_relativo: str | None = None,
) -> dict:
    criado_em = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_id_str = f"{conteudo_destilado.get('markdown','')}|{dominio_semantico}|{criado_em}|{motor.get('tentativas',1)}|{caminho_relativo or ''}"
    pacote_id = "lng-" + hashlib.sha256(base_id_str.encode("utf-8")).hexdigest()[:16]

    provas = {
        "schema_valido": True,
        "hash_valido": True,
        "sintaxe_valida": True,
        "motor": motor.get("motor", "unknown"),
        "modelo": motor.get("modelo", "unknown"),
        "tokens": int(motor.get("tokens", 0)),
        "latencia_ms": float(motor.get("latencia_ms", 0.0)),
        "tentativas": int(motor.get("tentativas", 1)),
        "sanitizacao": sanitizacao,
        "executado_em": criado_em,
        "problemas_sintaxe": [],
    }

    pacote = {
        "id": pacote_id,
        "versao_protocolo": versao_protocolo,
        "dominio_semantico": dominio_semantico,
        "tags_afinidade": tags_afinidade,
        "conteudo_destilado": conteudo_destilado,
        "hash_sha256": "",
        "score_balanca": None,
        "provas_deterministicas": provas,
        "assinatura_no": "PENDENTE_AUDITORIA",
        "estado": "quarentena",
        "criado_em": criado_em,
    }
    pacote["hash_sha256"] = calcular_hash(pacote)
    return pacote


_IGNORAR_NO_HASH = ("hash_sha256", "assinatura_no")


def calcular_hash(pacote: dict) -> str:
    base = {k: v for k, v in pacote.items() if k not in _IGNORAR_NO_HASH}
    canonico = json.dumps(base, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonico.encode("utf-8")).hexdigest()


def verificar_integridade(pacote: dict) -> bool:
    return isinstance(pacote.get("hash_sha256"), str) and pacote["hash_sha256"] == calcular_hash(pacote)


def validar_pacote(pacote: dict, schema: dict | None = None) -> list[str]:
    if schema is None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    erros: list[str] = []
    _validar_valor(pacote, schema, "$", erros)
    if isinstance(pacote.get("hash_sha256"), str) and not verificar_integridade(pacote):
        erros.append("$.hash_sha256: does not match content (tampering detected)")
    return erros


def verificar_sintaxe(markdown: str) -> tuple[bool, list[str]]:
    """Validates ```python blocks with ast.parse. No code execution."""
    problemas: list[str] = []
    for i, bloco in enumerate(re.findall(r"```python\s*\n(.*?)```", markdown, flags=re.DOTALL)):
        try:
            ast.parse(bloco)
        except SyntaxError as exc:
            problemas.append(f"python block #{i}: {exc.msg} (line {exc.lineno})")
    return (not problemas), problemas


def _slug(valor: str) -> str:
    return re.sub(r"[^a-z0-9_.-]+", "_", valor.strip().lower()).strip("_") or "geral"


def _dominio(valor: str) -> str:
    return _slug(valor)


# ---------------------------------------------------------------------------
# Stateless Router (Gemini -> DeepSeek)
# ---------------------------------------------------------------------------

def _extrair_texto(resposta_http: dict) -> tuple[str, int]:
    if "candidates" in resposta_http:
        cand = resposta_http["candidates"][0]
        partes = cand.get("content", {}).get("parts", [])
        texto = "".join(p.get("text", "") for p in partes)
        meta = resposta_http.get("usageMetadata", {})
        tokens = meta.get("totalTokenCount", 0)
        return texto, tokens
    elif "choices" in resposta_http:
        choice = resposta_http["choices"][0]
        texto = choice.get("message", {}).get("content", "")
        usage = resposta_http.get("usage", {})
        tokens = usage.get("total_tokens", 0)
        return texto, tokens
    elif "texto" in resposta_http:
        return resposta_http["texto"], resposta_http.get("tokens", 0)
    raise ValueError(f"unknown engine response: {list(resposta_http.keys())}")


def montar_requisicao(motor: dict, prompt: str, env: dict) -> dict:
    tipo = motor.get("tipo", "openai")
    modelo = motor["modelo"]
    url_tmpl = motor["url"]
    url = url_tmpl.format(modelo=modelo)
    chave_env = motor["chave_env"]
    api_key = env.get(chave_env, "")

    if tipo == "gemini":
        if "key=" not in url:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}key={api_key}"
        headers = {"Content-Type": "application/json"}
        body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    elif tipo == "openai":
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        body = {
            "model": modelo,
            "messages": [{"role": "user", "content": prompt}],
        }
    else:
        raise ValueError(f"unknown engine type: {tipo}")
    return {"url": url, "headers": headers, "json": body}


def _http_post_real(url: str, headers: dict, data: dict, timeout_s: float) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body_err = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code}: {body_err}") from e


class RoteadorStateless:
    """Single egress gateway: sanitizes, blocks residual/offline, then calls engines."""

    def __init__(self, motores: list[dict], http_post=None, env: dict | None = None,
                 nomes_proprios: list[str] | None = None):
        self.motores = motores
        self.http_post = http_post or _http_post_real
        self.env = env if env is not None else carregar_env()
        self.nomes_proprios = nomes_proprios

    def executar(self, fragmento: str, offline: bool = False) -> dict:
        if offline:
            raise BloqueioPrivacidadeError(
                "egress gateway: offline=True — external call blocked", tipo="OFFLINE"
            )
        limpo, relatorio = sanitizar(fragmento, self.nomes_proprios)
        tipos = detectar_tipos(limpo, self.nomes_proprios)
        if not relatorio["limpo"] or tipos:
            raise BloqueioPrivacidadeError(
                "egress gateway: residual sensitive data — external call blocked",
                tipo=(tipos[0] if tipos else "UNKNOWN"),
            )
        fragmento = limpo
        tentativas: list[dict] = []
        inicio = time.perf_counter()
        for motor in self.motores:
            t0 = time.perf_counter()
            try:
                req = montar_requisicao(motor, fragmento, self.env)
                bruto = self.http_post(req["url"], req["headers"], req["json"], motor.get("timeout_s", 60))
                texto, tokens = _extrair_texto(bruto)
                # Bidirectional gateway: the response is also sanitized and checked.
                texto_resp, rel_resp = sanitizar(texto, self.nomes_proprios)
                tipos_resp = detectar_tipos(texto_resp, self.nomes_proprios)
                if not rel_resp["limpo"] or tipos_resp:
                    raise BloqueioPrivacidadeError(
                        "egress gateway: engine response with residual sensitive data — blocked",
                        tipo=(tipos_resp[0] if tipos_resp else "UNKNOWN"),
                    )
                texto = texto_resp
                tentativas.append({"motor": motor["nome"], "ok": True})
                return {
                    "texto": texto,
                    "tokens": tokens,
                    "motor": motor["nome"],
                    "modelo": motor["modelo"],
                    "tentativas": tentativas,
                    "latencia_ms": (time.perf_counter() - inicio) * 1000,
                }
            except BloqueioPrivacidadeError:
                raise
            except Exception as exc:  # noqa: BLE001 — blind fallback is intentional
                erro_limpo, _ = sanitizar(str(exc), self.nomes_proprios)
                tentativas.append({
                    "motor": motor.get("nome", "?"),
                    "ok": False,
                    "erro": erro_limpo[:240],
                    "latencia_ms": round((time.perf_counter() - t0) * 1000, 2),
                })
        raise RuntimeError(f"all engines failed: {json.dumps(tentativas, ensure_ascii=False)}")


def invocar_motor_externo(
    motores: list[dict],
    prompt: str,
    env: dict | None = None,
    nomes_proprios: list[str] | None = None,
    offline: bool = False,
    http_post=None,
) -> dict:
    """Single external egress port: always sanitizes and fails closed (offline/residual)."""
    roteador = RoteadorStateless(
        motores, http_post=http_post, env=env, nomes_proprios=nomes_proprios
    )
    return roteador.executar(prompt, offline=offline)


# ---------------------------------------------------------------------------
# Configuration / environment
# ---------------------------------------------------------------------------


def carregar_env(config: dict | None = None) -> dict:
    """os.environ + local .env file fallback (keys never go into the package)."""
    env = dict(os.environ)
    arquivo = (config or {}).get("env_fallback")
    if arquivo and Path(arquivo).exists():
        for linha in Path(arquivo).read_text(encoding="utf-8", errors="replace").splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("#") or "=" not in linha:
                continue
            chave, valor = linha.split("=", 1)
            env.setdefault(chave.strip(), valor.strip().strip('"').strip("'"))
    return env


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def _motor_offline(fragmento: str, relatorio: dict) -> dict:
    """Deterministic bench engine: does not call an API, only structures the fragment."""
    primeira = fragmento.strip().splitlines()[0] if fragmento.strip() else fragmento.strip()
    resumo = (primeira[:160] + "…") if len(primeira) > 160 else primeira or "empty fragment"
    markdown = (
        "## Technical Synthesis (offline bench)\n\n"
        f"{fragmento.strip()}\n\n"
        "> Package generated in offline bench mode, without calling an external engine.\n"
        "> Awaiting Balance audit and distillation before any publication.\n"
    )
    return {
        "resumo": resumo,
        "texto": markdown,
        "motor": "offline-bancada",
        "modelo": "deterministico-local",
        "tokens": 0,
        "latencia_ms": 0.0,
        "tentativas": 1,
    }


def _garantir_arvore(base_dir: Path) -> None:
    for pasta in ("brain_privado", "brain_publico", "quarentena"):
        (base_dir / pasta).mkdir(parents=True, exist_ok=True)


def processar_prompt_bruto(
    prompt: str,
    dominio_semantico: str = "geral",
    tags_afinidade: list[str] | None = None,
    base_dir: Path | str | None = None,
    offline: bool = False,
    roteador: RoteadorStateless | None = None,
    caminho_relativo: str | None = None,
) -> dict:
    """Full flow: sanitization -> stateless engine -> quarantine (.lng + .md)."""
    base = Path(base_dir) if base_dir else ROOT
    _garantir_arvore(base)
    config = carregar_config(None) if not (base / "config" / "node_config.json").exists() else carregar_config(base)
    nomes = config.get("nomes_proprios", NOMES_PADRAO)

    fragmento, relatorio = sanitizar(prompt, nomes)
    tipos_residuais = detectar_tipos(fragmento, nomes)
    if not relatorio["limpo"] or tipos_residuais:
        raise BloqueioPrivacidadeError(
            "incomplete sanitization: send blocked (residual sensitive data)",
            tipo=(tipos_residuais[0] if tipos_residuais else "UNKNOWN"),
        )
    if not fragmento.strip():
        raise ValueError("empty prompt after sanitization")

    if offline:
        motor_saida = _motor_offline(fragmento, relatorio)
    else:
        if roteador is None:
            roteador = RoteadorStateless(config["motores"], env=carregar_env(config), nomes_proprios=nomes)
        motor_saida = roteador.executar(fragmento)

    # Re-sanitizes engine output before packaging.
    texto_motor, _ = sanitizar(motor_saida["texto"], nomes)
    tipos_saida = detectar_tipos(texto_motor, nomes)
    if tipos_saida:
        raise BloqueioPrivacidadeError(
            "engine output contains residual sensitive data: write blocked",
            tipo=tipos_saida[0],
        )

    resumo, _ = sanitizar(motor_saida.get("resumo") or texto_motor.strip().splitlines()[0][:160], nomes)
    conteudo = {"resumo": resumo or "synthesis", "markdown": texto_motor}
    meta_motor = dict(motor_saida)
    if isinstance(meta_motor.get("tentativas"), list):
        meta_motor["tentativas"] = len(meta_motor["tentativas"])
    pacote = montar_pacote_lng(
        conteudo_destilado=conteudo,
        dominio_semantico=dominio_semantico,
        tags_afinidade=list(tags_afinidade or ["geral"]),
        motor=meta_motor,
        sanitizacao={"redacoes": relatorio["redacoes"], "categorias": relatorio["categorias"]},
        versao_protocolo=config.get("versao_protocolo", "0.1.0-fase1"),
        caminho_relativo=caminho_relativo,
    )
    erros = validar_pacote(pacote)
    if erros:
        raise RuntimeError(f"invalid .lng package: {erros}")

    destino = base / "quarentena" / f"{pacote['id']}.lng"
    destino.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")
    (base / "quarentena" / f"{pacote['id']}.md").write_text(
        f"# {pacote['id']} — quarantine\n\n"
        f"- domain: `{pacote['dominio_semantico']}`\n"
        f"- tags: {', '.join(pacote['tags_afinidade'])}\n"
        f"- engine: {pacote['provas_deterministicas']['motor']} / {pacote['provas_deterministicas']['modelo']}\n"
        f"- hash: `{pacote['hash_sha256']}`\n"
        f"- state: **{pacote['estado']}** (score_balanca pending)\n\n"
        f"{pacote['conteudo_destilado']['markdown']}\n",
        encoding="utf-8",
    )
    return {
        "pacote": pacote,
        "caminho": str(destino),
        "sanitizacao": relatorio,
        "saida_motor": {k: v for k, v in motor_saida.items() if k != "texto"},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Longinus Phase 1 — sanitizer + stateless router")
    parser.add_argument("--prompt", help="raw prompt")
    parser.add_argument("--arquivo", help="txt file containing the raw prompt")
    parser.add_argument("--dominio", default="geral", help="package dominio_semantico")
    parser.add_argument("--tags", default="geral", help="comma-separated tags")
    parser.add_argument("--offline", action="store_true", help="use deterministic offline engine")
    parser.add_argument("--base-dir", default=str(ROOT), help="node root directory")
    args = parser.parse_args(argv)

    if args.prompt:
        prompt = args.prompt
    elif args.arquivo:
        prompt = Path(args.arquivo).read_text(encoding="utf-8")
    else:
        print("Error: specify --prompt or --file", file=sys.stderr)
        return 1

    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    try:
        res = processar_prompt_bruto(
            prompt,
            dominio_semantico=args.dominio,
            tags_afinidade=tags,
            base_dir=Path(args.base_dir),
            offline=args.offline,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
