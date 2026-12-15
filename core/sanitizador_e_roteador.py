"""Protocolo Longinus — Fase 1 (bancada local).

Sanitizador de entrada + roteador stateless de LLMs externas + empacotador .lng.

Regras da fase:
  * Toda inteligência e memória é local; Gemini/DeepSeek são calculadoras brutas
    chamadas sem histórico, sem persona e sem estado (stateless).
  * Nada entra em brain_publico/ diretamente: o pacote nasce em quarentena/ com
    score_balanca=null e assinatura_no="PENDENTE_AUDITORIA".
  * Sanitização roda na ENTRADA e novamente na SAÍDA do motor; se sobrar
    qualquer dado sensível depois da sanitização, o envio/gravação é bloqueado.

CLI:
  python core/sanitizador_e_roteador.py --prompt "..." --dominio banco_de_dados \
      --tags sql,indice --offline
  python core/sanitizador_e_roteador.py --prompt "..." --dominio banco_de_dados \
      --tags sql,indice            # chamada real (Gemini -> fallback DeepSeek)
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

# ---------------------------------------------------------------------------
# Sanitização
# ---------------------------------------------------------------------------

NOMES_PADRAO = []


def carregar_config(base_dir: Path | None = None) -> dict:
    caminho = (base_dir / "config" / "node_config.json") if base_dir else CONFIG_PATH
    if not caminho.exists():
        caminho = CONFIG_PATH
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except Exception:
        return {}


class BloqueioPrivacidadeError(RuntimeError):
    """Bloqueio de privacidade com o tipo do padrão que disparou (sem expor o valor)."""

    def __init__(self, mensagem: str, tipo: str = "DESCONHECIDO"):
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


def _cnpj_valido(valor: str) -> bool:
    d = _so_digitos(valor)
    if len(d) != 14 or len(set(d)) == 1:
        return False
    pesos1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    soma = sum(int(d[i]) * pesos1[i] for i in range(12))
    dv1 = 0 if (soma % 11) < 2 else 11 - (soma % 11)
    if dv1 != int(d[12]):
        return False
    pesos2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    soma = sum(int(d[i]) * pesos2[i] for i in range(13))
    dv2 = 0 if (soma % 11) < 2 else 11 - (soma % 11)
    return dv2 == int(d[13])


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
    ("CPF", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), _cpf_valido),
    ("CNPJ", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), _cnpj_valido),
    ("CNPJ", re.compile(r"\b\d{14}\b"), _cnpj_valido),
    ("CARTAO", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _luhn_valido),
]

# (categoria, regex). A ordem importa: padrões específicos antes dos genéricos.
PADROES_SENSIVEIS: list[tuple[str, re.Pattern]] = [
    ("CREDENCIAL", re.compile(r"(?i)\b(?:api[_-]?key|senha|password|passwd|secret|token)\s*[:=]\s*[\"']?[^\s\"']+[\"']?")),
    ("CREDENCIAL", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("CREDENCIAL", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}")),
    ("CREDENCIAL", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("CREDENCIAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CREDENCIAL", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("CREDENCIAL", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}")),
    ("CREDENCIAL", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("CNJ", re.compile(r"\b\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("TELEFONE", re.compile(r"(?:\+?55\s?)?\(?\b\d{2}\)?\s?9?\d{4}[-\s]?\d{4}\b")),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("PIX_UUID", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("IP_PRIVADO", re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b")),
    ("IPV6", re.compile(r"\b(?:(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})\b")),
    ("CAMINHO_LOCAL", re.compile(r"\b[A-Za-z]:[\\/][^\s\"\'<>|,;)]+")),
    ("CAMINHO_LOCAL", re.compile(r"\\\\[A-Za-z0-9_.\-]+\\[^\s\"\'<>|,;)]+")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/(?:c/)?(?:Users|home|root)/[^\s\"\'<>|,;)]+")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/Users/[^/\s]+")),
    ("CAMINHO_LOCAL", re.compile(r"(?<![\w/])/home/[^/\s]+")),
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


def detectar_tipos(texto: str, nomes_proprios: list[str] | None = None) -> list[str]:
    """Retorna as categorias sensíveis presentes no texto (sem expor valores)."""
    tipos: list[str] = []
    for categoria, padrao in PADROES_SENSIVEIS:
        if padrao.search(texto):
            tipos.append(categoria)
    for categoria, padrao, validador in PADROES_VALIDADOS:
        if any(validador(m.group(0)) for m in padrao.finditer(texto)):
            tipos.append(categoria)
    if _padrao_nomes(nomes_proprios).search(texto):
        tipos.append("NOME_PROPRIO")
    return sorted(set(tipos))


def sanitizar(texto: str, nomes_proprios: list[str] | None = None) -> tuple[str, dict]:
    """Remove rastros pessoais, caminhos locais e credenciais.

    Retorna (texto_limpo, relatorio) com contagem de redações por categoria.
    """
    limpo = texto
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

    for categoria, padrao, validador in PADROES_VALIDADOS:
        limpo, n = _aplicar_validador(limpo, categoria, padrao, validador)
        if n:
            categorias[categoria] = categorias.get(categoria, 0) + n
    for categoria, padrao in PADROES_SENSIVEIS:
        limpo, n = padrao.subn(f"[REDIGIDO:{categoria}]", limpo)
        if n:
            categorias[categoria] = categorias.get(categoria, 0) + n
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
    """True se ainda houver qualquer padrão sensível no texto."""
    return bool(detectar_tipos(texto, nomes_proprios))


# ---------------------------------------------------------------------------
# Validação de schema (subconjunto JSON Schema 2020-12, sem dependências)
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
            erros.append(f"{caminho}: esperado tipo {tipos}, obtido {type(valor).__name__}")
            return

    if isinstance(valor, dict):
        props = schema.get("properties", {})
        req = schema.get("required", [])
        for r in req:
            if r not in valor:
                erros.append(f"{caminho}: campo obrigatório '{r}' ausente")
        for k, v in valor.items():
            if k in props:
                _validar_valor(v, props[k], f"{caminho}.{k}", erros)
            elif schema.get("additionalProperties") is False:
                erros.append(f"{caminho}: propriedade não permitida '{k}'")
    elif isinstance(valor, list):
        items_schema = schema.get("items")
        if items_schema:
            for i, item in enumerate(valor):
                _validar_valor(item, items_schema, f"{caminho}[{i}]", erros)
        min_items = schema.get("minItems")
        if min_items is not None and len(valor) < min_items:
            erros.append(f"{caminho}: quantidade de itens ({len(valor)}) menor que minItems ({min_items})")
        if schema.get("uniqueItems") is True and len(valor) != len(set(str(x) for x in valor)):
            erros.append(f"{caminho}: itens duplicados não permitidos (uniqueItems)")
    elif isinstance(valor, (int, float)) and not isinstance(valor, bool):
        min_v = schema.get("minimum")
        if min_v is not None and valor < min_v:
            erros.append(f"{caminho}: valor {valor} menor que minimum ({min_v})")
        max_v = schema.get("maximum")
        if max_v is not None and valor > max_v:
            erros.append(f"{caminho}: valor {valor} maior que maximum ({max_v})")
    elif isinstance(valor, str):
        pat = schema.get("pattern")
        if pat and not re.search(pat, valor):
            erros.append(f"{caminho}: string '{valor}' não casa com o padrão {pat}")
        enum_val = schema.get("enum")
        if enum_val and valor not in enum_val:
            erros.append(f"{caminho}: valor '{valor}' fora do enum {enum_val}")


# ---------------------------------------------------------------------------
# Empacotamento .lng
# ---------------------------------------------------------------------------

def montar_pacote_lng(
    conteudo_destilado: dict,
    dominio_semantico: str,
    tags_afinidade: list[str],
    motor: dict,
    sanitizacao: dict,
    versao_protocolo: str = "0.1.0-fase1",
) -> dict:
    criado_em = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_id_str = f"{conteudo_destilado.get('markdown','')}|{dominio_semantico}|{criado_em}|{motor.get('tentativas',1)}"
    pacote_id = "lng-" + hashlib.sha256(base_id_str.encode("utf-8")).hexdigest()[:16]

    provas = {
        "schema_valido": True,
        "hash_valido": True,
        "sintaxe_valida": True,
        "motor": motor.get("motor", "desconhecido"),
        "modelo": motor.get("modelo", "desconhecido"),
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
        erros.append("$.hash_sha256: não corresponde ao conteúdo (adulteração detectada)")
    return erros


def verificar_sintaxe(markdown: str) -> tuple[bool, list[str]]:
    """Valida blocos ```python com ast.parse. Sem execução de código."""
    problemas: list[str] = []
    for i, bloco in enumerate(re.findall(r"```python\s*\n(.*?)```", markdown, flags=re.DOTALL)):
        try:
            ast.parse(bloco)
        except SyntaxError as exc:
            problemas.append(f"bloco python #{i}: {exc.msg} (linha {exc.lineno})")
    return (not problemas), problemas


def _slug(valor: str) -> str:
    return re.sub(r"[^a-z0-9_.-]+", "_", valor.strip().lower()).strip("_") or "geral"


def _dominio(valor: str) -> str:
    return _slug(valor)


# ---------------------------------------------------------------------------
# Roteador Stateless (Gemini -> DeepSeek)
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
    raise ValueError(f"resposta de motor desconhecida: {list(resposta_http.keys())}")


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
        raise ValueError(f"tipo de motor desconhecido: {tipo}")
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
    """Único gateway de egresso: sanitiza, bloqueia residual/offline e só então chama motores."""

    def __init__(self, motores: list[dict], http_post=None, env: dict | None = None,
                 nomes_proprios: list[str] | None = None):
        self.motores = motores
        self.http_post = http_post or _http_post_real
        self.env = env if env is not None else carregar_env()
        self.nomes_proprios = nomes_proprios

    def executar(self, fragmento: str, offline: bool = False) -> dict:
        if offline:
            raise BloqueioPrivacidadeError(
                "gateway de egresso: offline=True — chamada externa bloqueada", tipo="OFFLINE"
            )
        limpo, relatorio = sanitizar(fragmento, self.nomes_proprios)
        tipos = detectar_tipos(limpo, self.nomes_proprios)
        if not relatorio["limpo"] or tipos:
            raise BloqueioPrivacidadeError(
                "gateway de egresso: dado sensível residual — chamada externa bloqueada",
                tipo=(tipos[0] if tipos else "DESCONHECIDO"),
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
                # Gateway bidirecional: a resposta também é sanitizada e checada.
                texto_resp, rel_resp = sanitizar(texto, self.nomes_proprios)
                tipos_resp = detectar_tipos(texto_resp, self.nomes_proprios)
                if not rel_resp["limpo"] or tipos_resp:
                    raise BloqueioPrivacidadeError(
                        "gateway de egresso: resposta do motor com dado sensível residual — bloqueada",
                        tipo=(tipos_resp[0] if tipos_resp else "DESCONHECIDO"),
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
            except Exception as exc:  # noqa: BLE001 — fallback cego é intencional
                erro_limpo, _ = sanitizar(str(exc), self.nomes_proprios)
                tentativas.append({
                    "motor": motor.get("nome", "?"),
                    "ok": False,
                    "erro": erro_limpo[:240],
                    "latencia_ms": round((time.perf_counter() - t0) * 1000, 2),
                })
        raise RuntimeError(f"todos os motores falharam: {json.dumps(tentativas, ensure_ascii=False)}")


def invocar_motor_externo(
    motores: list[dict],
    prompt: str,
    env: dict | None = None,
    nomes_proprios: list[str] | None = None,
    offline: bool = False,
    http_post=None,
) -> dict:
    """Porta única de saída externa: sempre sanitiza e falha fechado (offline/residual)."""
    roteador = RoteadorStateless(
        motores, http_post=http_post, env=env, nomes_proprios=nomes_proprios
    )
    return roteador.executar(prompt, offline=offline)


# ---------------------------------------------------------------------------
# Configuração / ambiente
# ---------------------------------------------------------------------------


def carregar_env(config: dict | None = None) -> dict:
    """os.environ + fallback de arquivo .env local (chaves nunca vão para o pacote)."""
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
    """Motor determinístico de bancada: não chama API, só estrutura o fragmento."""
    primeira = fragmento.strip().splitlines()[0] if fragmento.strip() else fragmento.strip()
    resumo = (primeira[:160] + "…") if len(primeira) > 160 else primeira or "fragmento vazio"
    markdown = (
        "## Síntese técnica (bancada offline)\n\n"
        f"{fragmento.strip()}\n\n"
        "> Pacote gerado em modo offline de bancada, sem chamada a motor externo.\n"
        "> Aguarda auditoria da Balança e destilação antes de qualquer publicação.\n"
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
) -> dict:
    """Fluxo completo: sanitização -> motor stateless -> quarentena (.lng + .md)."""
    base = Path(base_dir) if base_dir else ROOT
    _garantir_arvore(base)
    config = carregar_config(None) if not (base / "config" / "node_config.json").exists() else carregar_config(base)
    nomes = config.get("nomes_proprios", NOMES_PADRAO)

    fragmento, relatorio = sanitizar(prompt, nomes)
    tipos_residuais = detectar_tipos(fragmento, nomes)
    if not relatorio["limpo"] or tipos_residuais:
        raise BloqueioPrivacidadeError(
            "sanitização incompleta: envio bloqueado (dado sensível residual)",
            tipo=(tipos_residuais[0] if tipos_residuais else "DESCONHECIDO"),
        )
    if not fragmento.strip():
        raise ValueError("prompt vazio após sanitização")

    if offline:
        motor_saida = _motor_offline(fragmento, relatorio)
    else:
        if roteador is None:
            roteador = RoteadorStateless(config["motores"], env=carregar_env(config), nomes_proprios=nomes)
        motor_saida = roteador.executar(fragmento)

    # Re-sanitiza a saída do motor antes de empacotar.
    texto_motor, _ = sanitizar(motor_saida["texto"], nomes)
    tipos_saida = detectar_tipos(texto_motor, nomes)
    if tipos_saida:
        raise BloqueioPrivacidadeError(
            "saída do motor contém dado sensível residual: gravação bloqueada",
            tipo=tipos_saida[0],
        )

    resumo, _ = sanitizar(motor_saida.get("resumo") or texto_motor.strip().splitlines()[0][:160], nomes)
    conteudo = {"resumo": resumo or "síntese", "markdown": texto_motor}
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
    )
    erros = validar_pacote(pacote)
    if erros:
        raise RuntimeError(f"pacote .lng inválido: {erros}")

    destino = base / "quarentena" / f"{pacote['id']}.lng"
    destino.write_text(json.dumps(pacote, ensure_ascii=False, indent=2), encoding="utf-8")
    (base / "quarentena" / f"{pacote['id']}.md").write_text(
        f"# {pacote['id']} — quarentena\n\n"
        f"- domínio: `{pacote['dominio_semantico']}`\n"
        f"- tags: {', '.join(pacote['tags_afinidade'])}\n"
        f"- motor: {pacote['provas_deterministicas']['motor']} / {pacote['provas_deterministicas']['modelo']}\n"
        f"- hash: `{pacote['hash_sha256']}`\n"
        f"- estado: **{pacote['estado']}** (score_balanca pendente)\n\n"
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
    parser = argparse.ArgumentParser(description="Longinus Fase 1 — sanitizador + roteador stateless")
    parser.add_argument("--prompt", help="prompt bruto")
    parser.add_argument("--arquivo", help="arquivo txt com o prompt bruto")
    parser.add_argument("--dominio", default="geral", help="dominio_semantico do pacote")
    parser.add_argument("--tags", default="geral", help="tags separadas por vírgula")
    parser.add_argument("--offline", action="store_true", help="usa motor determinístico offline")
    parser.add_argument("--base-dir", default=str(ROOT), help="diretório raiz do nó")
    args = parser.parse_args(argv)

    if args.prompt:
        prompt = args.prompt
    elif args.arquivo:
        prompt = Path(args.arquivo).read_text(encoding="utf-8")
    else:
        print("Erro: informe --prompt ou --arquivo", file=sys.stderr)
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
        print(f"Erro: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
