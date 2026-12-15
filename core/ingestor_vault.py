"""Conector Read-Only de Vault Externo — Protocolo Longinus (agente Adam).

Permite ao nó estacionário montar um cofre Markdown externo (Obsidian,
Logseq ou pasta local) em modo ESTRITAMENTE READ-ONLY como fonte de
ingestão para o Adam.

Garantias:
  * NENHUMA escrita, movimentação ou exclusão na pasta original do usuário;
  * Exclusão obrigatória de pastas sensíveis (.obsidian, _backups*, diario*...);
  * Ingestão incremental via config/ingest_state.json (rel_path -> sha256);
  * Notas .md elegíveis passam por limpeza (frontmatter YAML, wikilinks,
    anexos locais) e entram no pipeline padrão Adam -> quarentena ->
    Lilith (Balança + Crivo) -> Eva (selagem + brain_publico).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import shutil
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sanitizador_e_roteador as sr
import balanca_auditoria as balanca
import crivo_deterministico as crivo
import promotor_brain as promotor

EXCLUDE_FOLDERS_PADRAO = [
    ".obsidian",
    ".git",
    "_backups*",
    "diario*",
    "Templates*",
    "templates*",
    "*.private",
    "*.key",
    "*.pem",
]

PADRAO_FRONTMATTER = re.compile(r"\A\ufeff?---\s*\r?\n.*?\r?\n---\s*\r?\n?", re.DOTALL)
PADRAO_EMBED_WIKI = re.compile(r"!\[\[[^\]]*\]\]")
PADRAO_WIKI_ALIAS = re.compile(r"\[\[([^\]|]+)\|([^\]]+)\]\]")
PADRAO_WIKI = re.compile(r"\[\[([^\]]+)\]\]")
PADRAO_ANEXO_MD = re.compile(
    r"!?\[([^\]]*)\]\((?:\.[^)]*|file://[^)]*|[A-Za-z]:[\\/][^)]*|[^)]*\.(?:png|jpe?g|gif|webp|svg|pdf|mp4|mov|canvas|excalidraw))\)",
    re.IGNORECASE,
)


def _yaml_scalar(valor) -> str:
    if isinstance(valor, bool):
        return "true" if valor else "false"
    if valor is None:
        return '""'
    if isinstance(valor, (int, float)):
        return str(valor)
    return json.dumps(str(valor), ensure_ascii=False)


def _parse_scalar(texto: str):
    texto = texto.strip()
    if texto in ("true", "True"):
        return True
    if texto in ("false", "False"):
        return False
    if texto == "[]":
        return []
    if texto.startswith('"') and texto.endswith('"'):
        try:
            return json.loads(texto)
        except Exception:  # noqa: BLE001
            return texto.strip('"')
    if texto.startswith("'") and texto.endswith("'"):
        return texto.strip("'")
    try:
        return int(texto)
    except ValueError:
        return texto


def salvar_montagem(base_dir: Path, dados: dict) -> Path:
    config_dir = base_dir / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    destino = config_dir / "vault_mount.yaml"
    linhas: list[str] = []
    for chave, valor in dados.items():
        if isinstance(valor, list):
            if not valor:
                linhas.append(f"{chave}: []")
            else:
                linhas.append(f"{chave}:")
                for item in valor:
                    linhas.append(f"  - {_yaml_scalar(item)}")
        else:
            linhas.append(f"{chave}: {_yaml_scalar(valor)}")
    destino.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return destino


def carregar_montagem(base_dir: Path | str) -> dict:
    base = Path(base_dir)
    caminho = base / "config" / "vault_mount.yaml"
    if not caminho.exists():
        return {}
    dados: dict = {}
    chave_atual = None
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        s = linha.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("- ") and chave_atual:
            atual = dados.get(chave_atual)
            if isinstance(atual, list):
                atual.append(_parse_scalar(s[2:].strip()))
            continue
        if ":" in s:
            chave, valor_bruto = s.split(":", 1)
            chave = chave.strip()
            valor_bruto = valor_bruto.strip()
            if valor_bruto == "":
                dados[chave] = []
                chave_atual = chave
            elif valor_bruto == "[]":
                dados[chave] = []
                chave_atual = None
            else:
                dados[chave] = _parse_scalar(valor_bruto)
                chave_atual = None
    return dados


def _criar_arvore_base(base_dir: Path) -> None:
    for pasta in ("brain_privado", "brain_publico", "quarentena", "config"):
        (base_dir / pasta).mkdir(parents=True, exist_ok=True)


def _copiar_configs_padrao_se_ausentes(base_dir: Path) -> None:
    config_dir = base_dir / "config"
    for nome in ("node_config.json", "agents.yaml"):
        destino = config_dir / nome
        origem_dir = ROOT / "config"
        origem = origem_dir / nome
        if not destino.exists() and origem.exists():
            try:
                if origem.resolve() != destino.resolve():
                    shutil.copyfile(origem, destino)
            except Exception:  # noqa: BLE001
                pass


def inicializar_no(
    base_dir: Path | str,
    modo: str,
    vault_path: str | None = None,
    tags: list[str] | None = None,
    pastas: list[str] | None = None,
) -> dict:
    base = Path(base_dir)
    json_mount = base / "config" / "vault_mount.json"
    if json_mount.exists():
        json_mount.unlink()

    modo_norm = (modo or "").strip().lower()
    if modo_norm == "novo":
        modo_norm = "novo-vault"
    elif modo_norm == "carregar":
        modo_norm = "carregar-vault"
    if modo_norm not in ("novo-vault", "carregar-vault"):
        raise ValueError(f"modo inválido: {modo!r} (use 'novo-vault' ou 'carregar-vault')")

    _criar_arvore_base(base)
    _copiar_configs_padrao_se_ausentes(base)

    include_folders = [p.strip() for p in (pastas or []) if p and p.strip()]
    include_tags = [t.strip() for t in (tags or []) if t and t.strip()]

    vault_resolvido = ""
    if modo_norm == "carregar-vault":
        if not vault_path:
            raise ValueError("--vault-path é obrigatório no modo carregar-vault")
        vp = Path(vault_path).expanduser()
        if not vp.exists() or not vp.is_dir():
            raise ValueError(f"vault_path inválido ou ausente: {vault_path}")
        vault_resolvido = str(vp.resolve())

    montagem = {
        "modo": modo_norm,
        "vault_path": vault_resolvido,
        "read_only": True,
        "include_folders": include_folders,
        "include_tags": include_tags,
        "exclude_folders": list(EXCLUDE_FOLDERS_PADRAO),
    }
    destino_montagem = salvar_montagem(base, montagem)

    estado_path = base / "config" / "ingest_state.json"
    if not estado_path.exists():
        estado_path.write_text("{}", encoding="utf-8")

    return {
        "modo": modo_norm,
        "vault_path": vault_resolvido,
        "read_only": True,
        "vault_mount": str(destino_montagem),
        "ingest_state": str(estado_path),
    }


def limpar_nota_markdown(texto: str) -> str:
    limpo = texto
    limpo = PADRAO_FRONTMATTER.sub("", limpo)
    limpo = PADRAO_EMBED_WIKI.sub("", limpo)
    limpo = PADRAO_WIKI_ALIAS.sub(r"\2", limpo)
    limpo = PADRAO_WIKI.sub(r"\1", limpo)
    limpo = PADRAO_ANEXO_MD.sub(r"\1", limpo)
    return limpo.strip()


def compactar_texto_limpo(texto: str, max_chars: int = 3500) -> str:
    """Compacta o texto limpo para no máximo max_chars, preservando títulos e bullets principais."""
    if len(texto) <= max_chars:
        return texto
    linhas = texto.splitlines()
    prioritarias = []
    outras = []
    for linha in linhas:
        s = linha.strip()
        if s.startswith("#") or s.startswith("-") or s.startswith("*") or s.startswith("+") or re.match(r"^\d+\.", s):
            prioritarias.append(linha)
        else:
            outras.append(linha)

    resultado = []
    tamanho_atual = 0
    for linha in prioritarias:
        if tamanho_atual + len(linha) + 1 <= max_chars:
            resultado.append(linha)
            tamanho_atual += len(linha) + 1
        else:
            break

    if tamanho_atual < max_chars:
        for linha in outras:
            if tamanho_atual + len(linha) + 1 <= max_chars:
                resultado.append(linha)
                tamanho_atual += len(linha) + 1
            else:
                break

    compactado = "\n".join(resultado)
    if not compactado.strip():
        compactado = texto[:max_chars]
    return compactado


def _hash_arquivo(caminho: Path) -> str:
    return hashlib.sha256(Path(caminho).read_bytes()).hexdigest()


def _pasta_excluida(rel_posix: str, exclude_folders: list[str]) -> bool:
    partes = rel_posix.split("/")
    for padrao in exclude_folders:
        padrao = str(padrao).strip().strip("/")
        if not padrao:
            continue
        for parte in partes:
            if fnmatch.fnmatch(parte, padrao):
                return True
        if fnmatch.fnmatch(rel_posix, padrao) or fnmatch.fnmatch(rel_posix, padrao + "/*"):
            return True
    return False


def _nota_elegivel_por_caminho(rel_posix: str, montagem: dict) -> bool:
    if not rel_posix.lower().endswith(".md"):
        return False
    exclude = montagem.get("exclude_folders") or EXCLUDE_FOLDERS_PADRAO
    if _pasta_excluida(rel_posix, exclude):
        return False
    include_folders = montagem.get("include_folders") or []
    if include_folders:
        ok = False
        for pasta in include_folders:
            p = str(pasta).strip().strip("/")
            if rel_posix == p or rel_posix.startswith(p + "/"):
                ok = True
                break
        if not ok:
            return False
    return True


def _nota_elegivel_por_tags(texto: str, montagem: dict) -> bool:
    include_tags = montagem.get("include_tags") or []
    if not include_tags:
        return True
    baixo = texto.lower()
    for tag in include_tags:
        alvo = str(tag).strip().lower()
        if alvo and (alvo in baixo or alvo.lstrip("#") in baixo):
            return True
    return False


def _slug(valor: str) -> str:
    s = re.sub(r"[^a-z0-9_.-]+", "_", str(valor).strip().lower()).strip("_")
    return s or "geral"


def selecionar_round_robin(notas_por_pasta: dict[str, list], limite: int) -> list:
    """Seleciona notas alternando entre pastas (Round-Robin) até atingir o limite."""
    filas = [deque(notas) for notas in notas_por_pasta.values() if notas]
    selecionadas = []
    while filas and len(selecionadas) < limite:
        fila_atual = filas.pop(0)
        selecionadas.append(fila_atual.popleft())
        if fila_atual:
            filas.append(fila_atual)
    return selecionadas


def sincronizar_vault(
    base_dir: Path | str,
    limite: int | None = None,
    offline: bool = True,
    limiar_balanca: float = 0.80,
    verbose: bool = True,
) -> dict:
    """Executa a ingestão incremental e justa (Round-Robin por pasta) de notas elegíveis."""
    base = Path(base_dir)
    montagem = carregar_montagem(base)
    modo = montagem.get("modo", "")
    if modo not in ("carregar-vault", "carregar"):
        if verbose:
            print("[ADAM] Modo ativo é novo-vault (nenhum vault externo montado). Nada a sincronizar.")
        return {"processadas": 0, "ignoradas": 0, "rejeitadas": 0, "bloqueadas": 0, "notas_no_vault": 0}

    vault_path = Path(str(montagem.get("vault_path") or ""))
    if not str(vault_path) or not vault_path.exists() or not vault_path.is_dir():
        raise ValueError(f"vault_path inválido ou ausente: {vault_path}")

    estado_path = base / "config" / "ingest_state.json"
    estado_path.parent.mkdir(parents=True, exist_ok=True)
    if estado_path.exists():
        try:
            estado = json.loads(estado_path.read_text(encoding="utf-8"))
            if not isinstance(estado, dict):
                estado = {}
        except Exception:  # noqa: BLE001
            estado = {}
    else:
        estado = {}

    todas = sorted(vault_path.rglob("*.md"))
    if verbose:
        print(f"[ADAM] Montagem Read-Only ativa em: {vault_path}")
        print(f"[ADAM] Notas .md encontradas no vault: {len(todas)}")

    # Agrupa notas elegíveis por pasta pai para distribuição Round-Robin justa
    notas_por_pasta: dict[str, list[Path]] = {}
    for nota in todas:
        rel_posix = nota.relative_to(vault_path).as_posix()
        if not _nota_elegivel_por_caminho(rel_posix, montagem):
            continue
        # Lê apenas para checar tag se houver filtro
        if montagem.get("include_tags"):
            bruto_chk = nota.read_bytes()
            texto_chk = bruto_chk.decode("utf-8", errors="replace")
            if not _nota_elegivel_por_tags(texto_chk, montagem):
                continue
        pasta_pai = Path(rel_posix).parent.as_posix()
        notas_por_pasta.setdefault(pasta_pai, []).append(nota)

    # Ordena notas dentro de cada pasta por nome
    for p in notas_por_pasta:
        notas_por_pasta[p] = sorted(notas_por_pasta[p])

    limite_efetivo = int(limite) if limite is not None else 1000000
    notas_selecionadas = selecionar_round_robin(notas_por_pasta, limite_efetivo)

    processadas = 0
    ignoradas = 0
    rejeitadas = 0
    bloqueadas = 0
    bloqueios: list[str] = []

    for nota in notas_selecionadas:
        rel_posix = nota.relative_to(vault_path).as_posix()
        bruto = nota.read_bytes()
        sha = hashlib.sha256(bruto).hexdigest()

        if estado.get(rel_posix) == sha:
            ignoradas += 1
            continue

        texto = bruto.decode("utf-8", errors="replace")
        texto_limpo = limpar_nota_markdown(texto)
        if not texto_limpo.strip():
            continue
        texto_limpo = compactar_texto_limpo(texto_limpo, max_chars=3500)

        rel_path = Path(rel_posix)
        dominio = _slug(rel_path.parent.name or "vault_ingestao")
        tags_nota = [_slug(rel_path.stem)]
        if rel_path.parent.name:
            tags_nota.append(_slug(rel_path.parent.name))
        tags_nota = sorted({t for t in tags_nota if len(t) >= 2}) or ["vault"]

        if verbose:
            print(f"[ADAM] Ingerindo nota nova/modificada (Round-Robin Read-Only): {rel_posix}")

        try:
            resultado = sr.processar_prompt_bruto(
                texto_limpo,
                dominio_semantico=dominio,
                tags_afinidade=tags_nota,
                base_dir=base,
                offline=offline,
            )
        except RuntimeError as exc:
            bloqueadas += 1
            aviso = f"{rel_posix} -> tipo: {getattr(exc, 'tipo', 'DESCONHECIDO')}"
            bloqueios.append(aviso)
            if verbose:
                print(f"[ADAM] BLOQUEADO POR PRIVACIDADE: {aviso}")
            continue
        lng_path = Path(resultado["caminho"])
        if verbose:
            print(f"[ADAM] Sanitização e despacho concluídos -> {lng_path.name} em quarentena.")

        try:
            pacote_auditado = balanca.auditar_pacote(
                lng_path, limiar=limiar_balanca, base_dir=base, offline=offline
            )
        except RuntimeError as exc:
            bloqueadas += 1
            aviso = f"{rel_posix} -> tipo: {getattr(exc, 'tipo', 'DESCONHECIDO')}"
            bloqueios.append(aviso)
            if verbose:
                print(f"[LILITH] BLOQUEADO POR PRIVACIDADE: {aviso}")
            continue
        if pacote_auditado.get("estado") == "rejeitado":
            rejeitadas += 1
            if verbose:
                score = (pacote_auditado.get("score_balanca") or {}).get("consenso", 0.0)
                print(f"[LILITH] VETO APLICADO (score {score}) para {rel_posix}.")
            estado[rel_posix] = sha
            continue

        if verbose:
            score = (pacote_auditado.get("score_balanca") or {}).get("consenso", 0.0)
            print(f"[LILITH] Aprovado na Balança (score {score}); validação determinística OK.")

        pacote_selado = crivo.aplicar_crivo(pacote_auditado, base_dir=base)
        destino = promotor.promover_pacote(pacote_selado, caminho_origem=lng_path, base_dir=base)
        if verbose:
            print(f"[EVA] Pacote selado, assinado e promovido para: {destino}")

        estado[rel_posix] = sha
        processadas += 1

    estado_path.write_text(json.dumps(estado, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    if verbose:
        print(f"[ADAM] Ingestão incremental Round-Robin concluída: {processadas} processada(s), {ignoradas} ignorada(s), {rejeitadas} rejeitada(s), {bloqueadas} bloqueada(s) por privacidade.")
        for aviso in bloqueios:
            print(f"[ADAM] BLOQUEIO_DE_PRIVACIDADE: {aviso}")
    return {
        "processadas": processadas,
        "ignoradas": ignoradas,
        "rejeitadas": rejeitadas,
        "bloqueadas": bloqueadas,
        "bloqueios": bloqueios,
        "notas_no_vault": len(todas),
    }
