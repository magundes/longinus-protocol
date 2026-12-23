"""Read-Only External Vault Connector — Longinus Protocol (agent Adam).

Allows the stationary node to mount an external Markdown vault (Obsidian,
Logseq, or local folder) in STRICTLY READ-ONLY mode as an ingestion source
for Adam.

Guarantees:
  * NO writing, moving, or deleting in the user's original folder;
  * Mandatory exclusion of sensitive folders (.obsidian, _backups*, diario*...);
  * Incremental ingestion via config/ingest_state.json (rel_path -> sha256);
  * Eligible .md notes go through cleanup (YAML frontmatter, wikilinks,
    local attachments) and enter the standard pipeline Adam -> quarantine ->
    Lilith (Balance + Screening) -> Eva (sealing + brain_publico).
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
        raise ValueError(f"invalid mode: {modo!r} (use 'novo-vault' or 'carregar-vault')")

    _criar_arvore_base(base)
    _copiar_configs_padrao_se_ausentes(base)

    include_folders = [p.strip() for p in (pastas or []) if p and p.strip()]
    include_tags = [t.strip() for t in (tags or []) if t and t.strip()]

    vault_resolvido = ""
    if modo_norm == "carregar-vault":
        if not vault_path:
            raise ValueError("--vault-path is required in carregar-vault mode")
        vp = Path(vault_path).expanduser()
        if not vp.exists() or not vp.is_dir():
            raise ValueError(f"Invalid or missing vault_path: {vault_path}")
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
    """Compacts cleaned text to at most max_chars, preserving headings and main bullets."""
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
    return re.sub(r"[^a-z0-9_.-]+", "_", valor.strip().lower()).strip("_") or "geral"


def _sanitizar_rel_posix(rel_posix: str, nomes: list[str]) -> str:
    """Sanitizes every path component so PII never reaches logs, tags or state keys."""
    partes = [p for p in str(rel_posix).split("/") if p]
    limpas = [sr.sanitizar(parte, nomes)[0] for parte in partes]
    return "/".join(limpas) or "nota"



def selecionar_round_robin(notas_por_pasta: dict[str, list], limite: int) -> list:
    """Selects notes alternating between folders (Round-Robin) until the limit is reached."""
    filas = [deque(notas) for notas in notas_por_pasta.values() if notas]
    selecionadas = []
    while filas and len(selecionadas) < limite:
        fila_atual = filas.pop(0)
        selecionadas.append(fila_atual.popleft())
        if fila_atual:
            filas.append(fila_atual)
    return selecionadas


def _config_hash(config: dict) -> str:
    """Deterministic hash of relevant configuration (includes nomes_proprios)."""
    base_cfg = {
        "nomes_proprios": sorted(config.get("nomes_proprios", []) or []),
        "versao_protocolo": config.get("versao_protocolo", ""),
        "motores": config.get("motores", []),
    }
    return hashlib.sha256(json.dumps(base_cfg, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _carregar_estado_ingestao(estado_path: Path) -> tuple[dict, str | None]:
    """Loads state in the new format {config_hash, notas:{rel:{sha256,package_id}}},
    while remaining backward-compatible with the legacy rel_posix -> sha256 format."""
    if not estado_path.exists():
        return {}, None
    try:
        bruto = json.loads(estado_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}, None
    if not isinstance(bruto, dict):
        return {}, None
    if "notas" in bruto and isinstance(bruto["notas"], dict):
        notas = {}
        for rel, val in bruto["notas"].items():
            if isinstance(val, dict):
                notas[rel] = {"sha256": val.get("sha256", ""), "package_id": val.get("package_id")}
            elif isinstance(val, str):
                notas[rel] = {"sha256": val, "package_id": None}
        return notas, bruto.get("config_hash")
    notas = {}
    for rel, val in bruto.items():
        if rel == "config_hash":
            continue
        if isinstance(val, str):
            notas[rel] = {"sha256": val, "package_id": None}
        elif isinstance(val, dict):
            notas[rel] = {"sha256": val.get("sha256", ""), "package_id": val.get("package_id")}
    return notas, bruto.get("config_hash")


def _remover_pacote_publicado(base: Path, package_id: str | None) -> int:
    """Removes the published package (.lng/.md) and the corresponding semantic index entry."""
    if not package_id:
        return 0
    removidos = 0
    pub = base / "brain_publico"
    if pub.exists():
        for ext in (".lng", ".md"):
            for alvo in pub.rglob(f"{package_id}{ext}"):
                try:
                    alvo.unlink()
                    removidos += 1
                except Exception:  # noqa: BLE001
                    pass
        indice_path = pub / "indice_semantico.json"
        if indice_path.exists():
            try:
                indice = json.loads(indice_path.read_text(encoding="utf-8"))
                pacotes = indice.get("pacotes", [])
                novos = [p for p in pacotes if p.get("id") != package_id]
                if len(novos) != len(pacotes):
                    indice["pacotes"] = novos
                    indice_path.write_text(json.dumps(indice, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:  # noqa: BLE001
                pass
    return removidos


def sincronizar_vault(
    base_dir: Path | str,
    limite: int | None = None,
    offline: bool = True,
    limiar_balanca: float = 0.80,
    verbose: bool = True,
) -> dict:
    """Runs fair incremental ingestion (Round-Robin per folder) of eligible notes."""
    base = Path(base_dir)
    montagem = carregar_montagem(base)
    config = sr.carregar_config(base)
    nomes = config.get("nomes_proprios", sr.NOMES_PADRAO)
    modo = montagem.get("modo", "")
    if modo not in ("carregar-vault", "carregar"):
        if verbose:
            print("[ADAM] Active mode is new-vault (no external vault mounted). Nothing to synchronize.")
        return {"processadas": 0, "ignoradas": 0, "rejeitadas": 0, "bloqueadas": 0, "notas_no_vault": 0}

    vault_path = Path(str(montagem.get("vault_path") or ""))
    if not str(vault_path) or not vault_path.exists() or not vault_path.is_dir():
        raise ValueError(f"Invalid or missing vault_path: {vault_path}")

    estado_path = base / "config" / "ingest_state.json"
    estado_path.parent.mkdir(parents=True, exist_ok=True)
    notas_estado, config_hash_salvo = _carregar_estado_ingestao(estado_path)
    config_hash_atual = _config_hash(config)
    config_mudou = config_hash_salvo != config_hash_atual

    todas = sorted(vault_path.rglob("*.md"))
    todas_rel = {_sanitizar_rel_posix(n.relative_to(vault_path).as_posix(), nomes) for n in todas}
    pacotes_removidos = 0
    if notas_estado:
        # Migrate legacy raw keys to sanitized keys and prune deleted vault notes.
        notas_estado = {_sanitizar_rel_posix(k, nomes): v for k, v in notas_estado.items()}
        for rel_apagado in list(notas_estado.keys()):
            if rel_apagado not in todas_rel:
                entrada_old = notas_estado.get(rel_apagado) or {}
                _remover_pacote_publicado(base, entrada_old.get("package_id") if isinstance(entrada_old, dict) else None)
                notas_estado.pop(rel_apagado, None)
    if verbose:
        print(f"[ADAM] Active Read-Only mount at: {vault_path}")
        print(f"[ADAM] .md notes found in vault: {len(todas)}")

    # Group eligible notes by parent folder for fair Round-Robin distribution
    notas_por_pasta: dict[str, list[Path]] = {}
    for nota in todas:
        rel_posix = nota.relative_to(vault_path).as_posix()
        if not _nota_elegivel_por_caminho(rel_posix, montagem):
            continue
        # Read-only tag check when a filter is configured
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
        rel_posix_bruto = nota.relative_to(vault_path).as_posix()
        rel_posix = _sanitizar_rel_posix(rel_posix_bruto, nomes)
        bruto = nota.read_bytes()
        sha = hashlib.sha256(bruto).hexdigest()

        entrada_anterior = notas_estado.get(rel_posix) or {}
        if not isinstance(entrada_anterior, dict):
            entrada_anterior = {"sha256": str(entrada_anterior), "package_id": None}
        sha_anterior = entrada_anterior.get("sha256")
        package_id_anterior = entrada_anterior.get("package_id")

        if sha_anterior == sha and not config_mudou:
            ignoradas += 1
            continue

        # Edited note or changed config_hash: remove previously published package before reprocessing
        if package_id_anterior and (sha_anterior != sha or config_mudou):
            _remover_pacote_publicado(base, package_id_anterior)

        if bruto.startswith(b'\xff\xfe') or bruto.startswith(b'\xfe\xff'):
            encoding = 'utf-16'
        elif bruto.startswith(b'\xef\xbb\xbf'):
            encoding = 'utf-8-sig'
        else:
            encoding = 'utf-8'
        try:
            texto = bruto.decode(encoding)
        except Exception:
            texto = bruto.decode('utf-8', errors='replace')

        texto_limpo = limpar_nota_markdown(texto)
        if not texto_limpo.strip():
            continue

        nomes = config.get("nomes_proprios", sr.NOMES_PADRAO)
        tipos_res = sr.detectar_tipos(texto_limpo, nomes)
        if tipos_res:
            bloqueadas += 1
            aviso = f"{rel_posix} -> type: {tipos_res[0]}"
            bloqueios.append(aviso)
            notas_estado.pop(rel_posix, None)
            if verbose:
                print(f"[ADAM] BLOCKED BY PRIVACY POLICY (pre-compaction): {aviso}")
            continue

        texto_sanitizado_completo, _ = sr.sanitizar(texto_limpo, nomes)
        texto_limpo = compactar_texto_limpo(texto_sanitizado_completo, max_chars=3500)

        rel_path = Path(rel_posix)
        parent_name = rel_path.parent.name
        stem_name = rel_path.stem
        clean_parent, _ = sr.sanitizar(parent_name, nomes) if parent_name else ("", {})
        clean_stem, _ = sr.sanitizar(stem_name, nomes) if stem_name else ("", {})

        dominio = sr.sanitizar(_slug(clean_parent or "vault_ingestao"), nomes)[0]
        tags_nota = [sr.sanitizar(_slug(clean_stem), nomes)[0]]
        if clean_parent:
            tags_nota.append(sr.sanitizar(_slug(clean_parent), nomes)[0])
        tags_nota = sorted({t for t in tags_nota if len(t) >= 2}) or ["vault"]

        if verbose:
            print(f"[ADAM] Ingesting new/modified note (Round-Robin Read-Only): {rel_posix}")

        try:
            resultado = sr.processar_prompt_bruto(
                texto_limpo,
                dominio_semantico=dominio,
                tags_afinidade=tags_nota,
                base_dir=base,
                offline=offline,
                caminho_relativo=rel_posix,
            )
        except RuntimeError as exc:
            bloqueadas += 1
            aviso = f"{rel_posix} -> type: {getattr(exc, 'tipo', 'UNKNOWN')}"
            bloqueios.append(aviso)
            if verbose:
                print(f"[ADAM] BLOCKED BY PRIVACY POLICY: {aviso}")
            continue
        lng_path = Path(resultado["caminho"])
        if verbose:
            print(f"[ADAM] Sanitization and dispatch completed -> {lng_path.name} in quarantine.")

        try:
            pacote_auditado = balanca.auditar_pacote(
                lng_path, limiar=limiar_balanca, base_dir=base, offline=offline
            )
        except RuntimeError as exc:
            bloqueadas += 1
            aviso = f"{rel_posix} -> type: {getattr(exc, 'tipo', 'UNKNOWN')}"
            bloqueios.append(aviso)
            if verbose:
                print(f"[LILITH] BLOCKED BY PRIVACY POLICY: {aviso}")
            continue
        if pacote_auditado.get("estado") == "rejeitado":
            rejeitadas += 1
            if verbose:
                score = (pacote_auditado.get("score_balanca") or {}).get("consenso", 0.0)
                print(f"[LILITH] VETO APPLIED (score {score}) for {rel_posix}.")
            notas_estado[rel_posix] = {"sha256": sha, "package_id": None}
            continue

        if verbose:
            score = (pacote_auditado.get("score_balanca") or {}).get("consenso", 0.0)
            print(f"[LILITH] Approved by Balance (score {score}); deterministic validation OK.")

        pacote_selado = crivo.aplicar_crivo(pacote_auditado, base_dir=base)
        destino = promotor.promover_pacote(pacote_selado, caminho_origem=lng_path, base_dir=base)
        if verbose:
            print(f"[EVA] Package sealed, signed, and promoted to: {destino}")

        pacote_id_novo = pacote_selado.get("id") or resultado.get("pacote", {}).get("id")
        notas_estado[rel_posix] = {"sha256": sha, "package_id": pacote_id_novo}
        processadas += 1

    estado_novo = {"config_hash": config_hash_atual, "notas": notas_estado}
    estado_path.write_text(json.dumps(estado_novo, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    if verbose:
        print(f"[ADAM] Round-Robin incremental ingestion completed: {processadas} processed, {ignoradas} ignored, {rejeitadas} rejected, {bloqueadas} blocked by privacy.")
        for aviso in bloqueios:
            print(f"[ADAM] PRIVACY_BLOCK: {aviso}")
    return {
        "processadas": processadas,
        "ignoradas": ignoradas,
        "rejeitadas": rejeitadas,
        "bloqueadas": bloqueadas,
        "bloqueios": bloqueios,
        "notas_no_vault": len(todas),
    }
