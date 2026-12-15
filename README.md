# Longinus Protocol (`v2.6.1-freeze`)

**A deterministic local sanitization layer and read-only MCP bridge between your Obsidian vault and LLM agents.**

> **Status & Honest Caveats (Pre-Pilot / Gate 1.8):**
> * **Version:** `v2.6.1-freeze` (solo-built, currently entering closed pilot testing; **not yet audited by third parties**).
> * **Sanitization model:** Deterministic regex + checksum validation + custom proper-noun dictionary (zero external NLP/NER dependencies). False negatives on unlisted names, free-text postal addresses, or arbitrary internal codes remain possible.
> * **Integrity seal:** Packets use local `HMAC-SHA256` seals for tamper-evidence on disk — this is **not** asymmetric peer-to-peer signing (`Ed25519` peer signatures are planned for future multi-node releases).

---

## The Problem

Connecting an AI agent directly to an Obsidian vault via standard RAG or raw filesystem MCP gives the model unrestricted read access to years of unredacted notes — including API keys, tax/ID numbers, financial figures, client names, and local machine paths. Once sent to an external provider, that context leaves your control.

## How Longinus Works

Longinus interposes a deterministic four-stage local pipeline between your raw vault (`read-only`) and an isolated output directory (`brain_publico/`) that your MCP client reads:

1. **Ingestor (`Adam`):** Reads Markdown notes from your Obsidian vault in read-only mode and chunks them into deterministic windows (`<= 3,500` characters per packet).
2. **Sanitizer & Single Egress Gateway:** Redacts sensitive patterns locally *before* any model call. A static AST test enforces that zero network modules (`urllib`, `requests`, `httpx`, `socket`, `http.client`) are imported outside this single gateway. The gateway is bidirectional: it also sanitizes the engine response before returning it to the pipeline. Offline mode (`--offline`) uses a deterministic local bench engine — no Ollama, no external libraries, no network.
3. **Quarantine & Deterministic Audit (`Lilith`):** Re-sanitizes outbound/inbound payloads and validates distilled packets before promotion.
4. **Sealer & Read-Only MCP (`Eva`):** Writes distilled `.lng` / Markdown packets with local `HMAC-SHA256` seals into `brain_publico/`. The MCP server exposes **only** `brain_publico/` in read-only mode — never your raw vault.

---

## Comparison

| Capability | Raw Vault MCP | Standard Local RAG | Longinus (`v2.6.1-freeze`) |
| :--- | :--- | :--- | :--- |
| **Vault access mode** | Full read (often read/write) | Full read for indexing | **Read-only ingestion; MCP reads `brain_publico/` only** |
| **Pre-LLM PII/Secret redaction** | None | None | **Deterministic local regex + checksums** |
| **Network egress boundary** | Unconstrained | Depends on embedding/LLM stack | **Single Egress Gateway (AST-enforced) + `--offline` mode** |
| **Output artifact** | Raw notes | Vector chunks | **Distilled packets (`<= 3,500` chars) with local `HMAC-SHA256` seal** |
| **Runtime dependencies** | Node/Python packages | Vector DB + ML libraries | **Python 3.10+ standard library only** |

---

## Sanitizer Coverage (Explicit Scope)

**Covered deterministically (out of the box):**
* **Credentials & Secrets:** API keys (`sk-...`, `ghp_...`, `AKIA...`), `BEGIN ... PRIVATE KEY` PEM blocks.
* **National & Financial IDs (with checksum validation where applicable):** CPF, CNPJ, credit card numbers (13–19 digits, Luhn-validated), PIX UUID keys, CNJ court case numbers, US SSN, IBAN.
* **Contact & Network:** Email addresses, phone numbers, IPv4/IPv6 addresses, Windows/macOS/Linux user paths (`C:\Users\...`, `/Users/...`, `/home/...`).
* **Custom Entities:** User-defined proper nouns configured locally in `config/node_config.json` (`nomes_proprios`).

**Not covered (known residual risk):**
* State ID numbers without a standardized format (e.g., Brazilian RG).
* Unstructured street/postal addresses.
* Arbitrary internal project codes or custom identifiers not listed in `nomes_proprios`.

---

## Quickstart (Zero External Dependencies)

Requires **Python 3.10+** (standard library only — no `pip install` needed).

```bash
# 1. Get the release: extract longinus-singleplayer-v2.6.zip
#    SHA-256: 280b1bdf703d51db3b032b80f6b5d9b5870444e855026210b4a4dd0548568102
#    (or git clone the public repository once published)
cd <extracted-folder>

# 2. Initialize the local node (creates folders, config/node_key.pem,
#    local ledger, and a neutral config/node_config.json)
python init_node.py --nomes "Your Name,Alias"

# 3. Add 2-3 .md notes to brain_privado/, point the vault, and sync
#    (offline by default; network opt-in requires --live)
python longinus_cli.py init --modo carregar-vault --vault-path brain_privado
python longinus_cli.py sync

# 4. (Optional) Validate the 33-test suite (including the AST single-egress check)
python -m unittest discover -s tests -v
```

Explore the result locally with `python longinus_portal.py --port 8765` (http://127.0.0.1:8765) or through the MCP server (`longinus_mcp.py`, JSON-RPC over `stdio`).

---

# Protocolo Longinus (`v2.6.1-freeze`) — Português (PT-BR)

> **Nota sobre a nomenclatura:** O nome *Longinus* refere-se à lança que, na ficção, detém o colapso em vez de causá-lo: uma ferramenta pequena e precisa, usada no ponto exato. O protocolo adota a mesma ideia: não substituir a infraestrutura de IA, mas interpor uma barreira verificável entre o conhecimento pessoal e quem o consome.

**Uma camada determinística de sanitização local e ponte MCP read-only entre o seu cofre Obsidian e agentes de LLM.**

> **Estado e Ressalvas Honestas (Pré-Piloto / Gate 1.8):**
> * **Versão:** `v2.6.1-freeze` (construção solo, entrando em piloto fechado; **ainda não auditado por terceiros**).
> * **Modelo de sanitização:** regex determinístico + validação de dígitos verificadores + dicionário local de nomes próprios (zero dependência de NLP/NER externo). Falsos negativos em nomes fora da lista, endereços postais livres ou códigos internos arbitrários seguem possíveis.
> * **Selo de integridade:** os pacotes usam selo local `HMAC-SHA256` para detectar adulteração em disco — **não** é assinatura assimétrica entre pares (assinaturas `Ed25519` estão planejadas para versões multi-nó futuras).

---

## O Problema

Conectar um agente de IA diretamente a um cofre Obsidian via RAG padrão ou MCP de sistema de arquivos dá ao modelo leitura irrestrita de anos de notas não redigidas — incluindo chaves de API, números de documentos, dados financeiros, nomes de clientes e caminhos locais. Uma vez enviado a um provedor externo, esse contexto sai do seu controle.

## Como o Longinus Funciona

O Longinus interpõe um pipeline local determinístico de quatro estágios entre o seu cofre bruto (`read-only`) e um diretório de saída isolado (`brain_publico/`) que o cliente MCP lê:

1. **Ingestor (`Adam`):** Lê notas Markdown do cofre Obsidian em modo somente leitura e as recorta em janelas determinísticas (`<= 3.500` caracteres por pacote).
2. **Sanitizador e Gateway Único de Egresso:** Redige padrões sensíveis localmente *antes* de qualquer chamada a modelo. Um teste estático via AST garante que nenhum módulo de rede (`urllib`, `requests`, `httpx`, `socket`, `http.client`) seja importado fora desse gateway único. O gateway é bidirecional: também sanitiza a resposta do motor antes de devolvê-la ao pipeline. O modo offline (`--offline`) usa motor determinístico local de bancada — sem Ollama, sem bibliotecas externas, sem rede.
3. **Quarentena e Auditoria Determinística (`Lilith`):** Re-sanitiza payloads de saída/entrada e valida pacotes destilados antes da promoção.
4. **Selagem e MCP Read-Only (`Eva`):** Grava pacotes `.lng` / Markdown destilados com selo local `HMAC-SHA256` em `brain_publico/`. O servidor MCP expõe **apenas** `brain_publico/` em modo somente leitura — nunca o cofre bruto.

---

## Comparação

| Capacidade | MCP do Cofre Bruto | RAG Local Padrão | Longinus (`v2.6.1-freeze`) |
| :--- | :--- | :--- | :--- |
| **Modo de acesso ao cofre** | Leitura total (frequentemente leitura/escrita) | Leitura total para indexação | **Ingestão read-only; MCP lê apenas `brain_publico/`** |
| **Redação pré-LLM de PII/segredos** | Nenhuma | Nenhuma | **Regex local determinístico + dígitos verificadores** |
| **Fronteira de egresso de rede** | Sem restrição | Depende da stack de embeddings/LLM | **Gateway Único de Egresso (AST) + modo `--offline`** |
| **Artefato de saída** | Notas brutas | Chunks vetoriais | **Pacotes destilados (`<= 3.500` chars) com selo `HMAC-SHA256` local** |
| **Dependências de runtime** | Pacotes Node/Python | Vector DB + bibliotecas de ML | **Somente biblioteca padrão do Python 3.10+** |

---

## Cobertura do Sanitizador (Escopo Explícito)

**Coberto deterministicamente (de fábrica):**
* **Credenciais e Segredos:** chaves de API (`sk-...`, `ghp_...`, `AKIA...`), blocos PEM `BEGIN ... PRIVATE KEY`.
* **Documentos e Dados Financeiros (com dígito verificador quando aplicável):** CPF, CNPJ, cartão de crédito (13–19 dígitos, validado por Luhn), chave PIX UUID, número de processo CNJ, SSN americano, IBAN.
* **Contato e Rede:** e-mails, telefones, IPv4/IPv6, caminhos de usuário Windows/macOS/Linux (`C:\Users\...`, `/Users/...`, `/home/...`).
* **Entidades Personalizadas:** nomes próprios definidos localmente em `config/node_config.json` (`nomes_proprios`).

**Não coberto (risco residual conhecido):**
* RG estadual sem padrão único de formato.
* Endereços postais/ruas livres.
* Códigos internos de projetos ou identificadores customizados que não estejam em `nomes_proprios`.

---

## Guia Rápido (Zero Dependências Externas)

Requer **Python 3.10+** (somente biblioteca padrão — sem `pip install`).

```bash
# 1. Obter o release: extrair longinus-singleplayer-v2.6.zip
#    SHA-256: 280b1bdf703d51db3b032b80f6b5d9b5870444e855026210b4a4dd0548568102
#    (ou git clone do repositório público quando publicado)
cd <pasta-extraida>

# 2. Inicializar o nó local (cria pastas, config/node_key.pem,
#    ledger local e config/node_config.json neutro)
python init_node.py --nomes "Seu Nome,Apelido"

# 3. Adicionar 2-3 notas .md em brain_privado/, apontar o cofre e sincronizar
#    (offline por padrão; opt-in de rede exige --live)
python longinus_cli.py init --modo carregar-vault --vault-path brain_privado
python longinus_cli.py sync

# 4. (Opcional) Validar a suíte de 33 testes (inclui o cheque AST de gateway único)
python -m unittest discover -s tests -v
```

Explore o resultado localmente com `python longinus_portal.py --port 8765` (http://127.0.0.1:8765) ou pelo servidor MCP (`longinus_mcp.py`, JSON-RPC via `stdio`).
