# The Three — Architecture Decision Records (ADR)

## ADR-001: Balança sempre fail-closed
- **Decisão:** `core/balanca_auditoria.py` nunca retorna aprovação/PASS em exceção interna, auditor com erro ou JSON inválido. Erros e entradas inesperadas resultam em rejeição/bloqueio explícito.
- **Consequência:** um pacote não pode ser promovido por falha de avaliação; falso negativo é aceitável, falso positivo de segurança não.

## ADR-002: `VaultSessionTokenizer` e `reidratar` estritamente em RAM
- **Decisão:** o mapa `{token: original}` existe apenas em memória durante a sessão; `tokenizer.clear()` é chamado em bloco `finally`. Nenhum mapa é gravado em disco, `brain_publico/`, `.lng` ou `config/ingest_state.json`.
- **Consequência:** sessões são efêmeras; `export_audit_summary()` e relatórios exibem apenas contagens agregadas e nomes de tokens desconhecidos.

## ADR-003: `--tokenize-session` opt-in com bloqueio fail-closed preservado
- **Decisão:** tokenização reversível é ativada apenas com `--tokenize-session`; sem a flag o comportamento é idêntico ao contrato padrão. Segredos críticos (RSA PEM, API keys) continuam bloqueados pela Balança e nunca são tokenizados para contornar o bloqueio.
- **Consequência:** a flag é uma camada adicional explícita, não altera o veredito de segurança.

## ADR-004: Acesso de agentes via MCP `longinus-local` (read-only)
- **Decisão:** agentes consultam exclusivamente o conhecimento destilado em `brain_publico/` via MCP `longinus-local`. É proibido ler vault bruto do Obsidian, Hermes Vault ou diretórios externos ao `brain_publico` exposto.
- **Consequência:** a superfície pública é controlada e a origem privada permanece soberana.

## ADR-005: Roteamento de modelos no Hermes
- **Decisão:** `gemini-3.5-flash-lite` (provider `gemini`) para triagem/consulta; `deepseek-flash` (provider `deepseek`) para executor/fallback; `deepseek-v4-pro` (provider `deepseek`) para revisor.
- **Consequência:** custo/latência adequados por papel, com fallback previsível no perfil `longinus`.

## ADR-006: Federação via `The Fruit`
- **Decisão:** `The Three` (árvore viva local: fundação, ADRs, histórico e contexto privado) nunca sai do node. Apenas pacotes `The Fruit` — conhecimento sanitizado fail-closed e assinado com SHA-256 — podem circular para outros terminais/nodes.
- **Consequência:** evolução coletiva sem exposição do contexto privado ou da fundação local.

## ADR-007: Contrato e Schema de `The Fruit` (Federável)
- **Status:** Implemented (feat/the-fruit-ed25519) — `keygen / export / verify / import`; o selo `HMAC-SHA256` local continua ativo para pacotes `.lng` de armazenamento.
- **Distinção Explícita:** 
  - `.lng` local (`brain_publico/`, selado simetricamente com `HMAC-SHA256` e chave `node_key.pem`) é o artefato de persistência e consulta interna do nó.
  - `The Fruit` é o **artefato federável de troca entre nós** (pode encapsular um ADR maduro, regra de sanitização, vetor de teste Red Team aprovado ou shard destilado de conhecimento).
- **Schema Mínimo Obrigatório (`The Fruit`):**
  ```json
  {
    "schema_version": "1.0-fruit",
    "fruit_id": "fruit-sha256hex...",
    "fruit_type": "adr | sanitizer_rule | redteam_vector | distilled_shard",
    "created_at_utc": "2026-12-23T02:00:00Z",
    "author_pubkey_ed25519": "base64...",
    "payload_sha256": "sha256...",
    "signature_ed25519": "base64...",
    "payload": { ... }
  }
  ```
- **Regras de Segurança e Importação (*Anti-Poisoning*):**
  - É estritamente proibido que um pacote `The Fruit` contenha caminhos locais, listas de `nomes_proprios` ou notas brutas de `The Roots`.
  - Rejeição *fail-closed* imediata em caso de schema inválido ou assinatura `Ed25519` ausente/inválida.
  - Todo `The Fruit` recebido externamente entra obrigatoriamente na quarentena do nó e passa pelo sanitizador determinístico local antes de poder alimentar `The Tree`.
- **Nota de Escopo:** A implementação nativa de chaves `Ed25519` assimétricas e dos subcomandos CLI `fruit export / verify` está programada como o próximo estágio operacional após a consolidação completa da documentação da release `v2.8`.
