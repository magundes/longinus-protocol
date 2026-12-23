# The Three — Foundation

## 1. Soberania Cognitiva Local-First

O Longinus Protocol opera local-first, com núcleo em Python 3.10+ puro (zero dependências externas). O node mantém o controle da memória, da sanitização e da publicação: nenhum dado bruto precisa sair da máquina para cumprir o fluxo de ingestão, auditoria e promoção.

## 2. Arquitetura Adam / Lilith / Eve

- **Adam (`core/ingestor_vault.py` / `The Roots`):** território privado do operador — cofre de notas brutas e contexto local; inicialização do node, ingestão read-only, leitura/codificação das notas, sanitização na entrada e roteamento de fragmentos para quarentena. As notas brutas e o contexto de `The Roots` nunca saem da máquina.
- **Lilith (`core/balanca_auditoria.py` / `The Tree`):** núcleo de auditoria e sanitização bidirecional fail-closed; aplica a Balança (consenso multi-auditor, screening adversarial, veto/rejeição). Em `The Tree`, sustenta a evolução e a memória viva versionada em Git do nó local (`docs/the-three/`: fundação, ADRs e log de loops), garantindo que resíduos sensíveis bloqueiem o fluxo.
- **Eve (`core/promotor_brain.py` / `The Fruit`):** conhecimento destilado, sanitizado fail-closed e selado (`HMAC-SHA256` local na v2.8; `Ed25519` obrigatório antes de `--share`); fixa o estado `publicado`, calcula o hash canônico e promove o pacote a `brain_publico/` (interface pública exposta via ponte read-only MCP). `The Fruit` é o único artefato autorizado a circular para alimentar outros terminais/nodes e evoluir o protocolo coletivamente.

Interface pública: agentes externos acessam o conhecimento destilado apenas via MCP `longinus-local` (read-only em `brain_publico/`), nunca ao vault bruto.

## 3. Selos Criptográficos SHA-256

Pacotes `.lng` carregam hash SHA-256 canônico e assinatura/atribuição do node. A verificação de integridade detecta adulteração e sustenta autoria e atribuição; pacotes sem integridade válida são rejeitados/bloqueados.

## 4. Federação: The Three vs. The Fruit

- **`The Three` (local/soberana):** árvore viva de cada node — fundação, ADRs, histórico operacional e contexto privado. **Nunca sai da máquina.**
- **`The Fruit` (federável/compartilhável):** pacote de conhecimento sanitizado (fail-closed) e assinado com SHA-256 que a árvore gera. É o único artefato autorizado a circular para alimentar outros terminais/nodes e evoluir o protocolo coletivamente.

Assim, a fundação e o contexto privado permanecem soberanos, enquanto o conhecimento sanitizado e verificável pode ser federado.

## 5. Princípios Invioláveis

1. **Zero vazamento de PII** em conteúdo, metadados, nomes de arquivo/tags ou saída pública.
2. **Balança sempre fail-closed:** exceção, entrada inesperada ou JSON inválido nunca resultam em `PASS`.
3. **Zero persistência de mapa de tokenização em disco:** `VaultSessionTokenizer` e reidratação operam em RAM e limpam a sessão em `finally`.
4. **Zero acesso direto de agentes externos ao vault bruto:** acesso somente via ponte read-only MCP a `brain_publico/`.
