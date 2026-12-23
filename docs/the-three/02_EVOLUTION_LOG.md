# The Three — Evolution Log

Linha do tempo consolidada do `git log` real e das rodadas de auditoria.

| Data | Loop/Commit | Mudança | Gate de testes | Veredito Red Team | Gera `The Fruit`? |
|---|---|---|---|---|---|
| 2026-12-22 | `v2.7` (público `magundes/longinus-protocol`) | Publicação da release Single-Player com validadores globais, crypto redaction, API keys, currencies, `--dry-run`, `sample_vault`, `SECURITY.md` e CI multi-OS | 69/69 OK | APROVADO | Sim |
| 2026-12-22 | `v2.7-freeze` (`7962b76`) | SHA-256 seal (`docs/ip-seal/PROVA_AUTORIA_v2.7.txt`) e snapshot Single-Player limpo | 69/69 OK | APROVADO | Sim |
| 2026-12-22 | Loop 3A (`a4aa2de`) | `VaultSessionTokenizer` isolado em memória + suíte de testes | 80/80 OK | APROVADO | Não |
| 2026-12-23 | Loop 3B (`47045dc`) | Integração opt-in `--tokenize-session` com salvaguardas fail-closed | 84/84 OK | APROVADO | Não |
| 2026-12-23 | Loop 3C (`ec9fb66`) | Subcomando `reidratar` efêmero em memória com `--strict` | 88/88 OK | APROVADO | Não |
| 2026-12-23 | Loop 3D (Hardening Pós-Mortem `v2.8`) | Correção de 4 brechas Red Team (path/tag PII sanitization, normalização de invisíveis `\u200b` / `\x00`, guardas de tags malformadas e escape de tokens literais) + `test_postmortem_hardening.py` | 92/92 OK | APROVADO (10/10) | Sim |

## Template para Próximos Loops

| Data | Loop/Commit | Mudança | Gate de testes | Veredito Red Team | Gera `The Fruit`? |
|---|---|---|---|---|---|
| AAAA-MM-DD | Loop X / hash | Resumo objetivo | N/N OK | APROVADO / bloqueios | Sim/Não |
