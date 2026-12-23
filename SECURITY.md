# Security Policy — Longinus Protocol

## Threat Model

Longinus is a local-first tamper-evident knowledge pipeline. Its sanitization and
audit layers are **defense in depth against accidental leakage** before a package
is sealed (`.lng`) or exposed through MCP/LLM tooling:

- accidental inclusion of personal data, credentials, API keys, private keys, or
  local filesystem paths in a note or prompt;
- accidental egress of sensitive fragments to external engines or auditors;
- accidental publication of an unreviewed package to `brain_publico/`.

The local node is not a boundary against an attacker who already controls the
machine, the Python process, or the user's filesystem. It does not claim to make
arbitrary content safe for public disclosure.

## Known Limitations

- Regex patterns plus structural validators (checksums, Luhn, MOD-97, MRZ check
  digits) reduce false positives and catch common formats, but they **do not
  replace human review** before publishing anything sensitive.
- Deliberate obfuscation (encoding tricks, splitting values across files, custom
  codebooks, images, or non-text formats) is not fully covered.
- Names, nicknames, addresses, and other free-form personal data are only
  detected when they appear in the configured `nomes_proprios` list or match a
  structured pattern.
- A valid checksum or redaction result is not proof that content is non-sensitive
  or that a document is authentic.
- `--dry-run`, offline mode, and the Balance audit are safeguards, not a
  guarantee; operators remain responsible for what they publish.

## Reporting a Vulnerability

Please report suspected bypasses or leaks privately to the maintainer with:

1. a minimal, **synthetic** reproduction (never include real credentials or
   personal data);
2. the command or API call used;
3. the observed output versus the expected behavior.

A confirmed bypass is converted into a permanent adversarial test in
`tests/` (or a dedicated security test module) and fixed before the next release.
Do not open public issues containing raw keys, tokens, paths, or personal data.
