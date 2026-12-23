"""Reversible Session Tokenizer — Longinus Protocol v2.8 (Loop 3A).

Strictly in-memory reversible tokenization for stateless LLM round-trips.
No mapping is persisted to disk, printed, or included in audit summaries.
"""
from __future__ import annotations

import re


class VaultSessionTokenizer:
    """In-memory reversible tokenizer with deterministic per-session tokens."""

    _KNOWN_CATEGORIES = {"PERSON", "ORG", "EMAIL", "PHONE", "ID", "CUSTOM"}
    _LITERAL_TOKEN_RE = re.compile(
        r"(?<![<>])<\s*([A-Za-z][A-Za-z0-9_]*?)[_\-\s]+(\d+)\s*>(?![<>])"
    )

    def __init__(
        self,
        *,
        normalize_case: bool = False,
        normalize_whitespace: bool = False,
        normalize: bool = False,
    ) -> None:
        if normalize:
            normalize_case = True
            normalize_whitespace = True
        self._normalize_case = bool(normalize_case)
        self._normalize_whitespace = bool(normalize_whitespace)
        self.clear()

    def clear(self) -> None:
        """Resets all internal mappings, counters and session state."""
        self._forward_map: dict[str, str] = {}
        self._backward_map: dict[str, str] = {}
        self._category_counters: dict[str, int] = {}
        self._category_counts: dict[str, int] = {}
        self._total_tokens_emitted: int = 0
        self._literal_escape_map: dict[str, str] = {}
        self._literal_sentinel_counter: int = 0

    def _proteger_tokens_literais(self, texto: str) -> str:
        if "<" not in texto:
            return texto

        def _repl(match: re.Match) -> str:
            literal = match.group(0)
            self._literal_sentinel_counter += 1
            sentinel = f"\ue000L{self._literal_sentinel_counter}\ue001"
            while sentinel in texto or sentinel in self._literal_escape_map:
                self._literal_sentinel_counter += 1
                sentinel = f"\ue000L{self._literal_sentinel_counter}\ue001"
            self._literal_escape_map[sentinel] = literal
            return sentinel

        return self._LITERAL_TOKEN_RE.sub(_repl, texto)

    def _restaurar_tokens_literais(self, texto: str) -> str:
        for sentinel, literal in self._literal_escape_map.items():
            texto = texto.replace(sentinel, literal)
        return texto

    def _normalize_entity(self, value: str) -> str:
        out = value.strip()
        if self._normalize_whitespace:
            out = re.sub(r"\s+", " ", out)
        if self._normalize_case:
            out = out.casefold()
        return out

    @staticmethod
    def _sanitize_category(category: str) -> str:
        cat = re.sub(r"[^A-Za-z0-9]+", "_", str(category).strip().upper()).strip("_")
        return cat or "ENTITY"

    def _parse_entity(self, first: str, second: str) -> tuple[str, str]:
        """Accepts (category, value) and unambiguously reversed (value, category)."""
        f_up = str(first).strip().upper()
        s_up = str(second).strip().upper()
        if f_up in self._KNOWN_CATEGORIES and s_up not in self._KNOWN_CATEGORIES:
            return f_up, str(second)
        if s_up in self._KNOWN_CATEGORIES and f_up not in self._KNOWN_CATEGORIES:
            return s_up, str(first)
        if f_up.isupper() and not f_up.isspace() and " " not in f_up and not s_up.isupper():
            return f_up, str(second)
        if s_up.isupper() and not s_up.isspace() and " " not in s_up and not f_up.isupper():
            return s_up, str(first)
        return f_up, str(second)

    def _entity_regex(self, original: str) -> str:
        parts = re.split(r"(\s+)", original)
        escaped_parts: list[str] = []
        for part in parts:
            if not part:
                continue
            if self._normalize_whitespace and part.isspace():
                escaped_parts.append(r"\s+")
            else:
                escaped_parts.append(re.escape(part))
        return "".join(escaped_parts)

    def tokenize(self, text: str, entities: list[tuple[str, str]] | None = None) -> str:
        """Replaces supplied entities with deterministic <CATEGORY_NN> tokens."""
        if not text or not entities:
            return text

        # Allocate tokens in the order supplied, but match longest values first.
        parsed: list[tuple[str, str, str]] = []
        for first, second in entities:
            if not first or not second:
                continue
            category, original = self._parse_entity(first, second)
            original = str(original).strip()
            if not original:
                continue
            key = self._normalize_entity(original)
            if not key:
                continue
            if key not in self._forward_map:
                cat = self._sanitize_category(category)
                self._category_counters[cat] = self._category_counters.get(cat, 0) + 1
                idx = self._category_counters[cat]
                token = f"<{cat}_{idx:02d}>"
                self._forward_map[key] = token
                self._backward_map[token] = original
                self._total_tokens_emitted += 1
                self._category_counts[cat] = self._category_counts.get(cat, 0) + 1
            parsed.append((category, original, self._forward_map[key]))

        if not parsed:
            return text

        # Deduplicate values for the alternation, longest first.
        unique_pairs: dict[str, tuple[str, str]] = {}
        for _category, original, token in parsed:
            unique_pairs.setdefault(original, (original, token))
        ordered = sorted(unique_pairs.values(), key=lambda item: len(item[0]), reverse=True)

        flags = re.IGNORECASE if self._normalize_case else 0
        alternation = "|".join(f"(?:{self._entity_regex(original)})" for original, _ in ordered)
        pattern = re.compile(alternation, flags=flags)

        def _replace(match: re.Match) -> str:
            matched_text = match.group(0)
            key = self._normalize_entity(matched_text)
            token = self._forward_map.get(key)
            if token is None:
                # Lookup fallback for case/whitespace variants not normalized identically.
                for original, tok in ordered:
                    if self._normalize_entity(original) == key:
                        return tok
                return matched_text
            return token

        return pattern.sub(_replace, self._proteger_tokens_literais(text))

    def detokenize(self, text: str, *, strict: bool = False) -> tuple[str, dict]:
        """Restores known tokens and reports unknown/hallucinated tokens safely."""
        if not text:
            return text, {"unknown_tokens": [], "restored_count": 0}

        unknown: list[str] = []
        restored_count = 0
        known_categories = set()
        for token in self._backward_map:
            m = re.match(r"<([A-Za-z][A-Za-z0-9_]*)_\d+>$", token)
            if m:
                known_categories.add(m.group(1).upper())

        token_re = re.compile(
            r"(?P<bracket><+\s*(?P<bcat>[A-Za-z][A-Za-z0-9_]*?)[_\-\s]+(?P<bnum>\d+)\s*>+)"
            r"|(?P<broken>(?<!>)<+\s*[A-Za-z][A-Za-z0-9_]*[_\-\s]+\d+(?!\s*>))"
            r"|(?<![A-Za-z0-9_<>])(?P<barecat>[A-Za-z][A-Za-z0-9_]*?)[_\-](?P<barenum>\d+)(?![A-Za-z0-9_<>])"
        )

        def _registrar_desconhecido(bruto: str) -> str:
            unknown.append(bruto)
            if strict:
                raise ValueError(
                    f"Unknown or hallucinated token in strict mode: {bruto}"
                )
            return bruto

        def _replace(match: re.Match) -> str:
            nonlocal restored_count
            bracket_full = match.group(0)

            if match.group("bracket") is not None:
                n_open = len(bracket_full) - len(bracket_full.lstrip("<"))
                n_close = len(bracket_full) - len(bracket_full.rstrip(">"))
                if n_open != 1 or n_close != 1:
                    inner_cat = (match.group("bcat") or "").upper()
                    inner_num_raw = match.group("bnum") or "0"
                    try:
                        inner_token = f"<{inner_cat}_{int(inner_num_raw):02d}>"
                    except (TypeError, ValueError):
                        inner_token = ""
                    if inner_token and inner_token != bracket_full:
                        unknown.append(inner_token)
                    return _registrar_desconhecido(bracket_full)
                cat = (match.group("bcat") or "").upper()
                num_raw = match.group("bnum") or "0"
            elif match.group("broken") is not None:
                return _registrar_desconhecido(bracket_full)
            else:
                cat = (match.group("barecat") or "").upper()
                num_raw = match.group("barenum") or "0"
                if cat not in known_categories:
                    return bracket_full

            try:
                canonical = f"<{cat}_{int(num_raw):02d}>"
            except (TypeError, ValueError):
                canonical = ""

            if canonical and canonical in self._backward_map:
                restored_count += 1
                return self._backward_map[canonical]

            return _registrar_desconhecido(bracket_full)

        restored = token_re.sub(_replace, text)
        restored = self._restaurar_tokens_literais(restored)
        return restored, {"unknown_tokens": sorted(set(unknown)), "restored_count": restored_count}

    def export_audit_summary(self) -> dict:
        """Returns only aggregate counts; never returns original values or tokens."""
        return {
            "total_tokens_emitted": self._total_tokens_emitted,
            "category_counts": dict(self._category_counts),
        }
