"""Reversible tokenizer tests — Longinus Protocol v2.8 (Loop 3A)."""
from __future__ import annotations

import builtins
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from tokenizador_reversivel import VaultSessionTokenizer  # noqa: E402


class TestTokenizadorReversivel(unittest.TestCase):
    def test_round_trip_exact(self):
        tok = VaultSessionTokenizer()
        text = "Maria Silva works at Acme Corp; email maria@example.com."
        entities = [
            ("PERSON", "Maria Silva"),
            ("ORG", "Acme Corp"),
            ("EMAIL", "maria@example.com"),
        ]
        tokenized = tok.tokenize(text, entities)
        self.assertNotIn("Maria Silva", tokenized)
        self.assertNotIn("Acme Corp", tokenized)
        self.assertNotIn("maria@example.com", tokenized)
        self.assertIn("<PERSON_01>", tokenized)
        self.assertIn("<ORG_01>", tokenized)
        self.assertIn("<EMAIL_01>", tokenized)
        restored, report = tok.detokenize(tokenized)
        self.assertEqual(restored, text)
        self.assertEqual(report["unknown_tokens"], [])

    def test_consistency_and_non_collision(self):
        tok = VaultSessionTokenizer()
        text = "Ana meets Ana and Ana again; Bruno joins."
        tokenized = tok.tokenize(text, [("PERSON", "Ana"), ("PERSON", "Bruno")])
        self.assertEqual(tokenized.count("<PERSON_01>"), 3)
        self.assertEqual(tokenized.count("<PERSON_02>"), 1)
        restored, _ = tok.detokenize(tokenized)
        self.assertEqual(restored, text)

    def test_longest_substring_precedence(self):
        tok = VaultSessionTokenizer()
        text = "Maria Silva called Maria."
        tokenized = tok.tokenize(text, [("PERSON", "Maria"), ("PERSON", "Maria Silva")])
        self.assertIn("<PERSON_", tokenized)
        self.assertNotIn("Maria", tokenized)
        self.assertEqual(tokenized.count("<PERSON_01>") + tokenized.count("<PERSON_02>"), 2)
        restored, _ = tok.detokenize(tokenized)
        self.assertEqual(restored, text)

    def test_llm_light_variations(self):
        tok = VaultSessionTokenizer()
        tokenized = tok.tokenize(
            "Contact Maria Silva please.", [("PERSON", "Maria Silva")]
        )
        self.assertEqual(tokenized, "Contact <PERSON_01> please.")
        for variant in ("<person_01>", "< PERSON_01 >", "<person_01 >", "< PERSON_01>"):
            restored, report = tok.detokenize(f"Contact {variant} please.")
            self.assertEqual(restored, "Contact Maria Silva please.")
            self.assertEqual(report["unknown_tokens"], [])

    def test_bare_known_token_restoration(self):
        tok = VaultSessionTokenizer()
        tok.tokenize("Maria Silva", [("PERSON", "Maria Silva")])
        restored, report = tok.detokenize("Hello PERSON_01.")
        self.assertEqual(restored, "Hello Maria Silva.")
        self.assertEqual(report["unknown_tokens"], [])

    def test_hallucinated_token_default_and_strict(self):
        tok = VaultSessionTokenizer()
        tok.tokenize("Maria Silva", [("PERSON", "Maria Silva")])
        text = "Maria: <PERSON_01>, unknown: <PERSON_99>"
        restored, report = tok.detokenize(text)
        self.assertIn("Maria Silva", restored)
        self.assertIn("<PERSON_99>", restored)
        self.assertEqual(report["unknown_tokens"], ["<PERSON_99>"])

        with self.assertRaises(ValueError):
            tok.detokenize(text, strict=True)

    def test_adjacent_tokens_and_token_1_vs_10(self):
        tok = VaultSessionTokenizer()
        people = [f"Person{i}" for i in range(1, 11)]
        entities = [("PERSON", p) for p in people]
        tokenized = tok.tokenize(" ".join(people), entities)
        self.assertIn("<PERSON_01>", tokenized)
        self.assertIn("<PERSON_10>", tokenized)

        restored10, report10 = tok.detokenize("<PERSON_10>")
        self.assertEqual(restored10, "Person10")
        self.assertEqual(report10["unknown_tokens"], [])

        restored1, report1 = tok.detokenize("<PERSON_1>")
        self.assertEqual(restored1, "Person1")
        self.assertEqual(report1["unknown_tokens"], [])

        restored_bare, report_bare = tok.detokenize("PERSON_1 PERSON_10")
        self.assertEqual(restored_bare, "Person1 Person10")
        self.assertEqual(report_bare["unknown_tokens"], [])

        restored_adj, _ = tok.detokenize("<PERSON_01><PERSON_02>")
        self.assertEqual(restored_adj, "Person1Person2")

    def test_nested_like_values_do_not_corrupt(self):
        tok = VaultSessionTokenizer()
        original = "<PERSON_99>"
        tokenized = tok.tokenize("keep " + original, [("CUSTOM", original)])
        restored, report = tok.detokenize(tokenized)
        self.assertEqual(restored, "keep " + original)
        self.assertEqual(report["unknown_tokens"], [])

    def test_audit_summary_has_no_clear_values_and_clear_blocks_restore(self):
        tok = VaultSessionTokenizer()
        tokenized = tok.tokenize(
            "Maria Silva <maria@example.com>",
            [("PERSON", "Maria Silva"), ("EMAIL", "maria@example.com")],
        )
        summary = tok.export_audit_summary()
        summary_blob = json.dumps(summary)
        self.assertNotIn("Maria Silva", summary_blob)
        self.assertNotIn("maria@example.com", summary_blob)
        self.assertEqual(summary["total_tokens_emitted"], 2)
        self.assertEqual(summary["category_counts"], {"PERSON": 1, "EMAIL": 1})

        tok.clear()
        restored, report = tok.detokenize(tokenized)
        self.assertEqual(restored, tokenized)
        self.assertIn("<PERSON_01>", report["unknown_tokens"])
        self.assertIn("<EMAIL_01>", report["unknown_tokens"])
        self.assertEqual(tok.export_audit_summary()["total_tokens_emitted"], 0)

    def test_normalization_config(self):
        tok = VaultSessionTokenizer(normalize_case=True, normalize_whitespace=True)
        t1 = tok.tokenize("maria   silva", [("PERSON", "Maria Silva")])
        t2 = tok.tokenize("MARIA SILVA", [("PERSON", "Maria Silva")])
        self.assertEqual(t1, "<PERSON_01>")
        self.assertEqual(t2, "<PERSON_01>")
        self.assertEqual(tok.export_audit_summary()["total_tokens_emitted"], 1)

    def test_strictly_in_memory_no_disk_writes(self):
        tok = VaultSessionTokenizer()
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path.cwd()
            try:
                import os
                os.chdir(tmp)
                with mock.patch.object(builtins, "open", side_effect=AssertionError("disk access")):
                    tokenized = tok.tokenize(
                        "Ana at Acme", [("PERSON", "Ana"), ("ORG", "Acme")]
                    )
                    restored, report = tok.detokenize(tokenized)
                    summary = tok.export_audit_summary()
                    tok.clear()
                self.assertEqual(restored, "Ana at Acme")
                self.assertEqual(report["unknown_tokens"], [])
                self.assertEqual(summary["total_tokens_emitted"], 2)
                self.assertEqual(list(Path(tmp).iterdir()), [])
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
