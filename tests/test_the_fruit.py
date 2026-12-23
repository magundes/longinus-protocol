"""Unit tests for The Fruit (ADR-007) isolated module."""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import the_fruit as tf  # noqa: E402


class TestTheFruit(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = tf.generate_keypair()
        self.pub_b64 = tf.public_key_to_base64(self.pub)

    def test_roundtrip_export_and_verify(self):
        payload = {"title": "ADR Approved", "content": "Clean knowledge shard."}
        fruit = tf.export_fruit(
            payload,
            "adr",
            self.priv,
            author_pubkey_ed25519=self.pub_b64,
            created_at_utc="2026-12-23T02:00:00Z",
            fruit_id="fruit-test-01",
        )
        self.assertTrue(tf.verify_fruit(fruit))

    def test_schema_missing_required_field(self):
        payload = {"title": "Valid"}
        fruit = tf.export_fruit(payload, "distilled_shard", self.priv)
        del fruit["fruit_type"]
        with self.assertRaises(tf.FruitValidationError) as ctx:
            tf.validate_fruit_schema(fruit)
        self.assertIn("fruit_type", str(ctx.exception))

    def test_schema_unexpected_extra_field(self):
        payload = {"title": "Valid"}
        fruit = tf.export_fruit(payload, "distilled_shard", self.priv)
        fruit["extra_field"] = "malicious"
        with self.assertRaises(tf.FruitValidationError) as ctx:
            tf.validate_fruit_schema(fruit)
        self.assertIn("extra_field", str(ctx.exception))

    def test_schema_invalid_fruit_type(self):
        payload = {"title": "Valid"}
        fruit = tf.export_fruit(payload, "distilled_shard", self.priv)
        fruit["fruit_type"] = "unsupported_type"
        with self.assertRaises(tf.FruitValidationError) as ctx:
            tf.validate_fruit_schema(fruit)
        self.assertIn("fruit_type", str(ctx.exception))

    def test_tampered_payload_rejected(self):
        payload = {"title": "Original"}
        fruit = tf.export_fruit(payload, "distilled_shard", self.priv)
        fruit["payload"] = {"title": "Tampered"}
        with self.assertRaises(tf.FruitValidationError) as ctx:
            tf.verify_fruit(fruit)
        self.assertIn("payload_sha256 does not match canonical payload", str(ctx.exception))

    def test_anti_poisoning_local_paths(self):
        paths = [
            r"C:\Users\mathe\secret.txt",
            "/Users/mathe/secret.txt",
            r"\\server\share\file.txt",
            "file:///etc/passwd",
        ]
        for p in paths:
            payload = {"path": p}
            with self.assertRaises(tf.FruitPoisoningError) as ctx:
                tf.check_anti_poisoning(payload)
            self.assertIn("forbidden local path", str(ctx.exception))
            # Ensure path is not echoed in exception message
            self.assertNotIn(p, str(ctx.exception))

    def test_anti_poisoning_synthetic_pii(self):
        sensitive_payloads = [
            {"cpf": "111.444.777-35"},
            {"ssn": "123-45-6789"},
            {"email": "secret@example.com"},
        ]
        for payload in sensitive_payloads:
            with self.assertRaises(tf.FruitPoisoningError) as ctx:
                tf.check_anti_poisoning(payload)
            self.assertIn("sensitive pattern", str(ctx.exception))
            # Ensure sensitive value is never leaked in the exception message
            for val in payload.values():
                self.assertNotIn(val, str(ctx.exception))

    def test_import_valid_deposits_quarantine_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fruit = tf.export_fruit(
                {"title": "Safe Fruit", "content": "Clean content"},
                "distilled_shard",
                self.priv,
                author_pubkey_ed25519=self.pub_b64,
                created_at_utc="2026-12-23T02:00:00Z",
                fruit_id="fruit-import-01",
            )
            src = base / "incoming.lngf"
            src.write_text(json.dumps(fruit, ensure_ascii=False), encoding="utf-8")
            qdir = base / "quarantena_fruit_inbox"
            res = tf.import_fruit(src, qdir)
            self.assertEqual(res["fruit_id"], "fruit-import-01")
            target = qdir / "fruit-import-01.lngf"
            self.assertTrue(target.is_file())
            self.assertFalse((base / "brain_publico").exists())
            self.assertFalse((base / "docs" / "the-three").exists())

    def test_import_expected_pubkey_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fruit = tf.export_fruit(
                {"title": "Safe Fruit"},
                "distilled_shard",
                self.priv,
                author_pubkey_ed25519=self.pub_b64,
                fruit_id="fruit-import-02",
            )
            src = base / "incoming.lngf"
            src.write_text(json.dumps(fruit, ensure_ascii=False), encoding="utf-8")
            _, other_pub = tf.generate_keypair()
            other_pub_b64 = tf.public_key_to_base64(other_pub)
            qdir = base / "quarantine"
            with self.assertRaises(tf.FruitValidationError) as ctx:
                tf.import_fruit(src, qdir, expected_pubkey_b64=other_pub_b64)
            self.assertIn("Author pubkey does not match expected pubkey", str(ctx.exception))
            self.assertFalse((qdir / "fruit-import-02.lngf").exists())

    def test_import_duplicate_rejected_without_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fruit = tf.export_fruit(
                {"title": "Safe Fruit"},
                "distilled_shard",
                self.priv,
                author_pubkey_ed25519=self.pub_b64,
                fruit_id="fruit-import-03",
            )
            src = base / "incoming.lngf"
            src.write_text(json.dumps(fruit, ensure_ascii=False), encoding="utf-8")
            qdir = base / "quarantine"
            tf.import_fruit(src, qdir)
            target = qdir / "fruit-import-03.lngf"
            original = target.read_text(encoding="utf-8")
            with self.assertRaises(tf.FruitValidationError) as ctx:
                tf.import_fruit(src, qdir)
            self.assertIn("already exists in quarantine", str(ctx.exception))
            self.assertEqual(target.read_text(encoding="utf-8"), original)

    def test_import_tampered_or_pii_rejected_without_quarantine_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Tampered payload case
            fruit = tf.export_fruit(
                {"title": "Safe Fruit"},
                "distilled_shard",
                self.priv,
                author_pubkey_ed25519=self.pub_b64,
                fruit_id="fruit-import-04",
            )
            fruit["payload"] = {"title": "Tampered"}
            src_bad = base / "tampered.lngf"
            src_bad.write_text(json.dumps(fruit, ensure_ascii=False), encoding="utf-8")
            qdir = base / "quarantine"
            with self.assertRaises(tf.FruitValidationError):
                tf.import_fruit(src_bad, qdir)
            self.assertFalse((qdir / "fruit-import-04.lngf").exists())

            # PII package signed correctly but with poisoned payload
            pii_payload = {"cpf": "111.444.777-35"}
            payload_bytes = tf.canonical_payload_bytes(pii_payload)
            pii_fruit = {
                "schema_version": tf.SCHEMA_VERSION,
                "fruit_id": "fruit-import-05",
                "fruit_type": "distilled_shard",
                "created_at_utc": "2026-12-23T02:00:00Z",
                "author_pubkey_ed25519": self.pub_b64,
                "payload_sha256": tf.compute_payload_sha256(pii_payload),
                "signature_ed25519": tf.sign_bytes(payload_bytes, self.priv),
                "payload": pii_payload,
            }
            src_pii = base / "pii.lngf"
            src_pii.write_text(json.dumps(pii_fruit, ensure_ascii=False), encoding="utf-8")
            with self.assertRaises(tf.FruitPoisoningError) as ctx:
                tf.import_fruit(src_pii, qdir)
            self.assertNotIn("111.444.777-35", str(ctx.exception))
            self.assertFalse((qdir / "fruit-import-05.lngf").exists())

    def test_invalid_fruit_ids_rejected_without_escape(self):
        bad_ids = ["../evil", "..\\evil", "CON", "NUL", "id:colon", "id space", ""]
        for bad_id in bad_ids:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                good = tf.export_fruit(
                    {"title": "Safe Fruit"},
                    "distilled_shard",
                    self.priv,
                    author_pubkey_ed25519=self.pub_b64,
                    fruit_id="fruit-safe-id",
                )
                bad = dict(good)
                bad["fruit_id"] = bad_id
                src = base / "incoming.lngf"
                src.write_text(json.dumps(bad, ensure_ascii=False), encoding="utf-8")
                qdir = base / "quarantine"
                with self.assertRaises(tf.FruitValidationError):
                    tf.import_fruit(src, qdir)
                self.assertFalse((base / "evil.lngf").exists())
                self.assertFalse((base / "CON.lngf").exists())
                self.assertFalse((base / "NUL.lngf").exists())
                self.assertEqual(list(qdir.glob("*")) if qdir.exists() else [], [])

    def test_nan_and_infinity_rejected_canonical_and_strict_json(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(tf.FruitValidationError):
                tf.canonical_payload_bytes({"x": value})
        for literal in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.assertRaises(tf.FruitValidationError):
                tf.load_strict_json(literal)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "nan.lngf"
            src.write_text('{"schema_version":"1.0-fruit","payload":{"x":NaN}}', encoding="utf-8")
            qdir = base / "quarantine"
            with self.assertRaises(tf.FruitValidationError):
                tf.import_fruit(src, qdir)
            self.assertFalse(qdir.exists() and list(qdir.iterdir()))

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(tf.FruitValidationError):
            tf.load_strict_json('{"x":1,"x":2}')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "dup.lngf"
            src.write_text('{"schema_version":"bad","schema_version":"1.0-fruit"}', encoding="utf-8")
            qdir = base / "quarantine"
            with self.assertRaises(tf.FruitValidationError):
                tf.import_fruit(src, qdir)
            self.assertFalse(qdir.exists() and list(qdir.iterdir()))

    def test_expected_pubkey_with_space_or_newline_rejected(self):
        for bad_expected in (
            self.pub_b64[:8] + " " + self.pub_b64[8:],
            self.pub_b64[:8] + "\n" + self.pub_b64[8:],
        ):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                fruit = tf.export_fruit(
                    {"title": "Safe Fruit"},
                    "distilled_shard",
                    self.priv,
                    author_pubkey_ed25519=self.pub_b64,
                    fruit_id="fruit-pubkey-strict",
                )
                src = base / "incoming.lngf"
                src.write_text(json.dumps(fruit, ensure_ascii=False), encoding="utf-8")
                qdir = base / "quarantine"
                with self.assertRaises(tf.FruitValidationError):
                    tf.import_fruit(src, qdir, expected_pubkey_b64=bad_expected)
                self.assertFalse((qdir / "fruit-pubkey-strict.lngf").exists())

    def test_cli_keygen_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "keys"
            cmd = [sys.executable, str(ROOT / "longinus_cli.py"), "fruit", "keygen", "--out-dir", str(out_dir)]
            first = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(first.returncode, 0, first.stderr)
            priv_path = out_dir / "fruit_ed25519_private.pem"
            second_before = priv_path.read_bytes()
            second = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(second.returncode, 1)
            self.assertIn("refusing to overwrite without --force", second.stderr)
            self.assertEqual(priv_path.read_bytes(), second_before)
            forced = subprocess.run(cmd + ["--force"], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(forced.returncode, 0, forced.stderr)
            self.assertNotEqual(priv_path.read_bytes(), second_before)


if __name__ == "__main__":
    unittest.main()
