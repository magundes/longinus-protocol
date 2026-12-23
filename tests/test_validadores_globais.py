"""Global validators test suite — Longinus Protocol v2.7 (Loop 2A)."""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import sanitizador_e_roteador as sr  # noqa: E402
import validadores_pii as vp  # noqa: E402


def _mrz_cd(chars: str) -> str:
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(chars):
        if ch.isdigit():
            v = int(ch)
        elif "A" <= ch <= "Z":
            v = ord(ch) - ord("A") + 10
        else:
            v = 0
        total += v * weights[i % 3]
    return str(total % 10)


def _make_valid_mrz() -> str:
    line1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
    passport = "L898902C<"
    dob = "690806"
    expiry = "940623"
    personal = "ZE184226B<<<<<"
    c1, c2, c3, c4 = _mrz_cd(passport), _mrz_cd(dob), _mrz_cd(expiry), _mrz_cd(personal)
    head = passport + c1 + "UTO" + dob + c2 + "F" + expiry + c3 + personal + c4
    line2 = head + _mrz_cd(head)
    return line1 + "\n" + line2


class TestValidadoresGlobais(unittest.TestCase):
    def test_sg_nric_fin_checksum_and_invalid_rejected(self):
        for value in ("S1234567D", "T1234567X", "F1234567N", "G1234567X", "M1234567K"):
            limpo, rel = sr.sanitizar(f"ID {value} ok", [])
            self.assertIn("SG_NRIC", rel["categorias"], f"valid NRIC/FIN not detected: {value}")
            self.assertNotIn(value, limpo)
        # Invalid checksum without NRIC/FIN label is not redacted.
        limpo, rel = sr.sanitizar("S1234567A", [])
        self.assertNotIn("SG_NRIC", rel["categorias"])
        self.assertIn("S1234567A", limpo)

    def test_us_ssn_valid_mixed_whitespace_and_exclusions(self):
        for text in ("123-45-6789", "123 45 6789", "123\t-\n45 -\n6789"):
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("US_SSN", rel["categorias"], f"SSN not detected: {text!r}")
            self.assertNotIn("123", limpo)
        for invalid in ("000-45-6789", "666-12-3456", "900-12-3456",
                        "123-00-4567", "123-45-0000"):
            limpo, rel = sr.sanitizar(invalid, [])
            self.assertNotIn("US_SSN", rel["categorias"], f"invalid SSN redacted: {invalid}")
            self.assertIn(invalid, limpo)

    def test_us_ein_requires_context_anchor(self):
        for text in ("EIN: 12-3456789", "FEIN 12-3456789", "Tax ID 12-3456789"):
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("US_EIN", rel["categorias"], f"EIN not detected: {text}")
            self.assertNotIn("12-3456789", limpo)
        limpo, rel = sr.sanitizar("ref 12-3456789", [])
        self.assertNotIn("US_EIN", rel["categorias"])
        self.assertIn("12-3456789", limpo)

    def test_ca_sin_luhn_and_leading_rejection(self):
        for text in ("130-692-544", "130 692 544", "130692544", "130\t692\n544"):
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("CA_SIN", rel["categorias"], f"SIN not detected: {text!r}")
            self.assertNotIn("130", limpo)
        for invalid in ("012-345-678", "812-345-678", "123-456-789"):
            limpo, rel = sr.sanitizar(invalid, [])
            self.assertNotIn("CA_SIN", rel["categorias"], f"invalid SIN redacted: {invalid}")
            self.assertIn(invalid, limpo)

    def test_iban_mod97_with_whitespace_and_invalid_checksum(self):
        valid = ["GB82 WEST 1234 5698 7654 32",
                 "GB82WEST12345698765432",
                 "DE89 3704 0044 0532 0130 00",
                 "GB82\tWEST-1234\n5698 7654 32"]
        for value in valid:
            limpo, rel = sr.sanitizar(value, [])
            self.assertIn("IBAN", rel["categorias"], f"IBAN not detected: {value!r}")
            self.assertNotIn("GB82", limpo) if "GB82" in value else self.assertNotIn("DE89", limpo)
        invalid = "GB82 WEST 1234 5698 7654 33"
        limpo, rel = sr.sanitizar(invalid, [])
        self.assertNotIn("IBAN", rel["categorias"])
        self.assertIn("GB82 WEST 1234 5698 7654 33", limpo)

    def test_phone_e164_with_separators_and_contextual_local(self):
        positives = [
            "+5511987654321",
            "+55 11 98765 4321",
            "+55\t11.98765 4321",
            "+1 (415) 555-0132",
            "+65 9123 4567",
            "telefone: 11.98765.4321",
            "whatsapp (11) 98877-6655",
        ]
        for text in positives:
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("PHONE_E164", rel["categorias"], f"phone not detected: {text!r}")
        # A local number without phone anchor must not be flagged.
        limpo, rel = sr.sanitizar("11.98765.4321", [])
        self.assertNotIn("PHONE_E164", rel["categorias"])
        self.assertIn("11.98765.4321", limpo)

    def test_passport_mrz_td3_and_loose_anchor(self):
        mrz = _make_valid_mrz()
        limpo, rel = sr.sanitizar("travel:\n" + mrz, [])
        self.assertIn("PASSPORT", rel["categorias"])
        self.assertNotIn("P<UTO", limpo)
        # Invalid check digit in the MRZ must not be redacted as a valid MRZ.
        bad_mrz = mrz[:-1] + ("9" if mrz[-1] != "9" else "0")
        limpo_bad, rel_bad = sr.sanitizar("travel:\n" + bad_mrz, [])
        self.assertNotIn("PASSPORT", rel_bad["categorias"])
        for text in ("passport: AB1234567", "passaporte XY123456"):
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("PASSPORT", rel["categorias"], f"loose passport not detected: {text}")
            self.assertNotIn("AB1234567" if "AB" in text else "XY123456", limpo)
        limpo, rel = sr.sanitizar("AB1234567", [])
        self.assertNotIn("PASSPORT", rel["categorias"])

    def test_crypto_addresses_and_private_keys(self):
        evm = "0x" + "a" * 40
        limpo, rel = sr.sanitizar(evm, [])
        self.assertIn("CRYPTO_ADDR_EVM", rel["categorias"])
        self.assertNotIn(evm, limpo)
        # 39/41 hex chars must not match EVM.
        for bad in ("0x" + "a" * 39, "0x" + "a" * 41):
            limpo, rel = sr.sanitizar(bad, [])
            self.assertNotIn("CRYPTO_ADDR_EVM", rel["categorias"])

        legacy_btc = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        bech32_btc = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
        for btc in (legacy_btc, bech32_btc):
            limpo, rel = sr.sanitizar(btc, [])
            self.assertIn("CRYPTO_ADDR_BTC", rel["categorias"])
            self.assertNotIn(btc, limpo)

        sol = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
        limpo, rel = sr.sanitizar("solana wallet: " + sol, [])
        self.assertIn("CRYPTO_ADDR_SOL", rel["categorias"])
        self.assertNotIn(sol, limpo)
        limpo, rel = sr.sanitizar(sol, [])
        self.assertNotIn("CRYPTO_ADDR_SOL", rel["categorias"])
        self.assertIn(sol, limpo)

        hex_key = "a" * 64
        limpo, rel = sr.sanitizar("private key: " + hex_key, [])
        self.assertIn("CRYPTO_PRIVKEY", rel["categorias"])
        self.assertNotIn(hex_key, limpo)
        limpo, rel = sr.sanitizar("hash " + hex_key, [])
        self.assertNotIn("CRYPTO_PRIVKEY", rel["categorias"])
        self.assertIn(hex_key, limpo)

        wif = "5" + "H" * 50
        limpo, rel = sr.sanitizar("wallet WIF: " + wif, [])
        self.assertIn("CRYPTO_PRIVKEY", rel["categorias"])
        self.assertNotIn(wif, limpo)
        limpo, rel = sr.sanitizar(wif, [])
        self.assertNotIn("CRYPTO_PRIVKEY", rel["categorias"])

    def test_seed_phrase_contextual(self):
        words12 = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        words24 = words12 + " " + words12
        for text in ("seed phrase: " + words12,
                     "recovery phrase " + words12,
                     "frase de recuperação: " + words24,
                     "mnemonic: " + words24):
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("CRYPTO_SEED", rel["categorias"], f"seed not detected: {text[:40]}")
            self.assertNotIn("abandon", limpo)
        limpo, rel = sr.sanitizar(words12, [])
        self.assertNotIn("CRYPTO_SEED", rel["categorias"])
        limpo, rel = sr.sanitizar("mnemonic: " + " ".join(words12.split()[:11]), [])
        self.assertNotIn("CRYPTO_SEED", rel["categorias"])

    def test_api_keys_jwt_and_connection_strings(self):
        valid_keys = [
            "sk-proj-" + "a" * 30,
            "sk-ant-" + "b" * 30,
            "ASIA" + "A" * 16,
            "github_pat_" + "c" * 25,
            "xoxb-" + "d" * 20,
            "AIza" + "E" * 35,
            "postgres://user:pass@host/db",
            "mongodb+srv://user:pass@cluster/db",
        ]
        for key in valid_keys:
            limpo, rel = sr.sanitizar("token " + key, [])
            self.assertIn("CREDENCIAL", rel["categorias"], f"key not detected: {key}")
            self.assertNotIn(key, limpo)

        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
        ).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"sub":"1"}').decode().rstrip("=")
        jwt = f"{header}.{payload}.abcdefgh"
        limpo, rel = sr.sanitizar("token " + jwt, [])
        self.assertIn("CREDENCIAL", rel["categorias"])
        self.assertNotIn(jwt, limpo)

        # Invalid / short strings must not be redacted.
        negatives = [
            "sk-short", "AKIA1234", "AIza" + "E" * 20,
            "ghp_short", "xoxb-short", "eyJub3Rqc29u.abcdefghij.abcde12345",
            "postgresql database",
        ]
        for neg in negatives:
            limpo, rel = sr.sanitizar(neg, [])
            self.assertNotIn("CREDENCIAL", rel["categorias"], f"false positive: {neg}")
            self.assertIn(neg, limpo)

    def test_currency_only_when_finance_anchored(self):
        positives = [
            ("salary: USD 8,500.00", "8,500"),
            ("salário: R$ 12.345,67", "12.345"),
            ("payroll: 1.234,56 EUR", "1.234"),
            ("bonus $1,234.56", "1,234.56"),
            ("invoice total £ 2,000.00", "2,000"),
            ("net worth: SGD 900,000", "900,000"),
        ]
        for text, amount in positives:
            limpo, rel = sr.sanitizar(text, [])
            self.assertIn("CURRENCY_FINANCIAL", rel["categorias"], f"currency not detected: {text}")
            self.assertNotIn(amount, limpo)
        for text in ("public price: USD 49.99", "USD 8,500.00", "price €1,234.56"):
            limpo, rel = sr.sanitizar(text, [])
            self.assertNotIn("CURRENCY_FINANCIAL", rel["categorias"], f"false positive: {text}")
            self.assertEqual(limpo, text)

    def test_anti_false_positive_uuid_hash_ip_and_source_code(self):
        code = (
            "uuid = '123e4567-e89b-12d3-a456-426614174000'\n"
            "sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'\n"
            "host = '127.0.0.1'\n"
            "gateway = '192.168.1.1'\n"
            "short_key = 'sk-123'\n"
            "version = 'v1.2.3'\n"
        )
        limpo_vp, cats_vp = vp.redigir_globais(code)
        self.assertEqual(cats_vp, {})
        self.assertEqual(limpo_vp, code)
        limpo, rel = sr.sanitizar(code, [])
        for cat in ("CRYPTO_ADDR_EVM", "CRYPTO_ADDR_BTC", "CRYPTO_ADDR_SOL",
                    "CRYPTO_PRIVKEY", "CRYPTO_SEED", "PHONE_E164",
                    "CURRENCY_FINANCIAL", "API_KEY"):
            self.assertNotIn(cat, rel["categorias"], f"false positive category: {cat}")
        self.assertIn("123e4567-e89b-12d3-a456-426614174000", limpo)
        self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", limpo)


if __name__ == "__main__":
    unittest.main()
