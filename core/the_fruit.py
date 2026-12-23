"""The Fruit (ADR-007) — isolated federable artifact prototype.

Provides strict schema validation, anti-poisoning checks, and real Ed25519
signing/verification using the `cryptography` package. Local `.lng` packages
continue to use HMAC-SHA256; this module never silently degrades to HMAC.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sanitizador_e_roteador as sr

try:  # Real Ed25519 implementation; no silent fallback.
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - environment dependent
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    HAS_CRYPTOGRAPHY = False


SCHEMA_VERSION = "1.0-fruit"
FRUIT_TYPES = ("adr", "sanitizer_rule", "redteam_vector", "distilled_shard")
REQUIRED_FIELDS = {
    "schema_version",
    "fruit_id",
    "fruit_type",
    "created_at_utc",
    "author_pubkey_ed25519",
    "payload_sha256",
    "signature_ed25519",
    "payload",
}

_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_WINDOWS_PATH_RE = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'<>|]+")
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s\"'<>|]+")
_POSIX_PATH_RE = re.compile(
    r"(?<![\w:])/(?:(?:Users|home|root|mnt|media|etc|var|tmp|opt|srv|private|workspace|data)"
    r"(?:/[^\s\"'<>|]*)?|(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+)"
)
_FILE_URI_RE = re.compile(r"(?i)\bfile://[^\s\"'<>|]+")
_FRUIT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_B64_STRICT_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_WINDOWS_RESERVED_IDENTIFIERS = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


class FruitValidationError(ValueError):
    """Raised when a The Fruit artifact fails schema or integrity validation."""


class FruitPoisoningError(FruitValidationError):
    """Raised when payload contains forbidden local paths or sensitive patterns."""


class FruitDependencyError(RuntimeError):
    """Raised when cryptography support for Ed25519 is unavailable."""


def _require_cryptography() -> None:
    if not HAS_CRYPTOGRAPHY:
        raise FruitDependencyError(
            "The 'cryptography' package is required for Ed25519 operations; "
            "HMAC is not an acceptable silent substitute."
        )


def _reject_json_constant(value: str) -> None:
    raise FruitValidationError(
        f"Non-finite JSON constant is forbidden: {value}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FruitValidationError("Duplicate JSON key detected")
        result[key] = value
    return result


def load_strict_json(text: str) -> Any:
    """Parses strict JSON: rejects NaN/Infinity and duplicate object keys."""
    if not isinstance(text, str):
        raise FruitValidationError("JSON input must be a string")
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except FruitValidationError:
        raise
    except Exception as exc:
        raise FruitValidationError(f"Malformed JSON: {exc}") from exc


def canonical_payload_bytes(payload: Any) -> bytes:
    """Canonical JSON encoding used for payload hashing and Ed25519 signing."""
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FruitValidationError(f"Payload is not JSON-serializable: {exc}") from exc


def compute_payload_sha256(payload: Any) -> str:
    return hashlib.sha256(canonical_payload_bytes(payload)).hexdigest()


def _decode_b64(value: str, expected_len: int, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise FruitValidationError(f"Invalid {field}: expected non-empty base64 string")
    if any(ch.isspace() for ch in value) or not _B64_STRICT_RE.fullmatch(value):
        raise FruitValidationError(f"Invalid {field}: malformed base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise FruitValidationError(f"Invalid {field}: malformed base64") from exc
    if len(raw) != expected_len:
        raise FruitValidationError(
            f"Invalid {field}: expected {expected_len} decoded bytes, got {len(raw)}"
        )
    return raw


def generate_keypair():
    """Generates an Ed25519 key pair (private_key, public_key)."""
    _require_cryptography()
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def public_key_to_base64(public_key) -> str:
    _require_cryptography()
    if not isinstance(public_key, Ed25519PublicKey):
        raise FruitValidationError("Expected an Ed25519PublicKey")
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def private_key_to_pem(private_key) -> bytes:
    _require_cryptography()
    if not isinstance(private_key, Ed25519PrivateKey):
        raise FruitValidationError("Expected an Ed25519PrivateKey")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_to_pem(public_key) -> bytes:
    _require_cryptography()
    if not isinstance(public_key, Ed25519PublicKey):
        raise FruitValidationError("Expected an Ed25519PublicKey")
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def private_key_from_pem(data: bytes):
    _require_cryptography()
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception as exc:
        raise FruitValidationError("Invalid Ed25519 private key PEM") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise FruitValidationError("Private key is not Ed25519")
    return key


def load_private_key(path: str | Path):
    """Loads an Ed25519 private key from PEM or raw 32-byte/base64 key file."""
    _require_cryptography()
    data = Path(path).read_bytes()
    try:
        return private_key_from_pem(data)
    except FruitValidationError:
        if len(data) == 32:
            return Ed25519PrivateKey.from_private_bytes(data)
        try:
            raw = base64.b64decode(_norm_b64(data.decode("ascii")), validate=True)
            if len(raw) == 32:
                return Ed25519PrivateKey.from_private_bytes(raw)
        except Exception:
            pass
        raise FruitValidationError("Invalid Ed25519 private key file")


def public_key_from_base64(value: str):
    _require_cryptography()
    raw = _decode_b64(value, 32, "author_pubkey_ed25519")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise FruitValidationError("Invalid Ed25519 public key") from exc


def sign_bytes(data: bytes, private_key) -> str:
    """Returns base64 Ed25519 signature over arbitrary bytes."""
    _require_cryptography()
    if not isinstance(private_key, Ed25519PrivateKey):
        raise FruitValidationError("Expected an Ed25519PrivateKey")
    signature = private_key.sign(data)
    return base64.b64encode(signature).decode("ascii")


def verify_bytes(data: bytes, signature_b64: str, public_key) -> bool:
    """Verifies a base64 Ed25519 signature; malformed/invalid signatures return False."""
    _require_cryptography()
    try:
        raw_sig = _decode_b64(signature_b64, 64, "signature_ed25519")
        if isinstance(public_key, str):
            public_key = public_key_from_base64(public_key)
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        public_key.verify(raw_sig, data)
        return True
    except (FruitValidationError, InvalidSignature, ValueError, TypeError):
        return False


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _configured_names(nomes_proprios: list[str] | None) -> list[str]:
    if nomes_proprios is not None:
        return [n for n in nomes_proprios if n]
    try:
        config = sr.carregar_config()
        return [n for n in config.get("nomes_proprios", sr.NOMES_PADRAO) if n]
    except Exception:
        return []


def check_anti_poisoning(
    payload: Any, nomes_proprios: list[str] | None = None
) -> bool:
    """Fail-closed anti-poisoning check over every string/key in payload.

    Rejects local Windows/POSIX paths and sensitive patterns recognized by the
    deterministic sanitizer. Error messages never echo the offending value.
    """
    names = _configured_names(nomes_proprios)
    name_re = sr._padrao_nomes(names)
    for raw in _iter_strings(payload):
        if (
            _WINDOWS_PATH_RE.search(raw)
            or _UNC_PATH_RE.search(raw)
            or _POSIX_PATH_RE.search(raw)
            or _FILE_URI_RE.search(raw)
        ):
            raise FruitPoisoningError(
                "The Fruit payload rejected: forbidden local path detected"
            )
        categories = [c for c in sr.detectar_tipos(raw, names) if c != "NOME_PROPRIO"]
        if categories:
            raise FruitPoisoningError(
                "The Fruit payload rejected: sensitive pattern detected "
                f"({', '.join(sorted(categories))})"
            )
        if name_re.search(raw):
            raise FruitPoisoningError(
                "The Fruit payload rejected: configured nomes_proprios detected"
            )
    return True


def _validate_fruit_id(value: Any) -> str:
    if not isinstance(value, str) or not _FRUIT_ID_RE.fullmatch(value):
        raise FruitValidationError(
            "Invalid fruit_id: must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"
        )
    stem = value.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_IDENTIFIERS or value.upper() in _WINDOWS_RESERVED_IDENTIFIERS:
        raise FruitValidationError("Invalid fruit_id: reserved Windows device name")
    return value


def validate_fruit_schema(fruit: Any) -> bool:
    """Strict validation of the 1.0-fruit ADR-007 schema."""
    if not isinstance(fruit, dict):
        raise FruitValidationError("The Fruit must be a JSON object")

    missing = sorted(REQUIRED_FIELDS - set(fruit.keys()))
    if missing:
        raise FruitValidationError(f"Missing required field(s): {', '.join(missing)}")
    extra = sorted(set(fruit.keys()) - REQUIRED_FIELDS)
    if extra:
        raise FruitValidationError(
            f"Unexpected field(s) for schema {SCHEMA_VERSION}: {', '.join(extra)}"
        )

    if fruit.get("schema_version") != SCHEMA_VERSION:
        raise FruitValidationError(f"schema_version must be {SCHEMA_VERSION!r}")

    _validate_fruit_id(fruit.get("fruit_id"))

    fruit_type = fruit.get("fruit_type")
    if fruit_type not in FRUIT_TYPES:
        raise FruitValidationError(
            f"fruit_type must be one of: {', '.join(FRUIT_TYPES)}"
        )

    created = fruit.get("created_at_utc")
    if not isinstance(created, str) or not _UTC_RE.match(created):
        raise FruitValidationError("created_at_utc must be an ISO-8601 UTC timestamp")
    try:
        datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FruitValidationError("created_at_utc is not a valid UTC timestamp") from exc

    _decode_b64(fruit.get("author_pubkey_ed25519"), 32, "author_pubkey_ed25519")

    payload_hash = fruit.get("payload_sha256")
    if not isinstance(payload_hash, str) or not _SHA256_RE.match(payload_hash):
        raise FruitValidationError("payload_sha256 must be a 64-character hex digest")

    _decode_b64(fruit.get("signature_ed25519"), 64, "signature_ed25519")

    if "payload" not in fruit or fruit["payload"] is None:
        raise FruitValidationError("payload is required")
    canonical_payload_bytes(fruit["payload"])
    return True


def export_fruit(
    payload: Any,
    fruit_type: str,
    private_key,
    *,
    author_pubkey_ed25519: str | None = None,
    created_at_utc: str | None = None,
    fruit_id: str | None = None,
) -> dict:
    """Builds and signs a 1.0-fruit artifact (isolated prototype helper)."""
    _require_cryptography()
    if fruit_type not in FRUIT_TYPES:
        raise FruitValidationError(
            f"fruit_type must be one of: {', '.join(FRUIT_TYPES)}"
        )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise FruitValidationError("Expected an Ed25519PrivateKey")

    check_anti_poisoning(payload)

    pub_b64 = author_pubkey_ed25519 or public_key_to_base64(private_key.public_key())
    _decode_b64(pub_b64, 32, "author_pubkey_ed25519")

    created = created_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload_bytes = canonical_payload_bytes(payload)
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    signature = sign_bytes(payload_bytes, private_key)

    if fruit_id is None:
        seed = f"{fruit_type}|{created}|{pub_b64}|{payload_sha}".encode("utf-8")
        fruit_id = "fruit-" + hashlib.sha256(seed).hexdigest()[:32]
    if not isinstance(fruit_id, str) or not fruit_id.strip():
        raise FruitValidationError("fruit_id must be a non-empty string")

    fruit = {
        "schema_version": SCHEMA_VERSION,
        "fruit_id": fruit_id,
        "fruit_type": fruit_type,
        "created_at_utc": created,
        "author_pubkey_ed25519": pub_b64,
        "payload_sha256": payload_sha,
        "signature_ed25519": signature,
        "payload": payload,
    }
    validate_fruit_schema(fruit)
    return fruit


def verify_fruit(
    fruit: dict,
    *,
    nomes_proprios: list[str] | None = None,
) -> bool:
    """Fail-closed verification of schema, anti-poisoning, payload hash and Ed25519 signature."""
    validate_fruit_schema(fruit)
    check_anti_poisoning(fruit["payload"], nomes_proprios=nomes_proprios)

    payload_bytes = canonical_payload_bytes(fruit["payload"])
    expected_hash = hashlib.sha256(payload_bytes).hexdigest()
    if fruit["payload_sha256"].lower() != expected_hash:
        raise FruitValidationError("payload_sha256 does not match canonical payload")

    _require_cryptography()
    public_key = public_key_from_base64(fruit["author_pubkey_ed25519"])
    if not verify_bytes(payload_bytes, fruit["signature_ed25519"], public_key):
        raise FruitValidationError("Invalid Ed25519 signature")
    return True


def import_fruit(
    fruit_path: str | Path,
    quarantine_dir: str | Path,
    expected_pubkey_b64: str | None = None,
    *,
    nomes_proprios: list[str] | None = None,
) -> dict:
    """Safely imports a The Fruit artifact into quarantine after rigorous verification.

    - Validates schema, Ed25519 signature, and anti-poisoning.
    - Optionally enforces expected author pubkey (fail-closed on mismatch).
    - Deposits package into quarantine_dir/<fruit_id>.lngf without overwriting duplicates.
    - Never writes to brain_publico/ or docs/the-three/.
    """
    path = Path(fruit_path)
    if not path.is_file():
        raise FruitValidationError(f"Fruit file not found: {path}")

    try:
        fruit = load_strict_json(path.read_text(encoding="utf-8"))
    except FruitValidationError:
        raise
    except Exception as exc:
        raise FruitValidationError(f"Unable to read fruit file: {exc}") from exc

    verify_fruit(fruit, nomes_proprios=nomes_proprios)

    if expected_pubkey_b64 is not None:
        _decode_b64(expected_pubkey_b64, 32, "expected_pubkey_b64")
        if expected_pubkey_b64 != fruit.get("author_pubkey_ed25519"):
            raise FruitValidationError("Author pubkey does not match expected pubkey")

    q_dir = Path(quarantine_dir)
    q_dir.mkdir(parents=True, exist_ok=True)
    q_root = q_dir.resolve()

    fruit_id = _validate_fruit_id(fruit.get("fruit_id"))
    target_path = (q_dir / f"{fruit_id}.lngf").resolve()
    if target_path.parent != q_root:
        raise FruitValidationError(
            "Invalid fruit_id: target path escapes quarantine directory"
        )

    try:
        target_fh = open(target_path, "x", encoding="utf-8")
    except FileExistsError as exc:
        raise FruitValidationError(
            f"Fruit package already exists in quarantine: {fruit_id}"
        ) from exc

    try:
        with target_fh:
            json.dump(fruit, target_fh, ensure_ascii=False, indent=2, allow_nan=False)
            target_fh.flush()
            os.fsync(target_fh.fileno())
    except Exception:
        try:
            target_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "fruit_id": fruit_id,
        "fruit_type": fruit.get("fruit_type"),
        "quarantine_path": str(target_path),
    }


# Convenient aliases for callers/tests.
validate_fruit = verify_fruit
build_fruit = export_fruit

