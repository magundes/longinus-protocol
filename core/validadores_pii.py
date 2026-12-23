"""Global PII and Crypto Validators — Longinus Protocol v2.7 (Loop 2A).

Pure Python 3.10+ (zero external dependencies). Provides validated detection and
redaction helpers for international PII, passport/MRZ, crypto addresses/secrets,
API keys/JWT/connection strings, and finance-anchored international currencies.
"""
from __future__ import annotations

import base64
import json
import re


def _so_digitos(valor: str) -> str:
    return re.sub(r"\D", "", valor)


_INVISIVEIS_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\x00]")


def normalizar_invisiveis(texto: str) -> str:
    return _INVISIVEIS_RE.sub("", texto)


def _luhn_valido_digitos(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    par = False
    for ch in reversed(digits):
        n = int(ch)
        if par:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        par = not par
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Singapore NRIC / FIN
# ---------------------------------------------------------------------------
_SG_NRIC_RE = re.compile(r"\b([STFGM])(\d{7})([A-Z])\b")
_SG_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
_SG_TABLES = {
    "S": "JZIHGFEDCBA",
    "T": "XWUTRQPNMLK",
    "F": "XWUTRQPNMLK",
    "G": "XWUTRQPNMLK",
    "M": "XWUTRQPNJLK",
}
_SG_OFFSETS = {"T": 4, "G": 4, "M": 3}
_SG_ANCHOR_RE = re.compile(r"(?i)\b(?:nric|fin)\b")


def _sg_nric_checksum_valido(prefix: str, digits: str, checksum: str) -> bool:
    if len(digits) != 7 or not digits.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(digits, _SG_WEIGHTS))
    total += _SG_OFFSETS.get(prefix, 0)
    table = _SG_TABLES.get(prefix)
    if not table:
        return False
    return table[total % 11] == checksum


# ---------------------------------------------------------------------------
# US SSN / EIN
# ---------------------------------------------------------------------------
_US_SSN_RE = re.compile(r"\b(\d{3})[\s-]+(\d{2})[\s-]+(\d{4})\b")
_US_EIN_RE = re.compile(r"\b\d{2}-\d{7}\b")
_US_EIN_ANCHOR_RE = re.compile(r"(?i)\b(?:ein|fein|tax\s*id)\b")


def _us_ssn_valido(area: str, group: str, serial: str) -> bool:
    a, g, s = int(area), int(group), int(serial)
    if a == 0 or a == 666 or (900 <= a <= 999):
        return False
    if g == 0 or s == 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Canada SIN
# ---------------------------------------------------------------------------
_CA_SIN_RE = re.compile(r"\b(\d{3})[\s-]?(\d{3})[\s-]?(\d{3})\b")


def _ca_sin_valido(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit():
        return False
    if digits.startswith("0") or digits.startswith("8"):
        return False
    return _luhn_valido_digitos(digits)


# ---------------------------------------------------------------------------
# EU / Global IBAN
# ---------------------------------------------------------------------------
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]){11,30}\b")


def iban_valido(valor: str) -> bool:
    d = re.sub(r"[\s-]", "", valor).upper()
    if len(d) < 15 or len(d) > 34:
        return False
    rearranged = d[4:] + d[:4]
    numeric = ""
    for ch in rearranged:
        if "A" <= ch <= "Z":
            numeric += str(ord(ch) - ord("A") + 10)
        elif "0" <= ch <= "9":
            numeric += ch
        else:
            return False
    try:
        return int(numeric) % 97 == 1
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Global E.164 / contextual phone
# ---------------------------------------------------------------------------
_PHONE_E164_RE = re.compile(r"(?<![\w+])\+[1-9](?:[\s.()\-]*\d){6,14}\b")
_PHONE_ANCHOR_RE = re.compile(r"(?i)\b(?:tel|phone|whatsapp|mobile|telefone|celular)\b")
_PHONE_LOCAL_RES = [
    re.compile(r"(?:\(\d{2,4}\)[\s.-]?)?\d{3,5}[\s.-]\d{4}\b"),
    re.compile(r"\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b"),
    re.compile(r"\b\d{2,4}[\s.-]\d{4,5}[\s.-]\d{4}\b"),
]


def _phone_e164_valido(raw: str) -> bool:
    digits = _so_digitos(raw)
    return 7 <= len(digits) <= 15 and raw.startswith("+")


# ---------------------------------------------------------------------------
# Passport / MRZ TD3
# ---------------------------------------------------------------------------
_MRZ_TD3_RE = re.compile(r"(?m)^P<[A-Z0-9<]{42}\r?\n[A-Z0-9<]{44}$")
_PASSPORT_LOOSE_RE = re.compile(r"\b[A-Z0-9]{6,9}\b")
_PASSPORT_ANCHOR_RE = re.compile(r"(?i)\b(?:passport|passaporte)\b")


def _mrz_check_digit(chars: str) -> str | None:
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(chars):
        if "0" <= ch <= "9":
            v = int(ch)
        elif "A" <= ch <= "Z":
            v = ord(ch) - ord("A") + 10
        elif ch == "<":
            v = 0
        else:
            return None
        total += v * weights[i % 3]
    return str(total % 10)


def _mrz_td3_valido(bloco: str) -> bool:
    linhas = bloco.splitlines()
    if len(linhas) != 2:
        return False
    l1, l2 = linhas[0], linhas[1]
    if len(l1) != 44 or len(l2) != 44:
        return False
    if not l1.startswith("P<"):
        return False
    cd1 = _mrz_check_digit(l2[0:9])
    cd2 = _mrz_check_digit(l2[13:19])
    cd3 = _mrz_check_digit(l2[21:27])
    cd4 = _mrz_check_digit(l2[28:42])
    if None in (cd1, cd2, cd3, cd4):
        return False
    if l2[9] != cd1 or l2[19] != cd2 or l2[27] != cd3:
        return False
    # Empty personal number: check digit at index 42 may be '0' or '<'.
    if not (set(l2[28:42]) == {"<"} and l2[42] == "<") and l2[42] != cd4:
        return False
    composto = l2[0:10] + l2[13:20] + l2[21:43]
    cd5 = _mrz_check_digit(composto)
    return cd5 is not None and l2[43] == cd5


def _passport_loose_valido(token: str) -> bool:
    if not (6 <= len(token) <= 9):
        return False
    return sum(ch.isdigit() for ch in token) >= 5


# ---------------------------------------------------------------------------
# Crypto patterns
# ---------------------------------------------------------------------------
_CRYPTO_EVM_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_CRYPTO_BTC_RE = re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})\b")
_CRYPTO_SOL_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
_CRYPTO_SOL_ANCHOR_RE = re.compile(r"(?i)\b(?:wallet|solana|sol|address|carteira)\b")
_CRYPTO_PRIVKEY_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?[a-fA-F0-9]{64}(?![0-9A-Fa-f])|\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b")
_CRYPTO_PRIVKEY_ANCHOR_RE = re.compile(r"(?i)\b(?:private\s*key|privkey|chave\s*privada|wallet)\b")
_CRYPTO_SEED_RE = re.compile(
    r"(?i)\b(?:seed\s*phrase|recovery\s*phrase|mnemonic|frase\s*de\s*recuperação)\b\s*[:\-]?\s*"
    r"((?:(?:[a-z]{3,10})\s+){23}[a-z]{3,10}|(?:(?:[a-z]{3,10})\s+){11}[a-z]{3,10})"
)

# ---------------------------------------------------------------------------
# JWT (decodable JSON header)
# ---------------------------------------------------------------------------
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")


def _jwt_valido(token: str) -> bool:
    partes = token.split(".")
    if len(partes) != 3:
        return False
    header_b64 = partes[0]
    padding = "=" * (-len(header_b64) % 4)
    try:
        dados = base64.urlsafe_b64decode((header_b64 + padding).encode("ascii"))
        header = json.loads(dados.decode("utf-8"))
    except Exception:
        return False
    return isinstance(header, dict) and "alg" in header


# ---------------------------------------------------------------------------
# International finance-anchored currencies
# ---------------------------------------------------------------------------
_CURRENCY_RE = re.compile(
    r"(?i)(?<![\w$])(?:US\$|R\$|S\$|USD|EUR|GBP|BRL|SGD|\$|€|£)\s*"
    r"(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)(?![\w])"
    r"|(?<![\w])(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s*"
    r"(?:US\$|R\$|S\$|USD|EUR|GBP|BRL|SGD|\$|€|£)(?![\w])"
)
_FINANCE_ANCHOR_RE = re.compile(
    r"(?i)\b(?:salary|salário|compensation|payroll|net\s*worth|bonus|balance|remuneração|renda|invoice)\b"
)


def _janela(texto: str, start: int, end: int, radius: int = 60) -> str:
    return texto[max(0, start - radius): min(len(texto), end + radius)]


def _coletar_matches(texto: str) -> list[tuple[int, int, str]]:
    """Collect validated spans for global PII, crypto and currency patterns."""
    matches: list[tuple[int, int, str]] = []

    # 1. MRZ TD3
    for m in _MRZ_TD3_RE.finditer(texto):
        if _mrz_td3_valido(m.group(0)):
            matches.append((m.start(), m.end(), "PASSPORT"))

    # 2. Loose passport with anchor
    if _PASSPORT_ANCHOR_RE.search(texto):
        for m in _PASSPORT_LOOSE_RE.finditer(texto):
            if _passport_loose_valido(m.group(0)) and _PASSPORT_ANCHOR_RE.search(_janela(texto, m.start(), m.end())):
                matches.append((m.start(), m.end(), "PASSPORT"))

    # 3. Singapore NRIC / FIN (checksum, plus label fallback for legacy compatibility)
    for m in _SG_NRIC_RE.finditer(texto):
        prefix, digits, checksum = m.groups()
        valido = _sg_nric_checksum_valido(prefix, digits, checksum)
        if not valido and _SG_ANCHOR_RE.search(texto[max(0, m.start() - 30):m.end()]):
            valido = True
        if valido:
            matches.append((m.start(), m.end(), "SG_NRIC"))

    # 4. US SSN
    for m in _US_SSN_RE.finditer(texto):
        area, group, serial = m.groups()
        if _us_ssn_valido(area, group, serial):
            matches.append((m.start(), m.end(), "US_SSN"))

    # 5. US EIN (contextual anchor required)
    for m in _US_EIN_RE.finditer(texto):
        if _US_EIN_ANCHOR_RE.search(_janela(texto, m.start(), m.end())):
            matches.append((m.start(), m.end(), "US_EIN"))

    # 6. Canada SIN
    for m in _CA_SIN_RE.finditer(texto):
        digits = "".join(m.groups())
        if _ca_sin_valido(digits):
            matches.append((m.start(), m.end(), "CA_SIN"))

    # 7. IBAN
    for m in _IBAN_RE.finditer(texto):
        if iban_valido(m.group(0)):
            matches.append((m.start(), m.end(), "IBAN"))

    # 8. E.164 phones (explicit +) and contextual local numbers
    for m in _PHONE_E164_RE.finditer(texto):
        if _phone_e164_valido(m.group(0)):
            matches.append((m.start(), m.end(), "PHONE_E164"))
    for line_match in re.finditer(r"(?m)^.*$", texto):
        line = line_match.group(0)
        if not _PHONE_ANCHOR_RE.search(line):
            continue
        base = line_match.start()
        for pat in _PHONE_LOCAL_RES:
            for m in pat.finditer(line):
                raw = m.group(0).strip()
                digits = _so_digitos(raw)
                if 9 <= len(digits) <= 15:
                    matches.append((base + m.start(), base + m.end(), "PHONE_E164"))

    # 9. Crypto EVM / BTC
    for m in _CRYPTO_EVM_RE.finditer(texto):
        matches.append((m.start(), m.end(), "CRYPTO_ADDR_EVM"))
    for m in _CRYPTO_BTC_RE.finditer(texto):
        matches.append((m.start(), m.end(), "CRYPTO_ADDR_BTC"))

    # 10. Solana (contextual anchor)
    if _CRYPTO_SOL_ANCHOR_RE.search(texto):
        for m in _CRYPTO_SOL_RE.finditer(texto):
            if _CRYPTO_SOL_ANCHOR_RE.search(_janela(texto, m.start(), m.end(), 80)):
                matches.append((m.start(), m.end(), "CRYPTO_ADDR_SOL"))

    # 11. Private key hex / WIF (contextual anchor)
    if _CRYPTO_PRIVKEY_ANCHOR_RE.search(texto):
        for m in _CRYPTO_PRIVKEY_RE.finditer(texto):
            if _CRYPTO_PRIVKEY_ANCHOR_RE.search(_janela(texto, m.start(), m.end(), 80)):
                matches.append((m.start(), m.end(), "CRYPTO_PRIVKEY"))

    # 12. BIP-39 seed phrase (contextual anchor)
    for m in _CRYPTO_SEED_RE.finditer(texto):
        matches.append((m.start(1), m.end(1), "CRYPTO_SEED"))

    # 13. JWT with decodable JSON header
    for m in _JWT_RE.finditer(texto):
        if _jwt_valido(m.group(0)):
            matches.append((m.start(), m.end(), "CREDENCIAL"))

    # 14. Finance-anchored currencies (same line)
    for line_match in re.finditer(r"(?m)^.*$", texto):
        line = line_match.group(0)
        if not _FINANCE_ANCHOR_RE.search(line):
            continue
        base = line_match.start()
        for m in _CURRENCY_RE.finditer(line):
            matches.append((base + m.start(), base + m.end(), "CURRENCY_FINANCIAL"))

    return matches


def _resolver_sobreposicoes(matches: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    # Priority: earlier start wins; on same start, longer match wins.
    ordered = sorted(matches, key=lambda x: (x[0], -(x[1] - x[0])))
    selecionados: list[tuple[int, int, str]] = []
    for item in ordered:
        s, e, _ = item
        if any(not (e <= ns or s >= ne) for ns, ne, _ in selecionados):
            continue
        selecionados.append(item)
    return selecionados


def detectar_tipos_globais(texto: str) -> list[str]:
    texto = normalizar_invisiveis(texto)
    selecionados = _resolver_sobreposicoes(_coletar_matches(texto))
    return sorted({cat for _, _, cat in selecionados})


def redigir_globais(texto: str) -> tuple[str, dict[str, int]]:
    texto = normalizar_invisiveis(texto)
    selecionados = _resolver_sobreposicoes(_coletar_matches(texto))
    if not selecionados:
        return texto, {}
    categorias: dict[str, int] = {}
    novo = texto
    for start, end, cat in sorted(selecionados, key=lambda x: x[0], reverse=True):
        novo = novo[:start] + f"[REDACTED:{cat}]" + novo[end:]
        categorias[cat] = categorias.get(cat, 0) + 1
    return novo, categorias
