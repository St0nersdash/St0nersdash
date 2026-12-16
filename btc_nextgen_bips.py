from __future__ import annotations

import datetime
import hashlib
import hmac
import re
import struct
from dataclasses import dataclass
from typing import Iterable

# ==============================================================================
# 0. SECP256K1, TAGGED HASHING, HKDF & BECH32M PRIMITIVES
# ==============================================================================

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
MAX_SCRIPT_ELEMENT_SIZE = 520

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HEADER_LINE_RE = re.compile(r"^\s*([A-Za-z0-9-]+):\s*(.+?)\s*$")
SPDX_SPLIT_RE = re.compile(r"\s+(?:OR|AND)\s+")

BIP3_VALID_STATUSES = frozenset({"Draft", "Complete", "Deployed", "Closed"})
BIP3_LEGACY_STATUSES = frozenset(
    {"Proposed", "Active", "Final", "Replaced", "Withdrawn", "Deferred", "Rejected"}
)
BIP3_VALID_LAYERS = frozenset(
    {"Consensus (soft fork)", "Consensus (hard fork)", "Peer Services", "API/RPC", "Applications"}
)
BIP3_VALID_TYPES = frozenset({"Specification", "Informational", "Process"})
BIP3_APPROVED_SPDX = frozenset(
    {"BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "MIT", "Apache-2.0", "GPL-2.0-or-later"}
)

Point = tuple[int, int] | None


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = sha256(tag.encode("utf-8"))
    return sha256(th + th + msg)


def hkdf_sha256_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_sha256_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF output length out of bounds.")
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def point_mul(p: Point, n: int) -> Point:
    n %= SECP256K1_N
    if p is None or n == 0:
        return None
    r: Point = None
    cur: Point = p
    for i in range(256):
        if (n >> i) & 1:
            r = point_add(r, cur)
        cur = point_add(cur, cur)
    return r


def compress_point(p: Point) -> bytes:
    if p is None:
        raise ValueError("Cannot serialize point at infinity.")
    prefix = b"\x02" if (p[1] & 1) == 0 else b"\x03"
    return prefix + p[0].to_bytes(32, "big")


def decompress_point(comp: bytes) -> tuple[int, int]:
    if len(comp) != 33 or comp[0] not in (2, 3):
        raise ValueError("Invalid 33-byte compressed SEC1 public key.")
    x = int.from_bytes(comp[1:], "big")
    if x >= SECP256K1_P:
        raise ValueError("X-coordinate outside field prime P.")
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if pow(y, 2, SECP256K1_P) != y_sq:
        raise ValueError("Point is not on secp256k1.")
    if (y & 1) != (comp[0] & 1):
        y = SECP256K1_P - y
    return (x, y)


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ValueError("Input value out of bit range.")
        acc = ((acc << frombits) | val) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Non-zero padding bits detected.")
    return ret


def bech32m_encode(hrp: str, version: int, payload: bytes, max_len: int = 90) -> str:
    if not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise ValueError("Invalid Bech32m HRP.")
    if not (0 <= version <= 31):
        raise ValueError("Version out of 5-bit range.")
    data = [version] + _convertbits(payload, 8, 5, pad=True)
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    encoded = hrp + "1" + "".join(BECH32_CHARSET[d] for d in (data + checksum))
    if len(encoded) > max_len:
        raise ValueError(f"Bech32m string exceeds max length {max_len}.")
    return encoded


def bech32m_decode(bech: str, max_len: int = 90) -> tuple[str, int, bytes]:
    if not bech or len(bech) > max_len:
        raise ValueError(f"Bech32m string length out of bounds (max {max_len}).")
    if any(ord(c) < 33 or ord(c) > 126 for c in bech):
        raise ValueError("Invalid ASCII character in Bech32m string.")
    if bech.lower() != bech and bech.upper() != bech:
        raise ValueError("Mixed-case Bech32m string forbidden.")
    bech_l = bech.lower()
    pos = bech_l.rfind("1")
    if pos < 1 or pos + 7 > len(bech_l):
        raise ValueError("Invalid Bech32m separator position.")
    hrp = bech_l[:pos]
    data_part = bech_l[pos + 1 :]
    if not all(c in BECH32_CHARSET for c in data_part):
        raise ValueError("Invalid character in Bech32m data part.")
    data = [BECH32_CHARSET.index(c) for c in data_part]
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != BECH32M_CONST:
        raise ValueError("Invalid Bech32m checksum.")
    version = data[0]
    payload = bytes(_convertbits(data[1:-6], 5, 8, pad=False))
    return hrp, version, payload


# ==============================================================================
# 1. BIP 3: GOVERNANCE & SPDX PREAMBLE AUDITOR (HARDENED)
# ==============================================================================

def audit_bip3_preamble(preamble_text: str) -> tuple[bool, list[str]]:
    """
    Validates BIP 3 headers with strict enforcement of:
      - 16 KiB input safety cap
      - Numeric BIP (> 0), Title, Author, and calendar-valid ISO-8601 Created date
      - Four-state BIP 3 lifecycle (rejecting legacy BIP 2 statuses)
      - Mandatory Layer on Specification BIPs
      - Approved SPDX license expressions
    """
    if not isinstance(preamble_text, str):
        return False, ["Preamble must be a string."]
    if len(preamble_text) > 16_384:
        return False, ["Preamble exceeds 16 KiB safety bound."]

    headers: dict[str, str] = {}
    for line in preamble_text.strip().splitlines():
        match = HEADER_LINE_RE.match(line)
        if match:
            key, value = match.group(1), match.group(2)
            if key in headers:
                return False, [f"Duplicate BIP header key '{key}'."]
            headers[key] = value

    violations: list[str] = []

    bip_num = headers.get("BIP", "")
    if not bip_num.isdigit() or int(bip_num) <= 0:
        violations.append("Missing or invalid numeric 'BIP' header.")

    if not headers.get("Title"):
        violations.append("Missing 'Title' header.")

    if not headers.get("Author"):
        violations.append("Missing 'Author' header.")

    created = headers.get("Created", "")
    if not ISO_DATE_RE.match(created):
        violations.append(f"Invalid or missing 'Created' ISO-8601 date: '{created}'.")
    else:
        try:
            datetime.date.fromisoformat(created)
        except ValueError:
            violations.append(f"Impossible calendar date in 'Created': '{created}'.")

    status = headers.get("Status", "")
    if status in BIP3_LEGACY_STATUSES:
        violations.append(f"Deprecated BIP 2 status '{status}' rejected under BIP 3.")
    elif status not in BIP3_VALID_STATUSES:
        violations.append(f"Invalid BIP 3 status '{status}'.")

    bip_type = headers.get("Type", "")
    if bip_type not in BIP3_VALID_TYPES:
        violations.append(f"Invalid BIP Type '{bip_type
