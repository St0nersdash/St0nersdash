from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# ==============================================================================
# 0. CONSTANTS, CRYPTO PRIMITIVES & SECRET SCRUBBER
# ==============================================================================

GENESIS_HASH_ANCHOR = "0" * 64
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
SENSITIVE_KEY_RE = re.compile(r"(priv|secret|seed|mnemonic|token|pass|bearer|cookie|xprv)", re.IGNORECASE)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

BIP3_VALID_STATUSES = frozenset({"Draft", "Complete", "Deployed", "Closed"})
BIP3_LEGACY_STATUSES = frozenset({"Proposed", "Active", "Final", "Replaced", "Withdrawn", "Deferred", "Rejected"})
BIP3_VALID_LAYERS = frozenset({"Consensus (soft fork)", "Consensus (hard fork)", "Peer Services", "API/RPC", "Applications"})
BIP3_VALID_TYPES = frozenset({"Specification", "Informational", "Process"})
BIP3_APPROVED_SPDX = frozenset({"BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "MIT", "Apache-2.0", "GPL-2.0-or-later"})

Point = tuple[int, int] | None


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = sha256(tag.encode("utf-8"))
    return sha256(th + th + msg)


def hkdf_sha256_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_sha256_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def compute_domain_merkle_root(leaf_payloads: list[bytes]) -> str:
    """RFC 6962 domain-separated SHA-256 Merkle root (0x00 leaves, 0x01 nodes)."""
    if not leaf_payloads:
        return sha256(b"").hex()
    level = [sha256(b"\x00" + item) for item in leaf_payloads]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()


def scrub_payload(obj: Any) -> Any:
    """Recursively redacts secret-bearing keys before writing to SQLite or manifests."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if SENSITIVE_KEY_RE.search(key_str):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = scrub_payload(v)
        return cleaned
    if isinstance(obj, list):
        return [scrub_payload(item) for item in obj]
    return obj


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def point_mul(p: Point, n: int) -> Point:
    r: Point = None
    for i in range(256):
        if (n >> i) & 1:
            r = point_add(r, p)
        p = point_add(p, p)
    return r


def compress_point(p: Point) -> bytes:
    if p is None:
        raise ValueError("Cannot serialize point at infinity.")
    return (b"\x02" if p[1] % 2 == 0 else b"\x03") + p[0].to_bytes(32, "big")


def decompress_point(comp: bytes) -> Point:
    if len(comp) != 33 or comp[0] not in (2, 3):
        raise ValueError("Invalid 33-byte compressed SEC1 public key.")
    x = int.from_bytes(comp[1:], "big")
    if x >= SECP256K1_P:
        raise ValueError("X-coordinate outside field prime P.")
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if pow(y, 2, SECP256K1_P) != y_sq:
        raise ValueError("Point not on secp256k1.")
    if (y & 1) != (comp[0] & 1):
        y = SECP256K1_P - y
    return (x, y)


# ==============================================================================
# 1. HARDENED PROTOCOL VERIFIERS (CLOSING BIP 324 / 352 / 431 / 3 GAPS)
# ==============================================================================

@dataclass(frozen=True)
class HardenedBip324Keys:
    ecdh_secret: bytes
    initiator_l: bytes
    initiator_p: bytes
    responder_l: bytes
    responder_p: bytes
    garbage_terminator_i: bytes
    garbage_terminator_r: bytes
    session_id: bytes


def derive_bip324_session_keys_hardened(
    x_shared: bytes,
    ellswift_initiator: bytes,
    ellswift_responder: bytes,
    network_magic: bytes = b"\xf9\xbe\xb4\xd9",
) -> HardenedBip324Keys:
    """
    BIP 324 compliant key derivation: binds both 64-byte ElligatorSwift public keys
    and the 32-byte x-only ECDH coordinate into the tagged ECDH secret before HKDF.
    """
    if len(x_shared) != 32 or len(ellswift_initiator) != 64 or len(ellswift_responder) != 64:
        raise ValueError("Invalid BIP 324 input lengths (expected 32B x_shared, 64B ellswift keys).")
    if len(network_magic) != 4:
        raise ValueError("network_magic must be exactly 4 bytes.")

    ecdh_secret = tagged_hash(
        "bip324_ellswift_xonly_ecdh",
        ellswift_initiator + ellswift_responder + x_shared,
    )
    prk = hkdf_sha256_extract(b"bitcoin_v2_shared_secret" + network_magic, ecdh_secret)
    garb = hkdf_sha256_expand(prk, b"garbage_terminators", 32)
    return HardenedBip324Keys(
        ecdh_secret=ecdh_secret,
        initiator_l=hkdf_sha256_expand(prk, b"initiator_L", 32),
        initiator_p=hkdf_sha256_expand(prk, b"initiator_P", 32),
        responder_l=hkdf_sha256_expand(prk, b"responder_L", 32),
        responder_p=hkdf_sha256_expand(prk, b"responder_P", 32),
        garbage_terminator_i=garb[:16],
        garbage_terminator_r=garb[16:32],
        session_id=hkdf_sha256_expand(prk, b"session_id", 32),
    )


def derive_silent_payment_output_key_hardened(
    input_privkeys: list[tuple[bytes, bool]],
    smallest_outpoint_wire: bytes,
    scan_pubkey_33: bytes,
    spend_pubkey_33: bytes,
    k: int = 0,
) -> bytes:
    """
    BIP 352 sender-side derivation with Taproot even-Y scalar negation and
    explicit zero-scalar guards on a_sum, input_hash, and t_k.
    Each item in input_privkeys is (privkey_32b, is_taproot_input).
    """
    if len(smallest_outpoint_wire) != 36:
        raise ValueError("smallest_outpoint_wire must be 36 bytes.")
    if not input_privkeys:
        raise ValueError("At least one eligible input private key is required.")
    if k < 0 or k > 0xFFFFFFFF:
        raise ValueError("Output counter k out of uint32 range.")

    scalars: list[int] = []
    for sk_bytes, is_taproot in input_privkeys:
        if len(sk_bytes) != 32:
            raise ValueError("Input private key must be 32 bytes.")
        d = int.from_bytes(sk_bytes, "big")
        if not (1 <= d < SECP256K1_N):
            raise ValueError("Input private key out of secp256k1 scalar range.")
        if is_taproot:
            pub = point_mul(SECP256K1_G, d)
            if pub is None:
                raise ValueError("Invalid Taproot input key.")
            if pub[1] & 1:
                d = SECP256K1_N - d
        scalars.append(d)

    a_sum = sum(scalars) % SECP256K1_N
    if a_sum == 0:
        raise ValueError("BIP 352 violation: sum of input scalars is zero.")

    a_point = point_mul(SECP256K1_G, a_sum)
    input_hash = int.from_bytes(
        tagged_hash("BIP0352/Inputs", smallest_outpoint_wire + compress_point(a_point)), "big"
    ) % SECP256K1_N
    if input_hash == 0:
        raise ValueError("BIP 352 violation: input_hash reduced to zero.")

    b_scan = decompress_point(scan_pubkey_33)
    b_spend = decompress_point(spend_pubkey_33)
    shared = point_mul(b_scan, (input_hash * a_sum) % SECP256K1_N)

    t_k = int.from_bytes(
        tagged_hash("BIP0352/SharedSecret", compress_point(shared) + struct.pack(">I", k)), "big"
    ) % SECP256K1_N
    if t_k == 0:
        raise ValueError("BIP 352 violation: tweak scalar t_k is zero.")

    p_k = point_add(b_spend, point_mul(SECP256K1_G, t_k))
    if p_k is None:
        raise ValueError("Derived Silent Payment point is at infinity.")
    return p_k[0].to_bytes(32, "big")


@dataclass(frozen=True)
class MempoolNode:
    txid: str
    version: int
    vsize: int
    unconfirmed_parents: tuple[str, ...] = ()
    unconfirmed_children: tuple[str, ...] = ()


def validate_truc_v3_hardened(tx: MempoolNode, mempool: dict[str, MempoolNode]) -> tuple[bool, str]:
    """BIP 431 TRUC v3 validator with positive-vsize and self-cycle guards."""
    if tx.vsize <= 0:
        return False, f"Invalid vsize {tx.vsize}: must be positive."
    if tx.txid in tx.unconfirmed_parents:
        return False, f"Topology cycle: tx {tx.txid} references itself as parent."

    if tx.version != 3:
        for pid in tx.unconfirmed_parents:
            if pid in mempool and mempool[pid].version == 3:
                return False, f"BIP 431 violation: non-v3 tx {tx.txid} cannot spend unconfirmed v3 parent {pid}."
        return True, "Non-v3 transaction passes TRUC boundary."

    if len(tx.unconfirmed_parents) > 1:
        return False, f"BIP 431 violation: v3 tx {tx.txid} has {len(tx.unconfirmed_parents)} parents (max 1)."
    if len(tx.unconfirmed_parents) == 0:
        if tx.vsize > 10_000:
            return False, f"BIP 431 violation: v3 parent vsize {tx.vsize} exceeds 10,000 vB."
        return True, "Valid v3 TRUC parent."

    parent_id = tx.unconfirmed_parents[0]
    parent = mempool.get(parent_id)
    if parent is None:
        return False, f"Missing unconfirmed parent {parent_id} in mempool view."
    if parent.version != 3:
        return False, f"BIP 431 violation: v3 child cannot spend non-v3 parent {parent_id}."
    if len(parent.unconfirmed_parents) > 0:
        return False, f"BIP 431 violation: v3 package depth exceeds 2 via parent {parent_id}."
    if any(cid != tx.txid for cid in parent.unconfirmed_children):
        return False, f"BIP 431 sibling conflict: parent {parent_id} already has an unconfirmed child."
    if tx.vsize > 1_000:
        return False, f"BIP 431 violation: v3 child vsize {tx.vsize} exceeds 1,000 vB."
    return True, "Valid v3 TRUC child."


def audit_bip3_preamble_hardened(preamble_text: str) -> tuple[bool, list[str]]:
    """Validates BIP 3 headers including Author and ISO-8601 Created date."""
    if len(preamble_text) > 16_384:
        return False, ["Preamble exceeds 16 KiB safety bound."]
    headers: dict[str, str] = {}
    for line in preamble_text.strip().splitlines():
        m = re.match(r"^\s*([A-Za-z0-9-]+):\s*(.+?)\s*$", line)
        if m:
            headers[m.group(1)] = m.group(2)

    violations: list[str] = []
    if not headers.get("BIP", "").isdigit() or int(headers["BIP"]) <= 0:
        violations.append("Missing or invalid numeric 'BIP' header.")
    if not headers.get("Title"):
        violations.append("Missing 'Title' header.")
    if not headers.get("Author"):
        violations.append("Missing 'Author' header.")
    created = headers.get("Created", "")
    if not ISO_DATE_RE.match(created):
        violations.append(f"Invalid or missing 'Created' ISO-8601 date: '{created}'.")

    status = headers.get("Status", "")
    if status in BIP3_LEGACY_STATUSES:
        violations.append(f"Deprecated BIP 2 status '{status}'.")
    elif status not in BIP3_VALID_STATUSES:
        violations.append(f"Invalid BIP 3 status '{status}'.")

    btype = headers.get("Type", "")
    if btype not in BIP3_VALID_TYPES:
        violations.append(f"Invalid Type '{btype}'.")
    if btype == "Specification" and headers.get("Layer", "") not in BIP3_VALID_LAYERS:
        violations.append("Specification BIP missing valid 'Layer'.")

    spdx = headers.get("License", "")
    if not spdx:
        violations.append("Missing mandatory SPDX 'License'.")
    else:
        tokens = [t.strip() for t in re.split(r"\s+(?:OR|AND)\s+", spdx)]
        if not all(t in BIP3_APPROVED_SPDX for t in tokens):
            violations.append(f"Unapproved SPDX expression '{spdx}'.")

    return (len(violations) == 0), violations


# ==============================================================================
# 2. ROOT BRAIN CONSTITUTIONAL ORCHESTRATOR (FWD_TASK + LEARN_TASK)
# ==============================================================================

@dataclass(frozen=True)
class ProtocolCheckSpec:
    invariant_id: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    description: str
    evaluator: Callable[[], tuple[bool, str]]


@dataclass(frozen=True)
class RootBrainCycleReport:
    verdict: str  # "PROMOTE_PASS" | "HALT_FAIL_CLOSED"
    passed_checks: int
    failed_checks: int
    open_critical_learn_tasks: tuple[str, ...]
    ledger_tip_seq_id: int
    ledger_merkle_root: str
    manifest_path: str | None
    sig_path: str | None


class RootBrainOrchestrator:
    """
    Fail-closed constitutional orchestrator unifying:
      - Append-only SQLite WAL hash-chain with BEGIN IMMEDIATE write locking
      - Forward Task (FWD_TASK) protocol & unit-test execution
      - Event-sourced Learn Task (LEARN_TASK) capture & regression gating
      - RFC 6962 Merkle manifest generation & detached GPG signing
    """

    def __init__(self, workspace_root: str | Path, db_path: str | Path):
        self.workspace_root = Path(workspace_root).resolve()
        self.db_path = Path(db_path).resolve()
        self._assert_within_workspace(self.db_path)

        # isolation_level=None enables explicit BEGIN IMMEDIATE transactions
        self.conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _assert_within_workspace(self, target: Path) -> Path:
        resolved = target.resolve()
        try:
            resolved.relative_to(self.workspace_root)
        except ValueError as exc:
            raise ValueError(f"Path containment violation: {resolved} escapes {self.workspace_root}") from exc
        return resolved

    def _init_schema(self) -> None:
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq_id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    event_type    TEXT NOT NULL,
                    payload_json  TEXT NOT NULL,
                    prev_hash     TEXT NOT NULL,
                    entry_hash    TEXT NOT NULL UNIQUE
                );
                """
            )
            self.conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_audit_update
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'SECURITY_VIOLATION: UPDATE forbidden on audit_events');
                END;
                """
            )
            self.conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'SECURITY_VIOLATION: DELETE forbidden on audit_events');
                END;
                """
            )
            self.conn.execute("COMMIT;")
        except Exception:
            self.conn.execute("ROLLBACK;")
            raise

    @staticmethod
    def _hash_row(seq_id: int, ts_utc: str, event_type: str, payload_json: str, prev_hash: str) -> str:
        raw = f"{seq_id}|{ts_utc}|{event_type}|{payload_json}|{prev_hash}".encode("utf-8")
        return sha256(raw).hex()

    def append_event(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        safe_payload = scrub_payload(payload)
        canonical = json.dumps(safe_payload, sort_keys=True, separators=(",", ":"))
        ts_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            tip = self.conn.execute(
                "SELECT seq_id, entry_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1;"
            ).fetchone()
            next_seq = 1 if tip is None else int(tip["seq_id"]) + 1
            prev_hash = GENESIS_HASH_ANCHOR if tip is None else str(tip["entry_hash"])
            entry_hash = self._hash_row(next_seq, ts_utc, event_type, canonical, prev_hash)
            self.conn.execute(
                """
                INSERT INTO audit_events (seq_id, timestamp_utc, event_type, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (next_seq, ts_utc, event_type, canonical, prev_hash, entry_hash),
            )
            self.conn.execute("COMMIT;")
        except Exception:
            self.conn.execute("ROLLBACK;")
            raise

        return {
            "seq_id": next_seq,
            "timestamp_utc": ts_utc,
            "event_type": event_type,
            "entry_hash": entry_hash,
        }

    def verify_constitution(self) -> tuple[int, str, dict[str, dict[str, Any]]]:
        """
        Verifies SQLite integrity, mandatory append-only triggers, and the full
        SHA-256 hash chain, returning (tip_seq_id, merkle_root, open_learn_tasks).
        """
        integrity = self.conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Constitutional halt: SQLite integrity_check failed ({integrity}).")

        triggers = {
            r["name"]
            for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_events';"
            ).fetchall()
        }
        required_triggers = {"prevent_audit_update", "prevent_audit_delete"}
        if not required_triggers.issubset(triggers):
            raise RuntimeError(f"Constitutional halt: missing immutability triggers {required_triggers - triggers}.")

        rows = self.conn.execute(
            "SELECT seq_id, timestamp_utc, event_type, payload_json, prev_hash, entry_hash "
            "FROM audit_events ORDER BY seq_id ASC;"
        ).fetchall()

        expected_prev = GENESIS_HASH_ANCHOR
        entry_hashes: list[bytes] = []
        open_learn_tasks: dict[str, dict[str, Any]] = {}

        for idx, r in enumerate(rows, start=1):
            if r["seq_id"] != idx:
                raise RuntimeError(f"Constitutional halt: seq_id gap at {idx}.")
            if not hmac.compare_digest(r["prev_hash"], expected_prev):
                raise RuntimeError(f"Constitutional halt: broken prev_hash link at seq_id={idx}.")

            recomputed = self._hash_row(
                r["seq_id"], r["timestamp_utc"], r["event_type"], r["payload_json"], r["prev_hash"]
            )
            if not hmac.compare_digest(recomputed, r["entry_hash"]):
                raise RuntimeError(f"Constitutional halt: payload tamper detected at seq_id={idx}.")

            expected_prev = r["entry_hash"]
            entry_hashes.append(r["entry_hash"].encode("as