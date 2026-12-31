#!/usr/bin/env python3
"""Pure Python 3.10+ stdlib mirror of DamlGuard-MCP Canton cryptography,
Multihash 1220 PartyId/DomainId codec, exact Numeric 10 (10^10) arithmetic,
and domain-separated 0x00/0x01 Merkle trees. Zero third-party dependencies."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Optional, Sequence

NUMERIC10_SCALE = 10_000_000_000
BPS_DENOM = 10_000
CANTON_MULTIHASH_SHA256_PREFIX = "1220"
MAX_LEDGER_TIME_SKEW_MS = 60_000
DEFAULT_MAX_ORACLE_AGE_SEC = 300
DEFAULT_MAX_ORACLE_DEV_BPS = 500

LEAF_PREFIX = b"CANTON_VIEW_V1:"
NODE_PREFIX = b"CANTON_NODE_V1:"

_PARTY_HINT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SYNC_PREFIX_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FP_RE = re.compile(r"^1220[0-9a-f]{64}$")
_CID_RE = re.compile(r"^00[0-9a-f]{64}$")
_NUM10_RE = re.compile(r"^-?\d+(?:\.\d{1,10})?$")


def sha256_bytes(data: bytes | str) -> bytes:
    raw = data if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
    return hashlib.sha256(raw).digest()


def sha256_hex(data: bytes | str) -> str:
    return sha256_bytes(data).hex()


def domain_leaf_hash(payload: bytes | str) -> bytes:
    raw = payload if isinstance(payload, (bytes, bytearray)) else str(payload).encode("utf-8")
    return sha256_bytes(b"\x00" + LEAF_PREFIX + raw)


def domain_node_hash(left: bytes, right: bytes) -> bytes:
    return sha256_bytes(b"\x01" + NODE_PREFIX + left + right)


def compute_canton_merkle_root(leaves: Sequence[str]) -> str:
    sorted_items = sorted(str(x) for x in (leaves or []))
    if not sorted_items:
        return domain_leaf_hash("EMPTY_CANTON_MERKLE").hex()
    level = [domain_leaf_hash(item) for item in sorted_items]
    while len(level) > 1:
        nxt = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            nxt.append(domain_node_hash(left, right))
        level = nxt
    return level[0].hex()


def derive_canton_fingerprint(seed_label: str) -> str:
    return CANTON_MULTIHASH_SHA256_PREFIX + sha256_hex("CANTON_NAMESPACE_V1:" + str(seed_label))


def make_canton_party_id(hint: str, seed_label: str) -> str:
    return f"{hint}::{derive_canton_fingerprint(seed_label)}"


def inspect_canton_party_id(party_id: str) -> Dict[str, Any]:
    raw = str(party_id or "").strip()
    parts = raw.split("::")
    if len(parts) != 2:
        return {
            "valid": False,
            "party_id": raw,
            "error": "Canton PartyId must follow <hint>::<1220-fingerprint> format",
        }
    hint, fp = parts
    if not _PARTY_HINT_RE.match(hint):
        return {
            "valid": False,
            "party_id": raw,
            "error": "Invalid PartyId hint (expected 1..64 ASCII alphanumeric/underscore/hyphen chars)",
        }
    if not _FP_RE.match(fp):
        return {
            "valid": False,
            "party_id": raw,
            "error": "Invalid Canton namespace fingerprint (expected 1220 multihash prefix + 64 lowercase hex)",
        }
    digest_hex = fp[4:]
    bucket = int(digest_hex[:2], 16) % 16
    return {
        "valid": True,
        "party_id": raw,
        "hint": hint,
        "multihash_prefix": CANTON_MULTIHASH_SHA256_PREFIX,
        "hash_algorithm": "sha2-256",
        "fingerprint": fp,
        "digest_hex": digest_hex,
        "namespace_shard_bucket": bucket,
    }


def is_valid_synchronizer_id(sync_id: str) -> bool:
    raw = str(sync_id or "").strip()
    parts = raw.split("::")
    if len(parts) != 2:
        return False
    return bool(_SYNC_PREFIX_RE.match(parts[0]) and _FP_RE.match(parts[1]))


def is_valid_contract_id(cid: str) -> bool:
    return bool(_CID_RE.match(str(cid or "").strip()))


def parse_numeric10(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    s = str(val if val is not None else "").strip()
    if not _NUM10_RE.match(s):
        return None
    neg = s.startswith("-")
    body = s[1:] if neg else s
    if "." in body:
        whole, frac = body.split(".", 1)
    else:
        whole, frac = body, ""
    frac_padded = frac.ljust(10, "0")
    abs_val = int(whole) * NUMERIC10_SCALE + int(frac_padded)
    return -abs_val if neg else abs_val


def format_numeric10(scaled_int: int) -> str:
    n = int(scaled_int)
    neg = n < 0
    abs_val = -n if neg else n
    whole = abs_val // NUMERIC10_SCALE
    frac = str(abs_val % NUMERIC10_SCALE).rjust(10, "0")
    return f"{'-' if neg else ''}{whole}.{frac}"
