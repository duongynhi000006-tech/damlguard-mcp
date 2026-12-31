#!/usr/bin/env python3
"""Cross-Engine Cryptographic, Privacy, Numeric 10 & Rule Parity Verifier (Python stdlib vs JS)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Sequence

from damlguard_crypto import inspect_canton_party_id, sha256_hex
from damlguard_engine import audit_daml_contract, verify_alpend_settlement, verify_canton_privacy

STAGE_ROOT = Path(__file__).resolve().parent.parent


def run_parity_check() -> Dict[str, Any]:
    priv = json.loads((STAGE_ROOT / "fixtures" / "canton_privacy_bundles.json").read_text(encoding="utf-8"))
    alp = json.loads((STAGE_ROOT / "fixtures" / "alpend_settlement_bundles.json").read_text(encoding="utf-8"))
    vuln = (STAGE_ROOT / "fixtures" / "vulnerable_alpend_vault.daml").read_text(encoding="utf-8")
    hard = (STAGE_ROOT / "fixtures" / "hardened_alpend_vault.daml").read_text(encoding="utf-8")

    pr_ok = verify_canton_privacy(priv["compliant"])
    pr_bad = verify_canton_privacy(priv["broken"])
    al_ok = verify_alpend_settlement(alp["compliant"])
    al_bad = verify_alpend_settlement(alp["broken"])
    av = audit_daml_contract(vuln, "vulnerable_alpend_vault.daml")
    ah = audit_daml_contract(hard, "hardened_alpend_vault.daml")
    party_info = inspect_canton_party_id(priv["compliant"]["act_as"][0])

    checks = {
        "sha256_abc_fips180_4": sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "party_valid_1220": party_info["valid"] is True and party_info["multihash_prefix"] == "1220",
        "privacy_compliant_passed": pr_ok["passed"] is True and pr_ok["score"] == 100,
        "privacy_broken_all6": pr_bad["passed"] is False and pr_bad["finding_count"] == 6,
        "alpend_compliant_passed": al_ok["passed"] is True and al_ok["score"] == 100,
        "alpend_broken_all8": al_bad["passed"] is False and al_bad["finding_count"] == 8,
        "daml_vuln_all16": av["finding_count"] == 16 and av["score"] == 0,
        "daml_hard_zero": ah["finding_count"] == 0 and ah["score"] == 100,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "party_bucket": party_info["namespace_shard_bucket"],
        "privacy_compliant_merkle_root": pr_ok["merkle_root_sha256"],
        "alpend_compliant_merkle_root": al_ok["merkle_root_sha256"],
        "alpend_health_factor_n10": al_ok["health_factor_n10"],
        "daml_vuln_rules": [f["rule_id"] for f in av["findings"]],
        "daml_hard_rules": [f["rule_id"] for f in ah["findings"]],
    }


def main(argv: Sequence[str]) -> int:
    if not argv:
        sys.stderr.write("HOLD: pass --verify-parity or --version\n")
        return 3
    if argv[0] == "--version":
        sys.stdout.write("damlguard-parity-verifier 1.0.0\n")
        return 0
    if argv[0] == "--verify-parity" and len(argv) == 1:
        res = run_parity_check()
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0 if res["ok"] else 1
    sys.stderr.write(f"ERROR: unsupported args {list(argv)}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
