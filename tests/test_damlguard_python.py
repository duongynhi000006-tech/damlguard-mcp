#!/usr/bin/env python3
"""Pure Python 3 stdlib unittest suite (13 tests) for DamlGuard-MCP v1.0.0."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
PY_DIR = STAGE_ROOT / "python"
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from damlguard_crypto import (
    compute_canton_merkle_root,
    domain_leaf_hash,
    domain_node_hash,
    format_numeric10,
    inspect_canton_party_id,
    is_valid_contract_id,
    is_valid_synchronizer_id,
    make_canton_party_id,
    parse_numeric10,
    sha256_hex,
)
from damlguard_engine import (
    audit_daml_contract,
    main as engine_main,
    verify_alpend_settlement,
    verify_canton_privacy,
)
from verify_cross_engine_parity import main as parity_main, run_parity_check


class TestDamlGuardPython(unittest.TestCase):
    def test_01_fips180_4_sha256_and_domain_merkle(self) -> None:
        self.assertEqual(sha256_hex("abc"), hashlib.sha256(b"abc").hexdigest())
        a = domain_leaf_hash("viewA")
        b = domain_leaf_hash("viewB")
        self.assertNotEqual(domain_leaf_hash(a + b), domain_node_hash(a, b))
        r1 = compute_canton_merkle_root(["b|1", "a|2", "c|3"])
        r2 = compute_canton_merkle_root(["c|3", "b|1", "a|2"])
        self.assertEqual(r1, r2)

    def test_02_canton_1220_party_and_numeric10_exact(self) -> None:
        p = make_canton_party_id("AlpendBorrower", "damlguard_synth_borrower_v1")
        self.assertEqual(p, "AlpendBorrower::1220ef2281d318f7e916ed5b39b2c47bc006dfb1446dbe04f439f345d4afd7356f31")
        info = inspect_canton_party_id(p)
        self.assertTrue(info["valid"])
        self.assertEqual(info["multihash_prefix"], "1220")
        self.assertEqual(info["namespace_shard_bucket"], 15)
        self.assertFalse(inspect_canton_party_id("bad-party")["valid"])
        self.assertTrue(is_valid_synchronizer_id("global-sync::1220" + "a" * 64))
        self.assertFalse(is_valid_synchronizer_id("bad-sync"))
        self.assertTrue(is_valid_contract_id("00" + "b" * 64))
        self.assertFalse(is_valid_contract_id("ff1234"))
        self.assertEqual(parse_numeric10("1.0000000001"), 10_000_000_001)
        self.assertEqual(format_numeric10(10_000_000_001), "1.0000000001")
        self.assertIsNone(parse_numeric10("1.12345678901"))

    def test_03_privacy_compliant_exact_merkle_and_broken_all6(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "canton_privacy_bundles.json").read_text(encoding="utf-8"))
        ok = verify_canton_privacy(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)
        self.assertEqual(
            ok["merkle_root_sha256"],
            "149ef9be62ac30ed51106f7c16d48933e5b208cf89c108637b1f0c182a435a39",
        )
        bad = verify_canton_privacy(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(sorted(f["rule_id"] for f in bad["findings"]), [f"PRIV-0{i}" for i in range(1, 7)])

    def test_04_privacy_single_field_mutations(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "canton_privacy_bundles.json").read_text(encoding="utf-8"))
        base = bundles["compliant"]

        m4 = json.loads(json.dumps(base))
        m4["quorum_threshold"] = 3
        self.assertIn("PRIV-04", [f["rule_id"] for f in verify_canton_privacy(m4)["findings"]])

        m5 = json.loads(json.dumps(base))
        m5["ledger_effective_time_ms"] = m5["submission_time_ms"] + 60001
        self.assertIn("PRIV-05", [f["rule_id"] for f in verify_canton_privacy(m5)["findings"]])

        m6 = json.loads(json.dumps(base))
        m6["expected_merkle_root"] = "2" + m6["expected_merkle_root"][1:]
        self.assertEqual([f["rule_id"] for f in verify_canton_privacy(m6)["findings"]], ["PRIV-06"])

    def test_05_alpend_compliant_exact_merkle_and_broken_all8(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "alpend_settlement_bundles.json").read_text(encoding="utf-8"))
        ok = verify_alpend_settlement(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)
        self.assertEqual(ok["health_factor_n10"], "1.4850000000")
        self.assertEqual(ok["pool_utilization_n10"], "0.6500000000")
        self.assertEqual(
            ok["merkle_root_sha256"],
            "60696044446822b58ab97b8b8a7c291b246312e02c316269be4371973f80af8a",
        )
        bad = verify_alpend_settlement(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(sorted(f["rule_id"] for f in bad["findings"]), [f"ALP-0{i}" for i in range(1, 9)])

    def test_06_alpend_single_field_mutations_numeric10_and_quorum(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "alpend_settlement_bundles.json").read_text(encoding="utf-8"))
        base = bundles["compliant"]

        # +10^-10 single-unit Numeric 10 inflation
        m1 = json.loads(json.dumps(base))
        m1["settlement_legs"][1]["amount_n10"] = "99900.0000000001"
        self.assertIn("ALP-01", [f["rule_id"] for f in verify_alpend_settlement(m1)["findings"]])

        # Decentralization Manager single-key admin blocked
        m6 = json.loads(json.dumps(base))
        m6["decentralization_manager"]["threshold"] = 1
        self.assertIn("ALP-06", [f["rule_id"] for f in verify_alpend_settlement(m6)["findings"]])

        # ONE reserve parity violated by 10^-10
        m7 = json.loads(json.dumps(base))
        m7["one_settlement_rail"]["reserves_usd_n10"] = "12449999.9999999999"
        self.assertIn("ALP-07", [f["rule_id"] for f in verify_alpend_settlement(m7)["findings"]])

        # Isolated 1-nibble Merkle pin tamper
        m8 = json.loads(json.dumps(base))
        m8["expected_merkle_root"] = "7" + m8["expected_merkle_root"][1:]
        self.assertEqual([f["rule_id"] for f in verify_alpend_settlement(m8)["findings"]], ["ALP-08"])

    def test_07_daml_auditor_vulnerable_all16(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_alpend_vault.daml").read_text(encoding="utf-8")
        res = audit_daml_contract(src, "vulnerable_alpend_vault.daml")
        self.assertEqual(res["finding_count"], 16)
        self.assertEqual(res["score"], 0)
        self.assertEqual([f["rule_id"] for f in res["findings"]], [f"DAML-{i:02d}" for i in range(1, 17)])

    def test_08_daml_auditor_hardened_zero_fp(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "hardened_alpend_vault.daml").read_text(encoding="utf-8")
        res = audit_daml_contract(src, "hardened_alpend_vault.daml")
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["score"], 100)

    def test_09_daml_auditor_nested_comment_trap_zero_fp(self) -> None:
        trap = """module Alpend.Trap where
-- template Fake with amount : Decimal
{-
  observer publicObserver
  nonconsuming choice MintOne : ()
  {- nested: let oraclePrice = 1.0; fromOptional 0.0 None -}
-}
template CleanNote
  with
    pool : Party
    label : Text
  where
    signatory pool
    ensure label /= ""
    interface instance NoteInterface for CleanNote where
      view = NoteView with owner = pool
"""
        res = audit_daml_contract(trap, "trap.daml")
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["score"], 100)

    def test_10_cross_engine_parity_runner(self) -> None:
        res = run_parity_check()
        self.assertTrue(res["ok"])
        self.assertEqual(res["party_bucket"], 15)
        self.assertEqual(
            res["privacy_compliant_merkle_root"],
            "149ef9be62ac30ed51106f7c16d48933e5b208cf89c108637b1f0c182a435a39",
        )
        self.assertEqual(
            res["alpend_compliant_merkle_root"],
            "60696044446822b58ab97b8b8a7c291b246312e02c316269be4371973f80af8a",
        )

    def test_11_python_cli_fail_closed_and_version(self) -> None:
        self.assertEqual(engine_main([]), 3)
        self.assertEqual(engine_main(["--unknown"]), 2)
        self.assertEqual(engine_main(["--version"]), 0)
        self.assertEqual(parity_main([]), 3)
        self.assertEqual(parity_main(["--unknown"]), 2)
        self.assertEqual(parity_main(["--version"]), 0)

    def test_12_palladium_portal_payload_13_fields_and_honeypot(self) -> None:
        payload = json.loads(
            (STAGE_ROOT / "manifests" / "palladium_canton_20k_portal_payload.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["portal_url"], "https://palladiumlabs.org/grant/")
        self.assertEqual(payload["submit_endpoint"], "https://palladiumlabs.org/.netlify/functions/submit-grant")
        self.assertEqual(len(payload["fields"]), 13)
        self.assertIn("bot-field", payload["honeypot_fields_must_stay_empty"])
        for f in payload["fields"]:
            self.assertTrue(f["required"])
            self.assertTrue(len(str(f["value"]).strip()) > 0, f["name"])
        self.assertEqual(payload["allocation_cc"], 200000)

    def test_13_synthetic_provenance_explicit_in_fixtures(self) -> None:
        for fn in ("canton_privacy_bundles.json", "alpend_settlement_bundles.json"):
            data = json.loads((STAGE_ROOT / "fixtures" / fn).read_text(encoding="utf-8"))
            for key in ("compliant", "broken"):
                self.assertTrue(data[key]["synthetic_calibration_fixture"])
                self.assertTrue(data[key]["not_live_canton_mainnet_tx"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
