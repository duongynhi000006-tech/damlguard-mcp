#!/usr/bin/env python3
"""Pure Python 3.10+ stdlib mirror of DamlGuard-MCP v1.0.0 Verification Engines
(PRIV-01..06, ALP-01..08, DAML-01..16). Bit-exact parity with Web-Standard JS core."""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from damlguard_crypto import (
    BPS_DENOM,
    DEFAULT_MAX_ORACLE_AGE_SEC,
    DEFAULT_MAX_ORACLE_DEV_BPS,
    MAX_LEDGER_TIME_SKEW_MS,
    NUMERIC10_SCALE,
    compute_canton_merkle_root,
    format_numeric10,
    inspect_canton_party_id,
    is_valid_contract_id,
    is_valid_synchronizer_id,
    parse_numeric10,
)

PRIV_SEVERITIES = {
    "PRIV-01": "CRITICAL",
    "PRIV-02": "CRITICAL",
    "PRIV-03": "CRITICAL",
    "PRIV-04": "HIGH",
    "PRIV-05": "HIGH",
    "PRIV-06": "MEDIUM",
}

ALP_SEVERITIES = {
    "ALP-01": "CRITICAL",
    "ALP-02": "CRITICAL",
    "ALP-03": "HIGH",
    "ALP-04": "HIGH",
    "ALP-05": "HIGH",
    "ALP-06": "CRITICAL",
    "ALP-07": "CRITICAL",
    "ALP-08": "MEDIUM",
}

DAML_SEVERITIES = {
    "DAML-01": "CRITICAL",
    "DAML-02": "CRITICAL",
    "DAML-03": "CRITICAL",
    "DAML-04": "CRITICAL",
    "DAML-05": "CRITICAL",
    "DAML-06": "CRITICAL",
    "DAML-07": "HIGH",
    "DAML-08": "HIGH",
    "DAML-09": "HIGH",
    "DAML-10": "HIGH",
    "DAML-11": "MEDIUM",
    "DAML-12": "HIGH",
    "DAML-13": "MEDIUM",
    "DAML-14": "MEDIUM",
    "DAML-15": "MEDIUM",
    "DAML-16": "MEDIUM",
}


def _score_findings(findings: Sequence[Dict[str, Any]]) -> int:
    weights = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}
    penalty = sum(weights.get(str(f.get("severity", "MEDIUM")), 6) for f in findings)
    return max(0, 100 - penalty)


def verify_canton_privacy(bundle: Dict[str, Any]) -> Dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: List[Dict[str, Any]] = []

    def add_finding(rule_id: str, detail: str) -> None:
        findings.append({"rule_id": rule_id, "severity": PRIV_SEVERITIES[rule_id], "detail": detail})

    views = b.get("views") if isinstance(b.get("views"), list) else []
    act_as = b.get("act_as") if isinstance(b.get("act_as"), list) else []
    confirmations = b.get("confirmations") if isinstance(b.get("confirmations"), list) else []
    quorum_threshold = int(b.get("quorum_threshold", 2))
    let_ms = int(b.get("ledger_effective_time_ms", 0))
    sub_ms = int(b.get("submission_time_ms", 0))
    dedup_sec = float(b.get("deduplication_ttl_sec", 0))

    priv01_bad = False
    priv02_bad = False
    priv03_bad = False
    merkle_leaves: List[str] = []

    for v in views:
        if not isinstance(v, dict):
            priv01_bad = True
            continue
        cid = str(v.get("contract_id", ""))
        sigs = v.get("signatories") if isinstance(v.get("signatories"), list) else []
        obs = v.get("observers") if isinstance(v.get("observers"), list) else []
        informees = v.get("informees") if isinstance(v.get("informees"), list) else []
        controllers = v.get("controllers") if isinstance(v.get("controllers"), list) else []
        action = str(v.get("action", "Exercise"))
        sensitive = bool(v.get("contains_confidential_position", False))
        leaked_to = v.get("projected_to_non_informees") if isinstance(v.get("projected_to_non_informees"), list) else []
        allowed_set = set(sigs) | set(obs)
        informee_set = set(informees)

        if not is_valid_contract_id(cid):
            priv01_bad = True
        for p in list(sigs) + list(obs) + list(informees) + list(controllers):
            if not inspect_canton_party_id(p)["valid"]:
                priv01_bad = True
        for p in allowed_set:
            if p not in informee_set:
                priv01_bad = True

        if leaked_to:
            priv02_bad = True
        if sensitive:
            for p in informees:
                if p not in allowed_set or re.search(r"public|broadcast|wildcard", str(p), re.I):
                    priv02_bad = True

        parent_auth = v.get("parent_authorizers") if isinstance(v.get("parent_authorizers"), list) else []
        auth_set = set(act_as) | set(parent_auth)
        if action == "Create":
            if not sigs or any(s not in auth_set for s in sigs):
                priv03_bad = True
        else:
            if not controllers or any(c not in auth_set for c in controllers):
                priv03_bad = True

        merkle_leaves.append(
            f"view|{cid}|{action}|sigs={','.join(sorted(sigs))}|obs={','.join(sorted(obs))}|inf={','.join(sorted(informees))}"
        )

    if not views or priv01_bad:
        add_finding("PRIV-01", "Invalid ContractId/PartyId or signatory/observer omitted from Canton view informees")
    if priv02_bad:
        add_finding("PRIV-02", "Confidential Alpend position view projected to unauthorized or public non-informee party")
    if priv03_bad:
        add_finding("PRIV-03", "Missing signatory consent on Create or missing controller authority on Exercise")

    valid_confirmers = set()
    for c in confirmations:
        if isinstance(c, dict) and c.get("approved") is True and inspect_canton_party_id(str(c.get("participant_party", "")))["valid"]:
            valid_confirmers.add(str(c["participant_party"]))
    if not is_valid_synchronizer_id(str(b.get("synchronizer_id", ""))) or quorum_threshold < 2 or len(valid_confirmers) < quorum_threshold:
        add_finding("PRIV-04", f"valid_confirmers={len(valid_confirmers)}, threshold={quorum_threshold}")

    skew_ms = abs(let_ms - sub_ms)
    if skew_ms > MAX_LEDGER_TIME_SKEW_MS or not math.isfinite(dedup_sec) or dedup_sec <= 0:
        add_finding("PRIV-05", f"skew_ms={skew_ms}, deduplication_ttl_sec={dedup_sec}")

    merkle_leaves.append(f"sync|{str(b.get('synchronizer_id', ''))}|quorum={quorum_threshold}|let={let_ms}|sub={sub_ms}")
    merkle_root = compute_canton_merkle_root(merkle_leaves)
    expected_root = str(b.get("expected_merkle_root", "")).lower() or None
    if not expected_root or expected_root != merkle_root:
        add_finding("PRIV-06", f"expected={expected_root or 'missing'} computed={merkle_root}")

    return {
        "tool": "damlguard_verify_canton_privacy",
        "schema_version": "1.0.0",
        "passed": len(findings) == 0,
        "score": _score_findings(findings),
        "finding_count": len(findings),
        "views_checked": len(views),
        "valid_confirmations": len(valid_confirmers),
        "ledger_time_skew_ms": skew_ms,
        "merkle_root_sha256": merkle_root,
        "merkle_pin_matched": expected_root == merkle_root,
        "findings": findings,
    }


def verify_alpend_settlement(bundle: Dict[str, Any]) -> Dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: List[Dict[str, Any]] = []

    def add_finding(rule_id: str, detail: str) -> None:
        findings.append({"rule_id": rule_id, "severity": ALP_SEVERITIES[rule_id], "detail": detail})

    legs = b.get("settlement_legs") if isinstance(b.get("settlement_legs"), list) else []
    fees_by_asset = b.get("protocol_fees_by_asset") if isinstance(b.get("protocol_fees_by_asset"), dict) else {}
    merkle_leaves: List[str] = []

    debit_sums: Dict[str, int] = {}
    credit_sums: Dict[str, int] = {}
    alp01_bad = len(legs) == 0
    for leg in legs:
        if not isinstance(leg, dict):
            alp01_bad = True
            continue
        asset = str(leg.get("asset", ""))
        side = str(leg.get("side", ""))
        amt = parse_numeric10(leg.get("amount_n10"))
        if not asset or amt is None or amt < 0:
            alp01_bad = True
            continue
        if side == "debit":
            debit_sums[asset] = debit_sums.get(asset, 0) + amt
        elif side == "credit":
            credit_sums[asset] = credit_sums.get(asset, 0) + amt
        else:
            alp01_bad = True
        merkle_leaves.append(f"leg|{asset}|{side}|{str(leg.get('party', ''))}|{amt}")

    all_assets = sorted(set(debit_sums.keys()) | set(credit_sums.keys()) | set(fees_by_asset.keys()))
    for asset in all_assets:
        d_val = debit_sums.get(asset, 0)
        c_val = credit_sums.get(asset, 0)
        f_val = parse_numeric10(fees_by_asset.get(asset, "0"))
        if f_val is None or f_val < 0 or d_val != c_val + f_val:
            alp01_bad = True
    if alp01_bad:
        add_finding("ALP-01", "Exact Numeric 10 debit != credit + protocol_fee across synchronized settlement legs")

    pos = b.get("borrower_position") if isinstance(b.get("borrower_position"), dict) else {}
    col_val = parse_numeric10(pos.get("collateral_value_usd_n10"))
    debt_val = parse_numeric10(pos.get("debt_value_usd_n10"))
    ltv_bps = int(pos.get("ltv_bps", 0))
    liq_thresh_bps = int(pos.get("liquidation_threshold_bps", 0))
    health_factor_scaled = 0
    alp02_bad = False
    if col_val is None or debt_val is None or col_val <= 0 or debt_val <= 0:
        alp02_bad = True
    else:
        health_factor_scaled = (col_val * liq_thresh_bps * NUMERIC10_SCALE) // (debt_val * BPS_DENOM)
        if ltv_bps <= 0 or ltv_bps >= liq_thresh_bps or liq_thresh_bps > 9500:
            alp02_bad = True
        if not pos.get("is_liquidation_event") and health_factor_scaled < NUMERIC10_SCALE:
            alp02_bad = True
        merkle_leaves.append(f"pos|col={col_val}|debt={debt_val}|ltv={ltv_bps}|lt={liq_thresh_bps}")
    if alp02_bad:
        add_finding("ALP-02", f"health_factor={format_numeric10(health_factor_scaled)}, ltv_bps={ltv_bps}, liq_threshold_bps={liq_thresh_bps}")

    liq = b.get("liquidation_params") if isinstance(b.get("liquidation_params"), dict) else {}
    close_factor_bps = int(liq.get("close_factor_bps", 0))
    liq_bonus_bps = int(liq.get("liquidation_bonus_bps", 0))
    allow_full_close = 0 < health_factor_scaled < 9_500_000_000
    if (
        liq_bonus_bps < 0
        or liq_bonus_bps > 1500
        or close_factor_bps <= 0
        or close_factor_bps > 10000
        or (not allow_full_close and close_factor_bps > 5000)
    ):
        add_finding("ALP-03", f"close_factor_bps={close_factor_bps}, liquidation_bonus_bps={liq_bonus_bps}")

    pool = b.get("pool_state") if isinstance(b.get("pool_state"), dict) else {}
    supplied = parse_numeric10(pool.get("total_supplied_n10"))
    borrowed = parse_numeric10(pool.get("total_borrowed_n10"))
    res_factor_bps = int(pool.get("reserve_factor_bps", 0))
    base_rate_bps = int(pool.get("base_rate_bps", 0))
    slope1_bps = int(pool.get("slope1_bps", 0))
    slope2_bps = int(pool.get("slope2_bps", 0))
    kink_bps = int(pool.get("kink_utilization_bps", 0))
    util_scaled = 0
    alp04_bad = False
    if supplied is None or borrowed is None or supplied <= 0 or borrowed < 0 or borrowed > supplied:
        alp04_bad = True
    else:
        util_scaled = (borrowed * NUMERIC10_SCALE) // supplied
        if res_factor_bps < 0 or res_factor_bps > 3000 or kink_bps <= 0 or kink_bps >= 10000 or base_rate_bps < 0 or slope1_bps <= 0 or slope2_bps < slope1_bps:
            alp04_bad = True
        merkle_leaves.append(f"pool|sup={supplied}|bor={borrowed}|rf={res_factor_bps}|kink={kink_bps}")
    if alp04_bad:
        add_finding("ALP-04", f"utilization={format_numeric10(util_scaled)}, reserve_factor_bps={res_factor_bps}")

    orc = b.get("oracle_attestation") if isinstance(b.get("oracle_attestation"), dict) else {}
    spot = parse_numeric10(orc.get("spot_price_usd_n10"))
    twap = parse_numeric10(orc.get("twap_price_usd_n10"))
    age_sec = float(orc.get("age_sec", 999999))
    max_age = float(orc.get("max_age_sec", DEFAULT_MAX_ORACLE_AGE_SEC))
    max_dev_bps = int(orc.get("max_deviation_bps", DEFAULT_MAX_ORACLE_DEV_BPS))
    dev_bps = 0
    alp05_bad = False
    if spot is None or twap is None or spot <= 0 or twap <= 0 or not math.isfinite(age_sec) or age_sec < 0 or age_sec > max_age:
        alp05_bad = True
    else:
        diff = abs(spot - twap)
        dev_bps = (diff * BPS_DENOM) // twap
        if dev_bps > max_dev_bps:
            alp05_bad = True
        age_str = str(int(age_sec)) if age_sec == int(age_sec) else str(age_sec)
        merkle_leaves.append(f"oracle|spot={spot}|twap={twap}|age={age_str}")
    if alp05_bad:
        add_finding("ALP-05", f"oracle age_sec={age_sec}, deviation_bps={dev_bps}")

    gov = b.get("decentralization_manager") if isinstance(b.get("decentralization_manager"), dict) else {}
    gov_thresh = int(gov.get("threshold", 0))
    gov_signers = gov.get("validator_approvals") if isinstance(gov.get("validator_approvals"), list) else []
    valid_gov = {str(s) for s in gov_signers if inspect_canton_party_id(str(s))["valid"]}
    if gov_thresh < 2 or len(valid_gov) < gov_thresh:
        add_finding("ALP-06", f"threshold={gov_thresh}, distinct_valid_validators={len(valid_gov)}")
    merkle_leaves.append(f"gov|thresh={gov_thresh}|signers={','.join(sorted(valid_gov))}")

    one = b.get("one_settlement_rail") if isinstance(b.get("one_settlement_rail"), dict) else {}
    one_reserves = parse_numeric10(one.get("reserves_usd_n10"))
    one_supply = parse_numeric10(one.get("total_one_supply_n10"))
    if one_reserves is None or one_supply is None or one_supply < 0 or one_reserves < one_supply:
        add_finding("ALP-07", "ONE reserves < total_one_supply")
    else:
        merkle_leaves.append(f"one|res={one_reserves}|sup={one_supply}")

    merkle_root = compute_canton_merkle_root(merkle_leaves)
    expected_root = str(b.get("expected_merkle_root", "")).lower() or None
    if not expected_root or expected_root != merkle_root:
        add_finding("ALP-08", f"expected={expected_root or 'missing'} computed={merkle_root}")

    return {
        "tool": "damlguard_verify_alpend_settlement",
        "schema_version": "1.0.0",
        "passed": len(findings) == 0,
        "score": _score_findings(findings),
        "finding_count": len(findings),
        "health_factor_n10": format_numeric10(health_factor_scaled),
        "pool_utilization_n10": format_numeric10(util_scaled),
        "oracle_deviation_bps": int(dev_bps),
        "gov_valid_validators": len(valid_gov),
        "merkle_root_sha256": merkle_root,
        "merkle_pin_matched": expected_root == merkle_root,
        "findings": findings,
    }


def strip_daml_comments(source: str) -> str:
    s = str(source or "")
    out: List[str] = []
    i = 0
    n = len(s)
    in_string = False
    block_depth = 0
    while i < n:
        ch = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "{" and nxt == "-":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and nxt == "}":
                block_depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "-" and nxt == "-":
            while i < n and s[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "{" and nxt == "-":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def audit_daml_contract(source: str, filename: str = "Contract.daml") -> Dict[str, Any]:
    clean = strip_daml_comments(source)
    findings: List[Dict[str, Any]] = []

    def push_hit(rule_id: str, idx: int, snippet: str) -> None:
        line_no = clean.count("\n", 0, idx) + 1
        findings.append({
            "rule_id": rule_id,
            "severity": DAML_SEVERITIES[rule_id],
            "line": line_no,
            "snippet": str(snippet).strip()[:110],
        })

    tpl = re.search(r"\btemplate\s+[A-Z][A-Za-z0-9_]*\b", clean)
    if tpl and re.search(r"\b(amount|principal|collateral|debt|balance|supply)\s*:\s*(Decimal|Numeric\s+10)\b", clean) and not re.search(r"\bensure\b", clean):
        push_hit("DAML-01", tpl.start(), tpl.group(0))

    unilat = re.search(r"\bcreate\s+[A-Za-z0-9_]*(?:Obligation|Debt|Loan|Position)\b", clean)
    if unilat and re.search(r"\bsignatory\s+[a-z][A-Za-z0-9_]*\s*\n", clean) and not re.search(r"\bpropose|Proposal|accept|coSignatory|signatory\s+[a-z][A-Za-z0-9_]*\s*,", clean):
        push_hit("DAML-02", unilat.start(), unilat.group(0))

    nonc = re.search(r"\bnonconsuming\s+choice\s+[A-Za-z0-9_]+[\s\S]{0,800}?\b(create\s+[A-Za-z0-9_]*(?:One|Debt|Loan|Mint|Transfer|Obligation)[A-Za-z0-9_]*|exercise\s+[A-Za-z0-9_]+\s+Mint)\b", clean)
    if nonc:
        push_hit("DAML-03", nonc.start(), nonc.group(0).split("\n")[0])

    ch = re.search(r"\bchoice\s+[A-Za-z0-9_]+\s*:\s*[^\n]+\n[\s\S]{0,160}?\b(?:amount|borrowAmount|mintAmount|repayAmount)\s*:\s*(?:Decimal|Numeric\s+10)\b", clean)
    if ch and not re.search(r"\bassert(?:Msg)?\b[^\n]*>\s*0(?:\.0)?\b", clean):
        push_hit("DAML-04", ch.start(), ch.group(0).split("\n")[0])

    checks: Sequence[Tuple[str, str, Optional[str]]] = (
        ("DAML-05", r"\bobserver\s+[^\n]*(?:publicObserver|allParticipants|publicParty|broadcastList)\b", None),
        ("DAML-06", r"\bchoice\s+(?:UpdateRateCurve|SetCollateralFactor|PauseProtocol|UpdateParams)\b", r"\blength\b[^\n]*>=\s*(?:threshold|quorum)\b"),
        ("DAML-07", r"\([^()\n]+\/[^()\n]+\)\s*\*", None),
        ("DAML-08", r"\b(?:oraclePrice|collateralPrice|markPrice)\s*=\s*\d+(?:\.\d+)?\b", r"\bgetTime\b"),
        ("DAML-09", r"\bchoice\s+(?:Liquidate|SeizeCollateral)\b", r"\bhealthFactor\s*<\s*1\.0\b|\bhf\s*<\s*1\.0\b"),
        ("DAML-10", r"\bkey\s+[^\n]+:\s*[^\n]+", r"\bmaintainer\s+"),
        ("DAML-11", r"\b(?:mapA|forA|mapA_|forA_)\b", r"\blength\s+[A-Za-z0-9_]+\s*<=\s*\d+"),
        ("DAML-12", r"\bchoice\s+(?:ExecuteSettlement|AcceptCreditOffer|SettleSwap)\b", r"\b(?:now|currentTime)\s*<=\s*(?:expiresAt|deadline)\b"),
        ("DAML-13", r"\bfromOptional\s+0(?:\.0)?\b", None),
        ("DAML-14", r'"[A-Za-z0-9_-]+::1220[0-9a-f]{16,64}"', None),
    )
    for rule_id, pat, neg_pat in checks:
        hit = re.search(pat, clean)
        if hit and (neg_pat is None or not re.search(neg_pat, clean)):
            push_hit(rule_id, hit.start(), hit.group(0))

    if tpl and re.search(r"[A-Za-z0-9_]*(?:OneToken|Vault|CreditPool|SettlementAsset)\b", clean) and not re.search(r"\binterface\s+instance\b", clean):
        push_hit("DAML-15", tpl.start(), tpl.group(0))

    crit = re.search(r"\bchoice\s+(?:Liquidate|MintOne|UpdateRateCurve|ExecuteSettlement)\b", clean)
    if crit and not re.search(r"\bcreate\s+(?:SettlementReceipt|AuditEvent|LiquidationReceipt)\b", clean):
        push_hit("DAML-16", crit.start(), crit.group(0))

    findings.sort(key=lambda item: item["rule_id"])
    return {
        "tool": "damlguard_audit_contract",
        "schema_version": "1.0.0",
        "file": filename,
        "score": _score_findings(findings),
        "passed": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: Sequence[str]) -> int:
    if not argv:
        sys.stderr.write("HOLD: provide --version, --audit <file.daml>, --privacy <json>, or --alpend <json>\n")
        return 3
    if argv[0] == "--version":
        sys.stdout.write("damlguard-python-engine 1.0.0\n")
        return 0
    if argv[0] == "--audit" and len(argv) == 2:
        p = Path(argv[1])
        sys.stdout.write(json.dumps(audit_daml_contract(p.read_text(encoding="utf-8"), p.name), indent=2) + "\n")
        return 0
    if argv[0] == "--privacy" and len(argv) == 2:
        data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        target = data.get("compliant", data)
        sys.stdout.write(json.dumps(verify_canton_privacy(target), indent=2) + "\n")
        return 0
    if argv[0] == "--alpend" and len(argv) == 2:
        data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        target = data.get("compliant", data)
        sys.stdout.write(json.dumps(verify_alpend_settlement(target), indent=2) + "\n")
        return 0
    sys.stderr.write(f"ERROR: invalid arguments: {list(argv)}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
