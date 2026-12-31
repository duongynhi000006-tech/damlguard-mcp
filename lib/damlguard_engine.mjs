// Pure Web-Standard JS (zero Node runtime globals or built-in imports).
// DamlGuard-MCP v1.0.0 Core Verification Engines (30 Deterministic Rules):
//  1. Canton Sub-Transaction Privacy Projection & Mediator Verifier (PRIV-01..06)
//  2. Alpend Money Market & ONE Synchronized Settlement Verifier (ALP-01..08)
//  3. 16-Rule Daml Smart-Contract Static Security Auditor + OASIS SARIF 2.1.0 (DAML-01..16)

import {
  NUMERIC10_SCALE,
  BPS_DENOM,
  MAX_LEDGER_TIME_SKEW_MS,
  DEFAULT_MAX_ORACLE_AGE_SEC,
  DEFAULT_MAX_ORACLE_DEV_BPS,
  computeCantonMerkleRoot,
  inspectCantonPartyId,
  isValidSynchronizerId,
  isValidContractId,
  parseNumeric10,
  formatNumeric10
} from "./damlguard_crypto.mjs";

export const PRIV_RULES = [
  {
    id: "PRIV-01",
    severity: "CRITICAL",
    title: "Signatory or observer missing from Canton view informees or invalid PartyId format",
    remediation: "Project every signatory and observer into the view informees using canonical hint::1220<sha256> PartyIds."
  },
  {
    id: "PRIV-02",
    severity: "CRITICAL",
    title: "Sub-transaction confidentiality breach: private Alpend position fields leaked to unauthorized observer",
    remediation: "Restrict sensitive collateral/debt view payloads strictly to authorized borrower, lender, and pool informees."
  },
  {
    id: "PRIV-03",
    severity: "CRITICAL",
    title: "Daml authorization violation: Create missing signatory consent or Exercise missing controller authority",
    remediation: "Ensure act_as + parent authority covers all Create signatories and Exercise controllers."
  },
  {
    id: "PRIV-04",
    severity: "HIGH",
    title: "Invalid synchronizer_id or mediator confirmation quorum below threshold",
    remediation: "Use canonical synchronizer::1220<sha256> IDs and collect >= threshold distinct confirming participants."
  },
  {
    id: "PRIV-05",
    severity: "HIGH",
    title: "Canton ledger_effective_time skew (> 60s) or non-positive deduplication window",
    remediation: "Keep |ledger_effective_time_ms - submission_time_ms| <= 60000 ms and deduplication_ttl_sec > 0."
  },
  {
    id: "PRIV-06",
    severity: "MEDIUM",
    title: "Missing or mismatched 0x00/0x01 domain-separated Canton view Merkle custody root",
    remediation: "Pin exact CANTON_VIEW_V1/CANTON_NODE_V1 Merkle root for verifiable audit receipts."
  }
];

export const ALP_RULES = [
  {
    id: "ALP-01",
    severity: "CRITICAL",
    title: "Exact Numeric 10 (10^10) principal/ONE settlement conservation violation",
    remediation: "Balance sum(debits_n10) == sum(credits_n10) + protocol_fee_n10 per asset without rounding drift."
  },
  {
    id: "ALP-02",
    severity: "CRITICAL",
    title: "Alpend borrower health factor < 1.0 or unsafe LTV >= liquidation_threshold_bps",
    remediation: "Enforce HF = (collateral * liq_threshold_bps) / (debt * 10000) >= 1.0 and ltv_bps < liq_threshold_bps <= 9500."
  },
  {
    id: "ALP-03",
    severity: "HIGH",
    title: "Liquidation close_factor_bps (> 5000 on solvent-edge) or liquidation_bonus_bps (> 1500) out of bounds",
    remediation: "Cap liquidation_bonus_bps <= 1500 and close_factor_bps <= 5000 unless HF < 0.95."
  },
  {
    id: "ALP-04",
    severity: "HIGH",
    title: "Alpend pool utilization > 100% or invalid reserve_factor / kinked rate curve parameters",
    remediation: "Maintain total_borrowed <= total_supplied, reserve_factor_bps <= 3000, and monotonic kinked slopes."
  },
  {
    id: "ALP-05",
    severity: "HIGH",
    title: "Stale oracle price feed (> max_oracle_age_sec) or spot-vs-TWAP deviation exceeding threshold",
    remediation: "Reject valuations older than 300s or diverging > 500 bps from TWAP reference."
  },
  {
    id: "ALP-06",
    severity: "CRITICAL",
    title: "Decentralization Manager governance action missing multi-node threshold quorum (>= 2 distinct validators)",
    remediation: "Require threshold >= 2 and >= threshold distinct valid Canton validator signers (zero single-admin key)."
  },
  {
    id: "ALP-07",
    severity: "CRITICAL",
    title: "ONE stable settlement asset reserve backing invariant violated (reserves < total_supply)",
    remediation: "Maintain reserves_n10 >= total_one_supply_n10 across every ONE mint/burn settlement."
  },
  {
    id: "ALP-08",
    severity: "MEDIUM",
    title: "Missing or mismatched Alpend synchronized settlement Merkle custody root",
    remediation: "Pin exact 0x00/0x01 Merkle root over sorted settlement legs, positions, and governance attestations."
  }
];

export const DAML_RULES = [
  {
    id: "DAML-01",
    severity: "CRITICAL",
    category: "template-invariant",
    title: "Financial Daml template missing 'ensure' positive-amount/bounds invariant clause",
    remediation: "Add an explicit 'ensure amount > 0.0' invariant on every vault, credit, or settlement template."
  },
  {
    id: "DAML-02",
    severity: "CRITICAL",
    category: "authorization-model",
    title: "Unilateral signatory/controller pattern creating unconsented obligation on counterparty",
    remediation: "Use propose-accept workflows so both obligated parties explicitly authorize as signatories."
  },
  {
    id: "DAML-03",
    severity: "CRITICAL",
    category: "double-spend-replay",
    title: "nonconsuming choice mutates debt, mints ONE, or transfers value without archiving state",
    remediation: "Use consuming choices for state transitions or enforce strictly consumed nonce/state guards."
  },
  {
    id: "DAML-04",
    severity: "CRITICAL",
    category: "input-validation",
    title: "Choice missing assertMsg / assert positive amount check on value argument",
    remediation: "Validate 'assertMsg \"Positive amount required\" (amount > 0.0)' at choice entry."
  },
  {
    id: "DAML-05",
    severity: "CRITICAL",
    category: "canton-privacy",
    title: "Broad or public observer list exposes confidential Alpend borrower collateral/credit fields",
    remediation: "Remove publicObserver/allParticipants from credit position templates; restrict to strict counterparties."
  },
  {
    id: "DAML-06",
    severity: "CRITICAL",
    category: "governance-quorum",
    title: "Protocol parameter update choice lacks Decentralization Manager multi-party threshold check",
    remediation: "Verify 'assertMsg \"Quorum not met\" (length (dedup approvers) >= threshold && threshold >= 2)'."
  },
  {
    id: "DAML-07",
    severity: "HIGH",
    category: "numeric-precision",
    title: "Division-before-multiplication precision truncation ((a / b) * c) on Daml Decimal / Numeric 10",
    remediation: "Multiply numerator terms before dividing ((a * c) / b) to preserve 10-decimal precision."
  },
  {
    id: "DAML-08",
    severity: "HIGH",
    category: "oracle-safety",
    title: "Hardcoded oracle price or valuation choice missing getTime freshness check",
    remediation: "Read timestamp via getTime and enforce oracle staleness bounds before collateral valuation."
  },
  {
    id: "DAML-09",
    severity: "HIGH",
    category: "liquidation-safety",
    title: "Collateral liquidation or seizure choice lacks health-factor default guard (< 1.0)",
    remediation: "Assert borrower healthFactor < 1.0 before permitting liquidation seizure."
  },
  {
    id: "DAML-10",
    severity: "HIGH",
    category: "contract-key",
    title: "Contract key definition missing maintainer aligned with template signatory",
    remediation: "Bind contract key maintainer strictly to a template signatory."
  },
  {
    id: "DAML-11",
    severity: "MEDIUM",
    category: "view-dos",
    title: "Unbounded mapA/forA over caller-supplied list risks Canton transaction view-size DoS",
    remediation: "Assert explicit length cap (e.g., length items <= 64) before iterating with mapA/forA."
  },
  {
    id: "DAML-12",
    severity: "HIGH",
    category: "replay-expiry",
    title: "Credit/settlement proposal choice missing getTime <= expiresAt deadline check",
    remediation: "Verify 'now <- getTime; assertMsg \"Expired\" (now <= expiresAt)' before executing settlement."
  },
  {
    id: "DAML-13",
    severity: "MEDIUM",
    category: "error-handling",
    title: "Silent fromOptional 0.0 fallback masks missing oracle price or collateral record",
    remediation: "Fail closed with assertMsg / abort when mandatory pricing or position data is None."
  },
  {
    id: "DAML-14",
    severity: "MEDIUM",
    category: "portability",
    title: "Hardcoded literal Canton PartyId string embedded in template logic",
    remediation: "Pass Party references via template fields or governance config rather than hardcoded ::1220 literals."
  },
  {
    id: "DAML-15",
    severity: "MEDIUM",
    category: "cip56-interface",
    title: "Tokenized settlement/vault template missing Daml interface instance view declaration",
    remediation: "Implement explicit 'interface instance <AssetInterface> for <Template> where view = ...'."
  },
  {
    id: "DAML-16",
    severity: "MEDIUM",
    category: "auditability",
    title: "Critical liquidation/mint/parameter choice lacks explicit SettlementReceipt or AuditEvent creation",
    remediation: "Create an immutable SettlementReceipt / AuditEvent record for synchronized compliance tracking."
  }
];

export const ALL_RULES = [...DAML_RULES, ...PRIV_RULES, ...ALP_RULES];

function ruleLookup(list, id) {
  return list.find((r) => r.id === id) || { id, severity: "MEDIUM", title: id, remediation: "" };
}

function scoreFindings(findings) {
  const weights = { CRITICAL: 20, HIGH: 12, MEDIUM: 6 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 6), 0);
  return Math.max(0, 100 - penalty);
}

// =========================================================================
// ENGINE 1: Canton Sub-Transaction Privacy Projection Verifier (PRIV-01..06)
// =========================================================================
export function verifyCantonPrivacy(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];
  const addFinding = (id, detail) => {
    const meta = ruleLookup(PRIV_RULES, id);
    findings.push({ rule_id: id, severity: meta.severity, title: meta.title, detail, remediation: meta.remediation });
  };

  const views = Array.isArray(b.views) ? b.views : [];
  const actAs = Array.isArray(b.act_as) ? b.act_as : [];
  const confirmations = Array.isArray(b.confirmations) ? b.confirmations : [];
  const quorumThreshold = Number(b.quorum_threshold ?? 2);
  const letMs = Number(b.ledger_effective_time_ms ?? 0);
  const subMs = Number(b.submission_time_ms ?? 0);
  const dedupSec = Number(b.deduplication_ttl_sec ?? 0);

  let priv01Bad = false;
  let priv02Bad = false;
  let priv03Bad = false;
  const merkleLeaves = [];

  for (let i = 0; i < views.length; i += 1) {
    const v = views[i] || {};
    const cid = String(v.contract_id || "");
    const sigs = Array.isArray(v.signatories) ? v.signatories : [];
    const obs = Array.isArray(v.observers) ? v.observers : [];
    const informees = Array.isArray(v.informees) ? v.informees : [];
    const controllers = Array.isArray(v.controllers) ? v.controllers : [];
    const action = String(v.action || "Exercise");
    const sensitive = Boolean(v.contains_confidential_position);
    const leakedTo = Array.isArray(v.projected_to_non_informees) ? v.projected_to_non_informees : [];
    const allowedSet = new Set([...sigs, ...obs]);
    const informeeSet = new Set(informees);

    if (!isValidContractId(cid)) priv01Bad = true;
    for (const p of [...sigs, ...obs, ...informees, ...controllers]) {
      if (!inspectCantonPartyId(p).valid) priv01Bad = true;
    }
    for (const p of allowedSet) {
      if (!informeeSet.has(p)) priv01Bad = true;
    }

    if (leakedTo.length > 0) priv02Bad = true;
    if (sensitive) {
      for (const p of informees) {
        if (!allowedSet.has(p) || /public|broadcast|wildcard/i.test(String(p))) {
          priv02Bad = true;
        }
      }
    }

    const authSet = new Set([...actAs, ...(Array.isArray(v.parent_authorizers) ? v.parent_authorizers : [])]);
    if (action === "Create") {
      if (sigs.length === 0 || sigs.some((s) => !authSet.has(s))) priv03Bad = true;
    } else {
      if (controllers.length === 0 || controllers.some((c) => !authSet.has(c))) priv03Bad = true;
    }

    merkleLeaves.push(
      `view|${cid}|${action}|sigs=${[...sigs].sort().join(",")}|obs=${[...obs].sort().join(",")}|inf=${[...informees].sort().join(",")}`
    );
  }

  if (views.length === 0 || priv01Bad) {
    addFinding("PRIV-01", "Invalid ContractId/PartyId or signatory/observer omitted from Canton view informees");
  }
  if (priv02Bad) {
    addFinding("PRIV-02", "Confidential Alpend position view projected to unauthorized or public non-informee party");
  }
  if (priv03Bad) {
    addFinding("PRIV-03", "Missing signatory consent on Create or missing controller authority on Exercise");
  }

  const validConfirmers = new Set();
  for (const c of confirmations) {
    if (c && c.approved === true && inspectCantonPartyId(c.participant_party).valid) {
      validConfirmers.add(c.participant_party);
    }
  }
  if (!isValidSynchronizerId(b.synchronizer_id) || quorumThreshold < 2 || validConfirmers.size < quorumThreshold) {
    addFinding(
      "PRIV-04",
      `Synchronizer valid=${isValidSynchronizerId(b.synchronizer_id)}, valid_confirmers=${validConfirmers.size}, threshold=${quorumThreshold}`
    );
  }

  const skewMs = Math.abs(letMs - subMs);
  if (!Number.isFinite(skewMs) || skewMs > MAX_LEDGER_TIME_SKEW_MS || !Number.isFinite(dedupSec) || dedupSec <= 0) {
    addFinding("PRIV-05", `skew_ms=${skewMs} (max ${MAX_LEDGER_TIME_SKEW_MS}), deduplication_ttl_sec=${dedupSec}`);
  }

  merkleLeaves.push(`sync|${String(b.synchronizer_id || "")}|quorum=${quorumThreshold}|let=${letMs}|sub=${subMs}`);
  const merkleRoot = computeCantonMerkleRoot(merkleLeaves);
  const expectedRoot = b.expected_merkle_root ? String(b.expected_merkle_root).toLowerCase() : null;
  if (!expectedRoot || expectedRoot !== merkleRoot) {
    addFinding("PRIV-06", `expected=${expectedRoot || "missing"} computed=${merkleRoot}`);
  }

  return {
    tool: "damlguard_verify_canton_privacy",
    schema_version: "1.0.0",
    passed: findings.length === 0,
    score: scoreFindings(findings),
    finding_count: findings.length,
    views_checked: views.length,
    valid_confirmations: validConfirmers.size,
    ledger_time_skew_ms: skewMs,
    merkle_root_sha256: merkleRoot,
    merkle_pin_matched: expectedRoot === merkleRoot,
    findings
  };
}

// =========================================================================
// ENGINE 2: Alpend Money Market & ONE Settlement Verifier (ALP-01..08)
// =========================================================================
export function verifyAlpendSettlement(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];
  const addFinding = (id, detail) => {
    const meta = ruleLookup(ALP_RULES, id);
    findings.push({ rule_id: id, severity: meta.severity, title: meta.title, detail, remediation: meta.remediation });
  };

  const legs = Array.isArray(b.settlement_legs) ? b.settlement_legs : [];
  const feesByAsset = b.protocol_fees_by_asset && typeof b.protocol_fees_by_asset === "object" ? b.protocol_fees_by_asset : {};
  const merkleLeaves = [];

  // ALP-01: Exact Numeric 10 conservation per asset
  const debitSums = new Map();
  const creditSums = new Map();
  let alp01Bad = legs.length === 0;
  for (const leg of legs) {
    const asset = String(leg?.asset || "");
    const side = String(leg?.side || "");
    const amt = parseNumeric10(leg?.amount_n10);
    if (!asset || amt === null || amt < 0n) {
      alp01Bad = true;
      continue;
    }
    if (side === "debit") {
      debitSums.set(asset, (debitSums.get(asset) || 0n) + amt);
    } else if (side === "credit") {
      creditSums.set(asset, (creditSums.get(asset) || 0n) + amt);
    } else {
      alp01Bad = true;
    }
    merkleLeaves.push(`leg|${asset}|${side}|${String(leg?.party || "")}|${amt.toString()}`);
  }
  const allAssets = new Set([...debitSums.keys(), ...creditSums.keys(), ...Object.keys(feesByAsset)]);
  for (const asset of [...allAssets].sort()) {
    const d = debitSums.get(asset) || 0n;
    const c = creditSums.get(asset) || 0n;
    const f = parseNumeric10(feesByAsset[asset] ?? "0");
    if (f === null || f < 0n || d !== c + f) {
      alp01Bad = true;
    }
  }
  if (alp01Bad) {
    addFinding("ALP-01", "Exact Numeric 10 debit != credit + protocol_fee across synchronized settlement legs");
  }

  // ALP-02: Collateralization & Health Factor Solvency
  const pos = b.borrower_position && typeof b.borrower_position === "object" ? b.borrower_position : {};
  const colVal = parseNumeric10(pos.collateral_value_usd_n10);
  const debtVal = parseNumeric10(pos.debt_value_usd_n10);
  const ltvBps = BigInt(pos.ltv_bps ?? 0);
  const liqThreshBps = BigInt(pos.liquidation_threshold_bps ?? 0);
  let healthFactorScaled = 0n;
  let alp02Bad = false;
  if (colVal === null || debtVal === null || colVal <= 0n || debtVal <= 0n) {
    alp02Bad = true;
  } else {
    healthFactorScaled = (colVal * liqThreshBps * NUMERIC10_SCALE) / (debtVal * BPS_DENOM);
    if (ltvBps <= 0n || ltvBps >= liqThreshBps || liqThreshBps > 9500n) alp02Bad = true;
    if (!pos.is_liquidation_event && healthFactorScaled < NUMERIC10_SCALE) alp02Bad = true;
    merkleLeaves.push(`pos|col=${colVal.toString()}|debt=${debtVal.toString()}|ltv=${ltvBps}|lt=${liqThreshBps}`);
  }
  if (alp02Bad) {
    addFinding("ALP-02", `health_factor=${formatNumeric10(healthFactorScaled)}, ltv_bps=${ltvBps}, liq_threshold_bps=${liqThreshBps}`);
  }

  // ALP-03: Liquidation Bonus & Close-Factor Bounds
  const liq = b.liquidation_params && typeof b.liquidation_params === "object" ? b.liquidation_params : {};
  const closeFactorBps = BigInt(liq.close_factor_bps ?? 0);
  const liqBonusBps = BigInt(liq.liquidation_bonus_bps ?? 0);
  const allowFullClose = healthFactorScaled > 0n && healthFactorScaled < 9500000000n;
  if (
    liqBonusBps < 0n ||
    liqBonusBps > 1500n ||
    closeFactorBps <= 0n ||
    closeFactorBps > 10000n ||
    (!allowFullClose && closeFactorBps > 5000n)
  ) {
    addFinding("ALP-03", `close_factor_bps=${closeFactorBps}, liquidation_bonus_bps=${liqBonusBps}`);
  }

  // ALP-04: Pool Utilization & Kinked Rate Curve
  const pool = b.pool_state && typeof b.pool_state === "object" ? b.pool_state : {};
  const supplied = parseNumeric10(pool.total_supplied_n10);
  const borrowed = parseNumeric10(pool.total_borrowed_n10);
  const resFactorBps = BigInt(pool.reserve_factor_bps ?? 0);
  const baseRateBps = BigInt(pool.base_rate_bps ?? 0);
  const slope1Bps = BigInt(pool.slope1_bps ?? 0);
  const slope2Bps = BigInt(pool.slope2_bps ?? 0);
  const kinkBps = BigInt(pool.kink_utilization_bps ?? 0);
  let utilScaled = 0n;
  let alp04Bad = false;
  if (supplied === null || borrowed === null || supplied <= 0n || borrowed < 0n || borrowed > supplied) {
    alp04Bad = true;
  } else {
    utilScaled = (borrowed * NUMERIC10_SCALE) / supplied;
    if (resFactorBps < 0n || resFactorBps > 3000n || kinkBps <= 0n || kinkBps >= 10000n || baseRateBps < 0n || slope1Bps <= 0n || slope2Bps < slope1Bps) {
      alp04Bad = true;
    }
    merkleLeaves.push(`pool|sup=${supplied.toString()}|bor=${borrowed.toString()}|rf=${resFactorBps}|kink=${kinkBps}`);
  }
  if (alp04Bad) {
    addFinding("ALP-04", `utilization=${formatNumeric10(utilScaled)}, reserve_factor_bps=${resFactorBps}`);
  }

  // ALP-05: Oracle Freshness & Spot-vs-TWAP Deviation
  const orc = b.oracle_attestation && typeof b.oracle_attestation === "object" ? b.oracle_attestation : {};
  const spot = parseNumeric10(orc.spot_price_usd_n10);
  const twap = parseNumeric10(orc.twap_price_usd_n10);
  const ageSec = Number(orc.age_sec ?? 999999);
  const maxAge = Number(orc.max_age_sec ?? DEFAULT_MAX_ORACLE_AGE_SEC);
  const maxDevBps = BigInt(orc.max_deviation_bps ?? DEFAULT_MAX_ORACLE_DEV_BPS);
  let devBps = 0n;
  let alp05Bad = false;
  if (spot === null || twap === null || spot <= 0n || twap <= 0n || !Number.isFinite(ageSec) || ageSec < 0 || ageSec > maxAge) {
    alp05Bad = true;
  } else {
    const diff = spot >= twap ? spot - twap : twap - spot;
    devBps = (diff * BPS_DENOM) / twap;
    if (devBps > maxDevBps) alp05Bad = true;
    merkleLeaves.push(`oracle|spot=${spot.toString()}|twap=${twap.toString()}|age=${ageSec}`);
  }
  if (alp05Bad) {
    addFinding("ALP-05", `oracle age_sec=${ageSec} (max ${maxAge}), deviation_bps=${devBps} (max ${maxDevBps})`);
  }

  // ALP-06: Decentralization Manager Threshold Quorum (>= 2 distinct valid Canton validators)
  const gov = b.decentralization_manager && typeof b.decentralization_manager === "object" ? b.decentralization_manager : {};
  const govThresh = Number(gov.threshold ?? 0);
  const govSigners = Array.isArray(gov.validator_approvals) ? gov.validator_approvals : [];
  const validGov = new Set();
  for (const s of govSigners) {
    if (inspectCantonPartyId(s).valid) validGov.add(s);
  }
  if (govThresh < 2 || validGov.size < govThresh) {
    addFinding("ALP-06", `threshold=${govThresh}, distinct_valid_validators=${validGov.size} (requires >= 2 and >= threshold)`);
  }
  merkleLeaves.push(`gov|thresh=${govThresh}|signers=${[...validGov].sort().join(",")}`);

  // ALP-07: ONE Settlement Asset Reserve Backing Invariant
  const one = b.one_settlement_rail && typeof b.one_settlement_rail === "object" ? b.one_settlement_rail : {};
  const oneReserves = parseNumeric10(one.reserves_usd_n10);
  const oneSupply = parseNumeric10(one.total_one_supply_n10);
  if (oneReserves === null || oneSupply === null || oneSupply < 0n || oneReserves < oneSupply) {
    addFinding("ALP-07", `ONE reserves=${one.reserves_usd_n10} < total_supply=${one.total_one_supply_n10}`);
  } else {
    merkleLeaves.push(`one|res=${oneReserves.toString()}|sup=${oneSupply.toString()}`);
  }

  // ALP-08: Domain-Separated Merkle Custody Root
  const merkleRoot = computeCantonMerkleRoot(merkleLeaves);
  const expectedRoot = b.expected_merkle_root ? String(b.expected_merkle_root).toLowerCase() : null;
  if (!expectedRoot || expectedRoot !== merkleRoot) {
    addFinding("ALP-08", `expected=${expectedRoot || "missing"} computed=${merkleRoot}`);
  }

  return {
    tool: "damlguard_verify_alpend_settlement",
    schema_version: "1.0.0",
    passed: findings.length === 0,
    score: scoreFindings(findings),
    finding_count: findings.length,
    health_factor_n10: formatNumeric10(healthFactorScaled),
    pool_utilization_n10: formatNumeric10(utilScaled),
    oracle_deviation_bps: Number(devBps),
    gov_valid_validators: validGov.size,
    merkle_root_sha256: merkleRoot,
    merkle_pin_matched: expectedRoot === merkleRoot,
    findings
  };
}

// =========================================================================
// ENGINE 3: 16-Rule Daml Static Security Auditor + OASIS SARIF 2.1.0
// =========================================================================
export function stripDamlCommentsPreservingStrings(source) {
  const s = String(source ?? "");
  let out = "";
  let i = 0;
  const n = s.length;
  let inString = false;
  let blockDepth = 0;
  while (i < n) {
    const ch = s[i];
    const nxt = i + 1 < n ? s[i + 1] : "";
    if (blockDepth > 0) {
      if (ch === "{" && nxt === "-") {
        blockDepth += 1;
        out += "  ";
        i += 2;
      } else if (ch === "-" && nxt === "}") {
        blockDepth -= 1;
        out += "  ";
        i += 2;
      } else {
        out += ch === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += s[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "-" && nxt === "-") {
      while (i < n && s[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }
    if (ch === "{" && nxt === "-") {
      blockDepth = 1;
      out += "  ";
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function lineNumberAt(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i += 1) {
    if (text[i] === "\n") line += 1;
  }
  return line;
}

export function auditDamlContract(source, filename = "Contract.daml") {
  const clean = stripDamlCommentsPreservingStrings(source);
  const findings = [];
  const pushHit = (ruleId, matchIdx, snippet) => {
    const meta = ruleLookup(DAML_RULES, ruleId);
    findings.push({
      rule_id: ruleId,
      severity: meta.severity,
      category: meta.category,
      title: meta.title,
      line: lineNumberAt(clean, matchIdx),
      snippet: String(snippet).trim().slice(0, 110),
      remediation: meta.remediation
    });
  };

  // DAML-01: Financial template missing ensure clause
  const tplMatch = /\btemplate\s+[A-Z][A-Za-z0-9_]*\b/.exec(clean);
  if (tplMatch && /\b(amount|principal|collateral|debt|balance|supply)\s*:\s*(Decimal|Numeric\s+10)\b/.test(clean) && !/\bensure\b/.test(clean)) {
    pushHit("DAML-01", tplMatch.index, tplMatch[0]);
  }

  // DAML-02: Unilateral signatory/controller creating unconsented obligation
  const unilat = /\bcreate\s+[A-Za-z0-9_]*(?:Obligation|Debt|Loan|Position)\b/.exec(clean);
  if (unilat && /\bsignatory\s+[a-z][A-Za-z0-9_]*\s*\n/.test(clean) && !/\bpropose|Proposal|accept|coSignatory|signatory\s+[a-z][A-Za-z0-9_]*\s*,/.test(clean)) {
    pushHit("DAML-02", unilat.index, unilat[0]);
  }

  // DAML-03: nonconsuming choice mutating/minting/creating debt or ONE
  const nonc = /\bnonconsuming\s+choice\s+[A-Za-z0-9_]+[\s\S]{0,800}?\b(create\s+[A-Za-z0-9_]*(?:One|Debt|Loan|Mint|Transfer|Obligation)[A-Za-z0-9_]*|exercise\s+[A-Za-z0-9_]+\s+Mint)\b/.exec(clean);
  if (nonc) {
    pushHit("DAML-03", nonc.index, nonc[0].split("\n")[0]);
  }

  // DAML-04: choice with numeric value arg missing assert/assertMsg > 0
  const chMatch = /\bchoice\s+[A-Za-z0-9_]+\s*:\s*[^\n]+\n[\s\S]{0,160}?\b(?:amount|borrowAmount|mintAmount|repayAmount)\s*:\s*(?:Decimal|Numeric\s+10)\b/.exec(clean);
  if (chMatch && !/\bassert(?:Msg)?\b[^\n]*>\s*0(?:\.0)?\b/.test(clean)) {
    pushHit("DAML-04", chMatch.index, chMatch[0].split("\n")[0]);
  }

  // DAML-05: Broad/public observer leaking confidential Alpend fields
  const pubObs = /\bobserver\s+[^\n]*(?:publicObserver|allParticipants|publicParty|broadcastList)\b/.exec(clean);
  if (pubObs) {
    pushHit("DAML-05", pubObs.index, pubObs[0]);
  }

  // DAML-06: Admin parameter update choice missing Decentralization Manager quorum check
  const admMatch = /\bchoice\s+(?:UpdateRateCurve|SetCollateralFactor|PauseProtocol|UpdateParams)\b/.exec(clean);
  if (admMatch && !/\blength\b[^\n]*>=\s*(?:threshold|quorum)\b/.test(clean)) {
    pushHit("DAML-06", admMatch.index, admMatch[0]);
  }

  // DAML-07: Division-before-multiplication precision loss ((a / b) * c)
  const divMul = /\([^()\n]+\/[^()\n]+\)\s*\*/.exec(clean);
  if (divMul) {
    pushHit("DAML-07", divMul.index, divMul[0]);
  }

  // DAML-08: Hardcoded oracle price or missing getTime freshness check
  const orcHard = /\b(?:oraclePrice|collateralPrice|markPrice)\s*=\s*\d+(?:\.\d+)?\b/.exec(clean);
  if (orcHard && !/\bgetTime\b/.test(clean)) {
    pushHit("DAML-08", orcHard.index, orcHard[0]);
  }

  // DAML-09: Liquidation choice missing healthFactor < 1.0 default guard
  const liqCh = /\bchoice\s+(?:Liquidate|SeizeCollateral)\b/.exec(clean);
  if (liqCh && !/\bhealthFactor\s*<\s*1\.0\b|\bhf\s*<\s*1\.0\b/.test(clean)) {
    pushHit("DAML-09", liqCh.index, liqCh[0]);
  }

  // DAML-10: contract key missing maintainer keyword
  const keyMatch = /\bkey\s+[^\n]+:\s*[^\n]+/.exec(clean);
  if (keyMatch && !/\bmaintainer\s+/.test(clean)) {
    pushHit("DAML-10", keyMatch.index, keyMatch[0]);
  }

  // DAML-11: Unbounded mapA/forA without list length cap
  const loopMatch = /\b(?:mapA|forA|mapA_|forA_)\b/.exec(clean);
  if (loopMatch && !/\blength\s+[A-Za-z0-9_]+\s*<=\s*\d+/.test(clean)) {
    pushHit("DAML-11", loopMatch.index, loopMatch[0]);
  }

  // DAML-12: Settlement/credit offer missing getTime <= expiresAt/deadline check
  const propMatch = /\bchoice\s+(?:ExecuteSettlement|AcceptCreditOffer|SettleSwap)\b/.exec(clean);
  if (propMatch && !/\b(?:now|currentTime)\s*<=\s*(?:expiresAt|deadline)\b/.test(clean)) {
    pushHit("DAML-12", propMatch.index, propMatch[0]);
  }

  // DAML-13: Silent fromOptional 0.0 masking missing price/collateral
  const optMatch = /\bfromOptional\s+0(?:\.0)?\b/.exec(clean);
  if (optMatch) {
    pushHit("DAML-13", optMatch.index, optMatch[0]);
  }

  // DAML-14: Hardcoded literal Canton PartyId string (::1220...)
  const hardParty = /"[A-Za-z0-9_-]+::1220[0-9a-f]{16,64}"/.exec(clean);
  if (hardParty) {
    pushHit("DAML-14", hardParty.index, hardParty[0]);
  }

  // DAML-15: Tokenized settlement/vault template missing interface instance view
  if (tplMatch && /[A-Za-z0-9_]*(?:OneToken|Vault|CreditPool|SettlementAsset)\b/.test(clean) && !/\binterface\s+instance\b/.test(clean)) {
    pushHit("DAML-15", tplMatch.index, tplMatch[0]);
  }

  // DAML-16: Critical liquidation/mint/admin choice without SettlementReceipt/AuditEvent creation
  const critCh = /\bchoice\s+(?:Liquidate|MintOne|UpdateRateCurve|ExecuteSettlement)\b/.exec(clean);
  if (critCh && !/\bcreate\s+(?:SettlementReceipt|AuditEvent|LiquidationReceipt)\b/.test(clean)) {
    pushHit("DAML-16", critCh.index, critCh[0]);
  }

  findings.sort((a, b) => a.rule_id.localeCompare(b.rule_id));
  return {
    tool: "damlguard_audit_contract",
    schema_version: "1.0.0",
    file: filename,
    score: scoreFindings(findings),
    passed: findings.length === 0,
    finding_count: findings.length,
    findings
  };
}

export function toSarif(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "DamlGuard-MCP",
            version: "1.0.0",
            informationUri: "https://damlguard-mcp.pages.dev",
            rules: DAML_RULES.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              defaultConfiguration: {
                level: r.severity === "CRITICAL" || r.severity === "HIGH" ? "error" : "warning"
              }
            }))
          }
        },
        results: (auditResult.findings || []).map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: `${f.title}: ${f.snippet}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.file || "Contract.daml" },
                region: { startLine: f.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
}
