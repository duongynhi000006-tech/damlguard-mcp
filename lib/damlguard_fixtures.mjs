// Pure Web-Standard JS (zero Node runtime globals or built-in imports).
// Synthetic offline calibration fixtures (not live Canton Network mainnet transactions or contracts).

import {
  deriveCantonFingerprint,
  makeCantonPartyId,
  sha256Hex
} from "./damlguard_crypto.mjs";

export const FIXTURE_PROVENANCE = {
  synthetic_calibration_fixture: true,
  not_live_canton_mainnet_tx: true,
  purpose: "Deterministic offline calibration and regression testing for DamlGuard-MCP v1.0.0"
};

export const SYNTH_BORROWER_PARTY = makeCantonPartyId("AlpendBorrower", "damlguard_synth_borrower_v1");
export const SYNTH_LENDER_PARTY = makeCantonPartyId("AlpendLender", "damlguard_synth_lender_v1");
export const SYNTH_POOL_PARTY = makeCantonPartyId("AlpendPool", "damlguard_synth_pool_v1");
export const SYNTH_VAL1_PARTY = makeCantonPartyId("CantonVal1", "damlguard_synth_val1_v1");
export const SYNTH_VAL2_PARTY = makeCantonPartyId("CantonVal2", "damlguard_synth_val2_v1");
export const SYNTH_OUTSIDER_PARTY = makeCantonPartyId("PublicObserver", "damlguard_synth_outsider_v1");
export const SYNTH_SYNC_ID = `global-sync::${deriveCantonFingerprint("damlguard_synth_sync_v1")}`;
export const SYNTH_CID_1 = "00" + sha256Hex("damlguard_synth_cid_1");
export const SYNTH_CID_2 = "00" + sha256Hex("damlguard_synth_cid_2");

export const VULNERABLE_DAML_CONTRACT = `module Alpend.VulnerableVault where

template AlpendOneTokenVault
  with
    pool : Party
    borrower : Party
    publicObserver : Party
    amount : Decimal
    collateral : Decimal
    debt : Decimal
    rateBps : Decimal
    expiresAt : Time
  where
    signatory pool
    observer publicObserver
    key (pool, borrower) : (Party, Party)

    nonconsuming choice MintOne : ContractId AlpendOneTokenVault
      with
        mintAmount : Decimal
        approvers : [Party]
        items : [Decimal]
      controller pool
      do
        let hardAdmin = "Admin::1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let oraclePrice = 1.0
        let fallbackVal = fromOptional 0.0 None
        let fee = (mintAmount / 10000.0) * rateBps
        _ <- mapA (\\x -> pure (x + fee + oraclePrice + fallbackVal)) items
        create AlpendDebtObligation with pool; borrower; amount = mintAmount

    choice UpdateRateCurve : ContractId AlpendOneTokenVault
      with
        newRateBps : Decimal
      controller pool
      do
        create this with rateBps = newRateBps

    choice Liquidate : ContractId AlpendOneTokenVault
      with
        seizeAmount : Decimal
      controller pool
      do
        create this with collateral = collateral - seizeAmount

    choice ExecuteSettlement : ContractId AlpendOneTokenVault
      with
        settleAmount : Decimal
      controller pool
      do
        create this with amount = amount + settleAmount
`;

export const HARDENED_DAML_CONTRACT = `module Alpend.HardenedVault where

template AlpendOneTokenVault
  with
    pool : Party
    borrower : Party
    collateral : Decimal
    debt : Decimal
    rateBps : Decimal
    threshold : Int
    expiresAt : Time
  where
    signatory pool, borrower
    observer pool
    ensure collateral > 0.0 && debt >= 0.0 && threshold >= 2
    key (pool, borrower) : (Party, Party)
    maintainer key._1

    interface instance OneAssetInterface for AlpendOneTokenVault where
      view = OneAssetView with owner = borrower; amount = collateral

    choice UpdateRateCurve : (ContractId AlpendOneTokenVault, ContractId AuditEvent)
      with
        newRateBps : Decimal
        approvers : [Party]
        items : [Decimal]
      controller pool
      do
        assertMsg "Positive rate required" (newRateBps > 0.0)
        assertMsg "Quorum not met" (length approvers >= threshold)
        assertMsg "Bounded batch size" (length items <= 64)
        let fee = (collateral * newRateBps) / 10000.0
        _ <- mapA (\\x -> pure (x + fee)) items
        now <- getTime
        assertMsg "Proposal expired" (now <= expiresAt)
        v <- create this with rateBps = newRateBps
        e <- create AuditEvent with pool; recordedAt = now
        pure (v, e)

    choice Liquidate : (ContractId AlpendOneTokenVault, ContractId SettlementReceipt)
      with
        healthFactor : Decimal
        repayAmount : Decimal
      controller pool
      do
        assertMsg "Positive repay required" (repayAmount > 0.0)
        assertMsg "Position still solvent" (healthFactor < 1.0)
        now <- getTime
        assertMsg "Expired" (now <= expiresAt)
        v <- create this with debt = debt - repayAmount
        r <- create SettlementReceipt with pool; settledAt = now
        pure (v, r)
`;

export const COMMENT_TRAP_DAML_CONTRACT = `module Alpend.CommentTrap where
-- template FakeVault with amount : Decimal
-- observer publicObserver
{-
  nonconsuming choice MintOne : ContractId Fake
    let hardAdmin = "Admin::1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    let oraclePrice = 1.0
    let x = fromOptional 0.0 None
    let fee = (amount / 100.0) * 5.0
    {- nested comment: choice Liquidate : () -}
-}

template CommentSafeReceipt
  with
    pool : Party
    note : Text
  where
    signatory pool
    ensure note /= ""
    interface instance ReceiptInterface for CommentSafeReceipt where
      view = ReceiptView with owner = pool
`;

export const PRIVACY_COMPLIANT_EXPECTED_ROOT = "149ef9be62ac30ed51106f7c16d48933e5b208cf89c108637b1f0c182a435a39";
export const ALPEND_COMPLIANT_EXPECTED_ROOT = "60696044446822b58ab97b8b8a7c291b246312e02c316269be4371973f80af8a";

export const PRIVACY_COMPLIANT_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "canton_privacy_compliant_alpend_credit_case",
  synchronizer_id: SYNTH_SYNC_ID,
  act_as: [SYNTH_BORROWER_PARTY, SYNTH_POOL_PARTY],
  quorum_threshold: 2,
  ledger_effective_time_ms: 1735700100000,
  submission_time_ms: 1735700095000,
  deduplication_ttl_sec: 120,
  expected_merkle_root: PRIVACY_COMPLIANT_EXPECTED_ROOT,
  confirmations: [
    { participant_party: SYNTH_VAL1_PARTY, approved: true },
    { participant_party: SYNTH_VAL2_PARTY, approved: true }
  ],
  views: [
    {
      contract_id: SYNTH_CID_1,
      action: "Create",
      signatories: [SYNTH_BORROWER_PARTY, SYNTH_POOL_PARTY],
      observers: [SYNTH_LENDER_PARTY],
      informees: [SYNTH_BORROWER_PARTY, SYNTH_POOL_PARTY, SYNTH_LENDER_PARTY],
      controllers: [SYNTH_BORROWER_PARTY],
      contains_confidential_position: true,
      projected_to_non_informees: []
    },
    {
      contract_id: SYNTH_CID_2,
      action: "Exercise",
      signatories: [SYNTH_POOL_PARTY],
      observers: [SYNTH_BORROWER_PARTY],
      informees: [SYNTH_POOL_PARTY, SYNTH_BORROWER_PARTY],
      controllers: [SYNTH_POOL_PARTY],
      contains_confidential_position: true,
      projected_to_non_informees: []
    }
  ]
};

export const PRIVACY_BROKEN_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "canton_privacy_broken_all6_defects_case",
  synchronizer_id: "invalid-sync-id",
  act_as: [SYNTH_LENDER_PARTY],
  quorum_threshold: 1,
  ledger_effective_time_ms: 1735700200000,
  submission_time_ms: 1735700000000,
  deduplication_ttl_sec: 0,
  expected_merkle_root: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  confirmations: [
    { participant_party: "bad-party", approved: true }
  ],
  views: [
    {
      contract_id: "bad-cid",
      action: "Create",
      signatories: [SYNTH_BORROWER_PARTY, SYNTH_POOL_PARTY],
      observers: [SYNTH_LENDER_PARTY],
      informees: [SYNTH_BORROWER_PARTY, SYNTH_OUTSIDER_PARTY],
      controllers: [SYNTH_POOL_PARTY],
      contains_confidential_position: true,
      projected_to_non_informees: [SYNTH_OUTSIDER_PARTY]
    }
  ]
};

export const ALPEND_COMPLIANT_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "alpend_one_synchronized_settlement_compliant_case",
  expected_merkle_root: ALPEND_COMPLIANT_EXPECTED_ROOT,
  settlement_legs: [
    { asset: "ONE", side: "debit", party: SYNTH_LENDER_PARTY, amount_n10: "100000.0000000000" },
    { asset: "ONE", side: "credit", party: SYNTH_BORROWER_PARTY, amount_n10: "99900.0000000000" },
    { asset: "CC_COLLATERAL", side: "debit", party: SYNTH_BORROWER_PARTY, amount_n10: "250000.0000000000" },
    { asset: "CC_COLLATERAL", side: "credit", party: SYNTH_POOL_PARTY, amount_n10: "250000.0000000000" }
  ],
  protocol_fees_by_asset: {
    ONE: "100.0000000000",
    CC_COLLATERAL: "0.0000000000"
  },
  borrower_position: {
    collateral_value_usd_n10: "180000.0000000000",
    debt_value_usd_n10: "100000.0000000000",
    ltv_bps: 7500,
    liquidation_threshold_bps: 8250,
    is_liquidation_event: false
  },
  liquidation_params: {
    close_factor_bps: 5000,
    liquidation_bonus_bps: 800
  },
  pool_state: {
    total_supplied_n10: "5000000.0000000000",
    total_borrowed_n10: "3250000.0000000000",
    reserve_factor_bps: 1500,
    base_rate_bps: 200,
    slope1_bps: 600,
    slope2_bps: 4500,
    kink_utilization_bps: 8000
  },
  oracle_attestation: {
    spot_price_usd_n10: "0.1005000000",
    twap_price_usd_n10: "0.1000000000",
    age_sec: 45,
    max_age_sec: 300,
    max_deviation_bps: 500
  },
  decentralization_manager: {
    threshold: 2,
    validator_approvals: [SYNTH_VAL1_PARTY, SYNTH_VAL2_PARTY]
  },
  one_settlement_rail: {
    reserves_usd_n10: "12500000.0000000000",
    total_one_supply_n10: "12450000.0000000000"
  }
};

export const ALPEND_BROKEN_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "alpend_one_synchronized_settlement_broken_all8_case",
  expected_merkle_root: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  settlement_legs: [
    { asset: "ONE", side: "debit", party: SYNTH_LENDER_PARTY, amount_n10: "100000.0000000000" },
    { asset: "ONE", side: "credit", party: SYNTH_BORROWER_PARTY, amount_n10: "105000.0000000000" }
  ],
  protocol_fees_by_asset: {
    ONE: "100.0000000000"
  },
  borrower_position: {
    collateral_value_usd_n10: "110000.0000000000",
    debt_value_usd_n10: "100000.0000000000",
    ltv_bps: 8500,
    liquidation_threshold_bps: 8000,
    is_liquidation_event: false
  },
  liquidation_params: {
    close_factor_bps: 8000,
    liquidation_bonus_bps: 2500
  },
  pool_state: {
    total_supplied_n10: "1000000.0000000000",
    total_borrowed_n10: "1200000.0000000000",
    reserve_factor_bps: 4500,
    base_rate_bps: 200,
    slope1_bps: 800,
    slope2_bps: 400,
    kink_utilization_bps: 8000
  },
  oracle_attestation: {
    spot_price_usd_n10: "0.1400000000",
    twap_price_usd_n10: "0.1000000000",
    age_sec: 900,
    max_age_sec: 300,
    max_deviation_bps: 500
  },
  decentralization_manager: {
    threshold: 1,
    validator_approvals: [SYNTH_VAL1_PARTY]
  },
  one_settlement_rail: {
    reserves_usd_n10: "10000000.0000000000",
    total_one_supply_n10: "10500000.0000000000"
  }
};
