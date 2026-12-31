# DamlGuard-MCP Threat Model & Protocol Specification (v1.0.0)

## 1. Scope & Trust Boundaries

DamlGuard-MCP is an offline-first static verifier, Canton privacy projection validator, Alpend/ONE settlement invariant engine, and stateless Model Context Protocol (MCP) server for Canton Network builders.

### Trust Boundaries
- **Untrusted Inputs**: Arbitrary `.daml` smart contracts, JSON Canton view projection bundles, JSON Alpend/ONE settlement bundles, Canton PartyId strings, and HTTP `POST /mcp` JSON-RPC 2.0 payloads.
- **Trusted Computing Base (TCB)**:
  1. Pure Web-Standard cryptographic and protocol verification core (`lib/damlguard_crypto.mjs`, `lib/damlguard_engine.mjs`).
  2. Pre-import hardcoded `COMPANION_SHA256_PINS` gate in `bin/damlguard_cli.mjs` verifying all `lib/*.mjs` companions via `O_NOFOLLOW` and POSIX non-world-writable checks before dynamic `import()`.
  3. Pure Python 3 stdlib independent reference mirror (`python/damlguard_crypto.py`, `python/damlguard_engine.py`).
- **Non-Goals**: Never holds Canton participant keys, never signs commands, never connects to live synchronizers, and never collects telemetry.

## 2. Protocol Invariants Verified (`30` Rules)

### 2.1 Canton Cryptography, Multihash `1220` PartyIds & Sub-Transaction Privacy (`PRIV-01..06`)
- Canonical Canton PartyId format: `<hint>::1220<64-lowercase-hex-sha256>` where `1220` is the SHA2-256 multihash prefix. Synchronizer IDs follow `<prefix>::1220<64-hex>` and ContractIds follow `00<64-hex>`.
- Domain-separated Merkle tree prevents leaf/internal second-preimage forgery:
  - Leaf hash: `SHA-256(0x00 || "CANTON_VIEW_V1:" || canonical_leaf)`
  - Node hash: `SHA-256(0x01 || "CANTON_NODE_V1:" || left || right)`
- Rules:
  - `PRIV-01`: Valid PartyId/ContractId + every signatory & observer included in view informees.
  - `PRIV-02`: Confidential Alpend collateral/credit-line views must have zero `projected_to_non_informees` and zero public/wildcard observers.
  - `PRIV-03`: `Create` requires all signatories authorized; `Exercise` requires all controllers authorized.
  - `PRIV-04`: Canonical `synchronizer_id` and mediator quorum (`threshold >= 2`, `valid_confirmations >= threshold`).
  - `PRIV-05`: `|ledger_effective_time_ms - submission_time_ms| <= 60000 ms` and `deduplication_ttl_sec > 0`.
  - `PRIV-06`: Exact `0x00`/`0x01` Merkle custody root match.

### 2.2 Alpend Money Market & ONE Settlement Rail (`ALP-01..08`)
All monetary quantities execute in exact integer `BigInt` / Python `int` Daml `Numeric 10` (`10^10` scaling) to eliminate floating-point rounding drift:
- `ALP-01`: Exact per-asset `sum(debits_n10) == sum(credits_n10) + protocol_fee_n10`.
- `ALP-02`: `HF = (collateral * liq_threshold_bps) / (debt * 10000) >= 1.0` for non-liquidation states and `0 < ltv_bps < liq_threshold_bps <= 9500`.
- `ALP-03`: `liquidation_bonus_bps <= 1500` and `close_factor_bps <= 5000` (full close permitted only when `HF < 0.95`).
- `ALP-04`: `total_borrowed <= total_supplied`, `reserve_factor_bps <= 3000`, monotonic kinked rate curve (`slope2 >= slope1 > 0`).
- `ALP-05`: Oracle freshness (`age_sec <= max_age_sec`) and spot-vs-TWAP deviation (`<= max_deviation_bps`).
- `ALP-06`: Decentralization Manager threshold governance quorum (`threshold >= 2`, distinct valid Canton validator approvals `>= threshold`, banning single-key admin control).
- `ALP-07`: `ONE` stable settlement rail full reserve parity (`reserves_usd_n10 >= total_one_supply_n10`).
- `ALP-08`: Exact `0x00`/`0x01` Merkle custody root over sorted legs, position, pool, oracle, governance, and `ONE` reserves.

### 2.3 Daml Static Security Auditor (`DAML-01..16`, OASIS SARIF `2.1.0`)
Strips Daml `--` line comments and nested `{- ... -}` block comments while preserving string literals (`0` FP on comment traps):
- `DAML-01`: Financial template missing `ensure` positive-amount invariant.
- `DAML-02`: Unilateral signatory/controller creating unconsented obligation.
- `DAML-03`: `nonconsuming choice` mutating debt or minting `ONE` without state archive.
- `DAML-04`: Choice with numeric value argument missing positive `assert`/`assertMsg` guard.
- `DAML-05`: Broad/public `observer` exposing confidential Alpend borrower fields.
- `DAML-06`: Admin parameter choice missing Decentralization Manager threshold quorum check.
- `DAML-07`: Division-before-multiplication precision loss (`(a / b) * c`) on `Decimal` / `Numeric 10`.
- `DAML-08`: Hardcoded oracle price or valuation choice missing `getTime` freshness check.
- `DAML-09`: `Liquidate`/`SeizeCollateral` missing `healthFactor < 1.0` default guard.
- `DAML-10`: Contract `key` missing `maintainer` aligned with signatory.
- `DAML-11`: Unbounded `mapA`/`forA` over caller list lacking length cap.
- `DAML-12`: Settlement/credit offer missing `getTime <= expiresAt` expiry guard.
- `DAML-13`: Silent `fromOptional 0.0` masking missing oracle price or collateral.
- `DAML-14`: Hardcoded literal Canton PartyId (`::1220...`) breaking multi-environment portability.
- `DAML-15`: Tokenized vault/settlement template missing CIP-56 `interface instance` view.
- `DAML-16`: Critical liquidation/mint/admin choice missing `SettlementReceipt` / `AuditEvent` record.

## 3. Hardening Controls

1. **Cloudflare Pages Edge Purity**: `functions/*` and edge `lib/*` contain zero Node runtime globals or built-in imports, verified live under `globalThis.Buffer = undefined`.
2. **Strict HTTP Bounds**: `POST /mcp` enforces `64 KiB` UTF-8 cap (`413`), strict JSON parsing (`400`), and `POST`-only enforcement (`405`).
3. **HTTP Security Headers (`public/_headers`)**: Strict `#`-only syntax with `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
4. **Fail-Closed CLI**: Pre-import hardcoded `COMPANION_SHA256_PINS`, upfront `--out-json` path firewall before `--version`, 15-key paid-GPU env firewall, and explicit exit codes (`0`/`1`/`2`/`3`).
