# DamlGuard-MCP v1.0.0

**Offline Canton Network Sub-Transaction Privacy Projection, Alpend Money Market & ONE Settlement Invariant, and Daml Smart-Contract Security Verifier**

- **License**: MIT (`0` third-party runtime dependencies, `0` telemetry)
- **Live Edge MCP Target**: `https://damlguard-mcp.pages.dev` (`/health`, `/mcp`, `/DamlGuard_MCP_Palladium_Canton_20k_Proposal.pdf`)
- **Repository Target**: `https://github.com/duongynhi000006-tech/damlguard-mcp`
- **Grant Program**: Palladium Labs -- Canton Ecosystem Grants (`Seed Tier: 200,000 CC` / `~$20,000 USD` equiv. at `~$0.10/CC` / 3 Months | `100,000 CC` / `~$10,000 USD` 6-Week Phase-1 Pilot Option | `0%` equity, `$0` upfront)
- **Applicant**: Nguyen Quang Huy (Independent Security & Verification Systems Engineer, Vietnam)

## Why DamlGuard-MCP Matters for Canton, Alpend & ONE

Institutional DeFi on the Canton Network relies on three synchronized primitives that generic smart-contract linters cannot check:

1. **Sub-Transaction Privacy & Canton Authorization (`PRIV-01..06`)**: Every Daml view enforces signatory/observer projection completeness (`hint::1220<sha256>` multihash PartyIds), strict confidentiality of Alpend borrower collateral and credit-line fields against non-informee observers, multi-party `Create`/`Exercise` authority, synchronizer mediator quorum, and bounded ledger effective time skew.
2. **Alpend Money Market, ONE Settlement Rail & Decentralization Manager (`ALP-01..08`)**: Exact arbitrary-precision `BigInt` Daml `Numeric 10` (`10^10` scaling) multi-party atomic settlement conservation, health-factor solvency (`HF >= 1.0`), liquidation close-factor/bonus caps, kinked utilization curves, oracle staleness/TWAP deviation bounds, Decentralization Manager multi-node threshold quorum (`>= 2` validators, never a single admin key), and `100%` `ONE` settlement reserve backing.
3. **Daml Smart-Contract Static Security (`DAML-01..16`)**: Comment-stripped (`--` and nested `{- ... -}`) analyzer with OASIS SARIF `2.1.0` output catching missing `ensure` invariants, unilateral obligations, mutating `nonconsuming choice` replay/mint bugs, broad public observers, division-before-multiplication `Numeric 10` truncation, unbounded `mapA`/`forA`, missing CIP-56 `interface instance` views, and missing `SettlementReceipt`/`AuditEvent` trails.

## Dual-Runtime Bit-Exact Verification (`0` Dependencies)

- **Pure Web-Standard JavaScript** (`lib/damlguard_crypto.mjs`, `lib/damlguard_engine.mjs`, `functions/health.js`, `functions/mcp.js`): Zero Node runtime globals; runs identically on Node.js 18+ CLI and Cloudflare Pages Workers.
- **Pure Python 3.10+ Standard Library** (`python/damlguard_crypto.py`, `python/damlguard_engine.py`, `python/verify_cross_engine_parity.py`): Independent verifier proving 0-bit parity on SHA-256, `1220` PartyIds, `Numeric 10` arithmetic, and `0x00`/`0x01` domain-separated Merkle roots.

## Rule Coverage (`30` Deterministic Rules)

| Suite | Rule IDs | Scope |
| --- | --- | --- |
| **Daml Static Auditor (`16`)** | `DAML-01` .. `DAML-16` | Comment-stripped (`--`, `{- -}`) Daml security analysis + OASIS SARIF `2.1.0` |
| **Canton Privacy (`6`)** | `PRIV-01` .. `PRIV-06` | `1220` PartyId/ContractId validation, view informees, confidentiality, authority, mediator quorum, ledger skew, `0x00`/`0x01` Merkle custody |
| **Alpend & ONE (`8`)** | `ALP-01` .. `ALP-08` | Exact `Numeric 10` (`10^10`) conservation, health factor, liquidation bounds, utilization curve, oracle freshness, Decentralization Manager quorum, `ONE` reserves, Merkle custody |

## Provenance Notice

All bundled `.daml` and `.json` fixtures under `fixtures/` and `lib/damlguard_fixtures.mjs` are explicitly stamped `synthetic_calibration_fixture: true, not_live_canton_mainnet_tx: true`. They are deterministic calibration test vectors constructed for reproducible offline verification, not live Canton Network or Alpend mainnet transactions.

## Quickstart (Offline CLI & Tests)

```bash
# Node.js 18+ CLI (pre-import hardcoded SHA-256 companion pins, fail-closed)
node bin/damlguard_cli.mjs --version
node bin/damlguard_cli.mjs --self-test
node bin/damlguard_cli.mjs --verify-stage
node bin/damlguard_cli.mjs --audit-daml fixtures/vulnerable_alpend_vault.daml --sarif
node bin/damlguard_cli.mjs --verify-privacy fixtures/canton_privacy_bundles.json
node bin/damlguard_cli.mjs --verify-alpend fixtures/alpend_settlement_bundles.json
node bin/damlguard_cli.mjs --inspect-party AlpendBorrower::1220ef2281d318f7e916ed5b39b2c47bc006dfb1446dbe04f439f345d4afd7356f31

# Full Node verification suite (17 tests, incl. Buffer === undefined Workers simulation & active tamper)
node tests/test_damlguard_suite.mjs

# Pure Python 3 stdlib suite (13 tests) & cross-engine parity
python3 -m unittest tests/test_damlguard_python.py -v
python3 python/verify_cross_engine_parity.py --verify-parity
```

## 3-Month Seed Grant Roadmap (`200,000 CC` / `~$20,000 USD` equiv. | `100,000 CC` Phase-1 Pilot Opt)

| Milestone | Timeline | Allocation (`CC` / `~$USD`) | Verifiable MIT Deliverables |
| --- | --- | --- | --- |
| **M1** | 4 weeks | `65,000 CC` (`~$6,500`) | Full Daml-LF 2.x AST parser, CIP-56 & Alpend credit-line rules (`DAML-17..24`), reusable GitHub Actions SARIF `2.1.0` workflow |
| **M2** | 4 weeks | `70,000 CC` (`~$7,000`) | Canton synchronizer privacy replay harness, Alpend/ONE stress-test parity, empirical audit of 40 open-source Daml templates + external Daml security review |
| **M3** | 4 weeks | `65,000 CC` (`~$6,500`) | `canton-proof.json` institutional custody spec for Alpend/ONE integrators, zero-telemetry npm/PyPI CLI packages & interactive Canton/Daml security guide |
| **Total** | **12 weeks** | **`200,000 CC` (`~$20,000`)** | **100% MIT open-source, `0%` equity, optional `100,000 CC` 6-week Phase-1 pilot** |
