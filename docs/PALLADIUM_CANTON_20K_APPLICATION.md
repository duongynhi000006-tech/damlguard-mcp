# Palladium Labs -- Canton Ecosystem Grants Application Mirror

- **Live Single-Page Portal**: `https://palladiumlabs.org/grant/` (`POST /.netlify/functions/submit-grant`, `0` CAPTCHA, `0` login wall)
- **Program**: Palladium Labs -- Canton Ecosystem Grants (`10M CC` Fund, `0%` equity, non-dilutive, rolling 3-5 week review)
- **Requested Tier**: `Seed -- up to 200K CC` (`200,000 CC`, `~$20,000 USD` equiv. at `~$0.10/CC` | 3 Months / 12 Weeks | optional `100,000 CC` / `~$10,000 USD` 6-Week Phase-1 Pilot)
- **Machine Payload Mirror**: `manifests/palladium_canton_20k_portal_payload.json` (`13` required fields + `1` hidden `bot-field` honeypot explicitly left empty)
- **Status**: Staged locally awaiting independent 2/2 audit seal and live PC submission.

---

## About You

- **Full Name** (`full-name`, required): `Nguyen Quang Huy`
- **Email Address** (`email`, required): `duongynhi000005@gmail.com`
- **Your Role / Title** (`role`, required): `Independent Security & Verification Systems Engineer`

## About Your Project

- **Project / Protocol Name** (`project-name`, required): `DamlGuard-MCP: Offline Canton Privacy, Alpend & Daml Security Verifier`
- **Website or GitHub** (`project-url`, required): `https://github.com/duongynhi000006-tech/damlguard-mcp`
- **Current Stage** (`stage`, required): `Early validation -- initial users forming` *(exact HTML select option using U+2014 in JSON payload)*
- **Grant Tier Requested** (`tier`, required): `Seed -- up to 200K CC` *(exact HTML select option using U+2014 in JSON payload)*

## Your Application

### What are you building? (`what-building`, required)
We are building DamlGuard-MCP, an MIT-licensed, zero-dependency, offline-first security auditor, Canton sub-transaction privacy projection verifier, and Alpend/ONE synchronized settlement invariant checker exposed via CLI, GitHub Actions OASIS SARIF 2.1.0 CI, and a stateless Model Context Protocol (MCP) server for Daml developers.

A working v1.0.0 prototype is already built and reproducible today (`https://github.com/duongynhi000006-tech/damlguard-mcp`, live stateless edge MCP at `https://damlguard-mcp.pages.dev`, 1-page proposal PDF at `https://damlguard-mcp.pages.dev/DamlGuard_MCP_Palladium_Canton_20k_Proposal.pdf`). It ships 30 deterministic verification rules across dual bit-exact Web-Standard JavaScript and pure Python 3 stdlib runtimes (`0` third-party dependencies, `0` telemetry), tested on explicitly labeled synthetic calibration fixtures (not live Canton mainnet transactions): `DAML-01..16` (comment-stripped static Daml auditing with SARIF 2.1.0), `PRIV-01..06` (Canton `1220` PartyId/ContractId validation, view informees, Alpend position confidentiality, mediator quorum, ledger skew, `0x00`/`0x01` Merkle custody), and `ALP-01..08` (exact `BigInt` Daml `Numeric 10` settlement conservation, health factor solvency, liquidation bounds, utilization curve, oracle freshness, Decentralization Manager threshold quorum, and `ONE` reserve backing).

### Why Canton? What problem does this solve on the network? (`canton-problem`, required)
Canton's synchronized multi-party settlement, sub-transaction privacy, and Daml signatory/observer rights model are fundamentally different from public account-based ledgers, which means generic smart-contract static analyzers cannot validate them. As institutional DeFi protocols, delta-neutral vaults, structured products, and RWA bridges scale on Canton, three silent failure modes threaten capital and institutional confidentiality:
1. Sub-transaction privacy leaks (broad `observer` clauses or misconfigured Canton view projections exposing borrower collateral ratios and private credit terms to non-informees).
2. Daml authorization and choice-lifecycle defects (missing `ensure` invariants, unilateral obligations, mutating `nonconsuming choice` double-mint/replay risks, and `Decimal`/`Numeric 10` division-before-multiplication precision loss).
3. Synchronized settlement and governance breaks (unbalanced multi-party `ONE` legs, stale oracle valuations, unsafe liquidation parameters, or single-key admin controls instead of Decentralization Manager threshold quorums).

DamlGuard-MCP gives every Daml engineer, auditor, and institutional integrator sub-second, airgapped, zero-telemetry verification directly in their IDE (via MCP) and pull-request CI (via SARIF 2.1.0).

### How will you use the Alpend tech stack / infrastructure? (`alpend-usage`, required)
DamlGuard-MCP is engineered specifically around Palladium Labs' Alpend and Canton settlement primitives as first-class verification targets:
1. Alpend Money Market & Credit Engine (`ALP-01..05`): Directly models Alpend collateralization (`ltv_bps < liquidation_threshold_bps <= 9500`), exact `Numeric 10` (`10^10`) health factor (`HF >= 1.0`), liquidation close-factor (`<= 5000 bps`) and bonus (`<= 1500 bps`) safety caps, kinked utilization curves, and oracle freshness/TWAP deviation gates so protocols integrating Alpend's lending/borrowing engine verify solvency invariants offline before deployment.
2. ONE Settlement Rail (`ALP-01`, `ALP-07`): Verifies exact `Numeric 10` atomic multi-party `ONE` debit/credit/fee conservation and `100%` `ONE` reserve-backing parity (`reserves_usd_n10 >= total_one_supply_n10`) for derivatives, structured notes, and delta-neutral vaults settling in `ONE`.
3. Decentralization Manager Threshold Governance (`ALP-06`, `DAML-06`): Enforces Palladium's multi-node threshold approval architecture (`threshold >= 2` distinct valid Canton validators, rejecting single-admin key configurations) across both static Daml templates and runtime governance bundles.
4. Institutional Custody Receipts (`canton-proof.json`, Milestone 3): Produces deterministic `0x00`/`0x01` domain-separated Merkle proofs (`CANTON_VIEW_V1`/`CANTON_NODE_V1`) enabling Alpend integrators and risk desks to verify privacy-preserving settlement batches offline.

### How will you use the grant? (`grant-use`, required)
Requested allocation: `200,000 CC` (Seed Tier, `~$20,000 USD` equiv. at `~$0.10/CC`) over 12 weeks / 3 months (`$0` upfront, `0%` equity; we also welcome a modular `100,000 CC` / `~$10,000 USD` 6-week Phase-1 pilot covering M1 + initial 20-template audit). Every token maps to public MIT deliverables:
- Milestone 1 (Weeks 1-4, `65,000 CC` / `~$6,500`): Upgrade Daml static scanner to a zero-dependency Daml-LF 2.x AST & control-flow analyzer adding CIP-56 tokenized asset & Alpend credit-line rules (`DAML-17..24`), plus a reusable GitHub Actions OASIS SARIF 2.1.0 CI workflow (`55,000 CC` engineering + `10,000 CC` CI/docs).
- Milestone 2 (Weeks 5-8, `70,000 CC` / `~$7,000`): Build a Canton synchronizer privacy replay harness and Alpend/ONE liquidation & rate-curve stress-test suite; audit 40 public open-source Daml templates publishing an open precision/recall benchmark (`>= 95%` recall, `< 2%` FP) and opt-in upstream PRs; commission an independent Daml security review (`50,000 CC` engineering/PRs + `20,000 CC` external reviewer).
- Milestone 3 (Weeks 9-12, `65,000 CC` / `~$6,500`): Finalize the `canton-proof.json` institutional custody receipt spec for Alpend & ONE integrators, publish zero-telemetry npm (`damlguard-mcp`) and PyPI (`damlguard`) CLI packages, and release an interactive Canton/Daml security guide (`50,000 CC` engineering/packaging + `15,000 CC` DevNet testbed & workshops).

### Team Background (`team-background`, required)
Nguyen Quang Huy (Independent Security & Verification Systems Engineer, Vietnam) -- solo builder focused on deterministic offline protocol verification, cryptographic custody primitives, static security analyzers with OASIS SARIF 2.1.0 CI integration, and stateless zero-dependency MCP tooling in JavaScript/ESM and Python 3. My working MIT v1.0.0 prototype (`https://github.com/duongynhi000006-tech/damlguard-mcp` and `https://damlguard-mcp.pages.dev`) demonstrates immediate execution velocity: from-scratch FIPS 180-4 SHA-256, `0x00`/`0x01` domain-separated Merkle trees, canonical Canton `1220` multihash PartyId/DomainId validation, exact `BigInt` Daml `Numeric 10` (`10^10`) arithmetic, 30 verification rules, pre-import SHA-256 CLI companion pins, and bit-exact Python/JS cross-engine parity with 0 runtime dependencies. Milestone 2 budgets `20,000 CC` to engage an independent Canton/Daml security reviewer to externally audit rule soundness and Alpend/ONE edge cases.

## Final Details

- **How did you hear about Palladium Labs Grants?** (`referral`, required): `Palladium Labs website`
- **Honeypot (`bot-field`, hidden)**: MUST remain strictly empty (`""`).
