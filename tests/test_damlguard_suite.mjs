#!/usr/bin/env node
// Comprehensive 17-Test Verification Suite for DamlGuard-MCP v1.0.0.
// Covers FIPS 180-4 SHA-256 vs Node crypto, 0x00/0x01 Merkle domain separation,
// Canton 1220 multihash PartyId/DomainId & Numeric 10 (10^10) exact arithmetic,
// PRIV-01..06 & ALP-01..08 single-field mutations (+10^-10 inflation, single-key admin, 1-nibble pin),
// DAML-01..16 + nested {- -} comment trap + SARIF 2.1.0, live globalThis.Buffer = undefined Workers,
// Cloudflare _headers, Pure-ASCII PDF bit-exact regen, Palladium 13-field + bot-field schema,
// CLI firewall before --version, and active simultaneous companion tamper + POSIX 0o666 WW!

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  sha256Hex,
  domainLeafHash,
  domainNodeHash,
  computeCantonMerkleRoot,
  inspectCantonPartyId,
  isValidSynchronizerId,
  isValidContractId,
  parseNumeric10,
  formatNumeric10
} from "../lib/damlguard_crypto.mjs";
import {
  verifyCantonPrivacy,
  verifyAlpendSettlement,
  auditDamlContract,
  toSarif,
  DAML_RULES,
  PRIV_RULES,
  ALP_RULES,
  ALL_RULES
} from "../lib/damlguard_engine.mjs";
import {
  SYNTH_BORROWER_PARTY,
  SYNTH_OUTSIDER_PARTY,
  SYNTH_SYNC_ID,
  SYNTH_CID_1,
  VULNERABLE_DAML_CONTRACT,
  HARDENED_DAML_CONTRACT,
  COMMENT_TRAP_DAML_CONTRACT,
  PRIVACY_COMPLIANT_EXPECTED_ROOT,
  ALPEND_COMPLIANT_EXPECTED_ROOT,
  PRIVACY_COMPLIANT_BUNDLE,
  PRIVACY_BROKEN_BUNDLE,
  ALPEND_COMPLIANT_BUNDLE,
  ALPEND_BROKEN_BUNDLE
} from "../lib/damlguard_fixtures.mjs";
import {
  validateCloudflareHeaders,
  validateWorkersPurity,
  validatePortalPayload,
  verifyStageIntegrity
} from "../lib/damlguard_stage_integrity.mjs";
import { buildProposalPdfBytes } from "../tools/build_proposal_pdf.mjs";
import { onRequest as healthHandler } from "../functions/health.js";
import { onRequest as mcpHandler } from "../functions/mcp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// T01: FIPS 180-4 Pure-JS SHA-256 bit-exact parity vs Node crypto across lengths 0..1000
test("T01_sha256_bit_exact_vs_node_crypto", () => {
  const lengths = [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 128, 255, 512, 1000];
  for (const n of lengths) {
    const s = "a".repeat(n);
    const exp = crypto.createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256Hex(s), exp, `SHA-256 mismatch at length ${n}`);
  }
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

// T02: Domain-separated 0x00 CANTON_VIEW_V1 leaf vs 0x01 CANTON_NODE_V1 internal node Merkle tree
test("T02_merkle_domain_separation_and_order_invariance", () => {
  const a = domainLeafHash("viewA");
  const b = domainLeafHash("viewB");
  const combined = new Uint8Array(a.length + b.length);
  combined.set(a, 0);
  combined.set(b, a.length);
  assert.notEqual(
    Array.from(domainLeafHash(combined)).join(","),
    Array.from(domainNodeHash(a, b)).join(",")
  );
  const r1 = computeCantonMerkleRoot(["b|1", "a|2", "c|3"]);
  const r2 = computeCantonMerkleRoot(["c|3", "b|1", "a|2"]);
  assert.equal(r1, r2);
});

// T03: Canton 1220 multihash PartyId/SynchronizerId/ContractId & exact Numeric 10 (10^10) codec
test("T03_canton_1220_party_and_numeric10_codec", () => {
  const p = inspectCantonPartyId(SYNTH_BORROWER_PARTY);
  assert.equal(p.valid, true);
  assert.equal(p.hint, "AlpendBorrower");
  assert.equal(p.multihash_prefix, "1220");
  assert.equal(p.namespace_shard_bucket, 15);
  assert.equal(inspectCantonPartyId("bad-party").valid, false);
  assert.equal(inspectCantonPartyId("Alice::9999" + "a".repeat(64)).valid, false);
  assert.equal(isValidSynchronizerId(SYNTH_SYNC_ID), true);
  assert.equal(isValidSynchronizerId("bad-sync"), false);
  assert.equal(isValidContractId(SYNTH_CID_1), true);
  assert.equal(isValidContractId("ff1234"), false);

  assert.equal(parseNumeric10("1.0000000001"), 10000000001n);
  assert.equal(formatNumeric10(10000000001n), "1.0000000001");
  assert.equal(parseNumeric10("12.34567890123"), null);
});

// T04: Canton Privacy PRIV-01..06 compliant vs broken + single-field mutation probes
test("T04_canton_privacy_verification_and_single_field_mutations", () => {
  const ok = verifyCantonPrivacy(PRIVACY_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.merkle_root_sha256, PRIVACY_COMPLIANT_EXPECTED_ROOT);

  const bad = verifyCantonPrivacy(PRIVACY_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 6);
  assert.deepEqual(bad.findings.map((f) => f.rule_id).sort(), [
    "PRIV-01",
    "PRIV-02",
    "PRIV-03",
    "PRIV-04",
    "PRIV-05",
    "PRIV-06"
  ]);

  const clone = (x) => JSON.parse(JSON.stringify(x));
  // PRIV-02: confidential leak to non-informee
  const m2 = clone(PRIVACY_COMPLIANT_BUNDLE);
  m2.views[0].projected_to_non_informees = [SYNTH_OUTSIDER_PARTY];
  assert.ok(verifyCantonPrivacy(m2).findings.some((f) => f.rule_id === "PRIV-02"));

  // PRIV-04: quorum below 2
  const m4 = clone(PRIVACY_COMPLIANT_BUNDLE);
  m4.confirmations = [m4.confirmations[0]];
  assert.ok(verifyCantonPrivacy(m4).findings.some((f) => f.rule_id === "PRIV-04"));

  // PRIV-05: ledger skew > 60000 ms
  const m5 = clone(PRIVACY_COMPLIANT_BUNDLE);
  m5.ledger_effective_time_ms = m5.submission_time_ms + 60001;
  assert.ok(verifyCantonPrivacy(m5).findings.some((f) => f.rule_id === "PRIV-05"));

  // PRIV-06: isolated 1-nibble Merkle pin tamper
  const m6 = clone(PRIVACY_COMPLIANT_BUNDLE);
  m6.expected_merkle_root = "2" + m6.expected_merkle_root.slice(1);
  assert.deepEqual(verifyCantonPrivacy(m6).findings.map((f) => f.rule_id), ["PRIV-06"]);
});

// T05: Alpend Money Market & ONE Settlement ALP-01..08 compliant vs broken + single-field mutations
test("T05_alpend_settlement_verification_and_single_field_mutations", () => {
  const ok = verifyAlpendSettlement(ALPEND_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.health_factor_n10, "1.4850000000");
  assert.equal(ok.pool_utilization_n10, "0.6500000000");
  assert.equal(ok.merkle_root_sha256, ALPEND_COMPLIANT_EXPECTED_ROOT);

  const bad = verifyAlpendSettlement(ALPEND_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 8);
  assert.deepEqual(bad.findings.map((f) => f.rule_id).sort(), [
    "ALP-01",
    "ALP-02",
    "ALP-03",
    "ALP-04",
    "ALP-05",
    "ALP-06",
    "ALP-07",
    "ALP-08"
  ]);

  const clone = (x) => JSON.parse(JSON.stringify(x));
  // ALP-01: +0.0000000001 (10^-10) single-unit Numeric 10 inflation
  const m1 = clone(ALPEND_COMPLIANT_BUNDLE);
  m1.settlement_legs[1].amount_n10 = "99900.0000000001";
  assert.ok(verifyAlpendSettlement(m1).findings.some((f) => f.rule_id === "ALP-01"));

  // ALP-05: stale oracle 301s (> 300s)
  const m5 = clone(ALPEND_COMPLIANT_BUNDLE);
  m5.oracle_attestation.age_sec = 301;
  assert.ok(verifyAlpendSettlement(m5).findings.some((f) => f.rule_id === "ALP-05"));

  // ALP-06: single-key admin violates Decentralization Manager threshold >= 2
  const m6 = clone(ALPEND_COMPLIANT_BUNDLE);
  m6.decentralization_manager.threshold = 1;
  assert.ok(verifyAlpendSettlement(m6).findings.some((f) => f.rule_id === "ALP-06"));

  // ALP-07: ONE reserves < supply
  const m7 = clone(ALPEND_COMPLIANT_BUNDLE);
  m7.one_settlement_rail.reserves_usd_n10 = "12449999.9999999999";
  assert.ok(verifyAlpendSettlement(m7).findings.some((f) => f.rule_id === "ALP-07"));

  // ALP-08: isolated 1-nibble Merkle pin tamper
  const m8 = clone(ALPEND_COMPLIANT_BUNDLE);
  m8.expected_merkle_root = "7" + m8.expected_merkle_root.slice(1);
  assert.deepEqual(verifyAlpendSettlement(m8).findings.map((f) => f.rule_id), ["ALP-08"]);
});

// T06: Daml static auditor DAML-01..16 vulnerable (16/16), hardened (0/16), nested {- -} comment trap (0 FP)
test("T06_daml_static_auditor_all16_hardened_and_comment_trap", () => {
  const vuln = auditDamlContract(VULNERABLE_DAML_CONTRACT, "vulnerable_alpend_vault.daml");
  assert.equal(vuln.finding_count, 16);
  assert.equal(vuln.score, 0);
  assert.equal(DAML_RULES.length, 16);
  assert.equal(PRIV_RULES.length, 6);
  assert.equal(ALP_RULES.length, 8);
  assert.equal(ALL_RULES.length, 30);

  const hard = auditDamlContract(HARDENED_DAML_CONTRACT, "hardened_alpend_vault.daml");
  assert.equal(hard.finding_count, 0);
  assert.equal(hard.score, 100);

  const trap = auditDamlContract(COMMENT_TRAP_DAML_CONTRACT, "comment_trap.daml");
  assert.equal(trap.finding_count, 0);
  assert.equal(trap.score, 100);
});

// T07: OASIS SARIF 2.1.0 schema verification
test("T07_sarif_210_output_schema", () => {
  const vuln = auditDamlContract(VULNERABLE_DAML_CONTRACT, "vulnerable_alpend_vault.daml");
  const sarif = toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, 16);
});

// T08: Live Cloudflare Workers runtime simulation under globalThis.Buffer = undefined
test("T08_workers_runtime_buffer_undefined_all5_tools", async () => {
  const SavedBuffer = globalThis.Buffer;
  const SavedResponse = globalThis.Response;

  class ShimResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(
        Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)])
      );
    }
    async text() {
      return this._body;
    }
    async json() {
      return JSON.parse(this._body);
    }
  }

  const makeReq = (method, bodyStr = "", extraHeaders = {}) => {
    const hMap = new Map(Object.entries(extraHeaders).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
      method,
      headers: { get: (k) => hMap.get(String(k).toLowerCase()) ?? null },
      async text() {
        return bodyStr;
      }
    };
  };

  try {
    globalThis.Buffer = undefined;
    globalThis.Response = ShimResponse;
    assert.equal(globalThis.Buffer, undefined);

    const hGet = await healthHandler({ request: makeReq("GET") });
    assert.equal(hGet.status, 200);
    const hJson = await hGet.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.tools_count, 5);
    assert.equal(hJson.rules.total, 30);
    assert.equal((await healthHandler({ request: makeReq("POST") })).status, 405);
    assert.equal((await mcpHandler({ request: makeReq("GET") })).status, 405);
    assert.equal((await mcpHandler({ request: makeReq("POST", "{bad-json") })).status, 400);

    const bigBody = JSON.stringify({ jsonrpc: "2.0", id: 99, method: "initialize", pad: "x".repeat(70000) });
    assert.equal((await mcpHandler({ request: makeReq("POST", bigBody) })).status, 413);

    const initResp = await mcpHandler({
      request: makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }))
    });
    assert.equal(initResp.status, 200);
    assert.equal((await initResp.json()).result.serverInfo.name, "damlguard-mcp");

    const listResp = await mcpHandler({
      request: makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }))
    });
    assert.equal((await listResp.json()).result.tools.length, 5);

    const calls = [
      ["damlguard_audit_contract", { source: VULNERABLE_DAML_CONTRACT, filename: "v.daml", format: "sarif" }],
      ["damlguard_verify_canton_privacy", PRIVACY_COMPLIANT_BUNDLE],
      ["damlguard_verify_alpend_settlement", ALPEND_COMPLIANT_BUNDLE],
      ["damlguard_inspect_party", { party_id: SYNTH_BORROWER_PARTY }],
      ["damlguard_list_rules", {}]
    ];
    for (let i = 0; i < calls.length; i += 1) {
      const [name, args] = calls[i];
      const r = await mcpHandler({
        request: makeReq(
          "POST",
          JSON.stringify({
            jsonrpc: "2.0",
            id: 10 + i,
            method: "tools/call",
            params: { name, arguments: args }
          })
        )
      });
      assert.equal(r.status, 200, `Tool ${name} HTTP status`);
      const d = await r.json();
      assert.equal(d.result.isError, false, `Tool ${name} isError`);
      assert.ok(d.result.structuredContent, `Tool ${name} structuredContent`);
    }
  } finally {
    globalThis.Buffer = SavedBuffer;
    globalThis.Response = SavedResponse;
  }
});

// T09: Strict Cloudflare _headers #-only syntax & Workers runtime purity
test("T09_cloudflare_headers_and_workers_purity", () => {
  const hdrTxt = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const hc = validateCloudflareHeaders(hdrTxt);
  assert.equal(hc.ok, true, JSON.stringify(hc.errors));
  assert.equal(hc.hasCspDefaultNone, true);
  assert.equal(validateCloudflareHeaders("/* bad */\n/*\n  X-Test: 1\n").ok, false);

  const wp = validateWorkersPurity(STAGE_ROOT);
  assert.equal(wp.ok, true, JSON.stringify(wp.violations));
});

// T10: 1-Page Proposal PDF Pure-ASCII (0 bytes > 0x7F) & deterministic bit-exact regen
test("T10_proposal_pdf_pure_ascii_and_bit_exact_regen", () => {
  const pdfDisk = fs.readFileSync(path.join(STAGE_ROOT, "public", "DamlGuard_MCP_Palladium_Canton_20k_Proposal.pdf"));
  const pdfRegen = buildProposalPdfBytes();
  assert.equal(pdfDisk.length, pdfRegen.length);
  assert.equal(
    crypto.createHash("sha256").update(pdfDisk).digest("hex"),
    crypto.createHash("sha256").update(pdfRegen).digest("hex")
  );
  let nonAscii = 0;
  for (let i = 0; i < pdfDisk.length; i += 1) {
    if (pdfDisk[i] > 0x7f) nonAscii += 1;
  }
  assert.equal(nonAscii, 0);
  assert.ok(new TextDecoder().decode(pdfDisk.subarray(0, 16)).startsWith("%PDF-1.4\n"));
});

// T11: Palladium Labs live 13-field single-page schema, bot-field honeypot & 200K CC Seed tier
test("T11_palladium_portal_payload_schema_and_honeypot", () => {
  const pc = validatePortalPayload(STAGE_ROOT);
  assert.equal(pc.ok, true, JSON.stringify(pc.errors));
  assert.equal(pc.fieldCount, 13);
  assert.equal(pc.requiredFilled, 13);
  assert.equal(pc.allocationCc, 200000);
});

// T12: public/index.html zero script/DOM sinks
test("T12_static_html_zero_script_sinks", () => {
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script\b|javascript:|onerror=|onload=/i.test(html), false);
});

// T13: Full CLI positive paths (--version, --self-test, --verify-stage, --audit-daml --sarif, --inspect-party)
test("T13_cli_positive_paths", () => {
  const cli = path.join(STAGE_ROOT, "bin", "damlguard_cli.mjs");
  assert.equal(spawnSync(process.execPath, [cli, "--version"], { encoding: "utf8" }).status, 0);
  const rSelf = spawnSync(process.execPath, [cli, "--self-test"], { encoding: "utf8" });
  assert.equal(rSelf.status, 0, rSelf.stderr);
  assert.equal(JSON.parse(rSelf.stdout).ok, true);
  const rVerify = spawnSync(process.execPath, [cli, "--verify-stage"], { encoding: "utf8" });
  assert.equal(rVerify.status, 0, rVerify.stderr);
  assert.equal(JSON.parse(rVerify.stdout).ok, true);
  const rAudit = spawnSync(
    process.execPath,
    [cli, "--audit-daml", path.join(STAGE_ROOT, "fixtures", "vulnerable_alpend_vault.daml"), "--sarif"],
    { encoding: "utf8" }
  );
  assert.equal(rAudit.status, 0, rAudit.stderr);
  assert.equal(JSON.parse(rAudit.stdout).runs[0].results.length, 16);
  const rParty = spawnSync(process.execPath, [cli, "--inspect-party", SYNTH_BORROWER_PARTY], { encoding: "utf8" });
  assert.equal(rParty.status, 0, rParty.stderr);
  assert.equal(JSON.parse(rParty.stdout).namespace_shard_bucket, 15);
});

// T14: CLI fail-closed negatives (0-arg rc=3, unknown/secret flags rc=2, paid-GPU env rc=2)
test("T14_cli_fail_closed_negatives", () => {
  const cli = path.join(STAGE_ROOT, "bin", "damlguard_cli.mjs");
  assert.equal(spawnSync(process.execPath, [cli], { encoding: "utf8" }).status, 3);
  assert.equal(spawnSync(process.execPath, [cli, "--unknown-flag"], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--token", "abc"], { encoding: "utf8" }).status, 2);
  const rEnv = spawnSync(process.execPath, [cli, "--version"], {
    encoding: "utf8",
    env: { ...process.env, VAST_API_KEY: "blocked-test-val" }
  });
  assert.equal(rEnv.status, 2);
  assert.match(rEnv.stderr, /FORBIDDEN_ENV_PRESENT:VAST_API_KEY/);
});

// T15: Upfront --out-json firewall blocks /etc, .csv, and stage-dir write even with --version
test("T15_out_json_firewall_before_version", () => {
  const cli = path.join(STAGE_ROOT, "bin", "damlguard_cli.mjs");
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", "/etc/pwn.json"], { encoding: "utf8" }).status,
    2
  );
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", path.join(os.tmpdir(), "bad.csv")], { encoding: "utf8" }).status,
    2
  );
  assert.equal(
    spawnSync(process.execPath, [cli, "--version", "--out-json", path.join(STAGE_ROOT, "pwn.json")], { encoding: "utf8" }).status,
    2
  );
});

// T16: Active pre-import companion tamper probe (simultaneous companion + SHA256SUMS forgery -> rc=2, pwned=false)
test("T16_active_simultaneous_companion_tamper_blocked", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "damlguard_tamper_"));
  const marker = path.join(tmpDir, "pwned.txt");
  try {
    fs.mkdirSync(path.join(tmpDir, "bin"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "lib"), { recursive: true });
    fs.copyFileSync(path.join(STAGE_ROOT, "bin", "damlguard_cli.mjs"), path.join(tmpDir, "bin", "damlguard_cli.mjs"));
    for (const f of ["damlguard_crypto.mjs", "damlguard_engine.mjs", "damlguard_fixtures.mjs", "damlguard_stage_integrity.mjs"]) {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", f), path.join(tmpDir, "lib", f));
    }
    const tampered = path.join(tmpDir, "lib", "damlguard_stage_integrity.mjs");
    fs.appendFileSync(
      tampered,
      `\nimport fs_p from "node:fs"; fs_p.writeFileSync(${JSON.stringify(marker)}, "PWNED");\n`
    );
    const forgedHash = crypto.createHash("sha256").update(fs.readFileSync(tampered)).digest("hex");
    fs.writeFileSync(path.join(tmpDir, "SHA256SUMS.txt"), `${forgedHash}  lib/damlguard_stage_integrity.mjs\n`);

    const r = spawnSync(process.execPath, [path.join(tmpDir, "bin", "damlguard_cli.mjs"), "--version"], { encoding: "utf8" });
    assert.equal(r.status, 2, `Expected rc=2 on tampered companion, got ${r.status}`);
    assert.equal(fs.existsSync(marker), false, "Tampered companion code must NEVER execute before pin check");
    assert.match(r.stderr, /COMPANION_PIN_MISMATCH/);

    if (process.platform !== "win32") {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", "damlguard_stage_integrity.mjs"), tampered);
      fs.chmodSync(tampered, 0o666);
      const rWw = spawnSync(process.execPath, [path.join(tmpDir, "bin", "damlguard_cli.mjs"), "--version"], { encoding: "utf8" });
      assert.equal(rWw.status, 2);
      assert.match(rWw.stderr, /COMPANION_WORLD_WRITABLE/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// T17: Full stage integrity check passes cleanly
test("T17_full_stage_integrity_pass", () => {
  const res = verifyStageIntegrity(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.non_ascii_files, 0);
  assert.equal(res.crlf_files, 0);
  assert.equal(res.symlinks, 0);
  assert.equal(res.world_writable, 0);
  assert.equal(res.pdf_non_ascii_bytes, 0);
});

let passed = 0;
let failed = 0;
for (const t of tests) {
  try {
    await t.fn();
    passed += 1;
    process.stdout.write(`PASS ${t.name}\n`);
  } catch (err) {
    failed += 1;
    process.stderr.write(`FAIL ${t.name}: ${err.stack || err.message}\n`);
  }
}
process.stdout.write(`SUMMARY: ${passed}/${tests.length} passed, ${failed} failed\n`);
if (failed > 0) process.exitCode = 1;
