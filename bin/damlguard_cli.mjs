#!/usr/bin/env node
// DamlGuard-MCP v1.0.0 CLI - Pre-Import Hardcoded Companion SHA-256 Pin Gate & Fail-Closed Interface.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

// Hardcoded pre-import SHA-256 pins verified with O_NOFOLLOW & POSIX non-WW BEFORE importing any companion module.
export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/damlguard_crypto.mjs": "4f5940aa22588d1385f3595a77e81bb17d9fb1bbcc18950fb805dcbb99333ed8",
  "lib/damlguard_engine.mjs": "3b7d95e921b312fbcdaafc8569f83b3a92477d8bc4c7cd2e606c2cfffe3ae033",
  "lib/damlguard_fixtures.mjs": "158f996015271b3b2c2f410b739f1ec5d809a21fd81719e9536f5101dc19cc1a",
  "lib/damlguard_stage_integrity.mjs": "e44ec0376b71978819be9a26fe1983d654e0ffd433d2d1439ac10ebedf8df457"
});

const PRE_IMPORT_FORBIDDEN_ENV = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "VAST_API_TOKEN",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "LAMBDA_LABS_API_KEY",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "PRIME_INTELLECT_API_KEY",
  "TENSORDOCK_API_KEY",
  "FLUIDSTACK_API_KEY",
  "GENESIS_CLOUD_API_KEY",
  "SFCOMPUTE_API_KEY",
  "MODAL_TOKEN_ID",
  "MODAL_TOKEN_SECRET"
];

function preImportHashNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:COMPANION_SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:COMPANION_WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function verifyPreImportCompanions() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const actual = preImportHashNoFollow(path.join(STAGE_ROOT, rel));
    if (actual !== expected) {
      throw new Error(`SECURITY_ERROR:COMPANION_PIN_MISMATCH:${rel}`);
    }
  }
}

function checkPreImportEnv() {
  for (const key of PRE_IMPORT_FORBIDDEN_ENV) {
    if (process.env[key] !== undefined && String(process.env[key]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${key}`);
    }
  }
}

function parseArgs(argv) {
  const knownFlags = new Set([
    "--version",
    "--self-test",
    "--verify-stage",
    "--audit-daml",
    "--verify-privacy",
    "--verify-alpend",
    "--inspect-party",
    "--sarif",
    "--out-json"
  ]);
  const opts = {
    version: false,
    selfTest: false,
    verifyStage: false,
    auditDaml: null,
    verifyPrivacy: null,
    verifyAlpend: null,
    inspectParty: null,
    sarif: false,
    outJson: null
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!knownFlags.has(a)) {
      throw new Error(`SECURITY_ERROR:UNKNOWN_OR_FORBIDDEN_FLAG:${a}`);
    }
    if (a === "--version") opts.version = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--audit-daml") {
      opts.auditDaml = argv[++i];
      if (!opts.auditDaml) throw new Error("SECURITY_ERROR:MISSING_VALUE:--audit-daml");
    } else if (a === "--verify-privacy") {
      opts.verifyPrivacy = argv[++i];
      if (!opts.verifyPrivacy) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-privacy");
    } else if (a === "--verify-alpend") {
      opts.verifyAlpend = argv[++i];
      if (!opts.verifyAlpend) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-alpend");
    } else if (a === "--inspect-party") {
      opts.inspectParty = argv[++i];
      if (!opts.inspectParty) throw new Error("SECURITY_ERROR:MISSING_VALUE:--inspect-party");
    } else if (a === "--out-json") {
      opts.outJson = argv[++i];
      if (!opts.outJson) throw new Error("SECURITY_ERROR:MISSING_VALUE:--out-json");
    }
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      "HOLD: provide --version, --self-test, --verify-stage, --audit-daml <file>, --verify-privacy <json>, --verify-alpend <json>, or --inspect-party <party_id>\n"
    );
    return 3;
  }

  let opts;
  try {
    checkPreImportEnv();
    opts = parseArgs(argv);
    verifyPreImportCompanions();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  const integrity = await import("../lib/damlguard_stage_integrity.mjs");
  const dgCrypto = await import("../lib/damlguard_crypto.mjs");
  const dgEngine = await import("../lib/damlguard_engine.mjs");
  const fixtures = await import("../lib/damlguard_fixtures.mjs");

  let safeOutJson = null;
  if (opts.outJson !== null) {
    try {
      safeOutJson = integrity.validateSafeOutJsonPath(opts.outJson, STAGE_ROOT);
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 2;
    }
  }

  const emit = (payload) => {
    const serialized = JSON.stringify(payload, null, 2) + "\n";
    if (safeOutJson) {
      fs.mkdirSync(path.dirname(safeOutJson), { recursive: true });
      fs.writeFileSync(safeOutJson, serialized, "utf8");
    }
    process.stdout.write(serialized);
  };

  if (opts.version) {
    emit({ ok: true, tool: "damlguard-mcp", version: "1.0.0", license: "MIT" });
    return 0;
  }

  if (opts.verifyStage) {
    const res = integrity.verifyStageIntegrity(STAGE_ROOT);
    emit(res);
    return res.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const vuln = dgEngine.auditDamlContract(fixtures.VULNERABLE_DAML_CONTRACT, "vulnerable_alpend_vault.daml");
    const hard = dgEngine.auditDamlContract(fixtures.HARDENED_DAML_CONTRACT, "hardened_alpend_vault.daml");
    const trap = dgEngine.auditDamlContract(fixtures.COMMENT_TRAP_DAML_CONTRACT, "comment_trap.daml");
    const privOk = dgEngine.verifyCantonPrivacy(fixtures.PRIVACY_COMPLIANT_BUNDLE);
    const privBad = dgEngine.verifyCantonPrivacy(fixtures.PRIVACY_BROKEN_BUNDLE);
    const alpOk = dgEngine.verifyAlpendSettlement(fixtures.ALPEND_COMPLIANT_BUNDLE);
    const alpBad = dgEngine.verifyAlpendSettlement(fixtures.ALPEND_BROKEN_BUNDLE);
    const pInfo = dgCrypto.inspectCantonPartyId(fixtures.SYNTH_BORROWER_PARTY);
    const ok =
      vuln.finding_count === 16 &&
      vuln.score === 0 &&
      hard.finding_count === 0 &&
      hard.score === 100 &&
      trap.finding_count === 0 &&
      trap.score === 100 &&
      privOk.passed === true &&
      privOk.score === 100 &&
      privOk.merkle_root_sha256 === fixtures.PRIVACY_COMPLIANT_EXPECTED_ROOT &&
      privBad.passed === false &&
      privBad.finding_count === 6 &&
      alpOk.passed === true &&
      alpOk.score === 100 &&
      alpOk.merkle_root_sha256 === fixtures.ALPEND_COMPLIANT_EXPECTED_ROOT &&
      alpBad.passed === false &&
      alpBad.finding_count === 8 &&
      pInfo.valid === true &&
      pInfo.namespace_shard_bucket === 15;
    emit({
      ok,
      companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
      daml_vulnerable_findings: vuln.finding_count,
      daml_hardened_findings: hard.finding_count,
      comment_trap_findings: trap.finding_count,
      privacy_compliant_merkle_root: privOk.merkle_root_sha256,
      privacy_broken_findings: privBad.finding_count,
      alpend_compliant_merkle_root: alpOk.merkle_root_sha256,
      alpend_health_factor_n10: alpOk.health_factor_n10,
      alpend_broken_findings: alpBad.finding_count,
      borrower_party_bucket: pInfo.namespace_shard_bucket
    });
    return ok ? 0 : 1;
  }

  if (opts.auditDaml) {
    const abs = path.resolve(opts.auditDaml);
    const src = fs.readFileSync(abs, "utf8");
    const report = dgEngine.auditDamlContract(src, path.basename(abs));
    emit(opts.sarif ? dgEngine.toSarif(report) : report);
    return 0;
  }

  if (opts.verifyPrivacy) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyPrivacy), "utf8"));
    const target = raw.compliant ? raw.compliant : raw;
    emit(dgEngine.verifyCantonPrivacy(target));
    return 0;
  }

  if (opts.verifyAlpend) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyAlpend), "utf8"));
    const target = raw.compliant ? raw.compliant : raw;
    emit(dgEngine.verifyAlpendSettlement(target));
    return 0;
  }

  if (opts.inspectParty) {
    emit(dgCrypto.inspectCantonPartyId(opts.inspectParty));
    return 0;
  }

  process.stderr.write("HOLD: no action flag specified\n");
  return 3;
}

main().then((code) => {
  process.exitCode = code;
});
