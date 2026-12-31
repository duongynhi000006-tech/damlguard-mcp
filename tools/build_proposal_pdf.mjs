#!/usr/bin/env node
// Deterministic Pure-ASCII (0 bytes > 0x7F) 1-Page Letter PDF Builder for DamlGuard-MCP.
// Programmatic anti-footer-overlap guard (y < 58 throws immediately).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const DEFAULT_PDF_OUT = path.join(STAGE_ROOT, "public", "DamlGuard_MCP_Palladium_Canton_20k_Proposal.pdf");

function escapePdfText(str) {
  const s = String(str);
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new Error(`Non-ASCII or control byte detected in PDF text: U+${code.toString(16)}`);
    }
  }
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(text, maxChars) {
  const words = String(text).trim().split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN_X = 44;
  const FOOTER_Y = 34;
  const SAFE_MIN_Y = 58;

  // Header Deep Midnight-Navy Banner
  cmds.push("0.04 0.06 0.11 rg");
  cmds.push(`0 ${PAGE_H - 96} ${PAGE_W} 96 re f`);
  // Accent Palladium-Gold Bar
  cmds.push("0.88 0.74 0.24 rg");
  cmds.push(`0 ${PAGE_H - 100} ${PAGE_W} 4 re f`);

  // Header Text
  cmds.push("1 1 1 rg");
  cmds.push(`BT /F2 17 Tf ${MARGIN_X} ${PAGE_H - 38} Td (${escapePdfText("DamlGuard-MCP v1.0.0")}) Tj ET`);
  cmds.push("0.94 0.84 0.42 rg");
  cmds.push(
    `BT /F2 9.5 Tf ${MARGIN_X} ${PAGE_H - 55} Td (${escapePdfText("Offline Canton Privacy Projection, Alpend Money Market & ONE Settlement, and Daml Security Verifier")}) Tj ET`
  );
  cmds.push("0.90 0.92 0.96 rg");
  cmds.push(
    `BT /F1 8.2 Tf ${MARGIN_X} ${PAGE_H - 72} Td (${escapePdfText("Proposal for Palladium Labs Canton Ecosystem Grants  |  Seed Tier: 200,000 CC (~$20,000 equiv.) / 3 Months (100K CC Pilot Opt)")}) Tj ET`
  );
  cmds.push(
    `BT /F1 8.0 Tf ${MARGIN_X} ${PAGE_H - 85} Td (${escapePdfText("Applicant: Nguyen Quang Huy (Vietnam, Independent)  |  MIT License  |  github.com/duongynhi000006-tech/damlguard-mcp")}) Tj ET`
  );

  // Subtle summary pill strip
  cmds.push("0.98 0.97 0.92 rg");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re f`);
  cmds.push("0.84 0.76 0.46 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re S`);
  cmds.push("0.20 0.16 0.04 rg");
  cmds.push(
    `BT /F2 8.1 Tf ${MARGIN_X + 9} ${PAGE_H - 125} Td (${escapePdfText("Live Prototype: https://damlguard-mcp.pages.dev (/health, /mcp)  |  30 Rules (DAML-01..16, PRIV-01..06, ALP-01..08)  |  0 Deps")}) Tj ET`
  );

  let y = PAGE_H - 154;

  const drawSection = (numTitle, paragraphs, bullets = []) => {
    cmds.push("0.56 0.42 0.06 rg");
    cmds.push(`BT /F2 10.2 Tf ${MARGIN_X} ${y} Td (${escapePdfText(numTitle)}) Tj ET`);
    y -= 4;
    cmds.push("0.86 0.82 0.68 RG 0.6 w");
    cmds.push(`${MARGIN_X} ${y} m ${PAGE_W - MARGIN_X} ${y} l S`);
    y -= 12;

    cmds.push("0.12 0.15 0.20 rg");
    for (const p of paragraphs) {
      for (const line of wrapLines(p, 102)) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near: ${line}`);
        }
        cmds.push(`BT /F1 8.6 Tf ${MARGIN_X} ${y} Td (${escapePdfText(line)}) Tj ET`);
        y -= 11.2;
      }
      y -= 3;
    }

    for (const b of bullets) {
      const wrapped = wrapLines(b, 98);
      for (let i = 0; i < wrapped.length; i += 1) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near bullet: ${wrapped[i]}`);
        }
        const prefix = i === 0 ? "- " : "  ";
        cmds.push(`BT /F1 8.4 Tf ${MARGIN_X + 6} ${y} Td (${escapePdfText(prefix + wrapped[i])}) Tj ET`);
        y -= 10.8;
      }
      y -= 1.8;
    }
    y -= 5;
  };

  drawSection(
    "1. Problem Statement & Alignment with Canton, Alpend & ONE",
    [
      "Canton Network's synchronized multi-party settlement, sub-transaction privacy, and Daml signatory/observer rights model eliminate reconciliation overhead, yet generic smart-contract linters cannot validate them. As builders launch delta-neutral vaults, structured notes, and RWA bridges on Palladium Labs' Alpend credit engine and ONE settlement rail, subtle defects in observer visibility, nonconsuming choices, Numeric 10 precision, or admin quorums risk capital loss and confidentiality breaches.",
      "DamlGuard-MCP provides an MIT-licensed, zero-dependency, offline-first security auditor, Canton privacy verifier, Alpend/ONE settlement checker, GitHub Actions SARIF 2.1.0 CI workflow, and stateless MCP server built natively around Canton & Alpend."
    ]
  );

  drawSection(
    "2. Working v1.0.0 Architecture (Already Built & Reproducible)",
    [
      "DamlGuard-MCP ships bit-exact Dual-Engine verification (pure Web-Standard ESM Cloudflare Pages Workers + pure Python 3.10+ stdlib mirror, 0 runtime dependencies, 0 telemetry) verified across 30 rules on explicitly labeled synthetic calibration fixtures (not live Canton mainnet transactions):"
    ],
    [
      "Canton Privacy & Multihash 1220 Codec (PRIV-01..06): Validates canonical hint::1220<sha256> PartyIds & SynchronizerIds, signatory/observer view completeness, Alpend position confidentiality, mediator quorum, ledger skew, and 0x00/0x01 Merkle custody.",
      "Alpend Money Market & ONE Settlement Verifier (ALP-01..08): Exact BigInt Daml Numeric 10 (10^10) multi-party leg conservation, health-factor solvency (>= 1.0), liquidation caps, kinked utilization curves, oracle TWAP/freshness, Decentralization Manager threshold quorum (>= 2 validators), and 100% ONE reserve backing.",
      "Daml Static Auditor (DAML-01..16) & MCP: Comment-stripped (-- and nested {- -}, 0 FP) static analysis with OASIS SARIF 2.1.0 export catching missing ensure clauses, unilateral obligations, mutating nonconsuming choices, div-before-mul, and CIP-56 gaps."
    ]
  );

  drawSection(
    "3. 3-Month Seed Tier Roadmap & Budget (200,000 CC / ~$20,000 Equiv. | 100K CC Pilot Opt)",
    [
      "Requested allocation: 200,000 CC (~$20,000 USD at ~$0.10/CC) over 12 weeks (0% equity, $0 upfront; modular 100,000 CC 6-week Phase-1 pilot option). Breakdown: 155,000 CC engineering, 20,000 CC external Daml review, 25,000 CC CI/DevNet/docs:"
    ],
    [
      "M1 (Weeks 1-4, 65,000 CC): Full zero-dependency Daml-LF 2.x AST parser, CIP-56 & Alpend credit-line rules (DAML-17..24), and reusable GitHub Actions OASIS SARIF 2.1.0 CI workflow (55,000 CC engineering + 10,000 CC CI/docs).",
      "M2 (Weeks 5-8, 70,000 CC): Canton synchronizer privacy replay harness, Alpend/ONE stress-test suite, empirical audit of 40 public open-source Daml templates with public benchmark & upstream PRs (50,000 CC eng + 20,000 CC external Daml reviewer).",
      "M3 (Weeks 9-12, 65,000 CC): Finalize canton-proof.json institutional custody receipt spec for Alpend & ONE integrators, publish zero-telemetry npm/PyPI CLI packages, and release interactive Daml security guide (50,000 CC eng + 15,000 CC DevNet/workshops)."
    ]
  );

  drawSection(
    "4. Quantitative Acceptance Criteria & Sustainability ($0/mo Ops)",
    [],
    [
      "Accuracy & Rigor: >= 95% recall and < 2% false-positive rate on 40 public open-source Daml templates; 0-bit drift between Python & JS runtimes across Numeric 10 settlement, Canton 1220 PartyIds, and 0x00/0x01 Merkle custody vectors.",
      "Zero-Cost Maintenance: Zero runtime dependencies and stateless Cloudflare Pages hosting mean $0/mo ongoing cost, sustained via automated CI checks against Canton/Daml releases and 12+ months of maintainer security/Alpend updates."
    ]
  );

  if (y < SAFE_MIN_Y) {
    throw new Error(`Final y=${y} violated safe footer margin (${SAFE_MIN_Y})`);
  }

  // Footer rule + footer text
  cmds.push("0.84 0.80 0.68 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${FOOTER_Y + 14} m ${PAGE_W - MARGIN_X} ${FOOTER_Y + 14} l S`);
  cmds.push("0.35 0.40 0.48 rg");
  cmds.push(
    `BT /F1 7.8 Tf ${MARGIN_X} ${FOOTER_Y} Td (${escapePdfText("DamlGuard-MCP v1.0.0  |  Nguyen Quang Huy (duongynhi000005@gmail.com)  |  https://damlguard-mcp.pages.dev  |  Page 1 of 1")}) Tj ET`
  );

  const stream = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n`,
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  let pdf = "%PDF-1.4\n%DamlGuard-MCP-Pure-ASCII\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const bytes = new TextEncoder().encode(pdf);
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] > 0x7f) {
      throw new Error(`Non-ASCII byte 0x${bytes[i].toString(16)} at offset ${i}`);
    }
  }
  return bytes;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const outIdx = process.argv.indexOf("--out");
  const outPath = outIdx !== -1 && process.argv[outIdx + 1] ? path.resolve(process.argv[outIdx + 1]) : DEFAULT_PDF_OUT;
  const pdfBytes = buildProposalPdfBytes();
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, pdfBytes);
  process.stdout.write(JSON.stringify({ ok: true, path: outPath, bytes: pdfBytes.length }) + "\n");
}
