// Cloudflare Pages Function - POST /mcp (JSON-RPC 2.0 Stateless MCP Server)
// Pure Web-Standard Workers ESM (zero Node runtime globals or built-in imports).

import { inspectCantonPartyId, utf8ByteLength } from "../lib/damlguard_crypto.mjs";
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

const MAX_BODY_BYTES = 65536;

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export const MCP_TOOLS = [
  {
    name: "damlguard_audit_contract",
    description: "Static security audit of Canton/Daml smart contracts across 16 rules (DAML-01..16) with optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Daml (.daml) source code (max 64 KiB)" },
        filename: { type: "string" },
        format: { type: "string", enum: ["json", "sarif"] }
      },
      required: ["source"]
    }
  },
  {
    name: "damlguard_verify_canton_privacy",
    description: "Verify Canton sub-transaction privacy projection, signatory/observer informee completeness, Daml authorization, mediator quorum, ledger time skew, and 0x00/0x01 Merkle custody (PRIV-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        synchronizer_id: { type: "string" },
        act_as: { type: "array" },
        views: { type: "array" },
        confirmations: { type: "array" },
        quorum_threshold: { type: "integer" },
        ledger_effective_time_ms: { type: "number" },
        submission_time_ms: { type: "number" },
        deduplication_ttl_sec: { type: "number" },
        expected_merkle_root: { type: "string" }
      },
      required: ["views"]
    }
  },
  {
    name: "damlguard_verify_alpend_settlement",
    description: "Verify Alpend Money Market & ONE Settlement Rail invariants in exact BigInt Daml Numeric 10 (10^10): conservation, health factor, liquidation bounds, utilization curve, oracle freshness, Decentralization Manager quorum, ONE reserve backing, and Merkle custody (ALP-01..08).",
    inputSchema: {
      type: "object",
      properties: {
        settlement_legs: { type: "array" },
        protocol_fees_by_asset: { type: "object" },
        borrower_position: { type: "object" },
        liquidation_params: { type: "object" },
        pool_state: { type: "object" },
        oracle_attestation: { type: "object" },
        decentralization_manager: { type: "object" },
        one_settlement_rail: { type: "object" },
        expected_merkle_root: { type: "string" }
      },
      required: ["settlement_legs"]
    }
  },
  {
    name: "damlguard_inspect_party",
    description: "Validate canonical Canton PartyId (<hint>::1220<sha256-hex>) and derive namespace shard bucket.",
    inputSchema: {
      type: "object",
      properties: {
        party_id: { type: "string" }
      },
      required: ["party_id"]
    }
  },
  {
    name: "damlguard_list_rules",
    description: "List all 30 DamlGuard-MCP security rules across Daml static analysis (DAML-01..16), Canton privacy (PRIV-01..06), and Alpend/ONE settlement (ALP-01..08).",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

function jsonRpcOk(id, result) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: HEADERS
  });
}

function jsonRpcErr(id, code, message, httpStatus = 200) {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }),
    { status: httpStatus, headers: HEADERS }
  );
}

function executeTool(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "damlguard_audit_contract") {
    const report = auditDamlContract(a.source ?? "", a.filename || "Contract.daml");
    return a.format === "sarif" ? toSarif(report) : report;
  }
  if (name === "damlguard_verify_canton_privacy") {
    return verifyCantonPrivacy(a);
  }
  if (name === "damlguard_verify_alpend_settlement") {
    return verifyAlpendSettlement(a);
  }
  if (name === "damlguard_inspect_party") {
    return inspectCantonPartyId(a.party_id ?? "");
  }
  if (name === "damlguard_list_rules") {
    return {
      total: ALL_RULES.length,
      daml_rules: DAML_RULES,
      priv_rules: PRIV_RULES,
      alp_rules: ALP_RULES
    };
  }
  return null;
}

export async function onRequest(context) {
  const request = context?.request;
  if (!request || request.method !== "POST") {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Method Not Allowed; use POST" } }),
      { status: 405, headers: { ...HEADERS, allow: "POST" } }
    );
  }

  const contentLength = Number(request.headers?.get?.("content-length") || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let rawText = "";
  try {
    rawText = await request.text();
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Failed to read request body", 400);
  }

  if (utf8ByteLength(rawText) > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return jsonRpcErr(msg?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (msg.method === "initialize") {
    return jsonRpcOk(msg.id, {
      protocolVersion: "2024-11-05",
      serverInfo: { name: "damlguard-mcp", version: "1.0.0" },
      capabilities: { tools: {} }
    });
  }

  if (msg.method === "notifications/initialized") {
    return jsonRpcOk(msg.id, { acknowledged: true });
  }

  if (msg.method === "tools/list") {
    return jsonRpcOk(msg.id, { tools: MCP_TOOLS });
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments;
    const output = executeTool(toolName, toolArgs);
    if (output === null) {
      return jsonRpcErr(msg.id, -32601, `Unknown tool: ${String(toolName)}`, 200);
    }
    return jsonRpcOk(msg.id, {
      content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
      structuredContent: output,
      isError: false
    });
  }

  return jsonRpcErr(msg.id, -32601, `Method not found: ${msg.method}`, 200);
}
