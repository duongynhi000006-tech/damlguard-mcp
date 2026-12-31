// Cloudflare Pages Function - GET /health
// Pure Web-Standard Workers ESM (zero Node runtime globals or built-in imports).

import { ALL_RULES, DAML_RULES, PRIV_RULES, ALP_RULES } from "../lib/damlguard_engine.mjs";

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export async function onRequest(context) {
  const method = context?.request?.method || "GET";
  if (method !== "GET") {
    return new Response(
      JSON.stringify({ ok: false, error: "Method Not Allowed; use GET" }),
      { status: 405, headers: { ...HEADERS, allow: "GET" } }
    );
  }
  return new Response(
    JSON.stringify(
      {
        ok: true,
        service: "damlguard-mcp",
        version: "1.0.0",
        license: "MIT",
        ecosystem: "Canton Network / Daml / Alpend",
        stateless: true,
        telemetry: false,
        tools_count: 5,
        rules: {
          total: ALL_RULES.length,
          daml_static: DAML_RULES.length,
          canton_privacy: PRIV_RULES.length,
          alpend_settlement: ALP_RULES.length
        }
      },
      null,
      2
    ),
    { status: 200, headers: HEADERS }
  );
}
