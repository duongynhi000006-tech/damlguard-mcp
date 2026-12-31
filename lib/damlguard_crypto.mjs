// Pure Web-Standard JS (zero Node runtime globals or built-in imports).
// Canton Network Cryptography, Multihash 1220 PartyId/DomainId Codec,
// Exact BigInt Daml Numeric 10 (10^10) Fixed-Point Arithmetic & Domain-Separated Merkle Tree.

export const NUMERIC10_SCALE = 10000000000n; // Daml Decimal = Numeric 10 (10 decimal places)
export const BPS_DENOM = 10000n;
export const CANTON_MULTIHASH_SHA256_PREFIX = "1220";
export const MAX_LEDGER_TIME_SKEW_MS = 60000;
export const DEFAULT_MAX_ORACLE_AGE_SEC = 300;
export const DEFAULT_MAX_ORACLE_DEV_BPS = 500n;

export function utf8Bytes(text) {
  return new TextEncoder().encode(String(text));
}

export function utf8ByteLength(text) {
  return utf8Bytes(text).length;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

// FIPS 180-4 SHA-256 implemented strictly via Uint8Array & Uint32Array
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input) {
  const data = input instanceof Uint8Array ? input : utf8Bytes(input);
  const bitLen = BigInt(data.length) * 8n;
  const padLen = ((56 - ((data.length + 1) % 64)) + 64) % 64;
  const totalLen = data.length + 1 + padLen + 8;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(totalLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(totalLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

const LEAF_PREFIX = utf8Bytes("CANTON_VIEW_V1:");
const NODE_PREFIX = utf8Bytes("CANTON_NODE_V1:");

export function domainLeafHash(payload) {
  const raw = payload instanceof Uint8Array ? payload : utf8Bytes(payload);
  const out = new Uint8Array(1 + LEAF_PREFIX.length + raw.length);
  out[0] = 0x00;
  out.set(LEAF_PREFIX, 1);
  out.set(raw, 1 + LEAF_PREFIX.length);
  return sha256Bytes(out);
}

export function domainNodeHash(left, right) {
  const out = new Uint8Array(1 + NODE_PREFIX.length + left.length + right.length);
  out[0] = 0x01;
  out.set(NODE_PREFIX, 1);
  out.set(left, 1 + NODE_PREFIX.length);
  out.set(right, 1 + NODE_PREFIX.length + left.length);
  return sha256Bytes(out);
}

export function computeCantonMerkleRoot(leaves) {
  const sorted = [...(leaves || [])].map((x) => String(x)).sort();
  if (sorted.length === 0) {
    return bytesToHex(domainLeafHash("EMPTY_CANTON_MERKLE"));
  }
  let level = sorted.map((item) => domainLeafHash(item));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(domainNodeHash(level[i], level[i + 1]));
      } else {
        next.push(domainNodeHash(level[i], level[i]));
      }
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

// Canton PartyId: <hint>::1220<64-lowercase-hex-sha256>
export function deriveCantonFingerprint(seedLabel) {
  return CANTON_MULTIHASH_SHA256_PREFIX + sha256Hex("CANTON_NAMESPACE_V1:" + String(seedLabel));
}

export function makeCantonPartyId(hint, seedLabel) {
  return `${String(hint)}::${deriveCantonFingerprint(seedLabel)}`;
}

export function inspectCantonPartyId(partyId) {
  const raw = String(partyId || "").trim();
  const parts = raw.split("::");
  if (parts.length !== 2) {
    return {
      valid: false,
      party_id: raw,
      error: "Canton PartyId must follow <hint>::<1220-fingerprint> format"
    };
  }
  const [hint, fp] = parts;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(hint)) {
    return {
      valid: false,
      party_id: raw,
      error: "Invalid PartyId hint (expected 1..64 ASCII alphanumeric/underscore/hyphen chars)"
    };
  }
  if (!/^1220[0-9a-f]{64}$/.test(fp)) {
    return {
      valid: false,
      party_id: raw,
      error: "Invalid Canton namespace fingerprint (expected 1220 multihash prefix + 64 lowercase hex)"
    };
  }
  const digestHex = fp.slice(4);
  const namespaceShard = parseInt(digestHex.slice(0, 2), 16) % 16;
  return {
    valid: true,
    party_id: raw,
    hint,
    multihash_prefix: CANTON_MULTIHASH_SHA256_PREFIX,
    hash_algorithm: "sha2-256",
    fingerprint: fp,
    digest_hex: digestHex,
    namespace_shard_bucket: namespaceShard
  };
}

export function isValidSynchronizerId(syncId) {
  const raw = String(syncId || "").trim();
  const parts = raw.split("::");
  if (parts.length !== 2) return false;
  return /^[A-Za-z0-9_.-]{1,64}$/.test(parts[0]) && /^1220[0-9a-f]{64}$/.test(parts[1]);
}

export function isValidContractId(cid) {
  return /^00[0-9a-f]{64}$/.test(String(cid || "").trim());
}

// Parse exact Daml Numeric 10 decimal string (e.g., "1250.50" or integer scaled string) into BigInt * 10^10
export function parseNumeric10(val) {
  if (typeof val === "bigint") return val;
  const s = String(val ?? "").trim();
  if (!/^-?\d+(?:\.\d{1,10})?$/.test(s)) return null;
  const neg = s.startsWith("-");
  const body = neg ? s.slice(1) : s;
  const [whole, frac = ""] = body.split(".");
  const fracPadded = frac.padEnd(10, "0");
  const absVal = BigInt(whole) * NUMERIC10_SCALE + BigInt(fracPadded);
  return neg ? -absVal : absVal;
}

export function formatNumeric10(scaledInt) {
  const n = BigInt(scaledInt);
  const neg = n < 0n;
  const absVal = neg ? -n : n;
  const whole = absVal / NUMERIC10_SCALE;
  const frac = (absVal % NUMERIC10_SCALE).toString().padStart(10, "0");
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}
