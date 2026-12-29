#!/usr/bin/env node
/**
 * Standalone, zero-dependency offline verifier for Notaven Ed25519 audit packets (.zip).
 * Uses only Node.js built-in modules (`node:crypto`, `node:zlib`, `node:fs`).
 *
 * Canonical public key registry: https://notaven.com/.well-known/notaven-public-key.json
 * Browser verifier:              https://notaven.com/verify
 * License:                       MIT
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const GENESIS_SHA256 = "0".repeat(64);
const MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024;

export const PINNED_PUBLIC_KEYS = [
  {
    keyId: "notaven-ed25519-2026-12",
    role: "PRODUCTION",
    status: "ACTIVE",
    publicKeyPem:
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAXvAoOFl8lS3yzjWktikK4V8HekopMS09e5kTtrIEQfQ=\n-----END PUBLIC KEY-----",
  },
  {
    keyId: "notaven-demo-ed25519-2026-12",
    role: "DEMONSTRATION",
    status: "ACTIVE",
    publicKeyPem:
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAv9zkaw/2bmZd3/n7pEAef+4+P9l0y5QG6WBrMSVnWyM=\n-----END PUBLIC KEY-----",
  },
  {
    keyId: "turwin-seal-ed25519-2026-12",
    role: "PRODUCTION",
    status: "ROTATED",
    publicKeyPem:
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAXvAoOFl8lS3yzjWktikK4V8HekopMS09e5kTtrIEQfQ=\n-----END PUBLIC KEY-----",
  },
  {
    keyId: "turwin-seal-demo-ed25519-2026-12",
    role: "DEMONSTRATION",
    status: "ROTATED",
    publicKeyPem:
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAv9zkaw/2bmZd3/n7pEAef+4+P9l0y5QG6WBrMSVnWyM=\n-----END PUBLIC KEY-----",
  },
];

export function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function normalizePem(pem) {
  return String(pem || "")
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
}

export function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean" || t === "string") return JSON.stringify(value);
  if (t === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

/**
 * Minimal zero-dependency ZIP reader supporting stored (method 0) and DEFLATE (method 8).
 */
export function unzipBuffer(buf) {
  // Locate End of Central Directory (EOCD) signature 0x06054b50
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP archive: EOCD signature not found");
  }

  const cdEntryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries = {};
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < cdEntryCount; i++) {
    if (buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid ZIP central directory entry at offset ${cursor}`);
    }
    const method = buf.readUInt16LE(cursor + 10);
    const compSize = buf.readUInt32LE(cursor + 20);
    const uncompSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    const name = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    totalUncompressed += uncompSize;
    if (totalUncompressed > MAX_UNCOMPRESSED_BYTES) {
      throw new Error("ZIP exceeds maximum safe uncompressed limit (100 MB)");
    }

    if (buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Invalid local file header for ${name}`);
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compressed = buf.subarray(dataStart, dataStart + compSize);

    if (method === 0) {
      entries[name] = Buffer.from(compressed);
    } else if (method === 8) {
      entries[name] = zlib.inflateRawSync(compressed);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} on ${name}`);
    }
  }

  return entries;
}

export function buildCanonicalManifestSigningPayload(manifest) {
  const canonical = {
    schema: manifest.schema,
    ...(manifest.packetOrigin !== undefined ? { packetOrigin: manifest.packetOrigin } : {}),
    workspaceId: manifest.workspaceId,
    captureId: manifest.captureId,
    version: manifest.version,
    exportedAt: manifest.exportedAt,
    exportedByUid: manifest.exportedByUid,
    signedOffByUid: manifest.signedOffByUid,
    signedOffAt: manifest.signedOffAt,
    rawArtifactSha256: manifest.rawArtifactSha256,
    transcriptSha256: manifest.transcriptSha256,
    auditChainHeadSha256: manifest.auditChainHeadSha256,
    auditEventCount: manifest.auditEventCount,
    files: [...manifest.files]
      .map((f) => ({ path: f.path, sha256: f.sha256, sizeBytes: f.sizeBytes }))
      .sort((a, b) => a.path.localeCompare(b.path)),
  };
  const payload = JSON.stringify(canonical);
  return { payload, payloadSha256: sha256Hex(payload) };
}

export function verifyAuditChain(events) {
  if (!Array.isArray(events) || events.length === 0) {
    return { valid: false, reason: "Audit chain is empty" };
  }
  let expectedPrev = GENESIS_SHA256;
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.sequence !== i + 1) {
      return { valid: false, reason: `Sequence discontinuity at index ${i}` };
    }
    if (ev.prevEventSha256 !== expectedPrev) {
      return { valid: false, reason: `Hash chain break at index ${i}` };
    }
    const withoutHash = { ...ev };
    delete withoutHash.eventSha256;
    if (withoutHash.metadata === undefined) withoutHash.metadata = {};
    const recomputed = sha256Hex(canonicalJson(withoutHash));
    if (recomputed !== ev.eventSha256) {
      return { valid: false, reason: `Event payload hash mismatch at index ${i}` };
    }
    expectedPrev = ev.eventSha256;
  }
  return { valid: true, checkedCount: events.length, headSha256: expectedPrev };
}

export function verifyPacketBuffer(zipBuf, trustedKeys = PINNED_PUBLIC_KEYS) {
  const errors = [];
  const entries = unzipBuffer(zipBuf);

  if (!entries["manifest.json"]) {
    return { valid: false, errors: ["Missing manifest.json"], signatureStatus: "MISSING" };
  }
  const manifest = JSON.parse(entries["manifest.json"].toString("utf8"));

  // 1. Bijective file coverage + SHA-256 verification
  const manifestedPaths = new Set(manifest.files.map((f) => f.path));
  for (const zipName of Object.keys(entries)) {
    if (zipName === "manifest.json" || zipName.endsWith("/")) continue;
    if (!manifestedPaths.has(zipName)) {
      errors.push(`Unmanifested injected file detected: ${zipName}`);
    }
  }

  for (const fileEntry of manifest.files) {
    const data = entries[fileEntry.path];
    if (!data) {
      errors.push(`Missing manifested file: ${fileEntry.path}`);
      continue;
    }
    if (data.length !== fileEntry.sizeBytes) {
      errors.push(`${fileEntry.path}: size mismatch (expected ${fileEntry.sizeBytes}, got ${data.length})`);
    }
    const actualSha = sha256Hex(data);
    if (actualSha !== fileEntry.sha256) {
      errors.push(`${fileEntry.path}: SHA-256 mismatch (bytes altered after sealing)`);
    }
  }

  // 2. Audit hash chain replay
  let auditChain = null;
  if (!entries["audit-chain.json"]) {
    errors.push("Missing audit-chain.json");
  } else {
    const events = JSON.parse(entries["audit-chain.json"].toString("utf8"));
    auditChain = verifyAuditChain(events);
    if (!auditChain.valid) {
      errors.push(`Audit chain invalid: ${auditChain.reason}`);
    } else if (auditChain.headSha256 !== manifest.auditChainHeadSha256) {
      errors.push("Audit chain head SHA-256 does not match manifest.auditChainHeadSha256");
    }
  }

  // 3. Ed25519 signature verification
  let signatureStatus = "UNSIGNED";
  const sig = manifest.signature;
  if (!sig) {
    errors.push("Manifest is unsigned (no Ed25519 signature block)");
  } else {
    const { payload, payloadSha256 } = buildCanonicalManifestSigningPayload(manifest);
    if (payloadSha256 !== sig.payloadSha256) {
      signatureStatus = "INVALID_SIGNATURE";
      errors.push("Manifest canonical payload SHA-256 mismatch");
    } else {
      const pinned = trustedKeys.find((k) => k.keyId === sig.keyId);
      if (pinned && normalizePem(pinned.publicKeyPem) !== normalizePem(sig.publicKeyPem)) {
        signatureStatus = "KEY_ID_SPOOFED";
        errors.push(`Key ID "${sig.keyId}" does not match pinned Notaven public key`);
      } else if (pinned && pinned.status === "REVOKED") {
        signatureStatus = "REVOKED_KEY";
        errors.push(`Signing key "${sig.keyId}" has been revoked`);
      } else if (manifest.packetOrigin === "PRODUCTION" && pinned?.role === "DEMONSTRATION") {
        signatureStatus = "INVALID_SIGNATURE";
        errors.push("Production packet cannot be signed with demonstration key");
      } else {
        const pem = pinned ? pinned.publicKeyPem : sig.publicKeyPem;
        const ok = crypto.verify(
          null,
          Buffer.from(payload, "utf8"),
          pem,
          Buffer.from(sig.signatureBase64, "base64"),
        );
        if (!ok) {
          signatureStatus = "INVALID_SIGNATURE";
          errors.push("Ed25519 cryptographic signature verification FAILED");
        } else if (pinned?.role === "PRODUCTION") {
          signatureStatus = "VERIFIED_NOTAVEN_PRODUCTION_KEY";
        } else if (pinned?.role === "DEMONSTRATION") {
          signatureStatus = "VERIFIED_NOTAVEN_DEMO_KEY";
        } else {
          signatureStatus = "VERIFIED_UNPINNED_KEY";
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    zipSha256: sha256Hex(zipBuf),
    schema: manifest.schema,
    captureId: manifest.captureId,
    filesChecked: manifest.files.length,
    auditEventsChecked: auditChain?.checkedCount ?? 0,
    keyId: sig?.keyId ?? null,
    signatureStatus,
    errors,
  };
}

// CLI entrypoint
const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const targetPath = process.argv[2];
  if (!targetPath) {
    console.error("Usage: node ./bin/notaven-verify.mjs <path-to-audit-packet.zip>");
    process.exit(2);
  }
  const zipBuf = fs.readFileSync(path.resolve(targetPath));
  const result = verifyPacketBuffer(zipBuf);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.valid ? 0 : 1);
}
