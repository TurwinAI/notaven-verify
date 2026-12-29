import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyPacketBuffer } from "../bin/notaven-verify.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAMPLE_ZIP = path.resolve(__dirname, "../samples/SOP-ADV-0014-v1.0-sample-packet.zip");

test("verifies intact Notaven signed sample audit packet (SOP-ADV-0014) offline", () => {
  const zipBuf = fs.readFileSync(SAMPLE_ZIP);
  const res = verifyPacketBuffer(zipBuf);
  assert.equal(res.valid, true, `Expected valid packet, got errors: ${res.errors.join("; ")}`);
  assert.equal(res.signatureStatus, "VERIFIED_NOTAVEN_DEMO_KEY");
  assert.ok(res.filesChecked >= 5);
  assert.ok(res.auditEventsChecked >= 3);
});

test("fails closed on 1-byte tamper inside sealed archive", () => {
  const zipBuf = Buffer.from(fs.readFileSync(SAMPLE_ZIP));
  // Flip 1 byte in the middle of the archive payload (breaks DEFLATE or SHA-256)
  const mid = Math.floor(zipBuf.length / 2);
  zipBuf[mid] ^= 0x01;
  let failed = false;
  try {
    const res = verifyPacketBuffer(zipBuf);
    failed = !res.valid;
  } catch {
    failed = true;
  }
  assert.equal(failed, true, "1-byte tamper MUST fail closed");
});
