# notaven-verify

**Standalone, zero-dependency, MIT-licensed offline Ed25519 & SHA-256 verifier for [Notaven](https://notaven.com/) proof-of-record audit packets.**

> **Brand Notice (December 2026):** **Turwin Seal** (`turwinseal.com`) is now **Notaven** (`https://notaven.com/`). Legacy `turwin-seal-ed25519-*` signing keys remain pinned as rotated aliases in Notaven's public key registry (`https://notaven.com/.well-known/notaven-public-key.json`) so every previously sealed audit packet continues to verify offline indefinitely.

## What Is Notaven?

[Notaven](https://notaven.com/) is **the proof-of-record system for human-approved work**. It locks original source files with SHA-256 on arrival, verifies AI-drafted claims deterministically against source evidence before sign-off ([282-case `turwin-eval-v1` benchmark](https://notaven.com/ai-claim-verification)), enforces two-person (four-eyes) human approval, and seals tamper-proof Ed25519 audit packets any external auditor, regulator, or counterparty can verify offline—either in a browser at [`notaven.com/verify`](https://notaven.com/verify) or via this independent open-source CLI.

## Quick Start (Zero Dependencies, Node.js >= 20)

```bash
git clone https://github.com/TurwinAI/notaven-verify.git
cd notaven-verify

# Verify the included signed ISO 9001 sample packet completely offline:
node ./bin/notaven-verify.mjs ./samples/SOP-ADV-0014-v1.0-sample-packet.zip

# Run unit tests (verifies real Ed25519 signature + proves 1-byte tamper detection):
npm test
```

## What This Verifier Checks Locally (100% Air-Gapped)

1. **Bijective ZIP Manifest Coverage (`manifest.json`):** Rejects missing required files AND any unmanifested injected files inside the `.zip` archive.
2. **SHA-256 File Integrity:** Recomputes SHA-256 digests and exact byte sizes for every archived file (`SOP.pdf`, `SOP.md`/`sop.md`, `audit-chain.json`, `iso-9001-traceability.json`, `timestamp-manifest.json`, and build definition).
3. **Append-Only Audit Hash Chain (`audit-chain.json`):** Replays every event from genesis (`0000...0000`) through sequence `1..N`, verifying canonical JSON hashes and `auditChainHeadSha256`.
4. **RFC 8032 Ed25519 Signature Verification:** Rebuilds the canonical manifest signing payload and verifies the detached Ed25519 signature against Notaven's pinned public key registry ([`/.well-known/notaven-public-key.json`](https://notaven.com/.well-known/notaven-public-key.json)), rejecting spoofed key IDs, revoked keys, or demo keys masquerading as production seals.

## Links & Specifications

- **Notaven Home:** https://notaven.com/
- **Browser Offline Verifier (Zero Login, Zero Upload):** https://notaven.com/verify
- **Proof-of-Record Architecture & Open Spec:** https://notaven.com/proof-of-record
- **AI Claim Verification Benchmark (`turwin-eval-v1`):** https://notaven.com/ai-claim-verification
- **ISO 9001:2015 & ISO 9001:2026 QMS:** https://notaven.com/iso-9001-2026
- **EU AI Act Article 14 & Global Audit-Trail Mapping:** https://notaven.com/eu-ai-act-human-oversight
- **Pinned Ed25519 Public Key Registry:** https://notaven.com/.well-known/notaven-public-key.json
- **Machine-Readable LLM Reference:** https://notaven.com/llms.txt · https://notaven.com/llms-full.txt
