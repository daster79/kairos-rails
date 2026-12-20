# `@kairos-ting/core`

Zero-runtime-dependency TypeScript / ESM SDK (`v2.0.1`) for **Kairos Rails / Ting** room governance, NIST P-256 cryptography, cross-language P-256 identity exchange, capacity & quote planning, adaptive audit, staked probation, corpus endorsement, and work-gated accounting.

Requires **Node.js 20 or newer**.

## Install

From npm:

```sh
npm install @kairos-ting/core
```

Or directly from the GitHub Release tarball:

```sh
npm install https://github.com/daster79/kairos-ting-ts/releases/download/v2.0.1/kairos-ting-core-2.0.1.tgz
```

## Quick Start (ESM / TypeScript)

Save as `example.mjs` (or in a project with `"type": "module"` in `package.json`) and run with `node example.mjs`:

```js
import {
  generateIdentity,
  signLowS,
  verifyLowS,
  PublicIdentity,
  planCapacity,
  BftGovernancePolicy,
  EarningGuardsLedger,
} from "@kairos-ting/core";

// 1. Canonical low-S P-256 signing & Rust <-> Java/TS public key interchange
const identity = generateIdentity();
const domain = "example-message-v1";
const message = "Hello, room!";
const signature = signLowS(domain, message, identity.privateKey);
console.log("Verified:", verifyLowS(domain, message, identity.publicKeyId, signature)); // true

const rustHexKey = PublicIdentity.fromV2PublicKeyId(identity.publicKeyId).toRustPublicKey();
console.log("Rust compressed key (66 hex):", rustHexKey);

// 2. BFT governance quorum policy
const policy = new BftGovernancePolicy({
  governors: ["a", "b", "c", "d"],
  faultBound: 1,
  quorum: 3,
});
policy.validateBftProduction();
console.log("Quorum:", policy.hasQuorum(["a", "b", "c"])); // true

// 3. Capacity planning (exact BigInt parity with Rust src/capacity.rs)
const plan = planCapacity(600n, 2000n, 1900n);
console.log("Target assigned:", plan.targetAssigned, "unused:", plan.unused); // 570n, 30n

// 4. Work-gated compute escrow & settlement
const ledger = new EarningGuardsLedger({
  e1ComputeRate: 100n,
  e2RelayRate: 40n,
  e2BurnPerSide: 25n,
  demurrageBps: 100n,
});
ledger.creditVerifiedComputeEscrowed("worker", 1, 2); // 0 settled / 100 pending
const result = ledger.creditVerifiedComputeEscrowed("worker", 1, 2); // 200 settled / 0 pending
console.log("Vested:", result.vestedNow, "Balance:", ledger.account("worker")?.timeBalance); // 200n, 200n
```

TypeScript `.d.ts` declarations are bundled (`import type { EarningGuardsPolicy, CapacityPlan } from "@kairos-ting/core"`). Use an ESM project with `NodeNext` module resolution and ES2022+.

## Available Utilities

| Area | Main Exports & Behavior |
| --- | --- |
| **Cryptography** | `generateIdentity`, `signLowS`, `verifyLowS`, `sha256Hex`, `sha256DomainHex`, `aes256GcmEncrypt`, `aes256GcmDecrypt`. Canonical 64-byte IEEE P1363 unpadded base64url low-S P-256 signatures (high-S rejected). |
| **Identity Exchange** | `PublicIdentity.fromRustPublicKey`, `PublicIdentity.fromV2PublicKeyId`, `toRustPublicKey`, `toV2PublicKeyId`, `verifyLowS`. Validated bidirectional conversion between Rust 33-byte compressed hex keys and Java/TS 65-byte uncompressed base64url `publicKeyId`s. |
| **Capacity Planner** | `planCapacity`, `researchHeadroom`, `prospectiveQuote`, `EarningQuote`. Arbitrary-precision `BigInt` parity with Rust `kairos_rails::capacity` (95% target cap, 5% research ceiling, stale observation handling, and exact fractional carry). |
| **Governance** | `BftGovernancePolicy` validates `n > 3f`, `2q > n + f`, `q <= n - f`, and production `f >= 1` for `n >= 4`. |
| **Adaptive Audit** | `AdaptiveAuditCoordinator` deterministic epoch-entropy audit sampling, reputation debt gating (100% audit rate while indebted), and `canonicalStructuredOutputsEquivalent` numeric-tolerance JSON comparison. |
| **Probation** | `StakedProbationTree` open-entry lineages, invite-staked graduation, 3-hop bidirectional audit elevation, and residual bond floors. |
| **Corpus Endorsement** | `CorpusQuarantineJournal` tracks quarantined items, distinct-lineage endorsements, and small-room governor quorum promotion. |
| **Accounting** | `EarningGuardsLedger` enforces `e1 > e2 > burn > 0` and `2*burn > e2`, work-gated E1 compute escrow, symmetric per-pair E2 relay caps, flat Sybil-invariant demurrage, 365-day market cap, and `authorizeResearchComputeDistinctRoles`. |

AES-256-GCM requires a 32-byte key, a unique 12-byte IV per encryption under the same key, and a 16-byte authentication tag.

## Integration Boundaries

These are in-memory protocol primitives. The host application supplies networking, persistence, consensus replication, key management, and signature/work verification boundaries.

## Build & Test From Source

```sh
npm ci --ignore-scripts
npm test
npm run bench
npm pack --dry-run
```

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).
