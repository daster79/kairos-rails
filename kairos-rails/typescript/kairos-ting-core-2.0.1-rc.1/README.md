# @kairos-ting/core

This source candidate, version 2.0.1-rc.1, provides TypeScript utilities for room governance, cryptography,
adaptive audit, invite-based probation, corpus endorsement and accounting. It
runs on Node.js 20 or newer and has no runtime npm dependencies.

## Install and import

Use the SDK sources in this snapshot. Build, test and pack them in this directory
with Node.js 20 or newer. Use a fresh working copy.

```sh
npm ci --ignore-scripts
npm test
npm pack
```

Install the resulting archive in a separate local consumer project. Copy
the archive there first or point npm at its exact path.

```sh
npm install ./kairos-ting-core-2.0.1-rc.1.tgz
```

The package uses ECMAScript modules (ESM). Save the following example as
`example.mjs` or put it in a project with `"type": "module"` in
`package.json`. Run it with `node example.mjs`.

```js
import {
  generateIdentity,
  signLowS,
  verifyLowS,
  BftGovernancePolicy,
  EarningGuardsLedger,
} from "@kairos-ting/core";

const identity = generateIdentity();
const message = "Hello, room!";
const domain = "example-message-v1";
const signature = signLowS(domain, message, identity.privateKey);
console.log(verifyLowS(domain, message, identity.publicKeyId, signature)); // true

const policy = new BftGovernancePolicy({
  governors: ["a", "b", "c", "d"],
  faultBound: 1,
  quorum: 3,
});
policy.validateBftProduction();
// The application has already validated these signers.
console.log(policy.hasQuorum(["a", "b", "c"])); // true

const ledger = new EarningGuardsLedger({
  e1ComputeRate: 100n,
  e2RelayRate: 40n,
  e2BurnPerSide: 25n,
  demurrageBps: 100n,
});
ledger.creditVerifiedComputeEscrowed("worker", 2, 3);
const result = ledger.creditVerifiedComputeEscrowed("worker", 1, 3);
console.log(result.vestedNow); // 300n
console.log(ledger.account("worker")?.timeBalance); // 300n
```

TypeScript declarations are included. TypeScript users can import types directly
from the package, for example `import type { EarningGuardsPolicy } from
"@kairos-ting/core";`. Use an ESM project, TypeScript's `NodeNext` module and
module-resolution settings, an ES2022 target, and Node.js type declarations for
the target runtime.

## Available utilities

| Area | Main exports and behavior |
| --- | --- |
| Cryptography | `generateIdentity`, `signLowS`, `verifyLowS`, SHA-256 helpers, `aes256GcmEncrypt` and `aes256GcmDecrypt`. P-256 signatures use canonical unpadded base64url encoding of the 64-byte IEEE P1363 representation and require low-S signatures. |
| Governance | `BftGovernancePolicy` validates quorum constraints for governor count `n`, fault bound `f` and quorum `q` (`n > 3f`, `2q > n + f`, `q <= n - f`). The production validator also requires `f >= 1` for `n >= 4`. |
| Adaptive audit | `AdaptiveAuditCoordinator` selects audits deterministically from epoch entropy and tracks outcomes and reputation debt in memory. Debt gates compute dispatch eligibility and requires a 100% audit rate. `canonicalStructuredOutputsEquivalent` compares JSON values using configurable numeric tolerances. |
| Probation | `StakedProbationTree` tracks open-entry lineages, invitations, work, graduation and bond penalties. Invite-linked audit elevation traverses up to three hops in either direction. |
| Corpus endorsement | `CorpusQuarantineJournal` tracks quarantined items and their endorsements. Promotion requires sufficient reputation and distinct non-contributor lineages, or a valid governor quorum in a qualifying small room. |
| Accounting | `EarningGuardsLedger` tracks balances, compute escrow, relay receipts, demurrage and market approvals. Markets have a maximum duration of 365 days, and resolving governors must be disjoint from forecasters. `authorizeResearchComputeDistinctRoles` checks key separation among authorization roles. |

AES-256-GCM accepts a 32-byte key, a 12-byte IV and a 16-byte authentication
tag. Allocate a unique IV for every encryption under the same key, manage
keys outside the library, and supply the same associated data during decryption.

## Integration and limits

- These are local, in-memory primitives. The application supplies networking,
  persistence, consensus, synchronization, participant identities, and
  verification of work, signatures and approvals. State disappears when its
  owning process ends.
- Treat inputs (including identity strings, lineage roots, timestamps, epochs,
  policy values, output tolerances and approval sets) and returned mutable
  state as trusted application data. Validate and constrain them at your
  application's boundary. Use safe integer counts and times, nonnegative
  accounting rates, appropriate integer basis-point values, and unambiguous
  identifiers.
- The pending compute vesting window counts verified **work units**, including
  multiple units credited in one call. Use the escrowed credit method for work
  that should vest after a threshold. Forfeiting pending escrow preserves
  settled balances.
- Relay caps are symmetric across the two directions of a pair for a given
  epoch. The application supplies consistent epoch identifiers and caps.
- Demurrage is calculated per account from liquid plus escrowed balances using
  integer division, and only available liquid balance can be debited. Rounding
  and the liquid-balance limit affect losses. Account splitting can change the
  aggregate loss. Invite bond floors also use integer arithmetic and penalties
  are limited by available reputation. Choose rates, stakes and accounting
  granularity accordingly.
- Quorum membership checks rely on already verified signer identities. The
  market and role-separation methods provide approval guards, while the
  application owns forecasting, scoring, authentication and enforcement.

## Build from source

In the source directory, with Node.js 20 or newer and npm installed:

```sh
npm ci
npm run build
npm test
npm run bench
npm pack --dry-run
```

The build emits JavaScript and declarations in `dist/`. The package archive
contains the root library JavaScript and declaration files, its manifest,
this README and the MITNC-1.0 license. Tests and benchmarks are available in the
source distribution.

## License

MIT + NO CLAUDE License (MITNC-1.0) (`LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE).
