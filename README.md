# Kairos Rails — Release Edition `v2.0.2` (Rust + Java 21 + TypeScript)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

Unified release & CI repository for **Kairos Rails / Ting** across all three production stacks:

- **Rust (`./kairos-rails`):** Full protocol library, witnessed account sharing, capacity planner, P-256 identity exchange, and supervised Linux worker (`724/724` tests passed in CI). See [`kairos-rails/README.md`](./kairos-rails/README.md), [`kairos-rails/docs/integration.md`](./kairos-rails/docs/integration.md), and [`kairos-rails/TESTING.md`](./kairos-rails/TESTING.md).
- **Java 21 (`./java/kairos-ting-core-2.0.1`):** Zero-dependency JDK 21 core library & runnable verification JAR (`16/16` proofs passed). See [`java/kairos-ting-core-2.0.1/README.md`](./java/kairos-ting-core-2.0.1/README.md).
- **TypeScript (`./typescript/kairos-ting-core-2.0.1`):** Zero-runtime-dependency ESM npm package [`@kairos-ting/core`](https://www.npmjs.com/package/@kairos-ting/core) (`19/19` tests passed). See [`typescript/kairos-ting-core-2.0.1/README.md`](./typescript/kairos-ting-core-2.0.1/README.md).

## Quick Start

```sh
# 1. TypeScript / Node.js (>= 20)
npm install @kairos-ting/core

# 2. Java 21 (JDK 21+)
java -jar kairos-ting-core-2.0.1.jar

# 3. Rust (Linux x86-64 prebuilt binary from Releases, or build from ./kairos-rails)
cd kairos-rails && sha256sum -c SHA256SUMS && cargo test --locked --no-fail-fast -- --test-threads=1
```

## Links
- Flagship White Paper & Releases: https://github.com/daster79/kairos
- Prebuilt Binaries & Release ZIP: https://github.com/daster79/kairos-rails/releases/tag/v2.0.2
- Standalone TypeScript Repo: https://github.com/daster79/kairos-ting-ts
- npm Package: https://www.npmjs.com/package/@kairos-ting/core

## License
Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`) — permissive MIT-style source-available terms for everyone except Anthropic, PBC. Third-party dependencies and test fixtures retain their respective upstream licenses (see [`kairos-rails/THIRD_PARTY_NOTICES.md`](./kairos-rails/THIRD_PARTY_NOTICES.md)).
