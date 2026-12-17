# Kairos Rails — Release Engineering Workspace (Rust + Java 21 + TypeScript npm)

Private unified verification and release workspace built from **`Kairos-Rails-Foundation-RC1.zip`** (`SHA-256: d8311ac52da826dfbc725ed0d9d569f53f69f79864bdf791b303e08f504b7bb4`).

## Products Included
1. **Rust (`kairos-rails` v0.20.0):** Exact RC1 source archive (`rc1-archive/` + `kairos-rails/`, all 183 file hashes verified against `SHA256SUMS`), protocol libraries, supervised Linux worker (`peer-work-task`), P-256 identity exchange, and capacity planner.
2. **Java 21 (`java/kairos-ting-core-2.0.1`):** Zero-dependency JDK 21 core (`org.kairos.ting.*`) with full RC1 settlement parity, `PublicIdentityExchange`, `CapacityPlanner`, `benchmark-nonces.patch` monotonic AES-GCM nonces, 16-test security & parity suite, and runnable JAR packaging.
3. **TypeScript npm (`typescript/kairos-ting-core-2.0.1`):** Zero-dependency ESM TypeScript SDK (`@kairos-ting/core` v2.0.1) incorporating all RC1 `2.0.1-rc.1` hardening plus `PublicIdentity` exchange, `capacity` planner, and cross-language parity tests.
