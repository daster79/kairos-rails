# Kairos Rails / Ting — Java 21 Core (`org.kairos.ting` v2.0.1)

Zero-dependency **JDK 21** implementation of the Kairos Rails / Ting v2 core protocol: P-256 low-S cryptography, Rust <-> Java/TypeScript P-256 identity exchange, capacity & quote arithmetic, BFT governance quorum checks, adaptive auditing with reputation debt, staked probation trees, corpus quarantine endorsement, and work-gated accounting with flat Sybil-invariant demurrage.

Requires **OpenJDK / JDK 21 or newer** (`javac` / `java`, or Maven 3.9+). Zero external runtime dependencies.

## Quick Start — Run the Prebuilt Verification JAR

Download `kairos-ting-core-2.0.1.jar` from [Release `v2.0.1`](https://github.com/daster79/kairos/releases/tag/v2.0.1) and run all 16 proofs plus the `100,000` Virtual Threads & crypto benchmark:

```sh
java -jar kairos-ting-core-2.0.1.jar
```

## Build From Source (JDK 21 or Maven)

Using `javac` + `jar` directly (zero external build plugins required):

```sh
mkdir -p out
javac --release 21 -d out $(find src/main/java -name '*.java')
jar --create --file kairos-ting-core-2.0.1.jar \
  --main-class org.kairos.ting.KairosJavaVerifyAndBench \
  -C out .
java -jar kairos-ting-core-2.0.1.jar
```

Or using Maven:

```sh
mvn clean package
java -cp target/kairos-ting-core-2.0.1.jar org.kairos.ting.KairosJavaVerifyAndBench
```

## Usage Example (Java 21)

Add `kairos-ting-core-2.0.1.jar` to your classpath (`-cp kairos-ting-core-2.0.1.jar`):

```java
import org.kairos.ting.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Set;

public class Example {
    public static void main(String[] args) throws Exception {
        // 1. Canonical low-S P-256 identity, signing & Rust/v2 key interchange
        KairosCrypto.Identity id = KairosCrypto.generateIdentity();
        byte[] msg = "Hello, Kairos room!".getBytes(StandardCharsets.UTF_8);
        String sig = KairosCrypto.signLowS("kairos-example-v1", msg, id.privateKey());
        boolean ok = KairosCrypto.verifyLowS("kairos-example-v1", msg, id.publicKeyId(), sig);
        String rustHexKey = PublicIdentityExchange.fromV2PublicKeyId(id.publicKeyId()).toRustPublicKey();
        System.out.println("Verified=" + ok + " | Rust compressed key=" + rustHexKey);

        // 2. BFT governance quorum check (n > 3f, 2q > n + f, q <= n - f, f >= 1 for n >= 4)
        BftGovernance.Policy policy = new BftGovernance.Policy(Set.of("g1", "g2", "g3", "g4"), 1, 3);
        policy.validateBftProduction();
        System.out.println("Quorum reached=" + policy.hasQuorum(Set.of("g1", "g2", "g3")));

        // 3. Capacity planning (exact parity with Rust src/capacity.rs)
        CapacityPlanner.CapacityPlan plan = CapacityPlanner.planCapacity(
            BigInteger.valueOf(600), BigInteger.valueOf(2000), BigInteger.valueOf(1900));
        System.out.println("Target assigned=" + plan.targetAssigned() + ", unused=" + plan.unused());

        // 4. Work-gated compute escrow & symmetric pair relay caps
        EarningGuardsLedger ledger = new EarningGuardsLedger(100, 40, 25, 100);
        ledger.creditVerifiedComputeEscrowed("worker-1", 1, 2); // 0 settled / 100 pending
        long[] res = ledger.creditVerifiedComputeEscrowed("worker-1", 1, 2); // 200 settled / 0 pending
        System.out.println("Vested now=" + res[1] + ", balance=" + ledger.account("worker-1").timeBalance);
    }
}
```

## Included Classes (`org.kairos.ting`)

| Class | Purpose |
| --- | --- |
| `KairosCrypto` | NIST P-256 identity generation, canonical IEEE P1363 low-S signing/verification (high-S rejected), domain-separated SHA-256, and strict 32-byte key / 12-byte IV AES-256-GCM. |
| `PublicIdentityExchange` | Validated bidirectional conversion between Rust 33-byte compressed hex keys (`02`/`03`) and Java/TS 65-byte uncompressed base64url `publicKeyId`s (`04`). |
| `CapacityPlanner` | Exact arbitrary-precision `BigInteger` pool allocation, 95% target ceiling, 5% research headroom, prospective bonus quotes, and fractional hundredths carry. |
| `BftGovernance` | BFT governor quorum validation (`n > 3f`, `2q > n + f`, `q <= n - f`) and production `f >= 1` guard. |
| `AdaptiveAuditEngine` | Deterministic epoch-entropy audit sampling, structured JSON numeric-tolerance equivalence, reputation debt tracking, and E1 dispatch gating. |
| `StakedProbationTree` | Open-entry lineage pooling, invite-staked probation graduation, bidirectional 3-hop audit elevation, and 20% residual bond floor. |
| `CorpusQuarantine` | Quarantine submission, distinct-lineage endorsement, and small-room governor quorum promotion. |
| `EarningGuardsLedger` | Strict rate invariants (`e1 > e2 > burn > 0`, `2*burn > e2`), work-gated E1 escrow, symmetric per-pair E2 relay caps, flat Sybil-invariant demurrage, 365-day market cap, and 4-role research key separation. |
| `KairosJavaVerifyAndBench` | Runnable verification suite (`16` proofs + `100,000` Virtual Threads & crypto benchmarks). |

## Integration Boundaries

These classes are in-memory protocol primitives. Your host application supplies persistent storage, authenticated network transport, consensus replication, key management (unique nonces per AES-GCM encryption), and local execution consent controls.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).
