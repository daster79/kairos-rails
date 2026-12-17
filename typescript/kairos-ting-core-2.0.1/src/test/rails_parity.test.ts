import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  EarningGuardsLedger,
  planCapacity,
  prospectiveQuote,
  PublicIdentity,
  researchHeadroom,
} from "../index.js";

interface IdentityExchangeFixture {
  domain: string;
  payload_utf8: string;
  vectors: Array<{
    name: string;
    rust_public_key: string;
    v2_public_key_id: string;
    signature: string;
  }>;
  invalid_rust_public_keys: Array<{ name: string; value: string }>;
  invalid_v2_public_key_ids: Array<{ name: string; value: string }>;
}

const U64_MAX = 18446744073709551615n;

describe("Kairos Rails RC1 Parity — identity_exchange, capacity, and TESTING.md Section 3", () => {
  it("matches all valid and invalid vectors in shared identity_exchange.json", () => {
    const fixture = JSON.parse(
      readFileSync(
        new URL("../../fixtures/identity_exchange.json", import.meta.url),
        "utf8",
      ),
    ) as IdentityExchangeFixture;

    for (const vec of fixture.vectors) {
      const fromRust = PublicIdentity.fromRustPublicKey(vec.rust_public_key);
      const fromV2 = PublicIdentity.fromV2PublicKeyId(vec.v2_public_key_id);
      assert.equal(fromRust.toV2PublicKeyId(), vec.v2_public_key_id, vec.name);
      assert.equal(fromV2.toRustPublicKey(), vec.rust_public_key, vec.name);
      assert.equal(
        fromRust.verifyLowS(fixture.domain, fixture.payload_utf8, vec.signature),
        true,
        vec.name,
      );
      assert.equal(
        fromV2.verifyLowS(fixture.domain, fixture.payload_utf8, vec.signature),
        true,
        vec.name,
      );
      assert.equal(
        fromRust.verifyLowS(
          fixture.domain,
          fixture.payload_utf8 + "!",
          vec.signature,
        ),
        false,
        `${vec.name} tampered`,
      );
    }

    for (const inv of fixture.invalid_rust_public_keys) {
      assert.throws(() => PublicIdentity.fromRustPublicKey(inv.value), inv.name);
    }
    for (const inv of fixture.invalid_v2_public_key_ids) {
      assert.throws(() => PublicIdentity.fromV2PublicKeyId(inv.value), inv.name);
    }
  });

  it("matches Rust capacity.rs allocation table, research ceiling, bonus & fraction carry", () => {
    const cases: Array<[bigint, bigint, bigint, bigint, bigint, bigint]> = [
      [1_000n, 1_000n, 0n, 950n, 50n, 0n],
      [2_000n, 2_000n, 950n, 1_900n, 100n, 0n],
      [600n, 2_000n, 1_900n, 570n, 30n, 1_330n],
      [600n, 240n, 570n, 240n, 360n, 330n],
      [0n, 100n, 240n, 0n, 0n, 240n],
      [100n, 0n, 0n, 0n, 100n, 0n],
      [19n, 100n, 0n, 19n, 0n, 0n],
      [21n, 100n, 0n, 20n, 1n, 0n],
      [U64_MAX, U64_MAX, 0n, U64_MAX - U64_MAX / 20n, U64_MAX / 20n, 0n],
    ];
    for (const [offered, demand, prev, assigned, unused, released] of cases) {
      assert.deepEqual(planCapacity(offered, demand, prev), {
        targetAssigned: assigned,
        unused,
        assignmentsToRelease: released,
      });
    }

    assert.equal(researchHeadroom(2_000n, 0n, 1_900n), 100n);
    assert.equal(researchHeadroom(2_000n, 0n, 60n), 60n);
    assert.equal(researchHeadroom(2_000n, 90n, 60n), 10n);
    assert.equal(researchHeadroom(2_000n, 100n, 600n), 0n);
    assert.equal(researchHeadroom(U64_MAX, 0n, U64_MAX), U64_MAX / 20n);

    const NOW = 60_000n;
    const limits = {
      maxObservationAgeMs: 1_000n,
      bonusEnabled: true,
      remainingCreditHundredths: 1n << 120n,
    };
    for (const [idle, expectedBonus] of [
      [0n, 0],
      [5n, 0],
      [10n, 5],
      [15n, 10],
      [20n, 15],
      [25n, 20],
      [40n, 20],
    ] as const) {
      const q = prospectiveQuote(
        {
          startMs: 0n,
          endMs: NOW,
          eligibleResourceTime: 100n,
          occupiedResourceTime: 100n - idle,
          furtherApprovedWorkWaiting: true,
        },
        limits,
        NOW,
        NOW + 60_000n,
        100n,
      );
      assert.ok(q);
      assert.equal(q.bonusPercent, expectedBonus);
    }

    // Stale observation falls back to 0% bonus
    const stale = prospectiveQuote(
      {
        startMs: 0n,
        endMs: NOW,
        eligibleResourceTime: 100n,
        occupiedResourceTime: 65n,
        furtherApprovedWorkWaiting: true,
      },
      limits,
      NOW + 1_001n,
      NOW + 2_000n,
      100n,
    );
    assert.equal(stale?.bonusPercent, 0);

    // Fractional carry across split vs combined work
    const boosted = prospectiveQuote(
      {
        startMs: 0n,
        endMs: NOW,
        eligibleResourceTime: 100n,
        occupiedResourceTime: 80n,
        furtherApprovedWorkWaiting: true,
      },
      limits,
      NOW,
      NOW + 60_000n,
      100n,
    )!;
    let rem = 7_500n;
    let turns = 0n;
    for (let i = 0; i < 20; i++) {
      const p = boosted.project(1n, 100n, rem);
      turns += p.turns;
      rem = p.remainderHundredths;
    }
    const combined = boosted.project(20n, 100n, 7_500n);
    assert.equal(turns, combined.turns);
    assert.equal(rem, combined.remainderHundredths);
  });

  it("matches exact TESTING.md Section 3 cross-implementation accounting workload", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });

    // Three consecutive one-unit jobs with threshold 2 -> settled/pending: 0/100, 200/0, 200/100
    const r1 = ledger.creditVerifiedComputeEscrowed("worker", 1, 2);
    assert.equal(ledger.account("worker")?.timeBalance, 0n);
    assert.equal(r1.pendingUnvested, 100n);

    const r2 = ledger.creditVerifiedComputeEscrowed("worker", 1, 2);
    assert.equal(ledger.account("worker")?.timeBalance, 200n);
    assert.equal(r2.pendingUnvested, 0n);

    const r3 = ledger.creditVerifiedComputeEscrowed("worker", 1, 2);
    assert.equal(ledger.account("worker")?.timeBalance, 200n);
    assert.equal(r3.pendingUnvested, 100n);

    // Starting fresh, one two-unit job gives 200/0
    const rFresh = ledger.creditVerifiedComputeEscrowed("fresh", 2, 2);
    assert.equal(ledger.account("fresh")?.timeBalance, 200n);
    assert.equal(rFresh.pendingUnvested, 0n);

    // Five-unit relay cap: 5 forward units consume allowance; 1 reverse unit refused without changing balances
    ledger.creditVerifiedCompute("alice", 10); // 1000
    ledger.creditVerifiedCompute("bob", 10); // 1000
    ledger.settleRelayReceiptCapped("alice", "bob", 5, 1, 5);
    const aliceAfter = ledger.account("alice")!.timeBalance;
    const bobAfter = ledger.account("bob")!.timeBalance;
    assert.throws(() => ledger.settleRelayReceiptCapped("bob", "alice", 1, 1, 5));
    assert.equal(ledger.account("alice")?.timeBalance, aliceAfter);
    assert.equal(ledger.account("bob")?.timeBalance, bobAfter);
  });
});
