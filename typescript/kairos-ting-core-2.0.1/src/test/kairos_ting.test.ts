import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import {
  AdaptiveAuditCoordinator,
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  authorizeResearchComputeDistinctRoles,
  BftGovernancePolicy,
  canonicalStructuredOutputsEquivalent,
  CorpusQuarantineJournal,
  EarningGuardsLedger,
  generateIdentity,
  makeMalleableHighS,
  openEntryPoolLineage,
  signLowS,
  StakedProbationTree,
  verifyLowS,
} from "../index.js";

describe("@kairos-ting/core", () => {
  it("enforces canonical P-256 low-S signatures and rejects high-S malleability", () => {
    const id = generateIdentity();
    const payload = Buffer.from("example payload", "utf8");
    const sig = signLowS("example-message-v1", payload, id.privateKey);
    assert.equal(verifyLowS("example-message-v1", payload, id.publicKeyId, sig), true);

    const highS = makeMalleableHighS(sig);
    assert.notEqual(highS, sig);
    assert.equal(verifyLowS("example-message-v1", payload, id.publicKeyId, highS), false);
    assert.equal(verifyLowS("wrong-domain", payload, id.publicKeyId, sig), false);
    assert.equal(verifyLowS("example-message-v1", payload, id.publicKeyId, sig + "="), false);
  });

  it("roundtrips AES-256-GCM and rejects tampered AAD or invalid IV and tag lengths", () => {
    const key = randomBytes(32);
    const iv = randomBytes(12);
    const aad = Buffer.from("room-1:message", "utf8");
    const pt = Buffer.from("example encrypted message", "utf8");
    const { ciphertext, authTag } = aes256GcmEncrypt(key, iv, pt, aad);
    assert.equal(authTag.byteLength, 16);
    assert.deepEqual(aes256GcmDecrypt(key, iv, ciphertext, authTag, aad), pt);
    for (const length of [0, 8, 16]) {
      const invalidIv = Buffer.alloc(length);
      assert.throws(() => aes256GcmEncrypt(key, invalidIv, pt, aad), /IV must be 12 bytes/);
      assert.throws(
        () => aes256GcmDecrypt(key, invalidIv, ciphertext, authTag, aad),
        /IV must be 12 bytes/,
      );
    }
    for (const length of [4, 8, 12, 15]) {
      assert.throws(
        () => aes256GcmDecrypt(key, iv, ciphertext, authTag.subarray(0, length), aad),
        /auth tag must be 16 bytes/,
      );
    }
    assert.throws(() =>
      aes256GcmDecrypt(key, iv, ciphertext, authTag, Buffer.from("wrong-aad")),
    );
  });

  it("rejects faultBound=0 in production rooms with at least four governors", () => {
    const govs = new Set(["g1", "g2", "g3", "g4", "g5"]);
    const weak = new BftGovernancePolicy({ governors: govs, faultBound: 0, quorum: 3 });
    weak.validate();
    assert.throws(() => weak.validateBftProduction());

    const bft = new BftGovernancePolicy({ governors: govs, faultBound: 1, quorum: 4 });
    bft.validateBftProduction();
    assert.equal(bft.hasQuorum(["g1", "g2", "g3", "g4"]), true);
    assert.equal(bft.hasQuorum(["g1", "g2", "g3"]), false);
    assert.equal(bft.hasQuorum(["g1", "g2", "g3", "g3", "unknown"]), false);
  });

  it("structured JSON comparison tolerates numeric drift and detects value or unit differences", () => {
    const reference = '{"unit": "J", "value": 125.000001, "steps": [1.0, 2.5]}';
    const alternate = '{"steps":[1.0000002, 2.4999998],"value":125.0,"unit":"J"}';
    assert.equal(canonicalStructuredOutputsEquivalent(reference, alternate, 1e-4, 1e-9), true);

    const differentValue = '{"unit": "J", "value": 250.0, "steps": [1.0, 2.5]}';
    assert.equal(canonicalStructuredOutputsEquivalent(reference, differentValue, 1e-4, 1e-9), false);

    const differentUnit = '{"unit": "N", "value": 125.0, "steps": [1.0, 2.5]}';
    assert.equal(canonicalStructuredOutputsEquivalent(reference, differentUnit, 1e-4, 1e-9), false);
  });

  it("carries reputation shortfalls as debt and gates E1 dispatch", () => {
    const coord = new AdaptiveAuditCoordinator({
      room: "audit-room",
      genesisId: "audit-genesis",
      baseRateBps: 500,
      minFloorBps: 200,
      probationRateBps: 2_500,
      cleanRepGain: 1n,
      divergenceRepSlash: 60n,
      slashAuditBoostBps: 5_000,
      cleanBoostDecayBps: 200,
    });
    coord.upsertPeer({ peerId: "w", lineageRoot: "lin-w", reputation: 10n, graduated: true });
    coord.upsertPeer({ peerId: "a", lineageRoot: "lin-a", reputation: 100n, graduated: true });
    coord.upsertPeer({ peerId: "t", lineageRoot: "lin-t", reputation: 100n, graduated: true });
    assert.equal(coord.isE1DispatchEligible("w"), true);

    let ent = "";
    for (let i = 0; i < 100_000; i++) {
      const cand = `ent-${i}`;
      if (coord.shouldAuditJob("job-audit-001", "w", cand)) {
        ent = cand;
        break;
      }
    }
    assert.notEqual(ent, "");
    const res = coord.resolveAuditedJob({
      jobId: "job-audit-001",
      workerId: "w",
      workerOutput: '{"value":999}',
      auditorId: "a",
      auditorOutput: '{"value":125}',
      tiebreakerId: "t",
      tiebreakerOutput: '{"value":125.000001}',
      epochEntropy: ent,
    });
    assert.equal(res.verdict, "WORKER_SLASHED");
    assert.equal(res.repBurned, 10n);
    assert.equal(res.debtAdded, 50n);
    assert.equal(res.timeConfiscated, 0n);
    assert.equal(coord.reputationDebt("w"), 50n);
    assert.equal(coord.isE1DispatchEligible("w"), false);
    assert.equal(coord.computeAuditRateBps("w"), 10_000);
    assert.equal(coord.shouldAuditJob("job-clean", "w", ent), true);
    const clean = coord.resolveAuditedJob({
      jobId: "job-clean",
      workerId: "w",
      workerOutput: '{"value":125}',
      auditorId: "a",
      auditorOutput: '{"value":125}',
      epochEntropy: ent,
    });
    assert.equal(clean.verdict, "CLEAN");
    assert.equal(coord.reputationDebt("w"), 49n);
    assert.equal(coord.isE1DispatchEligible("w"), false);
  });

  it("forfeits unvested E1 escrow while preserving the settled balance", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    ledger.creditVerifiedCompute("w", 5); // 500 settled
    for (let i = 0; i < 40; i++) {
      const st = ledger.creditVerifiedComputeEscrowed("w", 1, 75);
      assert.equal(st.vestedNow, 0n);
    }
    assert.equal(ledger.account("w")?.unvestedE1Escrow, 4_000n);
    assert.equal(ledger.forfeitUnvestedE1Escrow("w"), 4_000n);
    assert.equal(ledger.account("w")?.unvestedE1Escrow, 0n);
    assert.equal(ledger.account("w")?.timeBalance, 500n);
    assert.equal(ledger.account("w")?.unvestedE1Jobs, 0);
    const pending = ledger.creditVerifiedComputeEscrowed("w", 2, 3);
    assert.equal(pending.pendingUnvested, 200n);
    assert.equal(pending.vestedNow, 0n);
    const vested = ledger.creditVerifiedComputeEscrowed("w", 1, 3);
    assert.equal(vested.pendingUnvested, 0n);
    assert.equal(vested.vestedNow, 300n);
    assert.equal(ledger.account("w")?.timeBalance, 800n);
  });

  it("enforces a shared per-pair relay cap in both directions within an epoch", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    ledger.creditVerifiedCompute("p1", 100);
    ledger.creditVerifiedCompute("p2", 100);
    ledger.settleRelayReceiptCapped("p1", "p2", 5, 1, 5);
    assert.throws(() => ledger.settleRelayReceiptCapped("p1", "p2", 1, 1, 5));
    assert.throws(() => ledger.settleRelayReceiptCapped("p2", "p1", 1, 1, 5));
    assert.doesNotThrow(() => ledger.settleRelayReceiptCapped("p2", "p1", 1, 2, 5));
  });

  it("validates earning policies and retains their validated rates", () => {
    const policy = {
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    };
    for (const invalid of [
      { e1ComputeRate: 0n },
      { e1ComputeRate: 40n },
      { e2RelayRate: -1n },
      { e2BurnPerSide: 0n },
      { e2BurnPerSide: 20n },
      { e2BurnPerSide: 40n },
      { demurrageBps: -1n },
      { demurrageBps: 10_001n },
      { e1ComputeRate: 100 as unknown as bigint },
    ]) {
      assert.throws(() => new EarningGuardsLedger({ ...policy, ...invalid }));
    }
    const ledger = new EarningGuardsLedger({ ...policy, demurrageBps: 0n });
    ledger.creditVerifiedCompute("w", 1);
    assert.equal(ledger.applyFlatSybilInvariantDemurrage().size, 0);
    const fixed = new EarningGuardsLedger(policy);
    policy.e1ComputeRate = -100n;
    fixed.creditVerifiedCompute("w", 1);
    assert.equal(fixed.account("w")?.timeBalance, 100n);
  });

  it("rejects unsafe work and relay quantities without changing ledger state", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    const invalid = [NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1];
    for (const units of [0, ...invalid]) {
      assert.throws(() => ledger.creditVerifiedCompute("w", units));
      assert.throws(() => ledger.creditVerifiedComputeEscrowed("w", units, 3));
    }
    for (const value of invalid) {
      assert.throws(() => ledger.creditVerifiedComputeEscrowed("w", 1, value));
    }
    assert.equal(ledger.account("w"), undefined);

    ledger.creditVerifiedCompute("relay", 2);
    ledger.creditVerifiedCompute("receiver", 2);
    for (const units of [0, ...invalid]) {
      assert.throws(() => ledger.settleRelayReceiptCapped("relay", "receiver", units, 0, 5));
    }
    for (const epoch of invalid) {
      assert.throws(() => ledger.settleRelayReceiptCapped("relay", "receiver", 1, epoch, 5));
    }
    for (const cap of [0, ...invalid]) {
      assert.throws(() => ledger.settleRelayReceiptCapped("relay", "receiver", 1, 0, cap));
    }
    assert.equal(ledger.account("relay")?.timeBalance, 200n);
    assert.equal(ledger.account("receiver")?.timeBalance, 200n);
    ledger.settleRelayReceiptCapped("relay", "receiver", 5, 0, 5);

    assert.equal(ledger.creditVerifiedComputeEscrowed("w", 1, 3).vestedNow, 0n);
    assert.deepEqual(ledger.creditVerifiedComputeEscrowed("w", 2, 0), {
      pendingUnvested: 100n,
      vestedNow: 200n,
    });
    assert.equal(ledger.account("w")?.unvestedE1Jobs, 1);
    assert.throws(() => ledger.creditVerifiedComputeEscrowed("w", 1, NaN));
    assert.deepEqual(ledger.creditVerifiedComputeEscrowed("w", 2, 3), {
      pendingUnvested: 0n,
      vestedNow: 300n,
    });
    assert.equal(ledger.account("w")?.timeBalance, 500n);
  });

  it("handles escrow thresholds and relay caps at the safe integer boundary", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    const max = Number.MAX_SAFE_INTEGER;
    ledger.creditVerifiedComputeEscrowed("w", max - 1, max);
    const vested = ledger.creditVerifiedComputeEscrowed("w", max, max);
    const expected = (BigInt(max - 1) + BigInt(max)) * 100n;
    assert.deepEqual(vested, { pendingUnvested: 0n, vestedNow: expected });
    assert.equal(ledger.account("w")?.timeBalance, expected);
    assert.equal(ledger.account("w")?.unvestedE1Jobs, 0);

    ledger.creditVerifiedCompute("relay", max);
    ledger.creditVerifiedCompute("receiver", max);
    ledger.settleRelayReceiptCapped("relay", "receiver", max - 1, 0, max);
    assert.throws(() => ledger.settleRelayReceiptCapped("receiver", "relay", 2, 0, max));
    ledger.settleRelayReceiptCapped("receiver", "relay", 1, 0, max);
    assert.throws(() => ledger.settleRelayReceiptCapped("relay", "receiver", 1, 0, max));
  });

  it("keeps delimiter-containing relay pairs independent and rejects failed settlements atomically", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    for (const peer of ["a", "b|c", "a|b", "c"]) {
      ledger.creditVerifiedCompute(peer, 1);
    }
    ledger.settleRelayReceiptCapped("a", "b|c", 2, 0, 2);
    ledger.settleRelayReceiptCapped("a|b", "c", 2, 0, 2);
    const a = { ...ledger.account("a") };
    const bc = { ...ledger.account("b|c") };
    assert.throws(() => ledger.settleRelayReceiptCapped("b|c", "a", 1, 0, 2));
    assert.deepEqual(ledger.account("a"), a);
    assert.deepEqual(ledger.account("b|c"), bc);
    ledger.settleRelayReceiptCapped("b|c", "a", 1, 0, 3);
    assert.throws(() => ledger.settleRelayReceiptCapped("a", "b|c", 1, 0, 3));

    const balance = ledger.account("a")?.timeBalance;
    assert.throws(() => ledger.settleRelayReceiptCapped("a", "new", 1, 0, 1));
    assert.equal(ledger.account("new"), undefined);
    assert.equal(ledger.account("a")?.timeBalance, balance);
    ledger.ensureAccount("new");
    const unfunded = { ...ledger.account("new") };
    assert.throws(() => ledger.settleRelayReceiptCapped("a", "new", 1, 0, 1));
    assert.deepEqual(ledger.account("new"), unfunded);
    assert.equal(ledger.account("a")?.timeBalance, balance);
    ledger.creditVerifiedCompute("new", 1);
    ledger.settleRelayReceiptCapped("a", "new", 1, 0, 1);
    assert.equal(ledger.account("new")?.timeBalance, 75n);
  });

  it("calculates demurrage on liquid and escrowed balances with rounding and liquidity limits", () => {
    const single = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    single.creditVerifiedCompute("holder", 100); // 10,000 Timē
    single.escrowStake("holder", 5_000n); // 5,000 liquid + 5,000 escrowed
    const dec1 = single.applyFlatSybilInvariantDemurrage();
    assert.equal(dec1.get("holder"), 100n);
    assert.equal(single.account("holder")?.timeBalance, 4_900n);
    assert.equal(single.account("holder")?.escrowedTime, 5_000n);

    const split = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    for (let i = 0; i < 10; i++) split.creditVerifiedCompute(`s${i}`, 10);
    const decSplit = split.applyFlatSybilInvariantDemurrage();
    let total = 0n;
    for (const v of decSplit.values()) total += v;
    assert.equal(total, 100n);

    const limited = new EarningGuardsLedger(single.policy);
    limited.creditVerifiedCompute("escrowed", 100);
    limited.escrowStake("escrowed", 9_999n);
    limited.ensureAccount("small").timeBalance = 1n;
    const decLimited = limited.applyFlatSybilInvariantDemurrage();
    assert.equal(decLimited.get("escrowed"), 1n);
    assert.equal(decLimited.has("small"), false);
  });

  it("limits market duration and requires a valid disjoint governor quorum", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    assert.throws(() => ledger.openMarket("eternal", 1_000, Number.MAX_SAFE_INTEGER));
    assert.throws(() => ledger.openMarket("fractional", 1.5, 2.5));
    assert.throws(() => ledger.openMarket("unsafe", Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1));
    assert.throws(() => ledger.openMarket("negative", -1, 1));
    ledger.openMarket("mkt-coi-001", 1_000, 100_000);
    ledger.submitForecast("mkt-coi-001", "g1");
    const govs = new Set(["g1", "g2"]);
    for (const invalid of [NaN, Infinity, -Infinity, -1, 0, 0.5, 3]) {
      assert.throws(
        () => ledger.resolveMarket("mkt-coi-001", new Set(["g2"]), govs, invalid),
        /Invalid governor quorum threshold/,
      );
    }
    assert.throws(() => ledger.resolveMarket("mkt-coi-001", new Set(), govs, 1));
    assert.throws(() => ledger.resolveMarket("mkt-coi-001", new Set(["g1"]), govs, 1));
    ledger.resolveMarket("mkt-coi-001", new Set(["g2"]), govs, 1);
  });

  it("groups open entrants into one lineage and validates small-room governor promotion", () => {
    const tree = new StakedProbationTree("open-entry-room", "open-entry-genesis");
    const pool = openEntryPoolLineage("open-entry-room", "open-entry-genesis");
    const cq = new CorpusQuarantineJournal(10n, 3);
    for (let i = 0; i < 4; i++) {
      const id = `entrant-${i}`;
      tree.enrollOpenProbation(id, 10);
      assert.equal(tree.member(id)?.lineageRoot, pool);
      cq.upsertMember({ publicKey: id, lineageRoot: pool, reputation: 100n, graduated: true });
    }
    cq.submitToQuarantine("item-001", "entrant-0");
    assert.throws(() => cq.endorse("item-001", "entrant-1"));

    const govs = new Set(["gov-1", "gov-2"]);
    for (const invalid of [NaN, Infinity, -Infinity, -1, 0, 0.5, 3]) {
      assert.throws(
        () => cq.promoteSmallRoomByGovernorQuorum("item-001", govs, govs, invalid),
        /Invalid governor quorum threshold/,
      );
    }
    assert.throws(() => cq.promoteSmallRoomByGovernorQuorum("item-001", new Set(["gov-1"]), govs, 2));
    assert.equal(cq.chronosEdition(), 1n);
    const ed = cq.promoteSmallRoomByGovernorQuorum("item-001", govs, govs, 2);
    assert.equal(ed, 2n);
  });

  it("retains the default residual bond floor and flags invite links in both directions", () => {
    const tree = new StakedProbationTree("invite-room", "invite-genesis");
    tree.registerFounder("root", 1_000n, 10);
    tree.applyStakedInvite("root", "parent", 100n, 10);
    for (let d = 0; d < 9; d++) tree.recordVerifiedWork("parent", 1, 10 + d);
    assert.equal(tree.recordVerifiedWork("parent", 2, 40), true);
    tree.applyStakedInvite("parent", "leaf", 5n, 40);

    const out = tree.slashAndPropagateV2("leaf", 50n, 500, 2_000);
    assert.equal(out.timeConfiscated, 0n);
    assert.equal(out.inviterBondBurned, 1n); // 20% of 5 = 1 even on Day 500
    assert.equal(out.flaggedPeersBps.get("parent"), 1_500);
    assert.equal(out.flaggedPeersBps.get("root"), 750);
    const parentSlash = tree.slashAndPropagateV2("parent", 1n, 500, 2_000);
    assert.equal(parentSlash.flaggedPeersBps.get("leaf"), 1_500);
    assert.equal(parentSlash.flaggedPeersBps.get("root"), 1_500);
  });

  it("requires distinct keys for institution, custodian, worker and attesters", () => {
    assert.throws(() =>
      authorizeResearchComputeDistinctRoles("k1", "k1", "k3", new Set(["k4"])),
    );
    assert.throws(() =>
      authorizeResearchComputeDistinctRoles("k1", "k2", "k3", new Set(["k2"])),
    );
    assert.throws(() => authorizeResearchComputeDistinctRoles("k1", "k2", "k3", new Set()));
    assert.doesNotThrow(() =>
      authorizeResearchComputeDistinctRoles("k1", "k2", "k3", new Set(["k4", "k5"])),
    );
  });
});
