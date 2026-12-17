package org.kairos.ting;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Complete Java 21 Release Verification & Benchmark Suite (v2.0.1):
 * - All 12 core v2 security & 100k Virtual-Thread proofs
 * - Shared RC1 P-256 identity_exchange.json valid & all 18 invalid vectors
 * - Full RC1 capacity.rs allocation, research headroom, quote bonus & fraction carry parity
 * - Exact TESTING.md Section 3 cross-implementation accounting workload
 * - Strict RC1 policy & AES-GCM nonce uniqueness (benchmark-nonces.patch applied)
 */
public final class KairosJavaVerifyAndBench {
    private static int passed = 0;
    private static int failed = 0;

    private static void runTest(String name, ThrowingRunnable r) {
        try {
            r.run();
            passed++;
            System.out.println("  [PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("  [FAIL] " + name + " -> " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    @FunctionalInterface
    interface ThrowingRunnable { void run() throws Exception; }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void assertThrows(ThrowingRunnable r, String msg) {
        try {
            r.run();
        } catch (Throwable expected) {
            return;
        }
        throw new AssertionError("Expected exception: " + msg);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("Running Kairos Rails / Ting Java 21 v2.0.1 Full Verification Suite...");

        // 1. Canonical low-S P-256 + high-S malleability rejection
        runTest("crypto_p256_low_s_and_high_s_rejection", () -> {
            KairosCrypto.Identity id = KairosCrypto.generateIdentity();
            byte[] payload = "kairos-v2-canonical-payload".getBytes(StandardCharsets.UTF_8);
            String sig = KairosCrypto.signLowS("kairos-test-v2", payload, id.privateKey());
            assertTrue(KairosCrypto.verifyLowS("kairos-test-v2", payload, id.publicKeyId(), sig), "valid low-S must verify");
            String highS = KairosCrypto.makeMalleableHighS(sig);
            assertTrue(!highS.equals(sig), "high-S must differ from low-S");
            assertTrue(!KairosCrypto.verifyLowS("kairos-test-v2", payload, id.publicKeyId(), highS), "high-S must be rejected");
            assertTrue(!KairosCrypto.verifyLowS("wrong-domain", payload, id.publicKeyId(), sig), "domain separation must hold");
        });

        // 2. C1: True BFT production guard blocks f=0 on n>=4
        runTest("c1_bft_production_rejects_f0_on_n5", () -> {
            Set<String> govs = Set.of("g1", "g2", "g3", "g4", "g5");
            BftGovernance.Policy weak = new BftGovernance.Policy(govs, 0, 3);
            weak.validate();
            assertThrows(weak::validateBftProduction, "f=0 must fail validateBftProduction");
            BftGovernance.Policy bft = new BftGovernance.Policy(govs, 1, 4);
            bft.validateBftProduction();
            assertTrue(bft.hasQuorum(Set.of("g1", "g2", "g3", "g4")), "4-of-5 must reach quorum");
            assertTrue(!bft.hasQuorum(Set.of("g1", "g2", "g3")), "3-of-5 must fail quorum");
        });

        // 3. C3: Canonical structured JSON equivalence
        runTest("c3_canonical_structured_equivalence", () -> {
            String cuda = "{\"unit\": \"J\", \"value\": 125.000001, \"steps\": [1.0, 2.5]}";
            String metal = "{\"steps\":[1.0000002, 2.4999998],\"value\":125.0,\"unit\":\"J\"}";
            assertTrue(AdaptiveAuditEngine.canonicalStructuredOutputsEquivalent(cuda, metal, 1e-4, 1e-9), "FP drift must match");
            assertTrue(!AdaptiveAuditEngine.canonicalStructuredOutputsEquivalent(cuda, "{\"unit\": \"J\", \"value\": 250.0, \"steps\": [1.0, 2.5]}", 1e-4, 1e-9), "wrong numeric must fail");
            assertTrue(!AdaptiveAuditEngine.canonicalStructuredOutputsEquivalent(cuda, "{\"unit\": \"N\", \"value\": 125.0, \"steps\": [1.0, 2.5]}", 1e-4, 1e-9), "wrong unit must fail");
        });

        // 4. C4: Reputation debt eliminates R_min=0 clamping + 100% audit rate + dispatch block
        runTest("c4_reputation_debt_and_e1_dispatch_gate", () -> {
            AdaptiveAuditEngine eng = new AdaptiveAuditEngine("room-c4", "gen-1", 500, 200, 2500, 1, 60, 5000, 200);
            eng.upsertPeer(new AdaptiveAuditEngine.PeerState("w", "lin-w", 10, true));
            eng.upsertPeer(new AdaptiveAuditEngine.PeerState("a", "lin-a", 100, true));
            eng.upsertPeer(new AdaptiveAuditEngine.PeerState("t", "lin-t", 100, true));
            assertTrue(eng.isE1DispatchEligible("w"), "clean peer eligible");
            String ent = null;
            for (int i = 0; i < 100_000; i++) {
                String cand = "ent-" + i;
                if (eng.shouldAuditJob("job-1", "w", cand)) { ent = cand; break; }
            }
            assertTrue(ent != null, "found selecting entropy");
            AdaptiveAuditEngine.AuditResolution res = eng.resolveAuditedJob(
                "job-1", "w", "{\"value\":999}", "a", "{\"value\":125}", "t", "{\"value\":125.000001}",
                ent, true, 1e-4, 1e-9);
            assertTrue(res.verdict() == AdaptiveAuditEngine.Verdict.WORKER_SLASHED, "worker slashed");
            assertTrue(res.repBurned() == 10 && res.debtAdded() == 50 && res.timeConfiscated() == 0, "50 debt carried, 0 Time confiscated");
            assertTrue(eng.reputationDebt("w") == 50, "debt == 50");
            assertTrue(!eng.isE1DispatchEligible("w"), "indebted worker blocked from E1");
            assertTrue(eng.computeAuditRateBps("w") == 10_000, "indebted worker audited at 100%");
        });

        // 5. C4: Work-gated unvested E1 escrow preserves settled Time
        runTest("c4_work_gated_unvested_e1_escrow", () -> {
            EarningGuardsLedger l = new EarningGuardsLedger(100, 40, 25, 100);
            l.creditVerifiedCompute("w", 5);
            for (int i = 0; i < 40; i++) {
                long[] st = l.creditVerifiedComputeEscrowed("w", 1, 75);
                assertTrue(st[1] == 0, "must not vest before W=75");
            }
            assertTrue(l.account("w").unvestedE1Escrow == 4_000, "4000 unvested");
            long forfeited = l.forfeitUnvestedE1Escrow("w");
            assertTrue(forfeited == 4_000 && l.account("w").timeBalance == 500, "settled 500 untouched");
        });

        // 6. H4: Per-pair epoch E2 OTC cap (symmetric across forward & reverse)
        runTest("h4_per_pair_e2_otc_cap_symmetric", () -> {
            EarningGuardsLedger l = new EarningGuardsLedger(100, 40, 25, 100);
            l.creditVerifiedCompute("p1", 100);
            l.creditVerifiedCompute("p2", 100);
            l.settleRelayReceiptCapped("p1", "p2", 5, 1, 5);
            long b1 = l.account("p1").timeBalance;
            long b2 = l.account("p2").timeBalance;
            assertThrows(() -> l.settleRelayReceiptCapped("p2", "p1", 1, 1, 5), "reverse unit must be refused");
            assertTrue(l.account("p1").timeBalance == b1 && l.account("p2").timeBalance == b2, "balances unchanged on refusal");
        });

        // 7. H5: Flat Sybil-invariant demurrage + escrowed_time inclusion
        runTest("h5_flat_demurrage_blocks_whale_split_and_escrow_shelter", () -> {
            EarningGuardsLedger single = new EarningGuardsLedger(100, 40, 25, 100);
            single.creditVerifiedCompute("whale", 100);
            single.escrowStake("whale", 5_000);
            Map<String, Long> d1 = single.applyFlatSybilInvariantDemurrage();
            assertTrue(d1.get("whale") == 100L, "1% of full 10,000 including escrow = 100");

            EarningGuardsLedger split = new EarningGuardsLedger(100, 40, 25, 100);
            for (int i = 0; i < 10; i++) split.creditVerifiedCompute("s" + i, 10);
            long splitSum = split.applyFlatSybilInvariantDemurrage().values().stream().mapToLong(Long::longValue).sum();
            assertTrue(splitSum == 100L, "0% whale-split evasion");
        });

        // 8. Brier duration cap (365d) + forecaster/resolver COI disjointness
        runTest("brier_duration_cap_and_coi_disjointness", () -> {
            EarningGuardsLedger l = new EarningGuardsLedger(100, 40, 25, 100);
            assertThrows(() -> l.openMarket("eternal", 1000L, Long.MAX_VALUE), "eternal market must fail");
            l.openMarket("mkt-1", 1000L, 100_000L);
            l.submitForecast("mkt-1", "g1");
            Set<String> govs = Set.of("g1", "g2");
            assertThrows(() -> l.resolveMarket("mkt-1", Set.of("g1"), govs, 1), "forecaster cannot resolve");
            l.resolveMarket("mkt-1", Set.of("g2"), govs, 1);
        });

        // 9. H8: OPEN_ENTRY_POOL + small-room governor fallback
        runTest("h8_open_entry_pool_and_small_room_fallback", () -> {
            StakedProbationTree tree = new StakedProbationTree("room-h8", "gen-h8");
            String pool = StakedProbationTree.openEntryPoolLineage("room-h8", "gen-h8");
            CorpusQuarantine cq = new CorpusQuarantine(10, 3);
            for (int i = 0; i < 4; i++) {
                String id = "sybil-" + i;
                tree.enrollOpenProbation(id, 10);
                assertTrue(tree.member(id).lineageRoot.equals(pool), "shared OPEN_ENTRY_POOL");
                cq.upsertMember(new CorpusQuarantine.MemberProfile(id, pool, 100, true));
            }
            cq.submitToQuarantine("poison-1", "sybil-0");
            assertThrows(() -> cq.endorse("poison-1", "sybil-1"), "same OPEN_ENTRY_POOL cannot endorse");
            Set<String> govs = Set.of("gov-1", "gov-2");
            long ed = cq.promoteSmallRoomByGovernorQuorum("poison-1", govs, govs, 2);
            assertTrue(ed == 2L, "small-room fallback promotes cleanly");
        });

        // 10. H8: Bidirectional 3-hop slash & Day-500 20% residual bond floor
        runTest("h8_bidirectional_3hop_slash_and_day500_residual_bond", () -> {
            StakedProbationTree tree = new StakedProbationTree("room-h8b", "gen-h8b");
            tree.registerFounder("root", 1_000, 10);
            tree.applyStakedInvite("root", "parent", 100, 10);
            for (int d = 0; d < 9; d++) tree.recordVerifiedWork("parent", 1, 10 + d);
            assertTrue(tree.recordVerifiedWork("parent", 2, 40), "parent graduates on day 40");
            tree.applyStakedInvite("parent", "leaf", 5, 40);
            StakedProbationTree.SlashOutcome out = tree.slashAndPropagateV2("leaf", 50, 500, 2_000);
            assertTrue(out.timeConfiscated() == 0L, "never confiscates settled Time");
            assertTrue(out.inviterBondBurned() == 1L, "20% residual bond of 5 = 1 burned on Day 500");
            assertTrue(out.flaggedPeersBps().containsKey("parent"), "parent flagged upward");
            assertTrue(out.flaggedPeersBps().containsKey("root"), "grandparent flagged upward");
        });

        // 11. Model B: Strict 4-role pairwise key separation
        runTest("model_b_4role_distinct_key_separation", () -> {
            assertThrows(() -> EarningGuardsLedger.authorizeResearchComputeDistinctRoles("k1", "k1", "k3", Set.of("k4")), "inst==cust");
            assertThrows(() -> EarningGuardsLedger.authorizeResearchComputeDistinctRoles("k1", "k2", "k3", Set.of("k2")), "attester==cust");
            EarningGuardsLedger.authorizeResearchComputeDistinctRoles("k1", "k2", "k3", Set.of("k4"));
        });

        // 12. RC1 P-256 identity_exchange.json shared valid & 18 invalid vectors
        runTest("rc1_identity_exchange_all_valid_and_18_invalid_vectors", () -> {
            String domain = "kairos-rails/identity-exchange-test/v1";
            String payload = "Public P-256 fixture for identity exchange.";
            String[][] vectors = {
                {
                    "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb",
                    "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI",
                    "YxZXh1h6JrsMe4pj8Ml8kHbxd4sK2EHIcnHydSFG0wZsiMkqwTQId_lWAeALwor0ycPf22HBWibkhpd96jZhGA"
                },
                {
                    "039da00d339e387b08071ffdeba8d00b9efec42a10d1de072b22d40e9a1cd7537f",
                    "BJ2gDTOeOHsIBx_966jQC57-xCoQ0d4HKyLUDpoc11N_u6Zk3HbnR6lqi5na6XmBhpe-j3JensSSMK92TkOs15U",
                    "CbkTVaRIO9S4oWZ88f95ftDreaP1r0RVuJYAkuv6bUc6nud_uQXBMr7_gHv3V2yWHnzWILB9gYlCGDuyVNIIFA"
                }
            };
            for (String[] v : vectors) {
                PublicIdentityExchange fromRust = PublicIdentityExchange.fromRustPublicKey(v[0]);
                PublicIdentityExchange fromV2 = PublicIdentityExchange.fromV2PublicKeyId(v[1]);
                assertTrue(fromRust.toV2PublicKeyId().equals(v[1]), "rust->v2 exact match");
                assertTrue(fromV2.toRustPublicKey().equals(v[0]), "v2->rust exact match");
                assertTrue(fromRust.verifyLowS(domain, payload, v[2]), "rust point verifies signature");
                assertTrue(fromV2.verifyLowS(domain, payload, v[2]), "v2 point verifies signature");
                assertTrue(!fromRust.verifyLowS(domain, payload + "!", v[2]), "tampered payload rejected");
            }
            String[] badRust = {
                "02CC6E4197344FD7B7A1BD907E1F7225CDDE8630D2DA6F2FCE009697948FEE8FCB",
                "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8f",
                "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb\n",
                "02cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcz",
                "04cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb",
                "00",
                "04cc6e4197344fd7b7a1bd907e1f7225cdde8630d2da6f2fce009697948fee8fcb001c4addbb5d5fa0534431813f5e15f2e1e4a95a50a2f4cc962b2ae610be5ae2",
                "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            };
            for (String b : badRust) {
                assertThrows(() -> PublicIdentityExchange.fromRustPublicKey(b), "invalid rust key rejected: " + b);
            }
            String[] badV2 = {
                "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI=",
                "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuJ",
                "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-Wu",
                "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI\n",
                "BMxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-Wu+",
                "BsxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_LABxK3btdX6BTRDGBP14V8uHkqVpQovTMlisq5hC-WuI",
                "AsxuQZc0T9e3ob2Qfh9yJc3ehjDS2m8vzgCWl5SP7o_L",
                "AA",
                "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "BP____________________________________________________________________________________8"
            };
            for (String b : badV2) {
                assertThrows(() -> PublicIdentityExchange.fromV2PublicKeyId(b), "invalid v2 key rejected: " + b);
            }
        });

        // 13. RC1 capacity.rs parity (allocation, research headroom, quotes, fractional carry)
        runTest("rc1_capacity_planner_full_parity", () -> {
            BigInteger u64Max = new BigInteger("18446744073709551615");
            CapacityPlanner.CapacityPlan p1 = CapacityPlanner.planCapacity(BigInteger.valueOf(600), BigInteger.valueOf(2000), BigInteger.valueOf(1900));
            assertTrue(p1.targetAssigned().equals(BigInteger.valueOf(570)) && p1.unused().equals(BigInteger.valueOf(30)) && p1.assignmentsToRelease().equals(BigInteger.valueOf(1330)), "withdrawal plan");
            CapacityPlanner.CapacityPlan pMax = CapacityPlanner.planCapacity(u64Max, u64Max, BigInteger.ZERO);
            assertTrue(pMax.unused().equals(u64Max.divide(BigInteger.valueOf(20))), "u64::MAX plan");
            assertTrue(CapacityPlanner.researchHeadroom(BigInteger.valueOf(2000), BigInteger.valueOf(90), BigInteger.valueOf(60)).equals(BigInteger.TEN), "research headroom");

            BigInteger now = BigInteger.valueOf(60_000);
            CapacityPlanner.QuoteLimits lim = new CapacityPlanner.QuoteLimits(BigInteger.valueOf(1_000), true, BigInteger.ONE.shiftLeft(120));
            Optional<CapacityPlanner.EarningQuote> qOpt = CapacityPlanner.prospectiveQuote(
                new CapacityPlanner.CapacityObservation(BigInteger.ZERO, now, BigInteger.valueOf(100), BigInteger.valueOf(80), true),
                lim, now, now.add(BigInteger.valueOf(60_000)), BigInteger.valueOf(100));
            assertTrue(qOpt.isPresent() && qOpt.get().bonusPercent() == 15, "20% idle gives 15% bonus");
            Optional<CapacityPlanner.EarningQuote> stale = CapacityPlanner.prospectiveQuote(
                new CapacityPlanner.CapacityObservation(BigInteger.ZERO, now, BigInteger.valueOf(100), BigInteger.valueOf(65), true),
                lim, now.add(BigInteger.valueOf(1_001)), now.add(BigInteger.valueOf(2_000)), BigInteger.valueOf(100));
            assertTrue(stale.isPresent() && stale.get().bonusPercent() == 0, "stale obs returns 0% bonus");

            BigInteger rem = BigInteger.valueOf(7_500);
            BigInteger turns = BigInteger.ZERO;
            for (int i = 0; i < 20; i++) {
                CapacityPlanner.ProjectedEarnings pr = qOpt.get().project(BigInteger.ONE, BigInteger.valueOf(100), rem);
                turns = turns.add(pr.turns());
                rem = pr.remainderHundredths();
            }
            CapacityPlanner.ProjectedEarnings comb = qOpt.get().project(BigInteger.valueOf(20), BigInteger.valueOf(100), BigInteger.valueOf(7_500));
            assertTrue(turns.equals(comb.turns()) && rem.equals(comb.remainderHundredths()), "split vs combined carry exact");
        });

        // 14. Exact TESTING.md Section 3 cross-implementation accounting workload
        runTest("rc1_testing_md_section3_settlement_parity", () -> {
            EarningGuardsLedger l = new EarningGuardsLedger(100, 40, 25, 100);
            long[] r1 = l.creditVerifiedComputeEscrowed("worker", 1, 2);
            assertTrue(l.account("worker").timeBalance == 0 && r1[0] == 100 && r1[1] == 0, "job 1 -> 0/100");
            long[] r2 = l.creditVerifiedComputeEscrowed("worker", 1, 2);
            assertTrue(l.account("worker").timeBalance == 200 && r2[0] == 0 && r2[1] == 200, "job 2 -> 200/0");
            long[] r3 = l.creditVerifiedComputeEscrowed("worker", 1, 2);
            assertTrue(l.account("worker").timeBalance == 200 && r3[0] == 100 && r3[1] == 0, "job 3 -> 200/100");
            long[] rf = l.creditVerifiedComputeEscrowed("fresh", 2, 2);
            assertTrue(l.account("fresh").timeBalance == 200 && rf[0] == 0 && rf[1] == 200, "fresh 2-unit -> 200/0");

            l.creditVerifiedCompute("alice", 10);
            l.creditVerifiedCompute("bob", 10);
            l.settleRelayReceiptCapped("alice", "bob", 5, 1, 5);
            long aBal = l.account("alice").timeBalance;
            long bBal = l.account("bob").timeBalance;
            assertThrows(() -> l.settleRelayReceiptCapped("bob", "alice", 1, 1, 5), "reverse unit refused");
            assertTrue(l.account("alice").timeBalance == aBal && l.account("bob").timeBalance == bBal, "balances unchanged");
        });

        // 15. Strict RC1 policy & AES-GCM input bounds
        runTest("rc1_strict_ledger_policy_and_aes_gcm_bounds", () -> {
            assertThrows(() -> new EarningGuardsLedger(40, 40, 25, 100), "e1 <= e2 rejected");
            assertThrows(() -> new EarningGuardsLedger(100, 40, 40, 100), "e2 <= burn rejected");
            assertThrows(() -> new EarningGuardsLedger(100, 50, 25, 100), "2*burn <= e2 rejected");
            assertThrows(() -> new EarningGuardsLedger(100, 40, 25, 10_001), "bps > 10000 rejected");
            assertThrows(() -> KairosCrypto.aesGcmEncrypt(new byte[32], new byte[16], null, new byte[4]), "16-byte IV rejected");
            assertThrows(() -> KairosCrypto.aesGcmEncrypt(new byte[16], new byte[12], null, new byte[4]), "16-byte key rejected");
        });

        // 16. Java 21 Virtual Threads: 100,000 concurrent room tasks stress test
        final long[] vtElapsedMs = new long[1];
        runTest("java21_virtual_threads_100k_concurrent_tasks", () -> {
            long t0 = System.nanoTime();
            AtomicInteger done = new AtomicInteger();
            try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<?>> futs = new ArrayList<>(100_000);
                for (int i = 0; i < 100_000; i++) {
                    final int idx = i;
                    futs.add(exec.submit(() -> {
                        if ((idx & 7) == 0) {
                            KairosCrypto.sha256DomainHex("vt-room", "msg-" + idx);
                        }
                        done.incrementAndGet();
                    }));
                }
                for (Future<?> f : futs) f.get();
            }
            vtElapsedMs[0] = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(done.get() == 100_000, "all 100k virtual threads completed");
        });

        // Warmed benchmark with benchmark-nonces.patch applied (unique monotonic 64-bit AES-GCM nonces)
        KairosCrypto.Identity benchId = KairosCrypto.generateIdentity();
        byte[] msg = ("{\"room\":\"bench\",\"text\":\"" + "x".repeat(200) + "\"}").getBytes(StandardCharsets.UTF_8);
        byte[] aesKey = new byte[32];
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(aesKey);
        ByteBuffer nonce = ByteBuffer.wrap(iv);
        long sequence = 0;

        String sampleSig = null;
        for (int i = 0; i < 1_000; i++) {
            sampleSig = KairosCrypto.signLowS("bench-v2", msg, benchId.privateKey());
            if (!KairosCrypto.verifyLowS("bench-v2", msg, benchId.publicKeyId(), sampleSig)) {
                throw new AssertionError("Warmup verify failed");
            }
            nonce.putLong(4, sequence++);
            byte[] ct = KairosCrypto.aesGcmEncrypt(aesKey, iv, null, msg);
            if (!Arrays.equals(msg, KairosCrypto.aesGcmDecrypt(aesKey, iv, null, ct))) {
                throw new AssertionError("AES-GCM roundtrip mismatch");
            }
        }

        int nSig = 2_000;
        long ts0 = System.nanoTime();
        for (int i = 0; i < nSig; i++) {
            sampleSig = KairosCrypto.signLowS("bench-v2", msg, benchId.privateKey());
        }
        double signUs = (System.nanoTime() - ts0) / 1000.0 / nSig;

        long tv0 = System.nanoTime();
        for (int i = 0; i < nSig; i++) {
            if (!KairosCrypto.verifyLowS("bench-v2", msg, benchId.publicKeyId(), sampleSig)) {
                throw new AssertionError("Bench verify failed");
            }
        }
        double verifyUs = (System.nanoTime() - tv0) / 1000.0 / nSig;

        int nHash = 200_000;
        long th0 = System.nanoTime();
        String lastHash = "";
        for (int i = 0; i < nHash; i++) {
            lastHash = KairosCrypto.sha256Hex(msg);
        }
        double sha256Ns = (System.nanoTime() - th0) / (double) nHash;

        int nGcm = 20_000;
        long tg0 = System.nanoTime();
        for (int i = 0; i < nGcm; i++) {
            nonce.putLong(4, sequence++);
            byte[] ct = KairosCrypto.aesGcmEncrypt(aesKey, iv, null, msg);
            if (!Arrays.equals(msg, KairosCrypto.aesGcmDecrypt(aesKey, iv, null, ct))) {
                throw new AssertionError("AES-GCM roundtrip mismatch");
            }
        }
        double aesGcmRoundtripUs = (System.nanoTime() - tg0) / 1000.0 / nGcm;

        EarningGuardsLedger bigLedger = new EarningGuardsLedger(100, 40, 25, 100);
        for (int i = 0; i < 100_000; i++) {
            bigLedger.creditVerifiedCompute("u" + i, 50 + (i % 500));
        }
        long td0 = System.nanoTime();
        Map<String, Long> dec = bigLedger.applyFlatSybilInvariantDemurrage();
        double demurrage100kMs = (System.nanoTime() - td0) / 1_000_000.0;

        System.out.println("=== KAIROS_JAVA21_V201_RESULTS ===");
        System.out.printf(Locale.ROOT,
            "{\"java_version\":\"%s\",\"tests_passed\":%d,\"tests_failed\":%d," +
            "\"virtual_threads_100k_ms\":%d,\"p256_sign_low_s_us\":%.2f,\"p256_verify_low_s_us\":%.2f," +
            "\"sha256_ns\":%.1f,\"aes256_gcm_roundtrip_us\":%.2f,\"demurrage_100k_accounts_ms\":%.2f," +
            "\"demurrage_accounts_processed\":%d,\"sha256_check\":\"%s\"}%n",
            System.getProperty("java.version"), passed, failed, vtElapsedMs[0],
            signUs, verifyUs, sha256Ns, aesGcmRoundtripUs, demurrage100kMs, dec.size(), lastHash.substring(0, 12));

        if (failed > 0) {
            System.exit(1);
        }
    }
}
