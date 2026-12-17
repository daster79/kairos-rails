package org.kairos.ting;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Patched v2.0.1 Earning Guards, Demurrage, Brier Markets, and Model B Authorization
 * with strict RC1 settlement parity across Rust and TypeScript:
 * - Strict rate policy invariants: e1 > e2 > burn > 0, 2*burn > e2, 0 <= demurrageBps <= 10000
 * - Work-gated unvested E1 escrow with exact threshold-crossing & zero-window semantics
 * - Symmetric per-pair epoch E2 relay cap (shared across both directions, atomic)
 * - Atomic flat Sybil-invariant demurrage over timeBalance + escrowedTime (capped at liquid)
 * - Brier <= 365-day duration cap + strict forecaster/resolver COI disjointness
 * - Model B pairwise distinct keys across institution, custodian, worker, and trustedAttesters
 */
public final class EarningGuardsLedger {
    public static final int BPS_DENOMINATOR = 10_000;
    public static final long MAX_MARKET_DURATION_MS = 365L * 86_400_000L;

    public static final class Account {
        public long timeBalance;
        public long escrowedTime;
        public long unvestedE1Escrow;
        public long unvestedE1Jobs;
        public long charisBalance = 50;
    }

    public static final class Market {
        public final String marketId;
        public final long openedAtMs;
        public final long closeAtMs;
        public final Set<String> forecasters = new HashSet<>();
        public boolean resolved = false;

        Market(String marketId, long openedAtMs, long closeAtMs) {
            this.marketId = marketId;
            this.openedAtMs = openedAtMs;
            this.closeAtMs = closeAtMs;
        }
    }

    private final long e1ComputeRate;
    private final long e2RelayRate;
    private final long e2BurnPerSide;
    private final int demurrageBps;
    private final Map<String, Account> accounts = new TreeMap<>();
    private final Map<String, Long> pairEpochE2Units = new TreeMap<>();
    private final Map<String, Market> markets = new TreeMap<>();

    public EarningGuardsLedger(long e1ComputeRate, long e2RelayRate, long e2BurnPerSide, int demurrageBps) {
        if (e1ComputeRate <= 0L || e2RelayRate <= 0L || e2BurnPerSide <= 0L) {
            throw new IllegalArgumentException("Earning rates and relay burn must be positive");
        }
        if (e1ComputeRate <= e2RelayRate) {
            throw new IllegalArgumentException("E1 compute rate must strictly exceed E2 relay rate");
        }
        if (e2RelayRate <= e2BurnPerSide || Math.multiplyExact(2L, e2BurnPerSide) <= e2RelayRate) {
            throw new IllegalArgumentException("E2 relay must reward honest relays and burn net balance across a pair");
        }
        if (demurrageBps < 0 || demurrageBps > BPS_DENOMINATOR) {
            throw new IllegalArgumentException("Demurrage basis points must lie in 0..=10000");
        }
        this.e1ComputeRate = e1ComputeRate;
        this.e2RelayRate = e2RelayRate;
        this.e2BurnPerSide = e2BurnPerSide;
        this.demurrageBps = demurrageBps;
    }

    public Account ensureAccount(String peerId) {
        return accounts.computeIfAbsent(peerId, k -> new Account());
    }

    public Account account(String peerId) {
        return accounts.get(peerId);
    }

    public void creditVerifiedCompute(String peerId, long units) {
        if (units <= 0L) throw new IllegalArgumentException("Compute units must be positive");
        long reward = Math.multiplyExact(units, e1ComputeRate);
        Account acc = ensureAccount(peerId);
        acc.timeBalance = Math.addExact(acc.timeBalance, reward);
    }

    /** Work-gated unvested E1 escrow with exact RC1 settlement parity. */
    public long[] creditVerifiedComputeEscrowed(String peerId, long units, long vestingWindowJobs) {
        if (units <= 0L) throw new IllegalArgumentException("Compute units must be positive");
        if (vestingWindowJobs < 0L) throw new IllegalArgumentException("Vesting window must be non-negative");
        long reward = Math.multiplyExact(units, e1ComputeRate);
        Account acc = ensureAccount(peerId);
        if (vestingWindowJobs == 0L) {
            acc.timeBalance = Math.addExact(acc.timeBalance, reward);
            return new long[]{acc.unvestedE1Escrow, reward};
        }
        long accumulated = Math.addExact(acc.unvestedE1Escrow, reward);
        if (units >= vestingWindowJobs - acc.unvestedE1Jobs) {
            long newBalance = Math.addExact(acc.timeBalance, accumulated);
            acc.timeBalance = newBalance;
            acc.unvestedE1Escrow = 0L;
            acc.unvestedE1Jobs = 0L;
            return new long[]{0L, accumulated};
        }
        acc.unvestedE1Escrow = accumulated;
        acc.unvestedE1Jobs = Math.addExact(acc.unvestedE1Jobs, units);
        return new long[]{accumulated, 0L};
    }

    /** Forfeits ONLY unvested E1 escrow on confirmed cheat, preserving settled timeBalance. */
    public long forfeitUnvestedE1Escrow(String peerId) {
        Account acc = Objects.requireNonNull(accounts.get(peerId), "Unknown account");
        long forfeited = acc.unvestedE1Escrow;
        acc.unvestedE1Escrow = 0L;
        acc.unvestedE1Jobs = 0L;
        return forfeited;
    }

    public void escrowStake(String peerId, long amount) {
        Account acc = Objects.requireNonNull(accounts.get(peerId), "Unknown account");
        if (amount <= 0L || acc.timeBalance < amount) {
            throw new IllegalArgumentException("Insufficient balance to escrow");
        }
        long newEscrow = Math.addExact(acc.escrowedTime, amount);
        acc.timeBalance -= amount;
        acc.escrowedTime = newEscrow;
    }

    private static String pairKey(String a, String b, long epochId) {
        return a.length() + ":" + a + "|" + b.length() + ":" + b + "|" + epochId;
    }

    /** Symmetric per-pair epoch E2 relay cap (shared across both directions, atomic). */
    public void settleRelayReceiptCapped(
            String relayId, String receiverId, long units, long epochId, long maxPairUnitsPerEpoch) {
        if (relayId.equals(receiverId)) throw new IllegalArgumentException("Self-relay forbidden");
        if (units <= 0L) throw new IllegalArgumentException("Relay units must be positive");
        if (epochId < 0L) throw new IllegalArgumentException("Epoch ID must be non-negative");
        if (maxPairUnitsPerEpoch <= 0L) throw new IllegalArgumentException("Per-pair cap must be positive");

        String a = relayId.compareTo(receiverId) <= 0 ? relayId : receiverId;
        String b = relayId.compareTo(receiverId) <= 0 ? receiverId : relayId;
        String key = pairKey(a, b, epochId);
        long used = pairEpochE2Units.getOrDefault(key, 0L);
        if (units > maxPairUnitsPerEpoch - used) {
            throw new IllegalArgumentException("Per-pair epoch E2 relay cap exceeded");
        }
        Account relay = accounts.get(relayId);
        Account recv = accounts.get(receiverId);
        long burn = Math.multiplyExact(units, e2BurnPerSide);
        if (relay == null || recv == null || relay.timeBalance < burn || recv.timeBalance < burn) {
            throw new IllegalArgumentException("Insufficient Timē for bilateral E2 burn");
        }
        long relayReward = Math.multiplyExact(units, e2RelayRate);
        long nextRelayBal = Math.addExact(relay.timeBalance - burn, relayReward);
        long nextRecvBal = recv.timeBalance - burn;
        relay.timeBalance = nextRelayBal;
        recv.timeBalance = nextRecvBal;
        pairEpochE2Units.put(key, used + units);
    }

    /** Atomic flat Sybil-invariant demurrage covering timeBalance + escrowedTime (debited from liquid). */
    public Map<String, Long> applyFlatSybilInvariantDemurrage() {
        Map<String, Long> decayed = new TreeMap<>();
        if (demurrageBps <= 0) return decayed;
        for (Map.Entry<String, Account> e : accounts.entrySet()) {
            Account acc = e.getValue();
            long totalHeld = Math.addExact(acc.timeBalance, acc.escrowedTime);
            if (totalHeld > 0L) {
                long rawLoss = java.math.BigInteger.valueOf(totalHeld)
                    .multiply(java.math.BigInteger.valueOf(demurrageBps))
                    .divide(java.math.BigInteger.valueOf(BPS_DENOMINATOR))
                    .longValueExact();
                long loss = Math.min(rawLoss, acc.timeBalance);
                if (loss > 0L) {
                    decayed.put(e.getKey(), loss);
                }
            }
        }
        for (Map.Entry<String, Long> d : decayed.entrySet()) {
            accounts.get(d.getKey()).timeBalance -= d.getValue();
        }
        return decayed;
    }

    public void openMarket(String marketId, long openedAtMs, long closeAtMs) {
        if (openedAtMs < 0L || closeAtMs <= openedAtMs || closeAtMs - openedAtMs > MAX_MARKET_DURATION_MS) {
            throw new IllegalArgumentException("Market duration must be in (0, 365 days]");
        }
        if (markets.containsKey(marketId)) throw new IllegalArgumentException("Duplicate market");
        markets.put(marketId, new Market(marketId, openedAtMs, closeAtMs));
    }

    public void submitForecast(String marketId, String forecasterKey) {
        Market m = Objects.requireNonNull(markets.get(marketId), "Unknown market");
        if (m.resolved) throw new IllegalStateException("Market already resolved");
        m.forecasters.add(forecasterKey);
    }

    public void resolveMarket(String marketId, Set<String> resolvingGovs, Set<String> authorizedGovs, int quorum) {
        Market m = Objects.requireNonNull(markets.get(marketId), "Unknown market");
        if (m.resolved) throw new IllegalStateException("Market already resolved");
        if (quorum <= 0 || quorum > authorizedGovs.size()) {
            throw new IllegalArgumentException("Invalid governor quorum threshold");
        }
        Set<String> valid = new HashSet<>();
        for (String gov : resolvingGovs) {
            if (!authorizedGovs.contains(gov)) throw new IllegalArgumentException("Unauthorized governor");
            if (m.forecasters.contains(gov)) {
                throw new IllegalArgumentException("COI violation: market forecaster cannot resolve their own market");
            }
            valid.add(gov);
        }
        if (valid.size() < quorum) throw new IllegalArgumentException("Insufficient disjoint governor approvals");
        m.resolved = true;
    }

    public static void authorizeResearchComputeDistinctRoles(
            String institutionKey, String custodianKey, String workerKey, Set<String> trustedAttesters) {
        if (trustedAttesters == null || trustedAttesters.isEmpty()) {
            throw new IllegalArgumentException("Trusted attesters set cannot be empty");
        }
        if (institutionKey.equals(custodianKey) || institutionKey.equals(workerKey) || custodianKey.equals(workerKey)) {
            throw new IllegalArgumentException("Model B requires distinct institution, custodian, and worker keys");
        }
        if (trustedAttesters.contains(institutionKey)
                || trustedAttesters.contains(custodianKey)
                || trustedAttesters.contains(workerKey)) {
            throw new IllegalArgumentException("Model B trusted telemetry attesters must be disjoint from institution, custodian, and worker");
        }
    }
}
