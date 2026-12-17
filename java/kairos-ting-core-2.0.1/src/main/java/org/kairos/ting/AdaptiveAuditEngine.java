package org.kairos.ting;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Patched v2 Adaptive Audit Engine (Audit C3 & C4 fixes):
 * - Replaces R_min = 0 clamping with persistent reputationDebt so low-rep cheaters
 *   never gain positive EV; peers with reputationDebt > 0 are barred from E1 dispatch
 *   and audited at 100% (10,000 bps) until debt is fully retired.
 * - Replaces raw SHA-256 string equality for structured LLM/IQI outputs with
 *   canonicalStructuredOutputsEquivalent(lhs, rhs, rtol, atol).
 */
public final class AdaptiveAuditEngine {
    public static final int BPS_DENOMINATOR = 10_000;

    public static final class PeerState {
        public final String peerId;
        public final String lineageRoot;
        public long reputation;
        public long reputationDebt;
        public boolean graduated;
        public long consecutiveCleanAudits;
        public long verifiedJobs;
        public long slashCount;
        public int auditBoostBps;

        public PeerState(String peerId, String lineageRoot, long reputation, boolean graduated) {
            this.peerId = peerId;
            this.lineageRoot = lineageRoot;
            this.reputation = reputation;
            this.reputationDebt = 0;
            this.graduated = graduated;
        }
    }

    public enum Verdict { CLEAN, WORKER_SLASHED, AUDITOR_SLASHED }

    public record AuditResolution(Verdict verdict, long repBurned, long debtAdded, long timeConfiscated) {}

    private final String room;
    private final String genesisId;
    private final int baseRateBps;
    private final int minFloorBps;
    private final int probationRateBps;
    private final long cleanRepGain;
    private final long divergenceRepSlash;
    private final int slashAuditBoostBps;
    private final int cleanBoostDecayBps;
    private final Map<String, PeerState> peers = new TreeMap<>();
    private final Map<String, Verdict> resolvedJobs = new TreeMap<>();

    public AdaptiveAuditEngine(String room, String genesisId, int baseRateBps, int minFloorBps,
                               int probationRateBps, long cleanRepGain, long divergenceRepSlash,
                               int slashAuditBoostBps, int cleanBoostDecayBps) {
        this.room = room;
        this.genesisId = genesisId;
        this.baseRateBps = baseRateBps;
        this.minFloorBps = minFloorBps;
        this.probationRateBps = probationRateBps;
        this.cleanRepGain = cleanRepGain;
        this.divergenceRepSlash = divergenceRepSlash;
        this.slashAuditBoostBps = slashAuditBoostBps;
        this.cleanBoostDecayBps = cleanBoostDecayBps;
    }

    public void upsertPeer(PeerState state) {
        peers.put(state.peerId, state);
    }

    public PeerState peer(String peerId) {
        return peers.get(peerId);
    }

    public long reputationDebt(String peerId) {
        PeerState p = peers.get(peerId);
        return p == null ? 0L : p.reputationDebt;
    }

    public boolean isE1DispatchEligible(String peerId) {
        PeerState p = peers.get(peerId);
        return p != null && p.reputationDebt == 0L;
    }

    public int computeAuditRateBps(String peerId) {
        PeerState p = Objects.requireNonNull(peers.get(peerId), "Unknown peer");
        if (p.reputationDebt > 0L || (p.graduated && p.reputation == 0L)) {
            return BPS_DENOMINATOR;
        }
        int base = p.graduated ? Math.max(minFloorBps, baseRateBps) : probationRateBps;
        return Math.min(BPS_DENOMINATOR, base + p.auditBoostBps);
    }

    public boolean shouldAuditJob(String jobId, String workerId, String epochEntropy) {
        int rate = computeAuditRateBps(workerId);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String msg = "kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy;
            byte[] digest = md.digest(msg.getBytes(StandardCharsets.UTF_8));
            long sample = ByteBuffer.wrap(digest, 0, 8).getLong();
            long bucket = Long.remainderUnsigned(sample, BPS_DENOMINATOR);
            return bucket < rate;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public AuditResolution resolveAuditedJob(
            String jobId, String workerId, String workerOutput,
            String auditorId, String auditorOutput,
            String tiebreakerId, String tiebreakerOutput,
            String epochEntropy, boolean structuredEquivalence, double rtol, double atol) {
        if (resolvedJobs.containsKey(jobId)) {
            throw new IllegalArgumentException("Duplicate audit resolution for job_id refused");
        }
        if (workerId.equals(auditorId)) {
            throw new IllegalArgumentException("Auditor must be distinct from worker");
        }
        if (!shouldAuditJob(jobId, workerId, epochEntropy)) {
            throw new IllegalArgumentException("Job not selected under deterministic epoch entropy");
        }
        PeerState w = Objects.requireNonNull(peers.get(workerId), "Unknown worker");
        PeerState a = Objects.requireNonNull(peers.get(auditorId), "Unknown auditor");
        if (!a.graduated || a.reputation == 0L || a.lineageRoot.equals(w.lineageRoot)) {
            throw new IllegalArgumentException("Auditor must be graduated, positive-rep, disjoint lineage");
        }

        boolean matches = structuredEquivalence
            ? canonicalStructuredOutputsEquivalent(workerOutput, auditorOutput, rtol, atol)
            : workerOutput.equals(auditorOutput);

        if (matches) {
            if (w.reputationDebt > 0L) {
                long pay = Math.min(w.reputationDebt, cleanRepGain);
                w.reputationDebt -= pay;
                long rem = cleanRepGain - pay;
                w.reputation += rem;
            } else {
                w.reputation += cleanRepGain;
            }
            w.consecutiveCleanAudits++;
            w.verifiedJobs++;
            w.auditBoostBps = Math.max(0, w.auditBoostBps - cleanBoostDecayBps);
            resolvedJobs.put(jobId, Verdict.CLEAN);
            return new AuditResolution(Verdict.CLEAN, 0L, 0L, 0L);
        }

        if (tiebreakerId == null || tiebreakerOutput == null) {
            throw new IllegalArgumentException("Divergence requires a distinct 3rd-peer tiebreaker");
        }
        PeerState t = Objects.requireNonNull(peers.get(tiebreakerId), "Unknown tiebreaker");
        if (tiebreakerId.equals(workerId) || tiebreakerId.equals(auditorId)
                || !t.graduated || t.reputation == 0L
                || t.lineageRoot.equals(w.lineageRoot) || t.lineageRoot.equals(a.lineageRoot)) {
            throw new IllegalArgumentException("Tiebreaker must be graduated, positive-rep, pairwise-disjoint lineage");
        }

        boolean workerMatchesT = structuredEquivalence
            ? canonicalStructuredOutputsEquivalent(workerOutput, tiebreakerOutput, rtol, atol)
            : workerOutput.equals(tiebreakerOutput);
        boolean auditorMatchesT = structuredEquivalence
            ? canonicalStructuredOutputsEquivalent(auditorOutput, tiebreakerOutput, rtol, atol)
            : auditorOutput.equals(tiebreakerOutput);

        if (auditorMatchesT && !workerMatchesT) {
            long burned = Math.min(w.reputation, divergenceRepSlash);
            long shortfall = divergenceRepSlash - burned;
            w.reputation -= burned;
            w.reputationDebt += shortfall;
            w.consecutiveCleanAudits = 0;
            w.slashCount++;
            w.auditBoostBps = Math.min(BPS_DENOMINATOR, w.auditBoostBps + slashAuditBoostBps);
            resolvedJobs.put(jobId, Verdict.WORKER_SLASHED);
            return new AuditResolution(Verdict.WORKER_SLASHED, burned, shortfall, 0L);
        }
        if (workerMatchesT && !auditorMatchesT) {
            long burned = Math.min(a.reputation, divergenceRepSlash);
            long shortfall = divergenceRepSlash - burned;
            a.reputation -= burned;
            a.reputationDebt += shortfall;
            a.consecutiveCleanAudits = 0;
            a.slashCount++;
            a.auditBoostBps = Math.min(BPS_DENOMINATOR, a.auditBoostBps + slashAuditBoostBps);
            resolvedJobs.put(jobId, Verdict.AUDITOR_SLASHED);
            return new AuditResolution(Verdict.AUDITOR_SLASHED, burned, shortfall, 0L);
        }
        throw new IllegalStateException("3-way audit divergence — escalate to room governors");
    }

    /**
     * Audit C3 fix: canonical structured JSON equivalence with numeric (rtol, atol) tolerance.
     * Ignores object key order & whitespace, compares strings/booleans/nulls strictly,
     * and compares numeric scalars within |a - b| <= atol + rtol * max(|a|, |b|).
     */
    public static boolean canonicalStructuredOutputsEquivalent(String lhsJson, String rhsJson, double rtol, double atol) {
        Object a = new MiniJson(lhsJson).parse();
        Object b = new MiniJson(rhsJson).parse();
        return valuesEquivalent(a, b, rtol, atol);
    }

    @SuppressWarnings("unchecked")
    private static boolean valuesEquivalent(Object a, Object b, double rtol, double atol) {
        if (a == null && b == null) return true;
        if (a == null || b == null) return false;
        if (a instanceof Number na && b instanceof Number nb) {
            double da = na.doubleValue();
            double db = nb.doubleValue();
            if (!Double.isFinite(da) || !Double.isFinite(db)) return false;
            return Math.abs(da - db) <= atol + rtol * Math.max(Math.abs(da), Math.abs(db));
        }
        if (a instanceof String sa && b instanceof String sb) {
            return sa.equals(sb);
        }
        if (a instanceof Boolean ba && b instanceof Boolean bb) {
            return ba.equals(bb);
        }
        if (a instanceof List<?> la && b instanceof List<?> lb) {
            if (la.size() != lb.size()) return false;
            for (int i = 0; i < la.size(); i++) {
                if (!valuesEquivalent(la.get(i), lb.get(i), rtol, atol)) return false;
            }
            return true;
        }
        if (a instanceof Map<?, ?> ma && b instanceof Map<?, ?> mb) {
            if (ma.size() != mb.size()) return false;
            for (Map.Entry<?, ?> e : ma.entrySet()) {
                if (!mb.containsKey(e.getKey())) return false;
                if (!valuesEquivalent(e.getValue(), mb.get(e.getKey()), rtol, atol)) return false;
            }
            return true;
        }
        return false;
    }

    /** Zero-dependency strict JSON parser for canonical equivalence checking. */
    private static final class MiniJson {
        private final String s;
        private int p;

        MiniJson(String s) { this.s = s; }

        Object parse() {
            skipWs();
            Object v = readVal();
            skipWs();
            if (p != s.length()) throw new IllegalArgumentException("Trailing JSON bytes");
            return v;
        }

        private void skipWs() {
            while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++;
        }

        private Object readVal() {
            skipWs();
            if (p >= s.length()) throw new IllegalArgumentException("Unexpected EOF");
            char c = s.charAt(p);
            return switch (c) {
                case '{' -> readObj();
                case '[' -> readArr();
                case '"' -> readStr();
                case 't' -> { expect("true"); yield Boolean.TRUE; }
                case 'f' -> { expect("false"); yield Boolean.FALSE; }
                case 'n' -> { expect("null"); yield null; }
                default -> readNum();
            };
        }

        private void expect(String lit) {
            if (!s.startsWith(lit, p)) throw new IllegalArgumentException("Invalid JSON literal");
            p += lit.length();
        }

        private Map<String, Object> readObj() {
            p++; // '{'
            Map<String, Object> m = new LinkedHashMap<>();
            skipWs();
            if (p < s.length() && s.charAt(p) == '}') { p++; return m; }
            while (true) {
                skipWs();
                String k = readStr();
                skipWs();
                if (p >= s.length() || s.charAt(p++) != ':') throw new IllegalArgumentException("Expected ':'");
                Object v = readVal();
                if (m.containsKey(k)) throw new IllegalArgumentException("Duplicate JSON key: " + k);
                m.put(k, v);
                skipWs();
                if (p >= s.length()) throw new IllegalArgumentException("Unterminated object");
                char ch = s.charAt(p++);
                if (ch == '}') return m;
                if (ch != ',') throw new IllegalArgumentException("Expected ',' or '}'");
            }
        }

        private List<Object> readArr() {
            p++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (p < s.length() && s.charAt(p) == ']') { p++; return list; }
            while (true) {
                list.add(readVal());
                skipWs();
                if (p >= s.length()) throw new IllegalArgumentException("Unterminated array");
                char ch = s.charAt(p++);
                if (ch == ']') return list;
                if (ch != ',') throw new IllegalArgumentException("Expected ',' or ']'");
            }
        }

        private String readStr() {
            if (s.charAt(p++) != '"') throw new IllegalArgumentException("Expected '\"'");
            StringBuilder sb = new StringBuilder();
            while (p < s.length()) {
                char c = s.charAt(p++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char esc = s.charAt(p++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            int cp = Integer.parseInt(s.substring(p, p + 4), 16);
                            p += 4;
                            sb.append((char) cp);
                        }
                        default -> throw new IllegalArgumentException("Invalid escape");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Double readNum() {
            int start = p;
            if (p < s.length() && s.charAt(p) == '-') p++;
            while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            if (p < s.length() && s.charAt(p) == '.') {
                p++;
                while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            }
            if (p < s.length() && (s.charAt(p) == 'e' || s.charAt(p) == 'E')) {
                p++;
                if (p < s.length() && (s.charAt(p) == '+' || s.charAt(p) == '-')) p++;
                while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            }
            return Double.parseDouble(s.substring(start, p));
        }
    }
}
