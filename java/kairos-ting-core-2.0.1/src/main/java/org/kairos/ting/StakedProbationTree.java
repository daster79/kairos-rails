package org.kairos.ting;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Patched v2 Staked Probation & Lineage Tree (Audit H8 fix):
 * - All open-entry peers share one canonical room-scoped OPEN_ENTRY_POOL lineage
 *   (closing the 4-Sybil quarantine and audit bypass).
 * - Preserves a permanent residual bond floor (default 20% = 2000 bps) past Day 365
 *   to deter sleeper cells.
 * - Propagates depth-decaying audit elevation BIDIRECTIONALLY (descendants + ancestors)
 *   up to 3 hops.
 */
public final class StakedProbationTree {
    public static final int BPS_DENOMINATOR = 10_000;
    public static final int MAX_TREE_FLAG_DEPTH = 3;

    public static final class MemberState {
        public final String peerId;
        public final String invitedBy;
        public final String lineageRoot;
        public long joinedDay;
        public long reputation;
        public long stakedRepLocked;
        public long verifiedUnits;
        public final Set<Long> activeDays = new TreeSet<>();
        public boolean graduated;
        public int auditBoostBps;
        public long slashCount;

        MemberState(String peerId, String invitedBy, String lineageRoot, long joinedDay, long reputation, boolean graduated) {
            this.peerId = peerId;
            this.invitedBy = invitedBy;
            this.lineageRoot = lineageRoot;
            this.joinedDay = joinedDay;
            this.reputation = reputation;
            this.graduated = graduated;
        }
    }

    public static final class InviteBond {
        public final String inviter;
        public final String invitee;
        public final long stakedReputation;
        public final long createdDay;
        public boolean active = true;

        InviteBond(String inviter, String invitee, long stakedReputation, long createdDay) {
            this.inviter = inviter;
            this.invitee = invitee;
            this.stakedReputation = stakedReputation;
            this.createdDay = createdDay;
        }

        public long effectiveStakeWithResidualFloor(long currentDay, long fullBondDays, long taperEndDays, int residualBondBps) {
            long floor = (stakedReputation * Math.min(residualBondBps, BPS_DENOMINATOR)) / BPS_DENOMINATOR;
            if (!active) return floor;
            long elapsed = Math.max(0L, currentDay - createdDay);
            if (elapsed <= fullBondDays) return stakedReputation;
            if (elapsed >= taperEndDays) return floor;
            long remaining = taperEndDays - elapsed;
            long span = taperEndDays - fullBondDays;
            long tapered = (stakedReputation * remaining) / span;
            return Math.max(floor, tapered);
        }
    }

    public record SlashOutcome(long repBurned, long inviterBondBurned, long timeConfiscated, Map<String, Integer> flaggedPeersBps) {}

    private final String room;
    private final String genesisId;
    private final long minVerifiedUnits = 10;
    private final long minTenureDays = 30;
    private final int minDistinctActiveDays = 10;
    private final long graduationBaseRep = 10;
    private final long minInviteStake = 5;
    private final long fullBondDays = 180;
    private final long taperEndDays = 365;
    private final int depth1AuditBoostBps = 1_500;
    private final int inviterAuditBoostBps = 2_000;

    private final Map<String, MemberState> members = new TreeMap<>();
    private final Map<String, InviteBond> bonds = new TreeMap<>();
    private final Map<String, List<String>> children = new TreeMap<>();
    private long lastSeenDay = 0;

    public StakedProbationTree(String room, String genesisId) {
        this.room = room;
        this.genesisId = genesisId;
    }

    public static String openEntryPoolLineage(String room, String genesisId) {
        return KairosCrypto.sha256DomainHex("kairos-open-entry-pool-v2", room + "|" + genesisId);
    }

    public MemberState member(String peerId) {
        return members.get(peerId);
    }

    public void registerFounder(String peerId, long reputation, long currentDay) {
        if (members.containsKey(peerId)) throw new IllegalArgumentException("Duplicate peer");
        String lineage = KairosCrypto.sha256DomainHex("kairos-founder-lineage-v2", room + "|" + peerId);
        members.put(peerId, new MemberState(peerId, null, lineage, currentDay, reputation, true));
        children.put(peerId, new ArrayList<>());
        lastSeenDay = Math.max(lastSeenDay, currentDay);
    }

    public void enrollOpenProbation(String peerId, long currentDay) {
        if (members.containsKey(peerId)) throw new IllegalArgumentException("Duplicate peer");
        String pool = openEntryPoolLineage(room, genesisId);
        members.put(peerId, new MemberState(peerId, null, pool, currentDay, 0L, false));
        children.put(peerId, new ArrayList<>());
        lastSeenDay = Math.max(lastSeenDay, currentDay);
    }

    public void applyStakedInvite(String inviterId, String inviteeId, long stakedRep, long currentDay) {
        MemberState inv = Objects.requireNonNull(members.get(inviterId), "Unknown inviter");
        if (!inv.graduated) throw new IllegalArgumentException("Inviter must be graduated");
        if (stakedRep < minInviteStake) throw new IllegalArgumentException("Below minInviteStake");
        if (inv.reputation - inv.stakedRepLocked < stakedRep) throw new IllegalArgumentException("Insufficient unlocked reputation");
        if (members.containsKey(inviteeId)) throw new IllegalArgumentException("Duplicate invitee");
        inv.stakedRepLocked += stakedRep;
        bonds.put(inviteeId, new InviteBond(inviterId, inviteeId, stakedRep, currentDay));
        children.computeIfAbsent(inviterId, k -> new ArrayList<>()).add(inviteeId);
        children.put(inviteeId, new ArrayList<>());
        members.put(inviteeId, new MemberState(inviteeId, inviterId, inv.lineageRoot, currentDay, 0L, false));
        lastSeenDay = Math.max(lastSeenDay, currentDay);
    }

    public boolean recordVerifiedWork(String peerId, long units, long currentDay) {
        if (units <= 0 || currentDay < lastSeenDay) throw new IllegalArgumentException("Invalid work day/units");
        MemberState st = Objects.requireNonNull(members.get(peerId), "Unknown member");
        st.verifiedUnits += units;
        if (!st.graduated) {
            st.activeDays.add(currentDay);
            long tenure = currentDay - st.joinedDay;
            if (st.verifiedUnits >= minVerifiedUnits && tenure >= minTenureDays
                    && st.activeDays.size() >= minDistinctActiveDays) {
                st.graduated = true;
                st.reputation = Math.max(st.reputation, graduationBaseRep);
                st.activeDays.clear();
            }
        }
        lastSeenDay = currentDay;
        return st.graduated;
    }

    public SlashOutcome slashAndPropagateV2(String peerId, long repPenalty, long currentDay, int residualBondBps) {
        if (repPenalty <= 0 || currentDay < lastSeenDay) throw new IllegalArgumentException("Invalid slash params");
        MemberState st = Objects.requireNonNull(members.get(peerId), "Unknown member");
        long burned = Math.min(st.reputation, repPenalty);
        st.reputation -= burned;
        st.slashCount++;
        st.auditBoostBps = Math.min(BPS_DENOMINATOR, st.auditBoostBps + 5_000);
        if (!st.graduated) {
            st.verifiedUnits = 0;
            st.activeDays.clear();
            st.joinedDay = currentDay;
        }

        long inviterBondBurned = 0L;
        InviteBond bond = bonds.get(peerId);
        if (bond != null) {
            long effective = bond.effectiveStakeWithResidualFloor(currentDay, fullBondDays, taperEndDays, residualBondBps);
            long locked = bond.active ? bond.stakedReputation : 0L;
            bond.active = false;
            MemberState inv = members.get(bond.inviter);
            if (inv != null) {
                inv.stakedRepLocked = Math.max(0L, inv.stakedRepLocked - locked);
                long invBurn = Math.min(inv.reputation, effective);
                inv.reputation -= invBurn;
                inv.auditBoostBps = Math.min(BPS_DENOMINATOR, inv.auditBoostBps + inviterAuditBoostBps);
                inviterBondBurned = invBurn;
            }
        }

        // Bidirectional 3-hop BFS: both downward descendants AND upward ancestors!
        Set<String> visited = new HashSet<>();
        visited.add(peerId);
        Map<String, Integer> flagged = new TreeMap<>();
        Deque<Object[]> queue = new ArrayDeque<>();

        for (String child : children.getOrDefault(peerId, List.of())) {
            if (visited.add(child)) queue.addLast(new Object[]{child, 1});
        }
        if (st.invitedBy != null && visited.add(st.invitedBy)) {
            queue.addLast(new Object[]{st.invitedBy, 1});
        }

        while (!queue.isEmpty()) {
            Object[] cur = queue.removeFirst();
            String id = (String) cur[0];
            int depth = (Integer) cur[1];
            if (depth > MAX_TREE_FLAG_DEPTH) continue;
            int boost = depth1AuditBoostBps >> (depth - 1);
            MemberState m = members.get(id);
            if (m != null && boost > 0) {
                m.auditBoostBps = Math.min(BPS_DENOMINATOR, m.auditBoostBps + boost);
                flagged.put(id, boost);
            }
            if (depth < MAX_TREE_FLAG_DEPTH) {
                for (String child : children.getOrDefault(id, List.of())) {
                    if (visited.add(child)) queue.addLast(new Object[]{child, depth + 1});
                }
                if (m != null && m.invitedBy != null && visited.add(m.invitedBy)) {
                    queue.addLast(new Object[]{m.invitedBy, depth + 1});
                }
            }
        }

        lastSeenDay = currentDay;
        return new SlashOutcome(burned, inviterBondBurned, 0L, flagged);
    }
}
