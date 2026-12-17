package org.kairos.ting;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Patched v2 Corpus Quarantine Journal (Audit H8 fix):
 * - Enforces >= 3 disjoint lineages strictly excluding the contributor's own lineage
 *   (which blocks open-entry Sybils sharing OPEN_ENTRY_POOL from endorsing each other).
 * - Adds small-room Axios governor-quorum fallback to prevent permanent quarantine
 *   deadlock in 1-, 2-, and 3-founder invite-only rooms.
 */
public final class CorpusQuarantine {
    public enum Status { QUARANTINED, ENDORSED }

    public record MemberProfile(String publicKey, String lineageRoot, long reputation, boolean graduated) {}

    public static final class Item {
        public final String itemId;
        public final String contributor;
        public final String contributorLineage;
        public Status status = Status.QUARANTINED;
        public final Map<String, MemberProfile> endorsements = new TreeMap<>();

        Item(String itemId, String contributor, String contributorLineage) {
            this.itemId = itemId;
            this.contributor = contributor;
            this.contributorLineage = contributorLineage;
        }
    }

    private final long endorsementRepThreshold;
    private final int minDistinctLineages;
    private long chronosEdition = 1;
    private final Map<String, MemberProfile> members = new TreeMap<>();
    private final Map<String, Item> items = new TreeMap<>();

    public CorpusQuarantine(long endorsementRepThreshold, int minDistinctLineages) {
        if (minDistinctLineages < 3) throw new IllegalArgumentException("minDistinctLineages must be >= 3");
        this.endorsementRepThreshold = endorsementRepThreshold;
        this.minDistinctLineages = minDistinctLineages;
    }

    public void upsertMember(MemberProfile p) {
        members.put(p.publicKey, p);
    }

    public void submitToQuarantine(String itemId, String contributorKey) {
        MemberProfile c = Objects.requireNonNull(members.get(contributorKey), "Unknown contributor");
        if (!c.graduated || c.reputation <= 0) throw new IllegalArgumentException("Contributor must be graduated with positive rep");
        if (items.containsKey(itemId)) throw new IllegalArgumentException("Duplicate item");
        items.put(itemId, new Item(itemId, contributorKey, c.lineageRoot));
    }

    public Status endorse(String itemId, String endorserKey) {
        MemberProfile e = Objects.requireNonNull(members.get(endorserKey), "Unknown endorser");
        if (!e.graduated || e.reputation <= 0) throw new IllegalArgumentException("Endorser must be graduated with positive rep");
        Item item = Objects.requireNonNull(items.get(itemId), "Unknown item");
        if (item.status != Status.QUARANTINED) throw new IllegalStateException("Item not quarantined");
        if (item.contributor.equals(endorserKey)) throw new IllegalArgumentException("Self-endorsement forbidden");
        if (item.contributorLineage.equals(e.lineageRoot)) {
            throw new IllegalArgumentException("Endorser cannot share contributor invite lineage");
        }
        item.endorsements.put(endorserKey, e);
        long totalRep = item.endorsements.values().stream().mapToLong(MemberProfile::reputation).sum();
        Set<String> distinct = new HashSet<>();
        item.endorsements.values().forEach(m -> distinct.add(m.lineageRoot));
        if (totalRep >= endorsementRepThreshold && distinct.size() >= minDistinctLineages) {
            item.status = Status.ENDORSED;
            chronosEdition++;
        }
        return item.status;
    }

    public long promoteSmallRoomByGovernorQuorum(String itemId, Set<String> approvingGovs, Set<String> authorizedGovs, int threshold) {
        if (threshold <= 0 || threshold > authorizedGovs.size()) {
            throw new IllegalArgumentException("Invalid governor quorum threshold");
        }
        Set<String> roomLineages = new HashSet<>();
        for (MemberProfile m : members.values()) {
            if (m.graduated && m.reputation > 0) roomLineages.add(m.lineageRoot);
        }
        if (roomLineages.size() > minDistinctLineages) {
            throw new IllegalStateException("Small-room fallback disallowed when room has > minDistinctLineages lineages");
        }
        Item item = Objects.requireNonNull(items.get(itemId), "Unknown item");
        if (item.status != Status.QUARANTINED) throw new IllegalStateException("Item not quarantined");
        int valid = 0;
        for (String gov : approvingGovs) {
            if (!authorizedGovs.contains(gov)) throw new IllegalArgumentException("Unauthorized governor");
            if (!gov.equals(item.contributor)) valid++;
        }
        if (valid < threshold) throw new IllegalArgumentException("Insufficient non-contributor governor approvals");
        item.status = Status.ENDORSED;
        chronosEdition++;
        return chronosEdition;
    }

    public long chronosEdition() {
        return chronosEdition;
    }
}
