export type CorpusStatus = "QUARANTINED" | "ENDORSED";

export interface CorpusMemberProfile {
  readonly publicKey: string;
  readonly lineageRoot: string;
  readonly reputation: bigint;
  readonly graduated: boolean;
}

export interface QuarantinedItem {
  readonly itemId: string;
  readonly contributor: string;
  readonly contributorLineage: string;
  status: CorpusStatus;
  readonly endorsements: Map<string, CorpusMemberProfile>;
}

/**
 * Track quarantined items and eligible endorsements from lineages distinct from
 * the contributor's. Small rooms may also promote items through a governor quorum.
 */
export class CorpusQuarantineJournal {
  private chronosEditionCounter = 1n;
  private readonly members = new Map<string, CorpusMemberProfile>();
  private readonly items = new Map<string, QuarantinedItem>();

  constructor(
    public readonly endorsementRepThreshold: bigint,
    public readonly minDistinctLineages = 3,
  ) {
    if (minDistinctLineages < 3) {
      throw new Error("minDistinctLineages must be >= 3");
    }
  }

  public chronosEdition(): bigint {
    return this.chronosEditionCounter;
  }

  public upsertMember(profile: CorpusMemberProfile): void {
    this.members.set(profile.publicKey, profile);
  }

  public submitToQuarantine(itemId: string, contributorKey: string): void {
    const c = this.members.get(contributorKey);
    if (!c) throw new Error(`Unknown contributor: ${contributorKey}`);
    if (!c.graduated || c.reputation <= 0n) {
      throw new Error("Contributor must be graduated with positive reputation");
    }
    if (this.items.has(itemId)) throw new Error("Duplicate corpus item_id");
    this.items.set(itemId, {
      itemId,
      contributor: contributorKey,
      contributorLineage: c.lineageRoot,
      status: "QUARANTINED",
      endorsements: new Map(),
    });
  }

  public endorse(itemId: string, endorserKey: string): CorpusStatus {
    const e = this.members.get(endorserKey);
    if (!e) throw new Error(`Unknown endorser: ${endorserKey}`);
    if (!e.graduated || e.reputation <= 0n) {
      throw new Error("Endorser must be graduated with positive reputation");
    }
    const item = this.items.get(itemId);
    if (!item) throw new Error(`Unknown corpus item: ${itemId}`);
    if (item.status !== "QUARANTINED") {
      throw new Error("Only quarantined items accept endorsements");
    }
    if (item.contributor === endorserKey) {
      throw new Error("Self-endorsement forbidden");
    }
    if (item.contributorLineage === e.lineageRoot) {
      throw new Error("Endorser cannot share contributor invite lineage");
    }

    item.endorsements.set(endorserKey, e);
    let totalRep = 0n;
    const distinctLineages = new Set<string>();
    for (const m of item.endorsements.values()) {
      totalRep += m.reputation;
      distinctLineages.add(m.lineageRoot);
    }

    if (
      totalRep >= this.endorsementRepThreshold &&
      distinctLineages.size >= this.minDistinctLineages
    ) {
      item.status = "ENDORSED";
      this.chronosEditionCounter += 1n;
    }
    return item.status;
  }

  public promoteSmallRoomByGovernorQuorum(
    itemId: string,
    approvingGovs: ReadonlySet<string>,
    authorizedGovs: ReadonlySet<string>,
    quorumThreshold: number,
  ): bigint {
    if (
      !Number.isInteger(quorumThreshold) ||
      quorumThreshold <= 0 ||
      quorumThreshold > authorizedGovs.size
    ) {
      throw new Error("Invalid governor quorum threshold");
    }
    const roomLineages = new Set<string>();
    for (const m of this.members.values()) {
      if (m.graduated && m.reputation > 0n) {
        roomLineages.add(m.lineageRoot);
      }
    }
    if (roomLineages.size > this.minDistinctLineages) {
      throw new Error(
        "Small-room fallback disallowed when room has > minDistinctLineages lineages",
      );
    }
    const item = this.items.get(itemId);
    if (!item) throw new Error(`Unknown corpus item: ${itemId}`);
    if (item.status !== "QUARANTINED") {
      throw new Error("Item is not quarantined");
    }

    let validApprovals = 0;
    for (const gov of approvingGovs) {
      if (!authorizedGovs.has(gov)) {
        throw new Error(`Unauthorized governor: ${gov}`);
      }
      if (gov !== item.contributor) {
        validApprovals += 1;
      }
    }
    if (validApprovals < quorumThreshold) {
      throw new Error("Insufficient non-contributor governor approvals");
    }

    item.status = "ENDORSED";
    this.chronosEditionCounter += 1n;
    return this.chronosEditionCounter;
  }
}
