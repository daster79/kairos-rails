import { sha256DomainHex } from "./crypto.js";

export const PROBATION_BPS_DENOMINATOR = 10_000;
export const MAX_TREE_FLAG_DEPTH = 3;

export interface ProbationMemberState {
  readonly peerId: string;
  readonly invitedBy: string | null;
  readonly lineageRoot: string;
  joinedDay: number;
  reputation: bigint;
  stakedRepLocked: bigint;
  verifiedUnits: number;
  readonly activeDays: Set<number>;
  graduated: boolean;
  auditBoostBps: number;
  slashCount: number;
}

export interface InviteBondRecord {
  readonly inviter: string;
  readonly invitee: string;
  readonly stakedReputation: bigint;
  readonly createdDay: number;
  active: boolean;
}

export interface TreeSlashOutcome {
  readonly repBurned: bigint;
  readonly inviterBondBurned: bigint;
  readonly timeConfiscated: bigint;
  readonly flaggedPeersBps: ReadonlyMap<string, number>;
}

/** Compute the shared lineage root for open-entry newcomers in a room. */
export function openEntryPoolLineage(room: string, genesisId: string): string {
  return sha256DomainHex("kairos-open-entry-pool-v2", `${room}|${genesisId}`);
}

/**
 * Track member graduation and invite bonds. Open-entry enrollments share a lineage.
 * Invite bonds have a configurable residual floor (20% by default) after 365 days.
 * Audit elevation propagates along invite links in both directions up to 3 hops.
 */
export class StakedProbationTree {
  private readonly minVerifiedUnits = 10;
  private readonly minTenureDays = 30;
  private readonly minDistinctActiveDays = 10;
  private readonly graduationBaseRep = 10n;
  private readonly minInviteStake = 5n;
  private readonly fullBondDays = 180;
  private readonly taperEndDays = 365;
  private readonly depth1AuditBoostBps = 1_500;
  private readonly inviterAuditBoostBps = 2_000;

  private readonly members = new Map<string, ProbationMemberState>();
  private readonly bonds = new Map<string, InviteBondRecord>();
  private readonly children = new Map<string, string[]>();
  private lastSeenDay = 0;

  constructor(
    public readonly room: string,
    public readonly genesisId: string,
  ) {}

  public member(peerId: string): ProbationMemberState | undefined {
    return this.members.get(peerId);
  }

  public registerFounder(
    peerId: string,
    reputation: bigint,
    currentDay: number,
  ): void {
    if (this.members.has(peerId)) throw new Error("Duplicate peer");
    const lineage = sha256DomainHex(
      "kairos-founder-lineage-v2",
      `${this.room}|${peerId}`,
    );
    this.members.set(peerId, {
      peerId,
      invitedBy: null,
      lineageRoot: lineage,
      joinedDay: currentDay,
      reputation,
      stakedRepLocked: 0n,
      verifiedUnits: 0,
      activeDays: new Set(),
      graduated: true,
      auditBoostBps: 0,
      slashCount: 0,
    });
    this.children.set(peerId, []);
    this.lastSeenDay = Math.max(this.lastSeenDay, currentDay);
  }

  public enrollOpenProbation(peerId: string, currentDay: number): void {
    if (this.members.has(peerId)) throw new Error("Duplicate peer");
    const pool = openEntryPoolLineage(this.room, this.genesisId);
    this.members.set(peerId, {
      peerId,
      invitedBy: null,
      lineageRoot: pool,
      joinedDay: currentDay,
      reputation: 0n,
      stakedRepLocked: 0n,
      verifiedUnits: 0,
      activeDays: new Set(),
      graduated: false,
      auditBoostBps: 0,
      slashCount: 0,
    });
    this.children.set(peerId, []);
    this.lastSeenDay = Math.max(this.lastSeenDay, currentDay);
  }

  public applyStakedInvite(
    inviterId: string,
    inviteeId: string,
    stakedReputation: bigint,
    currentDay: number,
  ): void {
    const inv = this.members.get(inviterId);
    if (!inv) throw new Error(`Unknown inviter: ${inviterId}`);
    if (!inv.graduated) throw new Error("Inviter must be graduated");
    if (stakedReputation < this.minInviteStake) {
      throw new Error("Below minInviteStake");
    }
    if (inv.reputation - inv.stakedRepLocked < stakedReputation) {
      throw new Error("Insufficient unlocked reputation");
    }
    if (this.members.has(inviteeId)) throw new Error("Duplicate invitee");

    inv.stakedRepLocked += stakedReputation;
    this.bonds.set(inviteeId, {
      inviter: inviterId,
      invitee: inviteeId,
      stakedReputation,
      createdDay: currentDay,
      active: true,
    });
    const kids = this.children.get(inviterId) ?? [];
    kids.push(inviteeId);
    this.children.set(inviterId, kids);
    this.children.set(inviteeId, []);

    this.members.set(inviteeId, {
      peerId: inviteeId,
      invitedBy: inviterId,
      lineageRoot: inv.lineageRoot,
      joinedDay: currentDay,
      reputation: 0n,
      stakedRepLocked: 0n,
      verifiedUnits: 0,
      activeDays: new Set(),
      graduated: false,
      auditBoostBps: 0,
      slashCount: 0,
    });
    this.lastSeenDay = Math.max(this.lastSeenDay, currentDay);
  }

  public recordVerifiedWork(
    peerId: string,
    units: number,
    currentDay: number,
  ): boolean {
    if (units <= 0 || currentDay < this.lastSeenDay) {
      throw new Error("Invalid work units or monotonic day");
    }
    const st = this.members.get(peerId);
    if (!st) throw new Error(`Unknown member: ${peerId}`);
    st.verifiedUnits += units;
    if (!st.graduated) {
      st.activeDays.add(currentDay);
      const tenure = currentDay - st.joinedDay;
      if (
        st.verifiedUnits >= this.minVerifiedUnits &&
        tenure >= this.minTenureDays &&
        st.activeDays.size >= this.minDistinctActiveDays
      ) {
        st.graduated = true;
        if (st.reputation < this.graduationBaseRep) {
          st.reputation = this.graduationBaseRep;
        }
        st.activeDays.clear();
      }
    }
    this.lastSeenDay = currentDay;
    return st.graduated;
  }

  public effectiveStakeWithResidualFloor(
    bond: InviteBondRecord,
    currentDay: number,
    residualBondBps = 2_000,
  ): bigint {
    const clampedBps = BigInt(
      Math.min(Math.max(0, residualBondBps), PROBATION_BPS_DENOMINATOR),
    );
    const floor =
      (bond.stakedReputation * clampedBps) / BigInt(PROBATION_BPS_DENOMINATOR);
    if (!bond.active) return floor;
    const elapsed = Math.max(0, currentDay - bond.createdDay);
    if (elapsed <= this.fullBondDays) return bond.stakedReputation;
    if (elapsed >= this.taperEndDays) return floor;
    const remaining = BigInt(this.taperEndDays - elapsed);
    const span = BigInt(this.taperEndDays - this.fullBondDays);
    const tapered = (bond.stakedReputation * remaining) / span;
    return tapered > floor ? tapered : floor;
  }

  public slashAndPropagateV2(
    peerId: string,
    repPenalty: bigint,
    currentDay: number,
    residualBondBps = 2_000,
  ): TreeSlashOutcome {
    if (repPenalty <= 0n || currentDay < this.lastSeenDay) {
      throw new Error("Invalid slash penalty or monotonic day");
    }
    const st = this.members.get(peerId);
    if (!st) throw new Error(`Unknown peer: ${peerId}`);

    const burned = st.reputation < repPenalty ? st.reputation : repPenalty;
    st.reputation -= burned;
    st.slashCount += 1;
    st.auditBoostBps = Math.min(
      PROBATION_BPS_DENOMINATOR,
      st.auditBoostBps + 5_000,
    );
    if (!st.graduated) {
      st.verifiedUnits = 0;
      st.activeDays.clear();
      st.joinedDay = currentDay;
    }

    let inviterBondBurned = 0n;
    const bond = this.bonds.get(peerId);
    if (bond) {
      const effective = this.effectiveStakeWithResidualFloor(
        bond,
        currentDay,
        residualBondBps,
      );
      const locked = bond.active ? bond.stakedReputation : 0n;
      bond.active = false;
      const inv = this.members.get(bond.inviter);
      if (inv) {
        inv.stakedRepLocked =
          inv.stakedRepLocked > locked ? inv.stakedRepLocked - locked : 0n;
        const invBurn = inv.reputation < effective ? inv.reputation : effective;
        inv.reputation -= invBurn;
        inv.auditBoostBps = Math.min(
          PROBATION_BPS_DENOMINATOR,
          inv.auditBoostBps + this.inviterAuditBoostBps,
        );
        inviterBondBurned = invBurn;
      }
    }

    // Traverse invite links in both directions, up to three hops.
    const visited = new Set<string>([peerId]);
    const flagged = new Map<string, number>();
    const queue: Array<[string, number]> = [];

    for (const child of this.children.get(peerId) ?? []) {
      if (!visited.has(child)) {
        visited.add(child);
        queue.push([child, 1]);
      }
    }
    if (st.invitedBy !== null && !visited.has(st.invitedBy)) {
      visited.add(st.invitedBy);
      queue.push([st.invitedBy, 1]);
    }

    while (queue.length > 0) {
      const next = queue.shift();
      if (!next) break;
      const [currId, depth] = next;
      if (depth > MAX_TREE_FLAG_DEPTH) continue;
      const boost = this.depth1AuditBoostBps >> (depth - 1);
      const m = this.members.get(currId);
      if (m && boost > 0) {
        m.auditBoostBps = Math.min(
          PROBATION_BPS_DENOMINATOR,
          m.auditBoostBps + boost,
        );
        flagged.set(currId, boost);
      }
      if (depth < MAX_TREE_FLAG_DEPTH) {
        for (const child of this.children.get(currId) ?? []) {
          if (!visited.has(child)) {
            visited.add(child);
            queue.push([child, depth + 1]);
          }
        }
        if (m && m.invitedBy !== null && !visited.has(m.invitedBy)) {
          visited.add(m.invitedBy);
          queue.push([m.invitedBy, depth + 1]);
        }
      }
    }

    this.lastSeenDay = currentDay;
    return {
      repBurned: burned,
      inviterBondBurned,
      timeConfiscated: 0n,
      flaggedPeersBps: flagged,
    };
  }
}
