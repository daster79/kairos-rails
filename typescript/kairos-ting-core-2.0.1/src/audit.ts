import { createHash } from "node:crypto";

export const AUDIT_BPS_DENOMINATOR = 10_000;

export interface AdaptiveAuditPolicy {
  readonly room: string;
  readonly genesisId: string;
  readonly baseRateBps: number;
  readonly minFloorBps: number;
  readonly probationRateBps: number;
  readonly cleanRepGain: bigint;
  readonly divergenceRepSlash: bigint;
  readonly slashAuditBoostBps: number;
  readonly cleanBoostDecayBps: number;
}

export interface PeerAuditState {
  readonly peerId: string;
  readonly lineageRoot: string;
  reputation: bigint;
  reputationDebt: bigint;
  graduated: boolean;
  consecutiveCleanAudits: number;
  verifiedJobs: number;
  slashCount: number;
  auditBoostBps: number;
}

export type AuditVerdict = "CLEAN" | "WORKER_SLASHED" | "AUDITOR_SLASHED";

export interface AuditResolution {
  readonly verdict: AuditVerdict;
  readonly repBurned: bigint;
  readonly debtAdded: bigint;
  readonly timeConfiscated: bigint;
}

export interface ResolveAuditedJobParams {
  readonly jobId: string;
  readonly workerId: string;
  readonly workerOutput: string;
  readonly auditorId: string;
  readonly auditorOutput: string;
  readonly tiebreakerId?: string;
  readonly tiebreakerOutput?: string;
  readonly epochEntropy: string;
  readonly structuredEquivalence?: boolean;
  readonly rtol?: number;
  readonly atol?: number;
}

/**
 * Compare structured JSON values with numeric (rtol, atol) tolerance.
 * Ignores object key ordering & whitespace, checks strings/booleans/null strictly,
 * and compares finite numbers within |a - b| <= atol + rtol * max(|a|, |b|).
 */
export function canonicalStructuredOutputsEquivalent(
  lhsJson: string,
  rhsJson: string,
  rtol = 1e-4,
  atol = 1e-9,
): boolean {
  const lhs: unknown = JSON.parse(lhsJson);
  const rhs: unknown = JSON.parse(rhsJson);
  return valuesEquivalent(lhs, rhs, rtol, atol);
}

function valuesEquivalent(
  a: unknown,
  b: unknown,
  rtol: number,
  atol: number,
): boolean {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  if (typeof a === "number" && typeof b === "number") {
    if (!Number.isFinite(a) || !Number.isFinite(b)) return false;
    return Math.abs(a - b) <= atol + rtol * Math.max(Math.abs(a), Math.abs(b));
  }
  if (typeof a === "string" && typeof b === "string") return a === b;
  if (typeof a === "boolean" && typeof b === "boolean") return a === b;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!valuesEquivalent(a[i], b[i], rtol, atol)) return false;
    }
    return true;
  }
  if (
    typeof a === "object" &&
    typeof b === "object" &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const recA = a as Record<string, unknown>;
    const recB = b as Record<string, unknown>;
    const keysA = Object.keys(recA);
    const keysB = Object.keys(recB);
    if (keysA.length !== keysB.length) return false;
    for (const k of keysA) {
      if (!Object.prototype.hasOwnProperty.call(recB, k)) return false;
      if (!valuesEquivalent(recA[k], recB[k], rtol, atol)) return false;
    }
    return true;
  }
  return false;
}

/**
 * Track audit outcomes and carry slash shortfalls as reputation debt.
 * Peers with debt are ineligible for E1 dispatch and have a 100% audit rate.
 */
export class AdaptiveAuditCoordinator {
  private readonly peers = new Map<string, PeerAuditState>();
  private readonly resolvedJobs = new Map<string, AuditVerdict>();

  constructor(public readonly policy: AdaptiveAuditPolicy) {}

  public upsertPeer(
    peer: Omit<
      PeerAuditState,
      "reputationDebt" | "consecutiveCleanAudits" | "verifiedJobs" | "slashCount" | "auditBoostBps"
    > &
      Partial<
        Pick<
          PeerAuditState,
          "reputationDebt" | "consecutiveCleanAudits" | "verifiedJobs" | "slashCount" | "auditBoostBps"
        >
      >,
  ): void {
    this.peers.set(peer.peerId, {
      peerId: peer.peerId,
      lineageRoot: peer.lineageRoot,
      reputation: peer.reputation,
      reputationDebt: peer.reputationDebt ?? 0n,
      graduated: peer.graduated,
      consecutiveCleanAudits: peer.consecutiveCleanAudits ?? 0,
      verifiedJobs: peer.verifiedJobs ?? 0,
      slashCount: peer.slashCount ?? 0,
      auditBoostBps: peer.auditBoostBps ?? 0,
    });
  }

  public peer(peerId: string): PeerAuditState | undefined {
    return this.peers.get(peerId);
  }

  public reputationDebt(peerId: string): bigint {
    return this.peers.get(peerId)?.reputationDebt ?? 0n;
  }

  public isE1DispatchEligible(peerId: string): boolean {
    const p = this.peers.get(peerId);
    return p !== undefined && p.reputationDebt === 0n;
  }

  public computeAuditRateBps(peerId: string): number {
    const p = this.peers.get(peerId);
    if (!p) throw new Error(`Unknown peer: ${peerId}`);
    if (p.reputationDebt > 0n || (p.graduated && p.reputation === 0n)) {
      return AUDIT_BPS_DENOMINATOR;
    }
    const base = p.graduated
      ? Math.max(this.policy.minFloorBps, this.policy.baseRateBps)
      : this.policy.probationRateBps;
    return Math.min(AUDIT_BPS_DENOMINATOR, base + p.auditBoostBps);
  }

  public shouldAuditJob(
    jobId: string,
    workerId: string,
    epochEntropy: string,
  ): boolean {
    const rate = this.computeAuditRateBps(workerId);
    const msg = `kairos-audit-select-v2|${this.policy.room}|${this.policy.genesisId}|${jobId}|${workerId}|${epochEntropy}`;
    const digest = createHash("sha256").update(msg, "utf8").digest();
    const sample = digest.readBigUInt64BE(0);
    const bucket = Number(sample % BigInt(AUDIT_BPS_DENOMINATOR));
    return bucket < rate;
  }

  public resolveAuditedJob(params: ResolveAuditedJobParams): AuditResolution {
    const {
      jobId,
      workerId,
      workerOutput,
      auditorId,
      auditorOutput,
      tiebreakerId,
      tiebreakerOutput,
      epochEntropy,
      structuredEquivalence = true,
      rtol = 1e-4,
      atol = 1e-9,
    } = params;

    if (this.resolvedJobs.has(jobId)) {
      throw new Error("Duplicate audit resolution for job_id refused");
    }
    if (workerId === auditorId) {
      throw new Error("Auditor must be distinct from worker");
    }
    if (!this.shouldAuditJob(jobId, workerId, epochEntropy)) {
      throw new Error("Job not selected under deterministic epoch entropy");
    }

    const w = this.peers.get(workerId);
    const a = this.peers.get(auditorId);
    if (!w) throw new Error(`Unknown worker: ${workerId}`);
    if (!a) throw new Error(`Unknown auditor: ${auditorId}`);
    if (!a.graduated || a.reputation === 0n || a.lineageRoot === w.lineageRoot) {
      throw new Error(
        "Auditor must be graduated, positive-reputation, and disjoint lineage",
      );
    }

    const eq = (x: string, y: string): boolean =>
      structuredEquivalence
        ? canonicalStructuredOutputsEquivalent(x, y, rtol, atol)
        : x === y;

    if (eq(workerOutput, auditorOutput)) {
      if (w.reputationDebt > 0n) {
        const pay =
          w.reputationDebt < this.policy.cleanRepGain
            ? w.reputationDebt
            : this.policy.cleanRepGain;
        w.reputationDebt -= pay;
        w.reputation += this.policy.cleanRepGain - pay;
      } else {
        w.reputation += this.policy.cleanRepGain;
      }
      w.consecutiveCleanAudits += 1;
      w.verifiedJobs += 1;
      w.auditBoostBps = Math.max(
        0,
        w.auditBoostBps - this.policy.cleanBoostDecayBps,
      );
      this.resolvedJobs.set(jobId, "CLEAN");
      return { verdict: "CLEAN", repBurned: 0n, debtAdded: 0n, timeConfiscated: 0n };
    }

    if (tiebreakerId === undefined || tiebreakerOutput === undefined) {
      throw new Error("Divergence requires a distinct 3rd-peer tiebreaker");
    }
    const t = this.peers.get(tiebreakerId);
    if (
      !t ||
      tiebreakerId === workerId ||
      tiebreakerId === auditorId ||
      !t.graduated ||
      t.reputation === 0n ||
      t.lineageRoot === w.lineageRoot ||
      t.lineageRoot === a.lineageRoot
    ) {
      throw new Error(
        "Tiebreaker must be graduated, positive-reputation, pairwise-disjoint lineage",
      );
    }

    const workerMatchesT = eq(workerOutput, tiebreakerOutput);
    const auditorMatchesT = eq(auditorOutput, tiebreakerOutput);

    if (auditorMatchesT && !workerMatchesT) {
      const burned =
        w.reputation < this.policy.divergenceRepSlash
          ? w.reputation
          : this.policy.divergenceRepSlash;
      const shortfall = this.policy.divergenceRepSlash - burned;
      w.reputation -= burned;
      w.reputationDebt += shortfall;
      w.consecutiveCleanAudits = 0;
      w.slashCount += 1;
      w.auditBoostBps = Math.min(
        AUDIT_BPS_DENOMINATOR,
        w.auditBoostBps + this.policy.slashAuditBoostBps,
      );
      this.resolvedJobs.set(jobId, "WORKER_SLASHED");
      return {
        verdict: "WORKER_SLASHED",
        repBurned: burned,
        debtAdded: shortfall,
        timeConfiscated: 0n,
      };
    }

    if (workerMatchesT && !auditorMatchesT) {
      const burned =
        a.reputation < this.policy.divergenceRepSlash
          ? a.reputation
          : this.policy.divergenceRepSlash;
      const shortfall = this.policy.divergenceRepSlash - burned;
      a.reputation -= burned;
      a.reputationDebt += shortfall;
      a.consecutiveCleanAudits = 0;
      a.slashCount += 1;
      a.auditBoostBps = Math.min(
        AUDIT_BPS_DENOMINATOR,
        a.auditBoostBps + this.policy.slashAuditBoostBps,
      );
      this.resolvedJobs.set(jobId, "AUDITOR_SLASHED");
      return {
        verdict: "AUDITOR_SLASHED",
        repBurned: burned,
        debtAdded: shortfall,
        timeConfiscated: 0n,
      };
    }

    throw new Error("3-way audit divergence — escalate to room governors");
  }
}
