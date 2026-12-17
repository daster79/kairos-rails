/**
 * Optional planning and prospective earning arithmetic for compatible pools.
 * Exact parity with Rust `kairos_rails::capacity` using arbitrary-precision BigInt.
 */

export interface CapacityPlan {
  readonly targetAssigned: bigint;
  readonly unused: bigint;
  readonly assignmentsToRelease: bigint;
}

export interface CapacityObservation {
  readonly startMs: bigint;
  readonly endMs: bigint;
  readonly eligibleResourceTime: bigint;
  readonly occupiedResourceTime: bigint;
  readonly furtherApprovedWorkWaiting: boolean;
}

export interface QuoteLimits {
  readonly maxObservationAgeMs: bigint;
  readonly bonusEnabled: boolean;
  readonly remainingCreditHundredths: bigint;
}

export interface ProjectedEarnings {
  readonly turns: bigint;
  readonly remainderHundredths: bigint;
}

function requireNonNegativeBigInt(v: bigint, label: string): void {
  if (typeof v !== "bigint" || v < 0n) {
    throw new Error(`${label} must be a non-negative bigint`);
  }
}

/**
 * Plan one compatible pool for the next interval.
 * Target assignment is min(approvedDemand, offered - floor(offered / 20)) = ceil(95% of offered).
 */
export function planCapacity(
  offered: bigint,
  approvedDemand: bigint,
  previouslyAssigned: bigint,
): CapacityPlan {
  requireNonNegativeBigInt(offered, "offered");
  requireNonNegativeBigInt(approvedDemand, "approvedDemand");
  requireNonNegativeBigInt(previouslyAssigned, "previouslyAssigned");

  const cap = offered - offered / 20n;
  const targetAssigned = approvedDemand < cap ? approvedDemand : cap;
  const unused = offered - targetAssigned;
  const assignmentsToRelease =
    previouslyAssigned > targetAssigned ? previouslyAssigned - targetAssigned : 0n;
  return { targetAssigned, unused, assignmentsToRelease };
}

/**
 * Additional research units permitted under the 5% ceiling and within remaining allocation.
 */
export function researchHeadroom(
  eligiblePoolUnits: bigint,
  committedResearchUnits: bigint,
  remainingAllocationUnits: bigint,
): bigint {
  requireNonNegativeBigInt(eligiblePoolUnits, "eligiblePoolUnits");
  requireNonNegativeBigInt(committedResearchUnits, "committedResearchUnits");
  requireNonNegativeBigInt(remainingAllocationUnits, "remainingAllocationUnits");

  const ceiling = eligiblePoolUnits / 20n;
  const underCeiling =
    ceiling > committedResearchUnits ? ceiling - committedResearchUnits : 0n;
  return underCeiling < remainingAllocationUnits
    ? underCeiling
    : remainingAllocationUnits;
}

export class EarningQuote {
  constructor(
    public readonly quotedAtMs: bigint,
    public readonly expiresAtMs: bigint,
    public readonly bonusPercent: number,
    public readonly maxWeightedUnits: bigint,
  ) {}

  public maxCreditHundredths(): bigint {
    return this.maxWeightedUnits * BigInt(100 + this.bonusPercent);
  }

  /**
   * Arithmetic preview at the quoted rate with exact hundredths fractional carry.
   */
  public project(
    eligibleWeightedUnits: bigint,
    weightedUnitsPerTurn: bigint,
    incomingRemainderHundredths: bigint,
  ): ProjectedEarnings {
    requireNonNegativeBigInt(eligibleWeightedUnits, "eligibleWeightedUnits");
    requireNonNegativeBigInt(incomingRemainderHundredths, "incomingRemainderHundredths");
    if (eligibleWeightedUnits > this.maxWeightedUnits) {
      throw new Error("Weighted work exceeds the quote bound");
    }
    if (typeof weightedUnitsPerTurn !== "bigint" || weightedUnitsPerTurn <= 0n) {
      throw new Error("Turn divisor must be positive");
    }
    const divisor = weightedUnitsPerTurn * 100n;
    if (incomingRemainderHundredths >= divisor) {
      throw new Error("Remainder exceeds divisor");
    }
    const credit = eligibleWeightedUnits * BigInt(100 + this.bonusPercent);
    const total = incomingRemainderHundredths + credit;
    return {
      turns: total / divisor,
      remainderHundredths: total % divisor,
    };
  }
}

/**
 * Quote a bounded quantity of prospective work at a fixed rate.
 * Returns null if eligible capacity or work bound is zero, or budget cannot cover the quote.
 */
export function prospectiveQuote(
  observation: CapacityObservation,
  limits: QuoteLimits,
  quotedAtMs: bigint,
  expiresAtMs: bigint,
  maxWeightedUnits: bigint,
): EarningQuote | null {
  requireNonNegativeBigInt(observation.startMs, "startMs");
  requireNonNegativeBigInt(observation.endMs, "endMs");
  requireNonNegativeBigInt(observation.eligibleResourceTime, "eligibleResourceTime");
  requireNonNegativeBigInt(observation.occupiedResourceTime, "occupiedResourceTime");
  requireNonNegativeBigInt(limits.maxObservationAgeMs, "maxObservationAgeMs");
  requireNonNegativeBigInt(limits.remainingCreditHundredths, "remainingCreditHundredths");
  requireNonNegativeBigInt(quotedAtMs, "quotedAtMs");
  requireNonNegativeBigInt(expiresAtMs, "expiresAtMs");
  requireNonNegativeBigInt(maxWeightedUnits, "maxWeightedUnits");

  if (observation.startMs >= observation.endMs || observation.endMs > quotedAtMs) {
    throw new Error(
      "A capacity observation must cover a completed positive interval",
    );
  }
  if (observation.occupiedResourceTime > observation.eligibleResourceTime) {
    throw new Error("Occupied time exceeds eligible capacity");
  }
  if (expiresAtMs <= quotedAtMs) {
    throw new Error("Quote interval must be positive");
  }

  if (observation.eligibleResourceTime === 0n || maxWeightedUnits === 0n) {
    return null;
  }

  const fresh = quotedAtMs - observation.endMs <= limits.maxObservationAgeMs;
  let bonusPercent = 0;
  if (fresh && limits.bonusEnabled && observation.furtherApprovedWorkWaiting) {
    const idle = observation.eligibleResourceTime - observation.occupiedResourceTime;
    const idlePercent = (idle * 100n) / observation.eligibleResourceTime;
    const aboveFive = idlePercent > 5n ? idlePercent - 5n : 0n;
    bonusPercent = Number(aboveFive > 20n ? 20n : aboveFive);
  }

  const quote = new EarningQuote(
    quotedAtMs,
    expiresAtMs,
    bonusPercent,
    maxWeightedUnits,
  );
  return quote.maxCreditHundredths() <= limits.remainingCreditHundredths
    ? quote
    : null;
}
