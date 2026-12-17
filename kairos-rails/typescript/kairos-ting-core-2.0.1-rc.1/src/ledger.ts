export const LEDGER_BPS_DENOMINATOR = 10_000n;
export const MAX_MARKET_DURATION_MS = 365 * 86_400_000;

export interface EarningGuardsPolicy {
  readonly e1ComputeRate: bigint;
  readonly e2RelayRate: bigint;
  readonly e2BurnPerSide: bigint;
  readonly demurrageBps: bigint;
}

export interface PeerAccount {
  timeBalance: bigint;
  escrowedTime: bigint;
  unvestedE1Escrow: bigint;
  unvestedE1Jobs: number;
  charisBalance: bigint;
}

export interface PredictionMarket {
  readonly marketId: string;
  readonly openedAtMs: number;
  readonly closeAtMs: number;
  readonly forecasters: Set<string>;
  resolved: boolean;
}

export interface EscrowedComputeResult {
  readonly pendingUnvested: bigint;
  readonly vestedNow: bigint;
}

/**
 * In-memory accounting with work-gated compute escrow, per-pair relay caps,
 * demurrage based on liquid and escrowed balances, and market approval rules.
 */
export class EarningGuardsLedger {
  private readonly accounts = new Map<string, PeerAccount>();
  private readonly pairEpochE2Units = new Map<string, number>();
  private readonly markets = new Map<string, PredictionMarket>();

  public readonly policy: EarningGuardsPolicy;

  constructor(policy: EarningGuardsPolicy) {
    const { e1ComputeRate, e2RelayRate, e2BurnPerSide, demurrageBps } = policy;
    if (
      typeof e1ComputeRate !== "bigint" ||
      typeof e2RelayRate !== "bigint" ||
      typeof e2BurnPerSide !== "bigint" ||
      e1ComputeRate <= 0n || e2RelayRate <= 0n || e2BurnPerSide <= 0n
    ) {
      throw new Error("Earning rates and relay burn must be positive bigints");
    }
    if (e1ComputeRate <= e2RelayRate) {
      throw new Error("E1 compute rate must strictly exceed E2 relay rate");
    }
    if (e2RelayRate <= e2BurnPerSide || 2n * e2BurnPerSide <= e2RelayRate) {
      throw new Error("E2 relay must reward honest relays and burn net balance across a pair");
    }
    if (
      typeof demurrageBps !== "bigint" ||
      demurrageBps < 0n || demurrageBps > LEDGER_BPS_DENOMINATOR
    ) {
      throw new Error("Demurrage basis points must lie in 0..=10000");
    }
    this.policy = Object.freeze({ e1ComputeRate, e2RelayRate, e2BurnPerSide, demurrageBps });
  }

  public ensureAccount(peerId: string): PeerAccount {
    let acc = this.accounts.get(peerId);
    if (!acc) {
      acc = {
        timeBalance: 0n,
        escrowedTime: 0n,
        unvestedE1Escrow: 0n,
        unvestedE1Jobs: 0,
        charisBalance: 50n,
      };
      this.accounts.set(peerId, acc);
    }
    return acc;
  }

  public account(peerId: string): PeerAccount | undefined {
    return this.accounts.get(peerId);
  }

  public creditVerifiedCompute(peerId: string, units: number): void {
    if (!Number.isSafeInteger(units) || units <= 0) {
      throw new Error("Compute units must be positive safe integers");
    }
    const reward = BigInt(units) * this.policy.e1ComputeRate;
    this.ensureAccount(peerId).timeBalance += reward;
  }

  /** Vest accumulated E1 escrow after vestingWindowJobs verified work units. */
  public creditVerifiedComputeEscrowed(
    peerId: string,
    units: number,
    vestingWindowJobs: number,
  ): EscrowedComputeResult {
    if (!Number.isSafeInteger(units) || units <= 0) {
      throw new Error("Compute units must be positive safe integers");
    }
    if (!Number.isSafeInteger(vestingWindowJobs) || vestingWindowJobs < 0) {
      throw new Error("Vesting window must be a nonnegative safe integer");
    }
    const reward = BigInt(units) * this.policy.e1ComputeRate;
    const acc = this.ensureAccount(peerId);
    if (vestingWindowJobs === 0) {
      acc.timeBalance += reward;
      return { pendingUnvested: acc.unvestedE1Escrow, vestedNow: reward };
    }
    const accumulated = acc.unvestedE1Escrow + reward;
    // Compare before adding counts so a threshold-crossing credit stays exact.
    if (units >= vestingWindowJobs - acc.unvestedE1Jobs) {
      const newBalance = acc.timeBalance + accumulated;
      acc.timeBalance = newBalance;
      acc.unvestedE1Escrow = 0n;
      acc.unvestedE1Jobs = 0;
      return { pendingUnvested: 0n, vestedNow: accumulated };
    }
    acc.unvestedE1Escrow = accumulated;
    acc.unvestedE1Jobs += units;
    return { pendingUnvested: accumulated, vestedNow: 0n };
  }

  /** Forfeit unvested E1 escrow while preserving the settled time balance. */
  public forfeitUnvestedE1Escrow(peerId: string): bigint {
    const acc = this.accounts.get(peerId);
    if (!acc) throw new Error(`Unknown account: ${peerId}`);
    const forfeited = acc.unvestedE1Escrow;
    acc.unvestedE1Escrow = 0n;
    acc.unvestedE1Jobs = 0;
    return forfeited;
  }

  public escrowStake(peerId: string, amount: bigint): void {
    const acc = this.accounts.get(peerId);
    if (!acc) throw new Error(`Unknown account: ${peerId}`);
    if (typeof amount !== "bigint" || amount <= 0n || acc.timeBalance < amount) {
      throw new Error("Insufficient balance to escrow");
    }
    const newBalance = acc.timeBalance - amount;
    const newEscrow = acc.escrowedTime + amount;
    acc.timeBalance = newBalance;
    acc.escrowedTime = newEscrow;
  }

  /** Apply one per-pair E2 relay cap shared by both directions in each epoch. */
  public settleRelayReceiptCapped(
    relayId: string,
    receiverId: string,
    units: number,
    epochId: number,
    maxPairUnitsPerEpoch: number,
  ): void {
    if (relayId === receiverId) throw new Error("Self-relay forbidden");
    if (!Number.isSafeInteger(units) || units <= 0) {
      throw new Error("Relay units must be positive safe integers");
    }
    if (!Number.isSafeInteger(epochId) || epochId < 0) {
      throw new Error("Epoch ID must be a nonnegative safe integer");
    }
    if (!Number.isSafeInteger(maxPairUnitsPerEpoch) || maxPairUnitsPerEpoch <= 0) {
      throw new Error("Per-pair epoch E2 relay cap must be a positive safe integer");
    }
    const [a, b] =
      relayId <= receiverId ? [relayId, receiverId] : [receiverId, relayId];
    const pairKey = JSON.stringify([a, b, epochId]);
    const used = this.pairEpochE2Units.get(pairKey) ?? 0;
    if (units > maxPairUnitsPerEpoch - used) {
      throw new Error("Per-pair epoch E2 relay cap exceeded");
    }
    const relay = this.accounts.get(relayId);
    const recv = this.accounts.get(receiverId);
    const burn = BigInt(units) * this.policy.e2BurnPerSide;
    if (!relay || !recv || relay.timeBalance < burn || recv.timeBalance < burn) {
      throw new Error("Insufficient Timē for bilateral E2 burn");
    }
    const relayBalance =
      relay.timeBalance - burn + BigInt(units) * this.policy.e2RelayRate;
    const receiverBalance = recv.timeBalance - burn;
    relay.timeBalance = relayBalance;
    recv.timeBalance = receiverBalance;
    this.pairEpochE2Units.set(pairKey, used + units);
  }

  /** Calculate demurrage from liquid and escrowed balances, round down, and debit available liquid balance. */
  public applyFlatSybilInvariantDemurrage(): Map<string, bigint> {
    const decayed = new Map<string, bigint>();
    if (this.policy.demurrageBps <= 0n) return decayed;
    for (const [peerId, acc] of this.accounts) {
      const totalHeld = acc.timeBalance + acc.escrowedTime;
      if (totalHeld > 0n) {
        const rawLoss =
          (totalHeld * this.policy.demurrageBps) / LEDGER_BPS_DENOMINATOR;
        const loss = rawLoss < acc.timeBalance ? rawLoss : acc.timeBalance;
        if (loss > 0n) {
          decayed.set(peerId, loss);
        }
      }
    }
    for (const [peerId, loss] of decayed) {
      this.accounts.get(peerId)!.timeBalance -= loss;
    }
    return decayed;
  }

  /** Open a market with a maximum duration of 365 days. */
  public openMarket(
    marketId: string,
    openedAtMs: number,
    closeAtMs: number,
  ): void {
    if (
      !Number.isSafeInteger(openedAtMs) ||
      !Number.isSafeInteger(closeAtMs) ||
      openedAtMs < 0 ||
      closeAtMs <= openedAtMs ||
      closeAtMs - openedAtMs > MAX_MARKET_DURATION_MS
    ) {
      throw new Error("Market duration must lie in (0, 365 days]");
    }
    if (this.markets.has(marketId)) throw new Error("Duplicate market_id");
    this.markets.set(marketId, {
      marketId,
      openedAtMs,
      closeAtMs,
      forecasters: new Set(),
      resolved: false,
    });
  }

  public submitForecast(marketId: string, forecasterKey: string): void {
    const m = this.markets.get(marketId);
    if (!m) throw new Error(`Unknown market: ${marketId}`);
    if (m.resolved) throw new Error("Market already resolved");
    m.forecasters.add(forecasterKey);
  }

  /** Resolve a market with a quorum of authorized governors who did not submit forecasts. */
  public resolveMarket(
    marketId: string,
    resolvingGovs: ReadonlySet<string>,
    authorizedGovs: ReadonlySet<string>,
    quorum: number,
  ): void {
    const m = this.markets.get(marketId);
    if (!m) throw new Error(`Unknown market: ${marketId}`);
    if (m.resolved) throw new Error("Market already resolved");
    const authorized = new Set(authorizedGovs);
    if (!Number.isSafeInteger(quorum) || quorum <= 0 || quorum > authorized.size) {
      throw new Error("Invalid governor quorum threshold");
    }
    const valid = new Set<string>();
    for (const gov of resolvingGovs) {
      if (!authorized.has(gov)) {
        throw new Error(`Unauthorized governor: ${gov}`);
      }
      if (m.forecasters.has(gov)) {
        throw new Error(
          "COI violation: market forecaster cannot resolve their own market",
        );
      }
      valid.add(gov);
    }
    if (valid.size < quorum) {
      throw new Error("Insufficient disjoint governor approvals");
    }
    m.resolved = true;
  }
}

/** Require distinct institution, custodian, and worker keys disjoint from trusted attesters. */
export function authorizeResearchComputeDistinctRoles(
  institutionKey: string,
  custodianKey: string,
  workerKey: string,
  trustedAttesters: ReadonlySet<string>,
): void {
  if (trustedAttesters.size === 0) {
    throw new Error("Trusted telemetry attesters set cannot be empty");
  }
  if (
    institutionKey === custodianKey ||
    institutionKey === workerKey ||
    custodianKey === workerKey
  ) {
    throw new Error(
      "Expected pairwise distinct institution, custodian, and worker keys",
    );
  }
  if (
    trustedAttesters.has(institutionKey) ||
    trustedAttesters.has(custodianKey) ||
    trustedAttesters.has(workerKey)
  ) {
    throw new Error(
      "Trusted telemetry attesters must be disjoint from institution, custodian, and worker",
    );
  }
}
