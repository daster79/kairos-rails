/**
 * Room quorum policy with constraints n > 3f, 2q > n + f, and q <= n - f.
 * The production validator also requires a positive fault bound when n >= 4.
 */
export interface GovernancePolicyInput {
  readonly governors: ReadonlySet<string> | readonly string[];
  readonly faultBound: number;
  readonly quorum: number;
}

export class BftGovernancePolicy {
  public readonly governors: ReadonlySet<string>;
  public readonly faultBound: number;
  public readonly quorum: number;

  constructor(input: GovernancePolicyInput) {
    this.governors =
      input.governors instanceof Set
        ? new Set(input.governors)
        : new Set(input.governors);
    this.faultBound = input.faultBound;
    this.quorum = input.quorum;
  }

  public validate(): void {
    const n = this.governors.size;
    if (n === 0) {
      throw new Error("Governance policy requires at least one governor");
    }
    if (!Number.isInteger(this.faultBound) || this.faultBound < 0) {
      throw new Error("faultBound must be a non-negative integer");
    }
    if (!Number.isInteger(this.quorum) || this.quorum <= 0) {
      throw new Error("quorum must be a positive integer");
    }
    if (n <= 3 * this.faultBound) {
      throw new Error("BFT safety violation: requires n > 3f");
    }
    if (2 * this.quorum <= n + this.faultBound) {
      throw new Error("BFT intersection violation: requires 2q > n + f");
    }
    if (this.quorum > n - this.faultBound) {
      throw new Error("BFT liveness violation: requires q <= n - f");
    }
  }

  /** Production BFT guard: forbids f = 0 when n >= 4. */
  public validateBftProduction(): void {
    this.validate();
    if (this.governors.size >= 4 && this.faultBound < 1) {
      throw new Error(
        "Production rooms with >= 4 governors must enforce faultBound >= 1",
      );
    }
  }

  public hasQuorum(validSigners: Iterable<string>): boolean {
    const uniqueAuthorized = new Set<string>();
    for (const signer of validSigners) {
      if (this.governors.has(signer)) {
        uniqueAuthorized.add(signer);
      }
    }
    return uniqueAuthorized.size >= this.quorum;
  }
}
