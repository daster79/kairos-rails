package org.kairos.ting;

import java.math.BigInteger;
import java.util.Optional;

/**
 * Optional planning and prospective earning arithmetic for compatible pools.
 * Exact parity with Rust `kairos_rails::capacity` using arbitrary-precision BigInteger.
 */
public final class CapacityPlanner {
    private static final BigInteger TWENTY = BigInteger.valueOf(20);
    private static final BigInteger HUNDRED = BigInteger.valueOf(100);
    private static final BigInteger FIVE = BigInteger.valueOf(5);

    private CapacityPlanner() {}

    public record CapacityPlan(BigInteger targetAssigned, BigInteger unused, BigInteger assignmentsToRelease) {}

    public record CapacityObservation(
        BigInteger startMs,
        BigInteger endMs,
        BigInteger eligibleResourceTime,
        BigInteger occupiedResourceTime,
        boolean furtherApprovedWorkWaiting
    ) {}

    public record QuoteLimits(
        BigInteger maxObservationAgeMs,
        boolean bonusEnabled,
        BigInteger remainingCreditHundredths
    ) {}

    public record ProjectedEarnings(BigInteger turns, BigInteger remainderHundredths) {}

    public static final class EarningQuote {
        private final BigInteger quotedAtMs;
        private final BigInteger expiresAtMs;
        private final int bonusPercent;
        private final BigInteger maxWeightedUnits;

        EarningQuote(BigInteger quotedAtMs, BigInteger expiresAtMs, int bonusPercent, BigInteger maxWeightedUnits) {
            this.quotedAtMs = quotedAtMs;
            this.expiresAtMs = expiresAtMs;
            this.bonusPercent = bonusPercent;
            this.maxWeightedUnits = maxWeightedUnits;
        }

        public BigInteger quotedAtMs() { return quotedAtMs; }
        public BigInteger expiresAtMs() { return expiresAtMs; }
        public int bonusPercent() { return bonusPercent; }
        public BigInteger maxWeightedUnits() { return maxWeightedUnits; }

        public BigInteger maxCreditHundredths() {
            return maxWeightedUnits.multiply(BigInteger.valueOf(100L + bonusPercent));
        }

        public ProjectedEarnings project(
                BigInteger eligibleWeightedUnits,
                BigInteger weightedUnitsPerTurn,
                BigInteger incomingRemainderHundredths) {
            requireNonNeg(eligibleWeightedUnits, "eligibleWeightedUnits");
            requireNonNeg(incomingRemainderHundredths, "incomingRemainderHundredths");
            if (eligibleWeightedUnits.compareTo(maxWeightedUnits) > 0) {
                throw new IllegalArgumentException("Weighted work exceeds the quote bound");
            }
            if (weightedUnitsPerTurn == null || weightedUnitsPerTurn.signum() <= 0) {
                throw new IllegalArgumentException("Turn divisor must be positive");
            }
            BigInteger divisor = weightedUnitsPerTurn.multiply(HUNDRED);
            if (incomingRemainderHundredths.compareTo(divisor) >= 0) {
                throw new IllegalArgumentException("Remainder exceeds divisor");
            }
            BigInteger credit = eligibleWeightedUnits.multiply(BigInteger.valueOf(100L + bonusPercent));
            BigInteger total = incomingRemainderHundredths.add(credit);
            BigInteger[] qr = total.divideAndRemainder(divisor);
            return new ProjectedEarnings(qr[0], qr[1]);
        }
    }

    private static void requireNonNeg(BigInteger v, String name) {
        if (v == null || v.signum() < 0) {
            throw new IllegalArgumentException(name + " must be non-negative");
        }
    }

    public static CapacityPlan planCapacity(
            BigInteger offered, BigInteger approvedDemand, BigInteger previouslyAssigned) {
        requireNonNeg(offered, "offered");
        requireNonNeg(approvedDemand, "approvedDemand");
        requireNonNeg(previouslyAssigned, "previouslyAssigned");

        BigInteger cap = offered.subtract(offered.divide(TWENTY));
        BigInteger targetAssigned = approvedDemand.min(cap);
        BigInteger unused = offered.subtract(targetAssigned);
        BigInteger released = previouslyAssigned.compareTo(targetAssigned) > 0
            ? previouslyAssigned.subtract(targetAssigned)
            : BigInteger.ZERO;
        return new CapacityPlan(targetAssigned, unused, released);
    }

    public static BigInteger researchHeadroom(
            BigInteger eligiblePoolUnits, BigInteger committedResearchUnits, BigInteger remainingAllocationUnits) {
        requireNonNeg(eligiblePoolUnits, "eligiblePoolUnits");
        requireNonNeg(committedResearchUnits, "committedResearchUnits");
        requireNonNeg(remainingAllocationUnits, "remainingAllocationUnits");

        BigInteger ceiling = eligiblePoolUnits.divide(TWENTY);
        BigInteger underCeiling = ceiling.compareTo(committedResearchUnits) > 0
            ? ceiling.subtract(committedResearchUnits)
            : BigInteger.ZERO;
        return underCeiling.min(remainingAllocationUnits);
    }

    public static Optional<EarningQuote> prospectiveQuote(
            CapacityObservation obs,
            QuoteLimits limits,
            BigInteger quotedAtMs,
            BigInteger expiresAtMs,
            BigInteger maxWeightedUnits) {
        requireNonNeg(obs.startMs(), "startMs");
        requireNonNeg(obs.endMs(), "endMs");
        requireNonNeg(obs.eligibleResourceTime(), "eligibleResourceTime");
        requireNonNeg(obs.occupiedResourceTime(), "occupiedResourceTime");
        requireNonNeg(limits.maxObservationAgeMs(), "maxObservationAgeMs");
        requireNonNeg(limits.remainingCreditHundredths(), "remainingCreditHundredths");
        requireNonNeg(quotedAtMs, "quotedAtMs");
        requireNonNeg(expiresAtMs, "expiresAtMs");
        requireNonNeg(maxWeightedUnits, "maxWeightedUnits");

        if (obs.startMs().compareTo(obs.endMs()) >= 0 || obs.endMs().compareTo(quotedAtMs) > 0) {
            throw new IllegalArgumentException("A capacity observation must cover a completed positive interval");
        }
        if (obs.occupiedResourceTime().compareTo(obs.eligibleResourceTime()) > 0) {
            throw new IllegalArgumentException("Occupied time exceeds eligible capacity");
        }
        if (expiresAtMs.compareTo(quotedAtMs) <= 0) {
            throw new IllegalArgumentException("Quote interval must be positive");
        }

        if (obs.eligibleResourceTime().signum() == 0 || maxWeightedUnits.signum() == 0) {
            return Optional.empty();
        }

        boolean fresh = quotedAtMs.subtract(obs.endMs()).compareTo(limits.maxObservationAgeMs()) <= 0;
        int bonusPercent = 0;
        if (fresh && limits.bonusEnabled() && obs.furtherApprovedWorkWaiting()) {
            BigInteger idle = obs.eligibleResourceTime().subtract(obs.occupiedResourceTime());
            BigInteger idlePercent = idle.multiply(HUNDRED).divide(obs.eligibleResourceTime());
            BigInteger aboveFive = idlePercent.compareTo(FIVE) > 0
                ? idlePercent.subtract(FIVE)
                : BigInteger.ZERO;
            bonusPercent = aboveFive.min(TWENTY).intValueExact();
        }

        EarningQuote quote = new EarningQuote(quotedAtMs, expiresAtMs, bonusPercent, maxWeightedUnits);
        return quote.maxCreditHundredths().compareTo(limits.remainingCreditHundredths()) <= 0
            ? Optional.of(quote)
            : Optional.empty();
    }
}
