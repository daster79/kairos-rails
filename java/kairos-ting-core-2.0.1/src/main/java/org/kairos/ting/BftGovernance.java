package org.kairos.ting;

import java.util.Set;

/**
 * Patched v2 True BFT room governance validator (Audit C1 fix).
 * Enforces n > 3f, 2q > n + f, q <= n - f, and strictly forbids f = 0
 * in multi-governor production rooms (n >= 4).
 */
public final class BftGovernance {
    public record Policy(Set<String> governors, int faultBound, int quorum) {
        public void validate() {
            int n = governors.size();
            if (n == 0) {
                throw new IllegalArgumentException("Governance policy requires at least one governor");
            }
            if (faultBound < 0) {
                throw new IllegalArgumentException("faultBound cannot be negative");
            }
            if (n <= 3 * faultBound) {
                throw new IllegalArgumentException("BFT safety violation: requires n > 3f");
            }
            if (2 * quorum <= n + faultBound) {
                throw new IllegalArgumentException("BFT intersection violation: requires 2q > n + f");
            }
            if (quorum > n - faultBound) {
                throw new IllegalArgumentException("BFT liveness violation: requires q <= n - f");
            }
        }

        public void validateBftProduction() {
            validate();
            int n = governors.size();
            if (n >= 4 && faultBound < 1) {
                throw new IllegalArgumentException(
                    "Production rooms with >= 4 governors must enforce faultBound >= 1 (true BFT)");
            }
        }

        public boolean hasQuorum(Set<String> validSigners) {
            long authorized = validSigners.stream().filter(governors::contains).count();
            return authorized >= quorum;
        }
    }

    private BftGovernance() {}
}
