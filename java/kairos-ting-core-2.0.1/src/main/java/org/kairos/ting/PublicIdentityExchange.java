package org.kairos.ting;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Validated interchange of a NIST P-256 public verification point between:
 * - Rust governance public key: 33-byte compressed SEC1 as 66 lowercase hex chars (02/03 prefix)
 * - Java/TypeScript v2 publicKeyId: 65-byte uncompressed SEC1 as 87 unpadded base64url chars (04 prefix)
 *
 * Pure zero-dependency JDK 21 implementation with exact curve decompression and validation.
 */
public final class PublicIdentityExchange {
    private static final Pattern RUST_HEX_PATTERN = Pattern.compile("^(02|03)[0-9a-f]{64}$");
    private static final BigInteger SQRT_EXP = KairosCrypto.P256_P.add(BigInteger.ONE).shiftRight(2);
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DEC = Base64.getUrlDecoder();

    private final BigInteger x;
    private final BigInteger y;
    private final String rustPublicKey;
    private final String v2PublicKeyId;

    private PublicIdentityExchange(BigInteger x, BigInteger y) {
        this.x = x;
        this.y = y;
        byte[] x32 = KairosCrypto.toFixed32(x);
        byte[] y32 = KairosCrypto.toFixed32(y);

        byte[] compressed = new byte[33];
        compressed[0] = y.testBit(0) ? (byte) 0x03 : (byte) 0x02;
        System.arraycopy(x32, 0, compressed, 1, 32);
        this.rustPublicKey = KairosCrypto.toHex(compressed);

        byte[] uncompressed = new byte[65];
        uncompressed[0] = 0x04;
        System.arraycopy(x32, 0, uncompressed, 1, 32);
        System.arraycopy(y32, 0, uncompressed, 33, 32);
        this.v2PublicKeyId = B64_URL.encodeToString(uncompressed);
    }

    /** Import canonical Rust governance key (66 lowercase hex chars, 02/03 prefix). */
    public static PublicIdentityExchange fromRustPublicKey(String value) {
        if (value == null || value.length() != 66 || !RUST_HEX_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException(
                "Expected canonical compressed P-256 public key in lowercase hexadecimal");
        }
        boolean oddY = value.startsWith("03");
        BigInteger x = new BigInteger(value.substring(2), 16);
        if (x.signum() < 0 || x.compareTo(KairosCrypto.P256_P) >= 0) {
            throw new IllegalArgumentException("P-256 x coordinate out of field range");
        }
        BigInteger rhs = x.modPow(BigInteger.valueOf(3), KairosCrypto.P256_P)
            .add(KairosCrypto.P256_A.multiply(x))
            .add(KairosCrypto.P256_B)
            .mod(KairosCrypto.P256_P);
        // Since P256_P == 3 (mod 4), candidate sqrt is rhs^((p + 1)/4) mod p.
        BigInteger y = rhs.modPow(SQRT_EXP, KairosCrypto.P256_P);
        if (!y.multiply(y).mod(KairosCrypto.P256_P).equals(rhs)) {
            throw new IllegalArgumentException("Compressed P-256 point does not lie on curve");
        }
        if (y.testBit(0) != oddY) {
            y = KairosCrypto.P256_P.subtract(y);
        }
        if (!KairosCrypto.isOnP256Curve(x, y)) {
            throw new IllegalArgumentException("Decompressed point failed P-256 curve validation");
        }
        PublicIdentityExchange id = new PublicIdentityExchange(x, y);
        if (!id.rustPublicKey.equals(value)) {
            throw new IllegalArgumentException("Noncanonical compressed P-256 public key");
        }
        return id;
    }

    /** Import canonical Java/TypeScript v2 publicKeyId (87 unpadded base64url chars, 04 prefix). */
    public static PublicIdentityExchange fromV2PublicKeyId(String value) {
        if (value == null || value.length() != 87) {
            throw new IllegalArgumentException(
                "Expected canonical 65-byte P-256 publicKeyId in unpadded base64url");
        }
        byte[] raw = B64_URL_DEC.decode(value);
        if (raw.length != 65 || raw[0] != 0x04 || !B64_URL.encodeToString(raw).equals(value)) {
            throw new IllegalArgumentException("Noncanonical uncompressed P-256 publicKeyId");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
        if (!KairosCrypto.isOnP256Curve(x, y)) {
            throw new IllegalArgumentException("Point does not lie on NIST P-256");
        }
        return new PublicIdentityExchange(x, y);
    }

    public String toRustPublicKey() { return rustPublicKey; }
    public String toV2PublicKeyId() { return v2PublicKeyId; }
    public BigInteger x() { return x; }
    public BigInteger y() { return y; }

    public boolean verifyLowS(String domain, byte[] payload, String signatureB64) {
        return KairosCrypto.verifyLowS(domain, payload, v2PublicKeyId, signatureB64);
    }

    public boolean verifyLowS(String domain, String payloadUtf8, String signatureB64) {
        return verifyLowS(domain, payloadUtf8.getBytes(StandardCharsets.UTF_8), signatureB64);
    }
}
