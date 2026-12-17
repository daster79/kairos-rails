package org.kairos.ting;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hardware-accelerated JDK 21 SunEC/SunJCE cryptography for Kairos Rails / Ting v2.0.1.
 * Enforces canonical 64-byte IEEE P1363 base64url signatures with strict low-S
 * normalization (s <= n/2), canonical P-256 curve point validation, and strict
 * AES-256-GCM key/IV bounds.
 */
public final class KairosCrypto {
    public static final BigInteger P256_P = new BigInteger(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    public static final BigInteger P256_A = P256_P.subtract(BigInteger.valueOf(3));
    public static final BigInteger P256_B = new BigInteger(
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    public static final BigInteger P256_N = new BigInteger(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    public static final BigInteger P256_HALF_N = P256_N.shiftRight(1);

    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DEC = Base64.getUrlDecoder();
    private static final SecureRandom RNG = new SecureRandom();
    private static final ECParameterSpec P256_SPEC;

    static {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            P256_SPEC = ((ECPublicKey) kpg.generateKeyPair().getPublic()).getParams();
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private KairosCrypto() {}

    public record Identity(KeyPair keyPair, String publicKeyId, byte[] uncompressedSec1) {
        public PrivateKey privateKey() { return keyPair.getPrivate(); }
        public PublicKey publicKey() { return keyPair.getPublic(); }
    }

    public static boolean isOnP256Curve(BigInteger x, BigInteger y) {
        if (x.signum() < 0 || x.compareTo(P256_P) >= 0 || y.signum() < 0 || y.compareTo(P256_P) >= 0) {
            return false;
        }
        BigInteger lhs = y.multiply(y).mod(P256_P);
        BigInteger rhs = x.modPow(BigInteger.valueOf(3), P256_P)
            .add(P256_A.multiply(x))
            .add(P256_B)
            .mod(P256_P);
        return lhs.equals(rhs);
    }

    public static Identity generateIdentity() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), RNG);
        KeyPair kp = kpg.generateKeyPair();
        ECPublicKey pub = (ECPublicKey) kp.getPublic();
        byte[] x = toFixed32(pub.getW().getAffineX());
        byte[] y = toFixed32(pub.getW().getAffineY());
        byte[] sec1 = new byte[65];
        sec1[0] = 0x04;
        System.arraycopy(x, 0, sec1, 1, 32);
        System.arraycopy(y, 0, sec1, 33, 32);
        String pkId = B64_URL.encodeToString(sec1);
        return new Identity(kp, pkId, sec1);
    }

    public static PublicKey decodePublicKey(String publicKeyId) throws GeneralSecurityException {
        if (publicKeyId == null || publicKeyId.length() != 87) {
            throw new IllegalArgumentException("Public key must be canonical 87-char base64url P-256 SEC1");
        }
        byte[] sec1 = B64_URL_DEC.decode(publicKeyId);
        if (sec1.length != 65 || sec1[0] != 0x04 || !B64_URL.encodeToString(sec1).equals(publicKeyId)) {
            throw new IllegalArgumentException("Public key must be canonical 65-byte uncompressed P-256 SEC1 base64url");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(sec1, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(sec1, 33, 65));
        if (!isOnP256Curve(x, y)) {
            throw new IllegalArgumentException("Public key point does not lie on NIST P-256");
        }
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256_SPEC));
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return toHex(md.digest(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256DomainHex(String domain, String payload) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update(payload.getBytes(StandardCharsets.UTF_8));
            return toHex(md.digest());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String signLowS(String domain, byte[] payload, PrivateKey privateKey)
            throws GeneralSecurityException {
        Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
        sig.initSign(privateKey, RNG);
        sig.update(domain.getBytes(StandardCharsets.UTF_8));
        sig.update((byte) 0);
        sig.update(payload);
        byte[] raw = sig.sign();
        if (raw.length != 64) {
            throw new GeneralSecurityException("Unexpected P1363 signature length: " + raw.length);
        }
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
        if (s.compareTo(P256_HALF_N) > 0) {
            byte[] lowS = toFixed32(P256_N.subtract(s));
            System.arraycopy(lowS, 0, raw, 32, 32);
        }
        return B64_URL.encodeToString(raw);
    }

    public static boolean verifyLowS(String domain, byte[] payload, String publicKeyId, String signatureB64) {
        try {
            if (signatureB64 == null) return false;
            byte[] raw = B64_URL_DEC.decode(signatureB64);
            if (raw.length != 64 || !B64_URL.encodeToString(raw).equals(signatureB64)) {
                return false;
            }
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
            if (r.signum() <= 0 || r.compareTo(P256_N) >= 0
                    || s.signum() <= 0 || s.compareTo(P256_HALF_N) > 0) {
                return false;
            }
            PublicKey pub = decodePublicKey(publicKeyId);
            Signature ver = Signature.getInstance("SHA256withECDSAinP1363Format");
            ver.initVerify(pub);
            ver.update(domain.getBytes(StandardCharsets.UTF_8));
            ver.update((byte) 0);
            ver.update(payload);
            return ver.verify(raw);
        } catch (Exception e) {
            return false;
        }
    }

    public static String makeMalleableHighS(String canonicalLowSB64) {
        byte[] raw = B64_URL_DEC.decode(canonicalLowSB64);
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
        byte[] highS = toFixed32(P256_N.subtract(s));
        byte[] out = Arrays.copyOf(raw, 64);
        System.arraycopy(highS, 0, out, 32, 32);
        return B64_URL.encodeToString(out);
    }

    public static byte[] aesGcmEncrypt(byte[] key32, byte[] iv12, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        if (key32 == null || key32.length != 32) {
            throw new IllegalArgumentException("AES-256-GCM key must be 32 bytes");
        }
        if (iv12 == null || iv12.length != 12) {
            throw new IllegalArgumentException("AES-256-GCM IV must be 12 bytes");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv12));
        if (aad != null) c.updateAAD(aad);
        return c.doFinal(plaintext);
    }

    public static byte[] aesGcmDecrypt(byte[] key32, byte[] iv12, byte[] aad, byte[] ciphertext)
            throws GeneralSecurityException {
        if (key32 == null || key32.length != 32) {
            throw new IllegalArgumentException("AES-256-GCM key must be 32 bytes");
        }
        if (iv12 == null || iv12.length != 12) {
            throw new IllegalArgumentException("AES-256-GCM IV must be 12 bytes");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv12));
        if (aad != null) c.updateAAD(aad);
        return c.doFinal(ciphertext);
    }

    public static byte[] toFixed32(BigInteger value) {
        byte[] src = value.toByteArray();
        byte[] out = new byte[32];
        if (src.length == 32) {
            System.arraycopy(src, 0, out, 0, 32);
        } else if (src.length > 32) {
            System.arraycopy(src, src.length - 32, out, 0, 32);
        } else {
            System.arraycopy(src, 0, out, 32 - src.length, src.length);
        }
        return out;
    }

    public static String toHex(byte[] bytes) {
        char[] hex = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hex[i * 2] = digits[v >>> 4];
            hex[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(hex);
    }
}
