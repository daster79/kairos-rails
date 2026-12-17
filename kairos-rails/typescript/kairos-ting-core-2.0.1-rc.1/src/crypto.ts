import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  createSign,
  createVerify,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";

/** NIST P-256 group order n and half-order floor(n / 2) for strict low-S ECDSA. */
export const P256_N =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_N = P256_N >> 1n;

export interface KairosIdentity {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  /** Canonical 65-byte uncompressed SEC1 P-256 public key encoded as unpadded base64url. */
  readonly publicKeyId: string;
  readonly uncompressedSec1: Buffer;
}

const SPKI_P256_PREFIX = Buffer.from(
  "3059301306072a8648ce3d020106082a8648ce3d030107034200",
  "hex",
);

function bytesToBigInt(buf: Uint8Array): bigint {
  return BigInt("0x" + Buffer.from(buf).toString("hex"));
}

function bigIntToFixed32(v: bigint): Buffer {
  const hex = v.toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}

function b64UrlEncode(buf: Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

function b64UrlDecodeStrict(encoded: string, expectedBytes: number): Buffer {
  const raw = Buffer.from(encoded, "base64url");
  if (raw.length !== expectedBytes || raw.toString("base64url") !== encoded) {
    throw new Error(
      `Expected canonical ${expectedBytes}-byte unpadded base64url encoding`,
    );
  }
  return raw;
}

/** Generate a fresh NIST P-256 identity with canonical uncompressed SEC1 publicKeyId. */
export function generateIdentity(): KairosIdentity {
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const sec1 = Buffer.from(spki.subarray(spki.length - 65));
  if (sec1.length !== 65 || sec1[0] !== 0x04) {
    throw new Error("Unexpected P-256 SPKI encoding");
  }
  return {
    privateKey,
    publicKey,
    publicKeyId: b64UrlEncode(sec1),
    uncompressedSec1: sec1,
  };
}

/** Decode a canonical 65-byte base64url uncompressed SEC1 public key into a Node KeyObject. */
export function decodePublicKey(publicKeyId: string): KeyObject {
  const sec1 = b64UrlDecodeStrict(publicKeyId, 65);
  if (sec1[0] !== 0x04) {
    throw new Error("Public key must be uncompressed P-256 SEC1 (0x04 prefix)");
  }
  const der = Buffer.concat([SPKI_P256_PREFIX, sec1]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function sha256DomainHex(domain: string, payload: Uint8Array | string): string {
  const h = createHash("sha256");
  h.update(domain, "utf8");
  h.update(Buffer.from([0]));
  h.update(payload);
  return h.digest("hex");
}

/** Sign domain-separated bytes with NIST P-256 and normalize s <= n/2 (canonical low-S). */
export function signLowS(
  domain: string,
  payload: Uint8Array | string,
  privateKey: KeyObject,
): string {
  const signer = createSign("SHA256");
  signer.update(domain, "utf8");
  signer.update(Buffer.from([0]));
  signer.update(payload);
  signer.end();
  const raw = Buffer.from(
    signer.sign({ key: privateKey, dsaEncoding: "ieee-p1363" }),
  );
  if (raw.length !== 64) {
    throw new Error(`Unexpected IEEE P1363 signature length: ${raw.length}`);
  }
  const s = bytesToBigInt(raw.subarray(32, 64));
  if (s > P256_HALF_N) {
    bigIntToFixed32(P256_N - s).copy(raw, 32);
  }
  return b64UrlEncode(raw);
}

/**
 * Verify a canonical 64-byte base64url NIST P-256 signature with strict low-S (s <= n/2).
 * Rejects malleable high-S (r, n - s) signatures and non-canonical encodings.
 */
export function verifyLowS(
  domain: string,
  payload: Uint8Array | string,
  publicKeyId: string,
  signatureB64: string,
): boolean {
  try {
    const raw = b64UrlDecodeStrict(signatureB64, 64);
    const r = bytesToBigInt(raw.subarray(0, 32));
    const s = bytesToBigInt(raw.subarray(32, 64));
    if (r <= 0n || r >= P256_N || s <= 0n || s > P256_HALF_N) {
      return false;
    }
    const pub = decodePublicKey(publicKeyId);
    const verifier = createVerify("SHA256");
    verifier.update(domain, "utf8");
    verifier.update(Buffer.from([0]));
    verifier.update(payload);
    verifier.end();
    return verifier.verify({ key: pub, dsaEncoding: "ieee-p1363" }, raw);
  } catch {
    return false;
  }
}

/** Produce the malleable high-S counterpart (r, n - s) for negative security tests. */
export function makeMalleableHighS(canonicalLowSB64: string): string {
  const raw = Buffer.from(b64UrlDecodeStrict(canonicalLowSB64, 64));
  const s = bytesToBigInt(raw.subarray(32, 64));
  bigIntToFixed32(P256_N - s).copy(raw, 32);
  return b64UrlEncode(raw);
}

export interface AesGcmCiphertext {
  readonly ciphertext: Buffer;
  readonly authTag: Buffer;
}

export function aes256GcmEncrypt(
  key32: Uint8Array,
  iv12: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): AesGcmCiphertext {
  if (iv12.byteLength !== 12) throw new Error("AES-GCM IV must be 12 bytes");
  const cipher = createCipheriv("aes-256-gcm", key32, iv12, { authTagLength: 16 });
  if (aad) cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, authTag: cipher.getAuthTag() };
}

export function aes256GcmDecrypt(
  key32: Uint8Array,
  iv12: Uint8Array,
  ciphertext: Uint8Array,
  authTag: Uint8Array,
  aad?: Uint8Array,
): Buffer {
  if (iv12.byteLength !== 12) throw new Error("AES-GCM IV must be 12 bytes");
  if (authTag.byteLength !== 16) throw new Error("AES-GCM auth tag must be 16 bytes");
  const decipher = createDecipheriv("aes-256-gcm", key32, iv12, { authTagLength: 16 });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
