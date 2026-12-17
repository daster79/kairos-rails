import { ECDH } from "node:crypto";
import { verifyLowS } from "./crypto.js";

const RUST_HEX_RE = /^(02|03)[0-9a-f]{64}$/;

/**
 * Validated interchange of a NIST P-256 public verification point between:
 * - Rust governance public key: 33-byte compressed SEC1 as 66 lowercase hex chars (02/03 prefix)
 * - Java/TypeScript v2 publicKeyId: 65-byte uncompressed SEC1 as 87 unpadded base64url chars (04 prefix)
 */
export class PublicIdentity {
  private readonly uncompressedSec1: Buffer;
  private readonly compressedSec1: Buffer;

  private constructor(uncompressedSec1: Buffer, compressedSec1: Buffer) {
    this.uncompressedSec1 = uncompressedSec1;
    this.compressedSec1 = compressedSec1;
  }

  /** Import the canonical Rust governance representation (66 lowercase hex chars). */
  public static fromRustPublicKey(value: string): PublicIdentity {
    if (value.length !== 66 || !RUST_HEX_RE.test(value)) {
      throw new Error(
        "Expected canonical compressed P-256 public key in lowercase hexadecimal",
      );
    }
    const compressed = Buffer.from(value, "hex");
    const uncompressed = Buffer.from(
      ECDH.convertKey(compressed, "prime256v1", undefined, undefined, "uncompressed") as Buffer,
    );
    if (uncompressed.length !== 65 || uncompressed[0] !== 0x04) {
      throw new Error("Invalid compressed P-256 point");
    }
    const recompressed = Buffer.from(
      ECDH.convertKey(uncompressed, "prime256v1", undefined, undefined, "compressed") as Buffer,
    );
    if (recompressed.toString("hex") !== value) {
      throw new Error("Noncanonical compressed P-256 public key");
    }
    return new PublicIdentity(uncompressed, recompressed);
  }

  /** Import the canonical Java/TypeScript v2 publicKeyId (87 unpadded base64url chars). */
  public static fromV2PublicKeyId(value: string): PublicIdentity {
    if (value.length !== 87) {
      throw new Error(
        "Expected canonical 65-byte P-256 publicKeyId in unpadded base64url",
      );
    }
    const raw = Buffer.from(value, "base64url");
    if (raw.length !== 65 || raw[0] !== 0x04 || raw.toString("base64url") !== value) {
      throw new Error("Noncanonical uncompressed P-256 publicKeyId");
    }
    const validated = Buffer.from(
      ECDH.convertKey(raw, "prime256v1", undefined, undefined, "uncompressed") as Buffer,
    );
    if (!validated.equals(raw)) {
      throw new Error("Point is not a valid P-256 public key");
    }
    const compressed = Buffer.from(
      ECDH.convertKey(validated, "prime256v1", undefined, undefined, "compressed") as Buffer,
    );
    return new PublicIdentity(validated, compressed);
  }

  /** Export canonical Rust governance key (66 lowercase hex chars). */
  public toRustPublicKey(): string {
    return this.compressedSec1.toString("hex");
  }

  /** Export canonical Java/TypeScript v2 publicKeyId (87 unpadded base64url chars). */
  public toV2PublicKeyId(): string {
    return this.uncompressedSec1.toString("base64url");
  }

  /** Copy of the 65-byte uncompressed SEC1 encoding. */
  public toUncompressedSec1(): Buffer {
    return Buffer.from(this.uncompressedSec1);
  }

  /** Copy of the 33-byte compressed SEC1 encoding. */
  public toCompressedSec1(): Buffer {
    return Buffer.from(this.compressedSec1);
  }

  /** Verify a canonical 64-byte base64url low-S ECDSA signature against domain + 0x00 + payload. */
  public verifyLowS(
    domain: string,
    payload: Uint8Array | string,
    signatureB64: string,
  ): boolean {
    return verifyLowS(domain, payload, this.toV2PublicKeyId(), signatureB64);
  }
}
