import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  EarningGuardsLedger,
  generateIdentity,
  sha256DomainHex,
  sha256Hex,
  signLowS,
  verifyLowS,
} from "../index.js";

async function main(): Promise<void> {
  const id = generateIdentity();
  const msg = Buffer.from(`{"room":"bench","text":"${"x".repeat(200)}"}`, "utf8");
  const aesKey = randomBytes(32);
  // A fresh key and a monotonically increasing nonce for every encryption.
  const iv = Buffer.alloc(12);
  const warmupIterations = 500;

  // Warmup V8 JIT + OpenSSL paths
  let sig = "";
  for (let i = 0; i < warmupIterations; i++) {
    iv.writeUInt32BE(i, 8);
    sig = signLowS("bench-v2", msg, id.privateKey);
    if (!verifyLowS("bench-v2", msg, id.publicKeyId, sig)) {
      throw new Error("Warmup verify failed");
    }
    const { ciphertext, authTag } = aes256GcmEncrypt(aesKey, iv, msg);
    if (!msg.equals(aes256GcmDecrypt(aesKey, iv, ciphertext, authTag))) {
      throw new Error("AES-GCM roundtrip mismatch");
    }
  }

  const nSig = 2_000;
  const ts0 = performance.now();
  for (let i = 0; i < nSig; i++) {
    sig = signLowS("bench-v2", msg, id.privateKey);
  }
  const p256SignUs = ((performance.now() - ts0) * 1000) / nSig;

  const tv0 = performance.now();
  for (let i = 0; i < nSig; i++) {
    if (!verifyLowS("bench-v2", msg, id.publicKeyId, sig)) {
      throw new Error("Bench verify failed");
    }
  }
  const p256VerifyUs = ((performance.now() - tv0) * 1000) / nSig;

  const nHash = 200_000;
  const th0 = performance.now();
  let lastHash = "";
  for (let i = 0; i < nHash; i++) {
    lastHash = sha256Hex(msg);
  }
  const sha256Ns = ((performance.now() - th0) * 1e6) / nHash;

  const nGcm = 20_000;
  const tg0 = performance.now();
  for (let i = 0; i < nGcm; i++) {
    iv.writeUInt32BE(warmupIterations + i, 8);
    const { ciphertext, authTag } = aes256GcmEncrypt(aesKey, iv, msg);
    if (!msg.equals(aes256GcmDecrypt(aesKey, iv, ciphertext, authTag))) {
      throw new Error("AES-GCM roundtrip mismatch");
    }
  }
  const aesGcmUs = ((performance.now() - tg0) * 1000) / nGcm;

  const ledger = new EarningGuardsLedger({
    e1ComputeRate: 100n,
    e2RelayRate: 40n,
    e2BurnPerSide: 25n,
    demurrageBps: 100n,
  });
  for (let i = 0; i < 100_000; i++) {
    ledger.creditVerifiedCompute(`u${i}`, 50 + (i % 500));
  }
  const td0 = performance.now();
  const dec = ledger.applyFlatSybilInvariantDemurrage();
  const demurrage100kMs = performance.now() - td0;

  // Schedule 100,000 local asynchronous tasks.
  const ta0 = performance.now();
  let completed = 0;
  await Promise.all(
    Array.from({ length: 100_000 }, (_, idx) =>
      Promise.resolve().then(() => {
        if ((idx & 7) === 0) {
          sha256DomainHex("ts-room", `msg-${idx}`);
        }
        completed += 1;
      }),
    ),
  );
  const async100kMs = performance.now() - ta0;

  console.log("=== KAIROS_TING_TS_BENCH_RESULTS ===");
  console.log(
    JSON.stringify({
      node_version: process.version,
      p256_sign_low_s_us: Number(p256SignUs.toFixed(2)),
      p256_verify_low_s_us: Number(p256VerifyUs.toFixed(2)),
      sha256_ns: Number(sha256Ns.toFixed(1)),
      aes256_gcm_roundtrip_us: Number(aesGcmUs.toFixed(2)),
      demurrage_100k_accounts_ms: Number(demurrage100kMs.toFixed(2)),
      demurrage_accounts_processed: dec.size,
      async_tasks_100k_completed: completed,
      async_tasks_100k_ms: Number(async100kMs.toFixed(1)),
      sha256_check: lastHash.slice(0, 12),
    }),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
