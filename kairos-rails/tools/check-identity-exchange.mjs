import assert from "node:assert/strict";
import { ECDH, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const fixture = JSON.parse(
  readFileSync(new URL("../tests/fixtures/identity_exchange.json", import.meta.url), "utf8"),
);
const p256HalfOrder =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n >> 1n;

function convertPoint(point, format) {
  return ECDH.convertKey(point, "prime256v1", undefined, undefined, format);
}

function fromRust(value) {
  assert.equal(value.length, 66);
  assert.match(value, /^(02|03)[0-9a-f]{64}$/);
  const uncompressed = convertPoint(Buffer.from(value, "hex"), "uncompressed");
  assert.equal(convertPoint(uncompressed, "compressed").toString("hex"), value);
  return uncompressed;
}

function fromV2(value) {
  assert.equal(value.length, 87);
  const point = Buffer.from(value, "base64url");
  assert.equal(point.length, 65);
  assert.equal(point[0], 4);
  assert.equal(point.toString("base64url"), value);
  assert.deepEqual(convertPoint(point, "uncompressed"), point);
  return point;
}

function verificationKey(point) {
  return createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: point.subarray(1, 33).toString("base64url"),
      y: point.subarray(33).toString("base64url"),
    },
  });
}

const message = Buffer.concat([
  Buffer.from(fixture.domain, "utf8"),
  Buffer.from([0]),
  Buffer.from(fixture.payload_utf8, "utf8"),
]);

for (const vector of fixture.vectors) {
  const rustPoint = fromRust(vector.rust_public_key);
  const v2Point = fromV2(vector.v2_public_key_id);
  assert.deepEqual(rustPoint, v2Point, vector.name);
  assert.equal(rustPoint.toString("base64url"), vector.v2_public_key_id);
  assert.equal(convertPoint(v2Point, "compressed").toString("hex"), vector.rust_public_key);

  const signature = Buffer.from(vector.signature, "base64url");
  assert.equal(signature.length, 64);
  assert.equal(signature.toString("base64url"), vector.signature);
  const s = BigInt("0x" + signature.subarray(32).toString("hex"));
  assert(s > 0n && s <= p256HalfOrder, `${vector.name}: expected low-S signature`);
  for (const point of [rustPoint, v2Point]) {
    const options = { key: verificationKey(point), dsaEncoding: "ieee-p1363" };
    assert(verify("sha256", message, options, signature), vector.name);
    assert(!verify("sha256", Buffer.concat([message, Buffer.from("!")]), options, signature));
  }
}

for (const invalid of fixture.invalid_rust_public_keys) {
  assert.throws(() => fromRust(invalid.value), invalid.name);
}
for (const invalid of fixture.invalid_v2_public_key_ids) {
  assert.throws(() => fromV2(invalid.value), invalid.name);
}

console.log("Public P-256 identity exchange fixtures passed.");
