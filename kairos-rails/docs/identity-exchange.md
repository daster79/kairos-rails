# P-256 public identity exchange

Kairos Rails can import and export the same validated P-256 ECDSA public
verification point in the Rust governance and Java/TypeScript v2 wire formats.

| Representation | SEC1 point | Canonical text |
| --- | --- | --- |
| Rust governance public key | 33 bytes, prefix 02 or 03 | 66 lowercase hexadecimal characters |
| Java/TypeScript v2 `publicKeyId` | 65 bytes, prefix 04 | 87 unpadded base64url characters |

The exchange uses RustCrypto's P-256 point parser and encoder. Imports check
the required point format, exact text encoding, and validity on P-256.
Exports include the full fixed-width coordinates in uncompressed form and
the correct parity prefix in compressed form. In either direction, reimporting
the exported form preserves the original canonical public key.

```rust
use kairos_rails::identity_exchange::PublicIdentity;

let identity = PublicIdentity::from_rust_public_key(rust_public_key)?;
let public_key_id = identity.to_v2_public_key_id();

let restored = PublicIdentity::from_v2_public_key_id(&public_key_id)?;
assert_eq!(restored.to_rust_public_key(), rust_public_key);
```

Apply the exchange at the public-key boundary. Preserve the complete original
signed message, including its embedded text, domain and zero-byte separator.
Existing ECDSA signatures retain their canonical 64-byte IEEE P1363
`r || s` low-S form encoded as unpadded base64url. Preserve existing record IDs
and perform the relevant protocol's signature, authority and trust checks as
usual.

## Public interoperability fixtures

`tests/fixtures/identity_exchange.json` contains two public P-256 points
generated with Node's native cryptography APIs. One has even Y and a leading
zero coordinate, and the other has odd Y. Each includes a low-S ECDSA
signature for the fixture's domain-separated public message. The negative
examples cover invalid SEC1 points and prefixes, alternate text encodings,
truncation, whitespace, padding and nonzero base64url pad bits.

The Rust integration tests check exact round trips, rejection of the invalid
examples, and verification of the same signature from both point encodings.
The Node checker uses native P-256 conversion and verification independently
against the shared fixture.

From the crate directory:

```sh
cargo test --test identity_exchange
node tools/check-identity-exchange.mjs
```
