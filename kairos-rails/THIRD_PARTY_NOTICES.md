# Third-Party Notices & Locked Rust Dependency Inventory


## Provenance & Project License Notice

- **Root Package:** `kairos-rails` v`0.20.0` (default binary: `kairos-rails`)
- **Project License:** `MITNC-1.0` (`LicenseRef-MITNC-1.0`; see repository [`LICENSE`](LICENSE) — `MIT + NO CLAUDE License (MITNC-1.0)`)
- **Rust Edition / MSRV:** edition `2021` / `rust-version = "1.89"`
- **Manifest Anchor (`Cargo.toml` SHA-256):** `8dbb16b6b0fc7753e5205f5130c64a555ec289585bf183274eb068c6a78ec28d`
- **Lockfile Anchor (`Cargo.lock` v4 SHA-256):** `43a0562f27cd082b0f4a615f4f0dab03e2318243eb2b9729b8edd6e8ab418471`
- **Locked Third-Party Crates:** `256` external crates (`34` direct runtime/target, `2` direct dev/test, `220` transitive; SHA-256 checksums present on `256 / 256`)

### License Provenance Honesty Statement

Because Cargo's `Cargo.lock` schema records crate names, versions, source registries, SHA-256 checksums, and dependency edges—**not** upstream SPDX license expressions or full upstream license texts—this file **deliberately omits per-crate SPDX license guesses** rather than fabricating unverified license metadata.

To inspect authoritative upstream SPDX expressions and collect full third-party license texts from unpacked crate sources (once crates are fetched in an online/vendored Cargo environment), run:

```sh
# Extract authoritative per-crate SPDX license expressions from Cargo metadata:
cargo metadata --locked --format-version 1 | python3 -c \
  'import json, sys; m = json.load(sys.stdin); [print(p["name"], p["version"], "->", p.get("license") or p.get("license_file")) for p in sorted(m["packages"], key=lambda x: (x["name"], x["version"]))]'

cargo deny check licenses
```

### Vendored / Bundled Native C & Assembly Components

The following locked crates compile bundled C or assembly sources into release binaries and carry their own upstream license notices inside their crate tarballs:

- `libsqlite3-sys` `0.40.0` (bundled SQLite C amalgamation enabled by `rusqlite` `features = ["bundled"]`)
- `openssl-src` `300.6.1+3.6.3` (vendored OpenSSL C/assembly sources enabled by `openssl` `features = ["vendored"]`)
- `ring` `0.17.14` (C/assembly cryptographic routines pulled transitively via `reqwest` / `rustls`)

## 1. Direct Dependencies (Runtime & Target-Specific)

| Crate | Manifest Requirement | Locked Version | Scope | Declared Features | Source | SHA-256 Checksum |
| --- | --- | --- | --- | --- | --- | --- |
| `aes` | `0.9` | `0.9.4` | `runtime` | `zeroize` | `crates.io` | present (`fc0fc36d7440…`) |
| `aes-gcm` | `0.11` | `0.11.1` | `runtime` | `zeroize` | `crates.io` | present (`7f2b8006a0c8…`) |
| `anyhow` | `1` | `1.0.105` | `runtime` | default | `crates.io` | present (`2cb931c189b8…`) |
| `axum` | `0.8` | `0.8.9` | `runtime` | default | `crates.io` | present (`31b698c5f9a0…`) |
| `base64` | `0.22` | `0.22.1` | `runtime` | default | `crates.io` | present (`72b3254f1625…`) |
| `chacha20poly1305` | `0.11` | `0.11.0` | `runtime` | `zeroize` | `crates.io` | present (`9b89e1c441e9…`) |
| `clap` | `4` | `4.6.10` | `runtime` | `derive`, `env` | `crates.io` | present (`50066ca96681…`) |
| `cpu-time` | `1` | `1.0.0` | `runtime` | default | `crates.io` | present (`e9e393a7668f…`) |
| `futures-util` | `0.3` | `0.3.34` | `runtime` | default | `crates.io` | present (`0d50a92467f8…`) |
| `getrandom` | `0.4` | `0.4.3` | `runtime` | `sys_rng` | `crates.io` | present (`300e883d756b…`) |
| `ghash` | `0.6` | `0.6.0` | `runtime` | `zeroize` | `crates.io` | present (`2eecf2d5dc9b…`) |
| `hex` | `0.4` | `0.4.3` | `runtime` | default | `crates.io` | present (`7f24254aa9a5…`) |
| `hkdf` | `0.13` | `0.13.0` | `runtime` | default | `crates.io` | present (`4aaa26c720c6…`) |
| `hpke` | `0.15` | `0.15.2` | `runtime` | `default-features=false`, `aes`, `alloc`, `chacha`, `getrandom`, `hkdfsha2`, `nistp` | `crates.io` | present (`34d620bb85b7…`) |
| `libc` | `0.2` | `0.2.191` | `runtime` | default | `crates.io` | present (`65cd87c9a6d6…`) |
| `openssl` | `0.10` | `0.10.82` | `runtime` | `vendored` | `crates.io` | present (`4de8111e94a5…`) |
| `p256` | `0.14` | `0.14.0` | `runtime` | `ecdsa`, `getrandom` | `crates.io` | present (`d2c9239b2dbc…`) |
| `polyval` | `0.7` | `0.7.3` | `runtime` | `zeroize` | `crates.io` | present (`f0fa31d631f2…`) |
| `rand_core` | `0.10` | `0.10.1` | `runtime` | default | `crates.io` | present (`63b8176103e1…`) |
| `regex` | `1` | `1.13.2` | `runtime` | default | `crates.io` | present (`9807af0e638c…`) |
| `reqwest` | `0.12` | `0.12.28` | `runtime` | `default-features=false`, `json`, `rustls-tls-native-roots`, `stream` | `crates.io` | present (`eddd3ca55920…`) |
| `rpassword` | `7` | `7.5.5` | `runtime` | default | `crates.io` | present (`1fa2c5d9304b…`) |
| `rusqlite` | `0.43` | `0.43.0` | `runtime` | `bundled` | `crates.io` | present (`f172c4812a19…`) |
| `serde` | `1` | `1.0.229` | `runtime` | `derive` | `crates.io` | present (`4148590afeba…`) |
| `serde_json` | `1` | `1.0.154` | `runtime` | `preserve_order`, `raw_value` | `crates.io` | present (`e7e9cc8b1b85…`) |
| `sha1` | `0.11` | `0.11.0` | `runtime` | default | `crates.io` | present (`aacc4cc49935…`) |
| `sha2` | `0.11` | `0.11.3` | `runtime` | default | `crates.io` | present (`820083d430c5…`) |
| `tokio` | `1` | `1.54.1` | `runtime` | `io-util`, `macros`, `net`, `process`, `rt-multi-thread`, `signal`, `sync`, `time` | `crates.io` | present (`b52fd3255258…`) |
| `unicode-normalization` | `0.1` | `0.1.26` | `runtime` | default | `crates.io` | present (`75cd3fb03d52…`) |
| `url` | `2.5.9` | `2.5.9` | `runtime` | default | `crates.io` | present (`f00cd2407bb4…`) |
| `uuid` | `1` | `1.29.3` | `runtime` | `v4` | `crates.io` | present (`3c14b15dffa2…`) |
| `walkdir` | `2` | `2.5.1` | `runtime` | default | `crates.io` | present (`b42e295b7452…`) |
| `windows-sys` | `=0.61.2` | `0.61.2` | `cfg(windows)` | `Wdk_Foundation`, `Wdk_Storage_FileSystem`, `Win32_Foundation`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_SystemServices`, `Win32_System_Threading`, `Win32_System_WindowsProgramming` | `crates.io` | present (`ae137229bcbd…`) |
| `zeroize` | `1` | `1.9.2` | `runtime` | default | `crates.io` | present (`85ccff8a4805…`) |

## 2. Direct Dev / Test Dependencies

| Crate | Manifest Requirement | Locked Version | Declared Features | Reachability | Source | SHA-256 Checksum |
| --- | --- | --- | --- | --- | --- | --- |
| `tempfile` | `3` | `3.27.0` | default | dev/test only | `crates.io` | present (`32497e9a4c7b…`) |
| `tower` | `0.5` | `0.5.3` | `util` | also reachable via runtime deps | `crates.io` | present (`ebe5ef635115…`) |

## 3. Complete Locked Third-Party Crate Table

All `256` external third-party crates locked in `Cargo.lock` (sorted canonically by crate name and version). Full 64-character SHA-256 digests and exact dependency edges are recorded in [`Cargo.lock`](Cargo.lock).

| Crate | Version | Relation | Reachability | Source | SHA-256 Checksum |
| --- | --- | --- | --- | --- | --- |
| `aead` | `0.6.1` | transitive | `runtime` | `crates.io` | present (`1973cfbc1a2d…`) |
| `aes` | `0.9.4` | direct (runtime) | `runtime` | `crates.io` | present (`fc0fc36d7440…`) |
| `aes-gcm` | `0.11.1` | direct (runtime) | `runtime` | `crates.io` | present (`7f2b8006a0c8…`) |
| `aho-corasick` | `1.1.5` | transitive | `runtime` | `crates.io` | present (`c982642fa9e8…`) |
| `anstream` | `1.0.0` | transitive | `runtime` | `crates.io` | present (`824a212faf96…`) |
| `anstyle` | `1.0.14` | transitive | `runtime` | `crates.io` | present (`940b3a0ca603…`) |
| `anstyle-parse` | `1.0.0` | transitive | `runtime` | `crates.io` | present (`52ce7f38b242…`) |
| `anstyle-query` | `1.1.5` | transitive | `runtime` | `crates.io` | present (`40c48f72fd53…`) |
| `anstyle-wincon` | `3.0.11` | transitive | `runtime` | `crates.io` | present (`291e6a250ff8…`) |
| `anyhow` | `1.0.105` | direct (runtime) | `runtime` | `crates.io` | present (`2cb931c189b8…`) |
| `atomic-waker` | `1.1.2` | transitive | `runtime` | `crates.io` | present (`1505bd5d3d11…`) |
| `autocfg` | `1.5.1` | transitive | `runtime` | `crates.io` | present (`f2032f911046…`) |
| `axum` | `0.8.9` | direct (runtime) | `runtime` | `crates.io` | present (`31b698c5f9a0…`) |
| `axum-core` | `0.5.6` | transitive | `runtime` | `crates.io` | present (`08c78f31d7b1…`) |
| `base16ct` | `1.0.0` | transitive | `runtime` | `crates.io` | present (`fd307490d624…`) |
| `base64` | `0.22.1` | direct (runtime) | `runtime` | `crates.io` | present (`72b3254f1625…`) |
| `base64` | `0.23.1` | transitive | `runtime` | `crates.io` | present (`ac07cdecf990…`) |
| `base64ct` | `1.8.3` | transitive | `runtime` | `crates.io` | present (`2af50177e190…`) |
| `bitflags` | `2.13.2` | transitive | `runtime` | `crates.io` | present (`3ded4057c258…`) |
| `block-buffer` | `0.12.1` | transitive | `runtime` | `crates.io` | present (`d2f6c7dbe95a…`) |
| `bumpalo` | `3.20.4` | transitive | `runtime` | `crates.io` | present (`87a0cf66fd1e…`) |
| `bytes` | `1.12.2` | transitive | `runtime` | `crates.io` | present (`776dfebd015e…`) |
| `cc` | `1.12.0` | transitive | `runtime` | `crates.io` | present (`95e45cf2980b…`) |
| `cfg-if` | `1.0.5` | transitive | `runtime` | `crates.io` | present (`4e7648175b45…`) |
| `cfg_aliases` | `0.2.2` | transitive | `runtime` | `crates.io` | present (`f079e83a2887…`) |
| `chacha20` | `0.10.2` | transitive | `runtime` | `crates.io` | present (`65c35e4b699c…`) |
| `chacha20poly1305` | `0.11.0` | direct (runtime) | `runtime` | `crates.io` | present (`9b89e1c441e9…`) |
| `cipher` | `0.5.2` | transitive | `runtime` | `crates.io` | present (`e8cf2a2c93cd…`) |
| `clap` | `4.6.10` | direct (runtime) | `runtime` | `crates.io` | present (`50066ca96681…`) |
| `clap_builder` | `4.6.10` | transitive | `runtime` | `crates.io` | present (`a0ed97c96ef4…`) |
| `clap_derive` | `4.6.9` | transitive | `runtime` | `crates.io` | present (`b4c174f11f94…`) |
| `clap_lex` | `1.1.2` | transitive | `runtime` | `crates.io` | present (`e0921b3876b3…`) |
| `cmov` | `0.5.4` | transitive | `runtime` | `crates.io` | present (`0c9ea0ac24bc…`) |
| `colorchoice` | `1.0.5` | transitive | `runtime` | `crates.io` | present (`1d07550c9036…`) |
| `const-oid` | `0.10.3` | transitive | `runtime` | `crates.io` | present (`be95d4a88435…`) |
| `core-foundation` | `0.10.1` | transitive | `runtime` | `crates.io` | present (`b2a6cd9ae233…`) |
| `core-foundation-sys` | `0.8.7` | transitive | `runtime` | `crates.io` | present (`773648b94d0e…`) |
| `cpu-time` | `1.0.0` | direct (runtime) | `runtime` | `crates.io` | present (`e9e393a7668f…`) |
| `cpubits` | `0.1.1` | transitive | `runtime` | `crates.io` | present (`15b85f9c3913…`) |
| `cpufeatures` | `0.3.1` | transitive | `runtime` | `crates.io` | present (`5ca28b0ae311…`) |
| `crypto-bigint` | `0.7.11` | transitive | `runtime` | `crates.io` | present (`914c195c4d7f…`) |
| `crypto-common` | `0.2.2` | transitive | `runtime` | `crates.io` | present (`ce6e4c961d6c…`) |
| `ctr` | `0.10.1` | transitive | `runtime` | `crates.io` | present (`baaca1c4b237…`) |
| `ctutils` | `0.4.8` | transitive | `runtime` | `crates.io` | present (`261af4dc7a06…`) |
| `der` | `0.8.3` | transitive | `runtime` | `crates.io` | present (`6a996a108feb…`) |
| `digest` | `0.11.3` | transitive | `runtime` | `crates.io` | present (`f1dd6dbb5841…`) |
| `displaydoc` | `0.2.7` | transitive | `runtime` | `crates.io` | present (`c6232dd377dc…`) |
| `ecdsa` | `0.17.0` | transitive | `runtime` | `crates.io` | present (`c0681a4fc24c…`) |
| `elliptic-curve` | `0.14.3` | transitive | `runtime` | `crates.io` | present (`900f37e7e18d…`) |
| `equivalent` | `1.0.3` | transitive | `runtime` | `crates.io` | present (`00d174d5400e…`) |
| `errno` | `0.3.15` | transitive | `runtime` | `crates.io` | present (`e35d6e78f4ce…`) |
| `fallible-iterator` | `0.3.0` | transitive | `runtime` | `crates.io` | present (`2acce4a10f12…`) |
| `fallible-streaming-iterator` | `0.1.9` | transitive | `runtime` | `crates.io` | present (`7360491ce676…`) |
| `fastrand` | `2.5.0` | transitive | `dev-only` | `crates.io` | present (`da7c62ceae20…`) |
| `ff` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`a1f686ab92a9…`) |
| `fiat-crypto` | `0.3.0` | transitive | `runtime` | `crates.io` | present (`64cd1e32ddd3…`) |
| `find-msvc-tools` | `0.1.16` | transitive | `runtime` | `crates.io` | present (`3e44f110d177…`) |
| `foldhash` | `0.2.0` | transitive | `runtime` | `crates.io` | present (`77ce24cb5822…`) |
| `foreign-types` | `0.3.2` | transitive | `runtime` | `crates.io` | present (`f6f339eb8adc…`) |
| `foreign-types-shared` | `0.1.1` | transitive | `runtime` | `crates.io` | present (`00b022841190…`) |
| `form_urlencoded` | `1.2.3` | transitive | `runtime` | `crates.io` | present (`afa489199eaf…`) |
| `futures-channel` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`b1f9e3d69d39…`) |
| `futures-core` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`92d699e52224…`) |
| `futures-io` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`53c0fa8157de…`) |
| `futures-macro` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`9fb9654ba835…`) |
| `futures-sink` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`1944426bf7d0…`) |
| `futures-task` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`cd417de3d1d0…`) |
| `futures-util` | `0.3.34` | direct (runtime) | `runtime` | `crates.io` | present (`0d50a92467f8…`) |
| `getrandom` | `0.2.17` | transitive | `runtime` | `crates.io` | present (`ff2abc00be7f…`) |
| `getrandom` | `0.4.3` | direct (runtime) | `runtime` | `crates.io` | present (`300e883d756b…`) |
| `ghash` | `0.6.0` | direct (runtime) | `runtime` | `crates.io` | present (`2eecf2d5dc9b…`) |
| `group` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`7fd1a1c7a520…`) |
| `hashbrown` | `0.17.2` | transitive | `runtime` | `crates.io` | present (`735eaa21a6a5…`) |
| `hashlink` | `0.12.2` | transitive | `runtime` | `crates.io` | present (`a596f1b20ed2…`) |
| `heck` | `0.5.0` | transitive | `runtime` | `crates.io` | present (`2304e00983f8…`) |
| `hex` | `0.4.3` | direct (runtime) | `runtime` | `crates.io` | present (`7f24254aa9a5…`) |
| `hkdf` | `0.13.0` | direct (runtime) | `runtime` | `crates.io` | present (`4aaa26c720c6…`) |
| `hmac` | `0.13.0` | transitive | `runtime` | `crates.io` | present (`6303bc9732ae…`) |
| `hpke` | `0.15.2` | direct (runtime) | `runtime` | `crates.io` | present (`34d620bb85b7…`) |
| `http` | `1.5.0` | transitive | `runtime` | `crates.io` | present (`918d3568bebf…`) |
| `http-body` | `1.1.0` | transitive | `runtime` | `crates.io` | present (`ca2a8f2913ee…`) |
| `http-body-util` | `0.1.5` | transitive | `runtime` | `crates.io` | present (`23169fe34a5f…`) |
| `httparse` | `1.10.1` | transitive | `runtime` | `crates.io` | present (`6dbf3de79e51…`) |
| `httpdate` | `1.0.3` | transitive | `runtime` | `crates.io` | present (`df3b46402a9d…`) |
| `hybrid-array` | `0.4.15` | transitive | `runtime` | `crates.io` | present (`27f864f10dfb…`) |
| `hyper` | `1.13.0` | transitive | `runtime` | `crates.io` | present (`229c6ff5584d…`) |
| `hyper-rustls` | `0.27.10` | transitive | `runtime` | `crates.io` | present (`dfa8e6547032…`) |
| `hyper-util` | `0.1.21` | transitive | `runtime` | `crates.io` | present (`ddc03d96684f…`) |
| `icu_collections` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`fe090a42a0d3…`) |
| `icu_locale_core` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`25d29b57c17c…`) |
| `icu_normalizer` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`404a3b8c486f…`) |
| `icu_normalizer_data` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`20f0088bfb74…`) |
| `icu_properties` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`2ea83d991c56…`) |
| `icu_properties_data` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`b98f29af82d0…`) |
| `icu_provider` | `2.4.0` | transitive | `runtime` | `crates.io` | present (`413099315636…`) |
| `idna` | `1.1.0` | transitive | `runtime` | `crates.io` | present (`3b0875f23caa…`) |
| `idna_adapter` | `1.2.2` | transitive | `runtime` | `crates.io` | present (`cb68373c0d66…`) |
| `indexmap` | `2.14.2` | transitive | `runtime` | `crates.io` | present (`cc4e190f5d26…`) |
| `inout` | `0.2.6` | transitive | `runtime` | `crates.io` | present (`3a580c13f0ff…`) |
| `ipnet` | `2.12.3` | transitive | `runtime` | `crates.io` | present (`007d6e6b9109…`) |
| `is_terminal_polyfill` | `1.70.2` | transitive | `runtime` | `crates.io` | present (`a6cb138bb79a…`) |
| `itoa` | `1.0.19` | transitive | `runtime` | `crates.io` | present (`3bd1574e617a…`) |
| `js-sys` | `0.3.107` | transitive | `runtime` | `crates.io` | present (`8dc09d215409…`) |
| `libc` | `0.2.191` | direct (runtime) | `runtime` | `crates.io` | present (`65cd87c9a6d6…`) |
| `libsqlite3-sys` | `0.40.0` | transitive | `runtime` | `crates.io` | present (`b06e69070b7e…`) |
| `linux-raw-sys` | `0.12.1` | transitive | `dev-only` | `crates.io` | present (`32a66949e030…`) |
| `litemap` | `0.8.3` | transitive | `runtime` | `crates.io` | present (`47d9d19d1d6e…`) |
| `log` | `0.4.35` | transitive | `runtime` | `crates.io` | present (`5d15f86d12da…`) |
| `lru-slab` | `0.1.3` | transitive | `runtime` | `crates.io` | present (`4050469837a6…`) |
| `matchit` | `0.8.4` | transitive | `runtime` | `crates.io` | present (`47e1ffaa40dd…`) |
| `memchr` | `2.8.3` | transitive | `runtime` | `crates.io` | present (`cf8baf1c55e6…`) |
| `mime` | `0.3.18` | transitive | `runtime` | `crates.io` | present (`d5848f5a9e81…`) |
| `mio` | `1.2.5` | transitive | `runtime` | `crates.io` | present (`20521a903f02…`) |
| `num-traits` | `0.2.19` | transitive | `runtime` | `crates.io` | present (`071dfc062690…`) |
| `once_cell` | `1.21.4` | transitive | `runtime` | `crates.io` | present (`9f7c3e4beb33…`) |
| `once_cell_polyfill` | `1.70.2` | transitive | `runtime` | `crates.io` | present (`384b8ab6d372…`) |
| `openssl` | `0.10.82` | direct (runtime) | `runtime` | `crates.io` | present (`4de8111e94a5…`) |
| `openssl-macros` | `0.1.1` | transitive | `runtime` | `crates.io` | present (`a948666b637a…`) |
| `openssl-probe` | `0.2.2` | transitive | `runtime` | `crates.io` | present (`7e036b411754…`) |
| `openssl-src` | `300.6.1+3.6.3` | transitive | `runtime` | `crates.io` | present (`46eb8fb9fb3b…`) |
| `openssl-sys` | `0.9.118` | transitive | `runtime` | `crates.io` | present (`19c413d6ec9e…`) |
| `p256` | `0.14.0` | direct (runtime) | `runtime` | `crates.io` | present (`d2c9239b2dbc…`) |
| `p384` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`d17b851e6b3e…`) |
| `p521` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`4ad64cc32c2d…`) |
| `pem-rfc7468` | `1.0.0` | transitive | `runtime` | `crates.io` | present (`a6305423e0e7…`) |
| `percent-encoding` | `2.3.2` | transitive | `runtime` | `crates.io` | present (`9b4f627cb1b2…`) |
| `pin-project-lite` | `0.2.18` | transitive | `runtime` | `crates.io` | present (`c93801571955…`) |
| `pkcs8` | `0.11.0` | transitive | `runtime` | `crates.io` | present (`451913da69c7…`) |
| `pkg-config` | `0.3.34` | transitive | `runtime` | `crates.io` | present (`f6b464fbc74e…`) |
| `poly1305` | `0.9.1` | transitive | `runtime` | `crates.io` | present (`6e2d0073b297…`) |
| `polyval` | `0.7.3` | direct (runtime) | `runtime` | `crates.io` | present (`f0fa31d631f2…`) |
| `potential_utf` | `0.1.6` | transitive | `runtime` | `crates.io` | present (`d83eb9bc6d8e…`) |
| `primefield` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`c555a6e4eb7d…`) |
| `primeorder` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`5c9f42978c78…`) |
| `proc-macro2` | `1.0.107` | transitive | `runtime` | `crates.io` | present (`985e7ec9bb74…`) |
| `quinn` | `0.11.12` | transitive | `runtime` | `crates.io` | present (`4051e23e9185…`) |
| `quinn-proto` | `0.11.19` | transitive | `runtime` | `crates.io` | present (`0e750cca55fe…`) |
| `quinn-udp` | `0.5.16` | transitive | `runtime` | `crates.io` | present (`af66907df186…`) |
| `quote` | `1.0.47` | transitive | `runtime` | `crates.io` | present (`1fbf4db142a4…`) |
| `r-efi` | `6.0.0` | transitive | `runtime` | `crates.io` | present (`f8dcc9c7d52a…`) |
| `rand` | `0.10.4` | transitive | `runtime` | `crates.io` | present (`8f6fa277c67e…`) |
| `rand_core` | `0.10.1` | direct (runtime) | `runtime` | `crates.io` | present (`63b8176103e1…`) |
| `rand_pcg` | `0.10.3` | transitive | `runtime` | `crates.io` | present (`eb95882a1e14…`) |
| `regex` | `1.13.2` | direct (runtime) | `runtime` | `crates.io` | present (`9807af0e638c…`) |
| `regex-automata` | `0.4.19` | transitive | `runtime` | `crates.io` | present (`41d60ef07df4…`) |
| `regex-syntax` | `0.8.12` | transitive | `runtime` | `crates.io` | present (`d902046e6a28…`) |
| `reqwest` | `0.12.28` | direct (runtime) | `runtime` | `crates.io` | present (`eddd3ca55920…`) |
| `rfc6979` | `0.6.0` | transitive | `runtime` | `crates.io` | present (`b4a459cddafb…`) |
| `ring` | `0.17.14` | transitive | `runtime` | `crates.io` | present (`a4689e6c2294…`) |
| `rpassword` | `7.5.5` | direct (runtime) | `runtime` | `crates.io` | present (`1fa2c5d9304b…`) |
| `rsqlite-vfs` | `0.2.0` | transitive | `runtime` | `crates.io` | present (`353b74f9810d…`) |
| `rtoolbox` | `0.0.6` | transitive | `runtime` | `crates.io` | present (`9a1efe12a146…`) |
| `rusqlite` | `0.43.0` | direct (runtime) | `runtime` | `crates.io` | present (`f172c4812a19…`) |
| `rustc-hash` | `2.1.3` | transitive | `runtime` | `crates.io` | present (`6b1e7f9a4285…`) |
| `rustix` | `1.1.6` | transitive | `dev-only` | `crates.io` | present (`e5e76742e529…`) |
| `rustls` | `0.23.46` | transitive | `runtime` | `crates.io` | present (`48e13bd8c0e9…`) |
| `rustls-native-certs` | `0.8.5` | transitive | `runtime` | `crates.io` | present (`4a073f5dc746…`) |
| `rustls-pki-types` | `1.16.0` | transitive | `runtime` | `crates.io` | present (`102f35f7de7b…`) |
| `rustls-webpki` | `0.103.17` | transitive | `runtime` | `crates.io` | present (`e3a0760a887c…`) |
| `rustversion` | `1.0.23` | transitive | `runtime` | `crates.io` | present (`cf54715a573b…`) |
| `ryu` | `1.0.23` | transitive | `runtime` | `crates.io` | present (`9774ba4a74de…`) |
| `same-file` | `1.0.6` | transitive | `runtime` | `crates.io` | present (`93fc1dc3aaa9…`) |
| `schannel` | `0.1.30` | transitive | `runtime` | `crates.io` | present (`9cb23c424d8e…`) |
| `sec1` | `0.8.1` | transitive | `runtime` | `crates.io` | present (`d56d437c2f19…`) |
| `security-framework` | `3.7.0` | transitive | `runtime` | `crates.io` | present (`b7f4bc775c73…`) |
| `security-framework-sys` | `2.17.0` | transitive | `runtime` | `crates.io` | present (`6ce2691df843…`) |
| `serde` | `1.0.229` | direct (runtime) | `runtime` | `crates.io` | present (`4148590afeba…`) |
| `serde_core` | `1.0.229` | transitive | `runtime` | `crates.io` | present (`67dca2c9c51e…`) |
| `serde_derive` | `1.0.229` | transitive | `runtime` | `crates.io` | present (`e7a5d71263a5…`) |
| `serde_json` | `1.0.154` | direct (runtime) | `runtime` | `crates.io` | present (`e7e9cc8b1b85…`) |
| `serde_path_to_error` | `0.1.20` | transitive | `runtime` | `crates.io` | present (`10a9ff822e37…`) |
| `serde_urlencoded` | `0.7.1` | transitive | `runtime` | `crates.io` | present (`d3491c14715c…`) |
| `serdect` | `0.4.3` | transitive | `runtime` | `crates.io` | present (`66cf8fedced2…`) |
| `sha1` | `0.11.0` | direct (runtime) | `runtime` | `crates.io` | present (`aacc4cc49935…`) |
| `sha2` | `0.11.3` | direct (runtime) | `runtime` | `crates.io` | present (`820083d430c5…`) |
| `shlex` | `2.0.1` | transitive | `runtime` | `crates.io` | present (`f8fadd59c855…`) |
| `signal-hook-registry` | `1.4.8` | transitive | `runtime` | `crates.io` | present (`c4db69cba111…`) |
| `signature` | `3.0.0` | transitive | `runtime` | `crates.io` | present (`28d567dcbaf0…`) |
| `slab` | `0.4.12` | transitive | `runtime` | `crates.io` | present (`0c790de23124…`) |
| `smallvec` | `1.16.6` | transitive | `runtime` | `crates.io` | present (`3244542535d5…`) |
| `socket2` | `0.6.5` | transitive | `runtime` | `crates.io` | present (`c3d1e2c7f27f…`) |
| `spki` | `0.8.1` | transitive | `runtime` | `crates.io` | present (`7ef958a98b9d…`) |
| `sqlite-wasm-rs` | `0.6.3` | transitive | `runtime` | `crates.io` | present (`a6cd504cecbf…`) |
| `stable_deref_trait` | `1.2.1` | transitive | `runtime` | `crates.io` | present (`6ce2be8dc254…`) |
| `strsim` | `0.11.1` | transitive | `runtime` | `crates.io` | present (`7da8b5736845…`) |
| `subtle` | `2.6.1` | transitive | `runtime` | `crates.io` | present (`13c2bddecc57…`) |
| `syn` | `2.0.119` | transitive | `runtime` | `crates.io` | present (`872831b642d1…`) |
| `syn` | `3.0.10` | transitive | `runtime` | `crates.io` | present (`4ae9ccbea3a7…`) |
| `sync_wrapper` | `1.0.2` | transitive | `runtime` | `crates.io` | present (`0bf256ce5efd…`) |
| `synstructure` | `0.14.0` | transitive | `runtime` | `crates.io` | present (`901704edd0df…`) |
| `tempfile` | `3.27.0` | direct (dev) | `dev-only` | `crates.io` | present (`32497e9a4c7b…`) |
| `thiserror` | `2.0.21` | transitive | `runtime` | `crates.io` | present (`09e52cb86a36…`) |
| `thiserror-impl` | `2.0.21` | transitive | `runtime` | `crates.io` | present (`fe5197923287…`) |
| `tinystr` | `0.8.5` | transitive | `runtime` | `crates.io` | present (`abc840c23815…`) |
| `tinyvec` | `1.13.3` | transitive | `runtime` | `crates.io` | present (`fd3ca314f692…`) |
| `tokio` | `1.54.1` | direct (runtime) | `runtime` | `crates.io` | present (`b52fd3255258…`) |
| `tokio-macros` | `2.7.2` | transitive | `runtime` | `crates.io` | present (`78773a2a397f…`) |
| `tokio-rustls` | `0.26.6` | transitive | `runtime` | `crates.io` | present (`c9cc2678c2cd…`) |
| `tokio-util` | `0.7.20` | transitive | `runtime` | `crates.io` | present (`e464cf451ba9…`) |
| `tower` | `0.5.3` | direct (dev) | `runtime` | `crates.io` | present (`ebe5ef635115…`) |
| `tower-http` | `0.6.11` | transitive | `runtime` | `crates.io` | present (`4cfcf7e2740e…`) |
| `tower-layer` | `0.3.3` | transitive | `runtime` | `crates.io` | present (`121c2a6cda46…`) |
| `tower-service` | `0.3.3` | transitive | `runtime` | `crates.io` | present (`8df9b6e13f2d…`) |
| `tracing` | `0.1.44` | transitive | `runtime` | `crates.io` | present (`63e71662fa4b…`) |
| `tracing-core` | `0.1.36` | transitive | `runtime` | `crates.io` | present (`db97caf9d906…`) |
| `try-lock` | `0.2.5` | transitive | `runtime` | `crates.io` | present (`e421abadd41a…`) |
| `typenum` | `1.20.1` | transitive | `runtime` | `crates.io` | present (`b6f5e870be6c…`) |
| `unicode-ident` | `1.0.27` | transitive | `runtime` | `crates.io` | present (`a2c754d6c337…`) |
| `unicode-normalization` | `0.1.26` | direct (runtime) | `runtime` | `crates.io` | present (`75cd3fb03d52…`) |
| `universal-hash` | `0.6.1` | transitive | `runtime` | `crates.io` | present (`f4987bdc1275…`) |
| `untrusted` | `0.9.0` | transitive | `runtime` | `crates.io` | present (`8ecb6da28b8a…`) |
| `url` | `2.5.9` | direct (runtime) | `runtime` | `crates.io` | present (`f00cd2407bb4…`) |
| `utf8_iter` | `1.1.0` | transitive | `runtime` | `crates.io` | present (`af3bd9d3e571…`) |
| `utf8parse` | `0.2.2` | transitive | `runtime` | `crates.io` | present (`06abde361165…`) |
| `utf_types` | `1.0.0` | transitive | `runtime` | `crates.io` | present (`3a3b42528698…`) |
| `uuid` | `1.29.3` | direct (runtime) | `runtime` | `crates.io` | present (`3c14b15dffa2…`) |
| `vcpkg` | `0.2.15` | transitive | `runtime` | `crates.io` | present (`accd4ea62f7b…`) |
| `walkdir` | `2.5.1` | direct (runtime) | `runtime` | `crates.io` | present (`b42e295b7452…`) |
| `want` | `0.3.2` | transitive | `runtime` | `crates.io` | present (`ec4cdd0dd910…`) |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | transitive | `runtime` | `crates.io` | present (`ccf3ec651a84…`) |
| `wasm-bindgen` | `0.2.130` | transitive | `runtime` | `crates.io` | present (`a0181c14ddd6…`) |
| `wasm-bindgen-futures` | `0.4.80` | transitive | `runtime` | `crates.io` | present (`5e14e0327cb5…`) |
| `wasm-bindgen-macro` | `0.2.130` | transitive | `runtime` | `crates.io` | present (`6e931a02a39a…`) |
| `wasm-bindgen-macro-support` | `0.2.130` | transitive | `runtime` | `crates.io` | present (`2ca4b54280e4…`) |
| `wasm-bindgen-shared` | `0.2.130` | transitive | `runtime` | `crates.io` | present (`3b1f9c379872…`) |
| `wasm-streams` | `0.4.2` | transitive | `runtime` | `crates.io` | present (`15053d8d85c7…`) |
| `web-sys` | `0.3.107` | transitive | `runtime` | `crates.io` | present (`d7d179596ff5…`) |
| `web-time` | `1.1.0` | transitive | `runtime` | `crates.io` | present (`5a6580f308b1…`) |
| `winapi` | `0.3.9` | transitive | `runtime` | `crates.io` | present (`5c839a674fcd…`) |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | transitive | `runtime` | `crates.io` | present (`ac3b87c63620…`) |
| `winapi-util` | `0.1.11` | transitive | `runtime` | `crates.io` | present (`c2a7b1c03c87…`) |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | transitive | `runtime` | `crates.io` | present (`712e227841d0…`) |
| `windows-link` | `0.2.1` | transitive | `runtime` | `crates.io` | present (`f0805222e57f…`) |
| `windows-sys` | `0.52.0` | transitive | `runtime` | `crates.io` | present (`282be5f36a8c…`) |
| `windows-sys` | `0.61.2` | direct (target:cfg(windows):runtime) | `runtime` | `crates.io` | present (`ae137229bcbd…`) |
| `windows-targets` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`9b724f72796e…`) |
| `windows_aarch64_gnullvm` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`32a4622180e7…`) |
| `windows_aarch64_msvc` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`09ec2a7bb152…`) |
| `windows_i686_gnu` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`8e9b5ad5ab80…`) |
| `windows_i686_gnullvm` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`0eee52d38c09…`) |
| `windows_i686_msvc` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`240948bc05c5…`) |
| `windows_x86_64_gnu` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`147a5c80aabf…`) |
| `windows_x86_64_gnullvm` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`24d5b23dc417…`) |
| `windows_x86_64_msvc` | `0.52.6` | transitive | `runtime` | `crates.io` | present (`589f6da84c64…`) |
| `wnaf` | `0.14.1` | transitive | `runtime` | `crates.io` | present (`795ca18b3fdb…`) |
| `writeable` | `0.6.4` | transitive | `runtime` | `crates.io` | present (`3ad82d2a33cd…`) |
| `yoke` | `0.8.4` | transitive | `runtime` | `crates.io` | present (`417ef3fcf6c3…`) |
| `yoke-derive` | `0.8.4` | transitive | `runtime` | `crates.io` | present (`ec8ebde2db36…`) |
| `zerofrom` | `0.1.8` | transitive | `runtime` | `crates.io` | present (`0ec05a11813e…`) |
| `zerofrom-derive` | `0.1.8` | transitive | `runtime` | `crates.io` | present (`f75b4683f6c7…`) |
| `zeroize` | `1.9.2` | direct (runtime) | `runtime` | `crates.io` | present (`85ccff8a4805…`) |
| `zeroize_derive` | `1.5.0` | transitive | `runtime` | `crates.io` | present (`3c50655cbb0f…`) |
| `zerotrie` | `0.2.5` | transitive | `runtime` | `crates.io` | present (`4ea269c3bd32…`) |
| `zerovec` | `0.11.9` | transitive | `runtime` | `crates.io` | present (`f58a2799cfe9…`) |
| `zerovec-derive` | `0.11.7` | transitive | `runtime` | `crates.io` | present (`c3743ddbf477…`) |
| `zmij` | `1.0.23` | transitive | `runtime` | `crates.io` | present (`29666d0abbfa…`) |
