//! Versioned authenticated content, with byte-compatible legacy AES reads/writes.
//! No algorithm retry: the declared format selects exactly one authenticated path.
use super::*;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};

fn require_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
const _: fn() = require_zeroize_on_drop::<ChaCha20Poly1305>;

/// Explicit local write policy; incoming ciphertext never changes this selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum CipherSuite {
    #[serde(rename = "aes256-gcm")]
    #[value(name = "aes256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-poly1305-v2")]
    #[value(name = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encrypted {
    pub iv: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<CipherSuite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}
struct Decoded {
    iv: [u8; 12],
    data: Vec<u8>,
    salt: Option<[u8; 32]>,
}
impl Encrypted {
    /// Strictly parse a JSON object slice into `Encrypted` without constructing
    /// an untyped `serde_json::Value` tree. Rejects positional arrays, unknown
    /// fields, duplicate keys, and structurally invalid base64 or cipher fields.
    pub fn parse_slice(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.iter()
                .find(|byte| !matches!(**byte, b' ' | b'\t' | b'\r' | b'\n'))
                == Some(&b'{'),
            "Encrypted payload must be a JSON object"
        );
        let encrypted: Self = serde_json::from_slice(raw)?;
        encrypted.decode()?;
        Ok(encrypted)
    }

    /// Decrypt an already-parsed `Encrypted` record into zeroizing plaintext bytes.
    pub fn decrypt_bytes(
        &self,
        key: &[u8; 32],
        room: &str,
        kind: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let Decoded { iv, data, salt } = self.decode()?;
        let plaintext = match self.suite {
            None => {
                ensure!(
                    !room.contains(':'),
                    "Legacy AES room identifier cannot contain ':'"
                );
                let aad = format!("{room}:{kind}");
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| anyhow!("Invalid encryption key"))?
                    .decrypt(
                        &Nonce::from(iv),
                        Payload {
                            msg: &data,
                            aad: aad.as_bytes(),
                        },
                    )
            }
            Some(CipherSuite::ChaCha20Poly1305) => {
                let salt = salt.context("Record salt required")?;
                let aad = self.record_aad(room, kind)?;
                let record_key = derive(key, &salt, &aad)?;
                ChaCha20Poly1305::new_from_slice(record_key.as_ref())
                    .map_err(|_| anyhow!("Invalid encryption key"))?
                    .decrypt(
                        &Nonce::from(iv),
                        Payload {
                            msg: &data,
                            aad: &aad,
                        },
                    )
            }
            Some(CipherSuite::Aes256Gcm) => bail!("Noncanonical legacy cipher label"),
        }
        .map_err(|_| anyhow!("Encrypted content authentication failed"))?;
        Ok(Zeroizing::new(plaintext))
    }

    fn decode(&self) -> Result<Decoded> {
        let iv = STANDARD
            .decode(&self.iv)?
            .try_into()
            .map_err(|_| anyhow!("Invalid nonce"))?;
        let data = STANDARD.decode(&self.data)?;
        ensure!(data.len() >= 16, "Authentication tag required");
        let salt = match self.suite {
            None => {
                ensure!(self.salt.is_none(), "Legacy ciphertext cannot carry a salt");
                None
            }
            Some(CipherSuite::ChaCha20Poly1305) => Some(
                STANDARD
                    .decode(self.salt.as_deref().context("Record salt required")?)?
                    .try_into()
                    .map_err(|_| anyhow!("Invalid record salt"))?,
            ),
            Some(CipherSuite::Aes256Gcm) => bail!("Noncanonical legacy cipher label"),
        };
        Ok(Decoded { iv, data, salt })
    }
    fn record_aad(&self, room: &str, kind: &str) -> Result<Vec<u8>> {
        // Tuple encoding prevents delimiter ambiguity, and authenticates every
        // format/KDF input. This does not change the historical AES AAD grammar.
        Ok(serde_json::to_vec(&(
            "kairos-content-aead-v2",
            self.suite,
            room,
            kind,
            &self.salt,
            &self.iv,
        ))?)
    }
}

/// Compatibility writer for WebCrypto and retained legacy formats. New peer
/// rooms explicitly select ChaCha20 through `encrypt_with_cipher` instead.
pub fn encrypt(key: &[u8], room: &str, kind: &str, value: &Value) -> Result<Encrypted> {
    encrypt_with_cipher(CipherSuite::Aes256Gcm, key, room, kind, value)
}

pub fn encrypt_with_cipher(
    suite: CipherSuite,
    key: &[u8],
    room: &str,
    kind: &str,
    value: &Value,
) -> Result<Encrypted> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    encrypt_bytes(suite, key, room, kind, &bytes)
}

/// Encrypt pre-serialized plaintext bytes (e.g. a `Zeroizing<Vec<u8>>` secret
/// payload) without constructing an unzeroized `serde_json::Value`.
pub fn encrypt_bytes(
    suite: CipherSuite,
    key: &[u8],
    room: &str,
    kind: &str,
    bytes: &[u8],
) -> Result<Encrypted> {
    ensure!(key.len() == 32, "Invalid encryption key");
    let mut iv = [0; 12];
    SysRng
        .try_fill_bytes(&mut iv)
        .context("Encryption randomness unavailable")?;
    let mut encrypted = Encrypted {
        iv: STANDARD.encode(iv),
        data: String::new(),
        suite: None,
        salt: None,
    };
    let ciphertext = match suite {
        CipherSuite::Aes256Gcm => {
            ensure!(
                !room.contains(':'),
                "Legacy AES room identifier cannot contain ':'"
            );
            let aad = format!("{room}:{kind}");
            Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow!("Invalid encryption key"))?
                .encrypt(
                    &Nonce::from(iv),
                    Payload {
                        msg: bytes,
                        aad: aad.as_bytes(),
                    },
                )
        }
        CipherSuite::ChaCha20Poly1305 => {
            // A shared long-lived room key must not rely on a process-local
            // nonce counter, which could reset on restart or another device.
            // Independently random 256-bit salts derive per-record keys; the
            // RFC8439 nonce remains 96 bits, without shared mutable state.
            let mut salt = [0; 32];
            SysRng
                .try_fill_bytes(&mut salt)
                .context("Encryption randomness unavailable")?;
            encrypted.suite = Some(suite);
            encrypted.salt = Some(STANDARD.encode(salt));
            let aad = encrypted.record_aad(room, kind)?;
            let record_key = derive(key, &salt, &aad)?;
            ChaCha20Poly1305::new_from_slice(record_key.as_ref())
                .map_err(|_| anyhow!("Invalid encryption key"))?
                .encrypt(
                    &Nonce::from(iv),
                    Payload {
                        msg: bytes,
                        aad: &aad,
                    },
                )
        }
    }
    .map_err(|_| anyhow!("Encryption failed"))?;
    encrypted.data = STANDARD.encode(ciphertext);
    Ok(encrypted)
}

pub fn decrypt(key: &[u8], room: &str, kind: &str, value: &Value) -> Result<Value> {
    let key: &[u8; 32] = key
        .try_into()
        .map_err(|_| anyhow!("Invalid encryption key"))?;
    let encrypted: Encrypted = if let Some(s) = value.as_str() {
        Encrypted::parse_slice(s.as_bytes())?
    } else {
        ensure!(value.is_object(), "Encrypted payload must be a JSON object");
        serde_json::from_value(value.clone())?
    };
    let plaintext = encrypted.decrypt_bytes(key, room, kind)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

pub fn validate_encrypted(value: &Value, max_length: usize) -> Result<String> {
    ensure!(value.is_object(), "Encrypted payload required");
    let encrypted: Encrypted =
        serde_json::from_value(value.clone()).context("Encrypted payload required")?;
    ensure!(
        encrypted.data.len() <= max_length,
        "Encrypted payload too large"
    );
    encrypted.decode()?;
    Ok(serde_json::to_string(&encrypted)?)
}

#[cfg(test)]
#[path = "content/tests.rs"]
mod tests;

#[cfg(test)]
mod legacy_aad_tests {
    use super::*;

    #[test]
    fn legacy_aes_rejects_colon_in_room_to_prevent_aad_delimiter_ambiguity() -> Result<()> {
        let key = [0x55; 32];
        assert!(encrypt(&key, "a:b", "c", &json!({"msg": 1})).is_err());
        let valid = encrypt(&key, "a", "b:c", &json!({"msg": 1}))?;
        let val = serde_json::to_value(&valid)?;
        assert_eq!(decrypt(&key, "a", "b:c", &val)?["msg"], 1);
        assert!(decrypt(&key, "a:b", "c", &val).is_err());
        Ok(())
    }
}
