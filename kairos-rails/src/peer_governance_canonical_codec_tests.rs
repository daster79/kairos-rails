//! Pure canonical decoding tests use independently generated public Python
//! transcript vectors. They grant no current authority or protected key access.
use super::*;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::EcGroup,
    nid::Nid,
};
use serde_json::Value;

fn vectors() -> Result<Value> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/participant-transcript-vectors.json"
    )))?)
}
fn field<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    let mut selected = value;
    for key in path {
        selected = &selected[*key];
    }
    selected.as_str().expect("Independent public vector field")
}

#[test]
fn public_text_wrappers_preserve_independent_string_bytes_and_roundtrips() -> Result<()> {
    let v = vectors()?;
    macro_rules! check {
        ($kind:ident, $raw:expr) => {{
            let raw = $raw;
            let value = $kind::parse(raw)?;
            // These independently supplied encodings contain only their fixed
            // ASCII alphabets; the canonical JSON is exactly one quoted string.
            let expected = format!("\"{raw}\"").into_bytes();
            assert_eq!(serde_json::to_vec(&value)?, expected);
            assert_eq!(serde_json::from_slice::<$kind>(&expected)?, value);
            let map = std::collections::BTreeMap::from([(value, 7_u8)]);
            assert_eq!(
                serde_json::to_vec(&map)?,
                format!("{{\"{raw}\":7}}").into_bytes()
            );
        }};
    }
    check!(Digest, field(&v, &["scope", "genesis"]));
    check!(PublicKey, field(&v, &["scope", "issuer"]));
    check!(Signature, field(&v, &["certificate", "signature"]));
    check!(TorrentHash, "0123456789abcdef0123456789abcdef01234567");
    Ok(())
}

#[test]
fn public_text_serialization_keeps_escaping_and_does_not_bypass_input_validation() -> Result<()> {
    // As before, serializing a deliberately malformed private-module wrapper
    // is a string operation, never an assertion that its contents are valid.
    let raw = "bad\n\"\\\u{0000}";
    let expected = br#""bad\n\"\\\u0000""#;
    macro_rules! check {
        ($kind:ident) => {{
            assert_eq!(serde_json::to_vec(&$kind(raw.to_owned()))?, expected);
            assert!(serde_json::from_slice::<$kind>(expected).is_err());
            assert!(serde_json::from_str::<$kind>("null").is_err());
            assert!(serde_json::from_str::<$kind>("7").is_err());
        }};
    }
    check!(Digest);
    check!(PublicKey);
    check!(Signature);
    check!(TorrentHash);
    Ok(())
}

#[test]
fn canonical_components_verify_independent_transcript_with_exact_message_and_key() -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let signature = Signature::parse(field(&v, &["certificate", "signature"]))?;
    let signed = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    let verifier = key.canonical_verifying_key()?;
    let decoded = signature.canonical_ecdsa_signature()?;
    verifier.verify(&signed, &decoded)?;
    assert_eq!(
        hex::encode(verifier.to_sec1_point(true).as_bytes()),
        key.as_str()
    );
    assert_eq!(
        URL_SAFE_NO_PAD.encode(decoded.to_bytes()),
        signature.as_str()
    );
    let wrong = PublicKey::parse(field(&v, &["scope", "chat_key"]))?;
    assert!(wrong
        .canonical_verifying_key()?
        .verify(&signed, &decoded)
        .is_err());
    let mut changed = signed.clone();
    changed[0] ^= 1;
    assert!(verifier.verify(&changed, &decoded).is_err());
    let last = changed.len() - 1;
    changed = signed;
    changed[last] ^= 1;
    assert!(verifier.verify(&changed, &decoded).is_err());
    Ok(())
}

#[test]
fn canonical_key_decoder_refuses_grammar_bypasses_even_for_local_wrappers() -> Result<()> {
    let v = vectors()?;
    let key = field(&v, &["scope", "issuer"]);
    let invalid = [
        String::new(),
        key.to_uppercase(),
        format!("04{}", &key[2..]),
        format!("02{}", "ff".repeat(32)),
        format!("{key}00"),
        key[2..].to_owned(),
        format!("0g{}", &key[2..]),
    ];
    for raw in invalid {
        assert!(PublicKey::parse(raw.clone()).is_err());
        // Private module construction deliberately bypasses the public parser:
        // the new decoder must still enforce every original grammar rule.
        assert!(PublicKey(raw).canonical_verifying_key().is_err());
    }
    Ok(())
}

#[test]
fn canonical_signature_decoder_refuses_scalar_and_encoding_bypasses() -> Result<()> {
    let v = vectors()?;
    let signature = field(&v, &["certificate", "signature"]);
    let mut scalar_invalid = URL_SAFE_NO_PAD.decode(signature)?;
    scalar_invalid[..32].fill(0);
    let mut alternate = signature.as_bytes().to_vec();
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alternate.len() - 1;
    let index = ALPHABET
        .iter()
        .position(|b| *b == alternate[last])
        .expect("Base64url alphabet");
    assert_eq!(index & 15, 0);
    alternate[last] = ALPHABET[index | 1];
    let invalid = [
        String::new(),
        format!("{signature}=="),
        signature[..signature.len() - 1].to_owned(),
        URL_SAFE_NO_PAD.encode([0; 64]),
        URL_SAFE_NO_PAD.encode(scalar_invalid),
        String::from_utf8(alternate)?,
    ];
    for raw in invalid {
        assert!(Signature::parse(raw.clone()).is_err());
        assert!(Signature(raw).canonical_ecdsa_signature().is_err());
    }
    Ok(())
}

#[test]
fn mathematically_valid_high_s_transcript_still_refuses_canonical_decoder() -> Result<()> {
    let v = vectors()?;
    let key = PublicKey::parse(field(&v, &["scope", "issuer"]))?;
    let low = field(&v, &["certificate", "signature"]);
    let mut bytes = URL_SAFE_NO_PAD.decode(low)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut order = BigNum::new()?;
    let mut context = BigNumContext::new()?;
    group.order(&mut order, &mut context)?;
    let mut high = BigNum::new()?;
    let low_s = BigNum::from_slice(&bytes[32..])?;
    high.checked_sub(&order, &low_s)?;
    bytes[32..].copy_from_slice(&high.to_vec_padded(32)?);
    let decoded = EcdsaSignature::from_slice(&bytes)?;
    assert!(decoded.normalize_s() != decoded);
    let signed = hex::decode(field(&v, &["certificate_canonical_hex"]))?;
    key.canonical_verifying_key()?.verify(&signed, &decoded)?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    assert!(Signature::parse(encoded.clone()).is_err());
    assert!(Signature(encoded).canonical_ecdsa_signature().is_err());
    Ok(())
}
