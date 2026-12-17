use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use kairos_rails::{
    identity_exchange::PublicIdentity,
    peer_governance::{PublicKey, Signature as GovernanceSignature},
};
use p256::ecdsa::{signature::Verifier, Signature};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    domain: String,
    payload_utf8: String,
    vectors: Vec<Vector>,
    invalid_rust_public_keys: Vec<InvalidEncoding>,
    invalid_v2_public_key_ids: Vec<InvalidEncoding>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    rust_public_key: String,
    v2_public_key_id: String,
    signature: String,
}

#[derive(Deserialize)]
struct InvalidEncoding {
    name: String,
    value: String,
}

fn fixture() -> Result<Fixture> {
    Ok(serde_json::from_str(include_str!(
        "fixtures/identity_exchange.json"
    ))?)
}

#[test]
fn public_identity_round_trips_in_both_directions() -> Result<()> {
    for vector in fixture()?.vectors {
        let from_rust = PublicIdentity::from_rust_public_key(&vector.rust_public_key)?;
        assert_eq!(from_rust.to_rust_public_key(), vector.rust_public_key);
        assert_eq!(
            from_rust.to_v2_public_key_id(),
            vector.v2_public_key_id,
            "{}",
            vector.name
        );

        let from_v2 = PublicIdentity::from_v2_public_key_id(&vector.v2_public_key_id)?;
        assert_eq!(from_v2.to_v2_public_key_id(), vector.v2_public_key_id);
        assert_eq!(
            from_v2.to_rust_public_key(),
            vector.rust_public_key,
            "{}",
            vector.name
        );
        PublicKey::parse(from_v2.to_rust_public_key())?;
    }
    Ok(())
}

#[test]
fn rejects_noncanonical_or_invalid_rust_public_keys() -> Result<()> {
    for invalid in fixture()?.invalid_rust_public_keys {
        assert!(
            PublicIdentity::from_rust_public_key(&invalid.value).is_err(),
            "Accepted {}",
            invalid.name
        );
    }
    Ok(())
}

#[test]
fn rejects_noncanonical_or_invalid_v2_public_key_ids() -> Result<()> {
    for invalid in fixture()?.invalid_v2_public_key_ids {
        assert!(
            PublicIdentity::from_v2_public_key_id(&invalid.value).is_err(),
            "Accepted {}",
            invalid.name
        );
    }
    Ok(())
}

#[test]
fn both_public_encodings_verify_the_original_signature() -> Result<()> {
    let fixture = fixture()?;
    let mut message = fixture.domain.as_bytes().to_vec();
    message.push(0);
    message.extend_from_slice(fixture.payload_utf8.as_bytes());
    let mut changed_message = message.clone();
    changed_message.push(b'!');

    for vector in &fixture.vectors {
        let raw = URL_SAFE_NO_PAD.decode(&vector.signature)?;
        assert_eq!(raw.len(), 64, "{}", vector.name);
        GovernanceSignature::parse(vector.signature.as_str())?;
        let signature = Signature::from_slice(&raw)?;
        assert_eq!(
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            vector.signature
        );

        let rust_key = PublicIdentity::from_rust_public_key(&vector.rust_public_key)?;
        let v2_key = PublicIdentity::from_v2_public_key_id(&vector.v2_public_key_id)?;
        for identity in [rust_key, v2_key] {
            identity.verifying_key().verify(&message, &signature)?;
            assert!(identity
                .verifying_key()
                .verify(&changed_message, &signature)
                .is_err());
        }
    }

    let first_signature =
        Signature::from_slice(&URL_SAFE_NO_PAD.decode(&fixture.vectors[0].signature)?)?;
    let other_key = PublicIdentity::from_v2_public_key_id(&fixture.vectors[1].v2_public_key_id)?;
    assert!(other_key
        .verifying_key()
        .verify(&message, &first_signature)
        .is_err());
    Ok(())
}
