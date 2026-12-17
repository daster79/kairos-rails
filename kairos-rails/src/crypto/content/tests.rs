use super::*;

#[test]
fn rfc8439_section_2_8_2_known_answer() -> Result<()> {
    let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")?;
    let nonce: [u8; 12] = hex::decode("070000004041424344454647")?.try_into().unwrap();
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7")?;
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = hex::decode(concat!(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    ))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    assert_eq!(
        cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad
                }
            )
            .unwrap(),
        expected
    );
    assert_eq!(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &expected,
                    aad: &aad
                }
            )
            .unwrap(),
        plaintext
    );
    Ok(())
}

#[test]
fn production_record_matches_independent_openssl_hkdf_and_aead() -> Result<()> {
    use openssl::{
        kdf::{hkdf, HkdfMode},
        md::Md,
        symm::{decrypt_aead, encrypt_aead, Cipher},
    };
    let key = [0x37; 32];
    for value in [
        json!(null),
        json!({"text":"Private 🧭 content"}),
        json!({"text":"x".repeat(65536)}),
    ] {
        let encrypted = encrypt_with_cipher(
            CipherSuite::ChaCha20Poly1305,
            &key,
            "room:one",
            "chat",
            &value,
        )?;
        let salt = STANDARD.decode(encrypted.salt.as_deref().unwrap())?;
        let iv = STANDARD.decode(&encrypted.iv)?;
        let aad = encrypted.record_aad("room:one", "chat")?;
        let mut independent_key = Zeroizing::new([0; 32]);
        hkdf(
            Md::sha256(),
            &key,
            Some(&salt),
            Some(&aad),
            HkdfMode::ExtractAndExpand,
            None,
            independent_key.as_mut(),
        )?;
        let mut tag = [0; 16];
        let plaintext = serde_json::to_vec(&value)?;
        let mut expected = encrypt_aead(
            Cipher::chacha20_poly1305(),
            independent_key.as_ref(),
            Some(&iv),
            &aad,
            &plaintext,
            &mut tag,
        )?;
        expected.extend_from_slice(&tag);
        assert_eq!(STANDARD.decode(&encrypted.data)?, expected);
        let split = expected.len() - 16;
        assert_eq!(
            decrypt_aead(
                Cipher::chacha20_poly1305(),
                independent_key.as_ref(),
                Some(&iv),
                &aad,
                &expected[..split],
                &expected[split..]
            )?,
            plaintext
        );
        assert_eq!(
            decrypt(&key, "room:one", "chat", &serde_json::to_value(encrypted)?)?,
            value
        );
    }
    Ok(())
}

#[test]
fn chacha_every_record_field_key_and_context_is_authenticated() -> Result<()> {
    let key = [0x29; 32];
    let encrypted = serde_json::to_value(encrypt_with_cipher(
        CipherSuite::ChaCha20Poly1305,
        &key,
        "room",
        "chat",
        &json!({"text":"secret"}),
    )?)?;
    assert!(decrypt(&[0x30; 32], "room", "chat", &encrypted).is_err());
    for (room, kind) in [("other", "chat"), ("room", "offer"), ("room:chat", "")] {
        assert!(decrypt(&key, room, kind, &encrypted).is_err());
    }
    for field in ["iv", "salt", "data"] {
        let mut altered = encrypted.clone();
        let mut bytes = STANDARD.decode(altered[field].as_str().unwrap())?;
        for index in [0, bytes.len() - 1] {
            bytes[index] ^= 1;
            altered[field] = json!(STANDARD.encode(&bytes));
            assert!(
                decrypt(&key, "room", "chat", &altered).is_err(),
                "{field}:{index}"
            );
            bytes[index] ^= 1;
        }
    }
    for suite in [json!("unknown"), json!("aes256-gcm"), json!(null)] {
        let mut altered = encrypted.clone();
        altered["suite"] = suite;
        assert!(decrypt(&key, "room", "chat", &altered).is_err());
    }
    let mut stripped = encrypted.clone();
    stripped.as_object_mut().unwrap().remove("suite");
    stripped.as_object_mut().unwrap().remove("salt");
    assert!(decrypt(&key, "room", "chat", &stripped).is_err());
    Ok(())
}

#[test]
fn chacha_shape_bounds_and_empty_truncated_inputs_refuse() -> Result<()> {
    let encrypted = serde_json::to_value(encrypt_with_cipher(
        CipherSuite::ChaCha20Poly1305,
        &[1; 32],
        "room",
        "chat",
        &json!(""),
    )?)?;
    assert!(validate_encrypted(&encrypted, 1).is_err());
    assert!(validate_encrypted(&encrypted, 1024).is_ok());
    for field in ["iv", "salt", "data"] {
        for value in [json!(""), json!("AAAA"), json!(null), json!("!")] {
            let mut altered = encrypted.clone();
            altered[field] = value;
            assert!(validate_encrypted(&altered, 1024).is_err());
            assert!(decrypt(&[1; 32], "room", "chat", &altered).is_err());
        }
    }
    let mut unknown = encrypted.clone();
    unknown["unrecognized"] = json!(true);
    assert!(validate_encrypted(&unknown, 1024).is_err());
    for n in [0, 16, 31, 33] {
        assert!(encrypt_with_cipher(
            CipherSuite::ChaCha20Poly1305,
            &vec![0; n],
            "room",
            "chat",
            &json!(null)
        )
        .is_err());
        assert!(decrypt(&vec![0; n], "room", "chat", &encrypted).is_err());
    }
    Ok(())
}

#[test]
fn rails_webcrypto_fixture_preserves_aes_envelope_serialization() -> Result<()> {
    let f: Value = serde_json::from_str(include_str!("../../../tests/fixtures/webcrypto.json"))?;
    let root = root_key(f["root"].as_str().unwrap())?;
    let room = f["room"].as_str().unwrap();
    let key = room_key(root.as_ref(), room)?;
    assert_eq!(
        decrypt(key.as_ref(), room, "message", &f["payload"])?["text"],
        "Synthetic WebCrypto fixture"
    );
    let encrypted = encrypt(key.as_ref(), room, "message", &json!({"legacy":true}))?;
    let value = serde_json::to_value(encrypted)?;
    assert_eq!(value.as_object().unwrap().len(), 2);
    assert_eq!(
        decrypt(key.as_ref(), room, "message", &value)?["legacy"],
        true
    );
    Ok(())
}

#[test]
fn chacha_salts_are_fresh_and_delimiter_contexts_do_not_alias() -> Result<()> {
    let mut salts = std::collections::HashSet::new();
    for _ in 0..256 {
        let encrypted = encrypt_with_cipher(
            CipherSuite::ChaCha20Poly1305,
            &[2; 32],
            "a:b",
            "c",
            &json!({}),
        )?;
        assert!(salts.insert(encrypted.salt.clone().unwrap()));
        assert!(decrypt(&[2; 32], "a", "b:c", &serde_json::to_value(encrypted)?).is_err());
    }
    // This is a bounded randomness smoke, not proof of future RNG uniqueness.
    Ok(())
}
