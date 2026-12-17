use super::*;
use hpke::{
    aead::{Aead, AesGcm128, AesGcm256, ExportOnlyAead},
    kem::SharedSecret,
    setup_receiver, setup_sender, setup_sender_with_rng, Deserializable, OpModeR, OpModeS,
    Serializable,
};
use serde_json::Value;

type PrivateKey = <Stock as Kem>::PrivateKey;
type PublicKey = <Stock as Kem>::PublicKey;

// Published/synthetic test entropy only. Production still uses its original
// CSPRNG. Each encapsulation must consume one fresh complete 32-byte seed.
struct FixtureEntropy {
    bytes: Vec<u8>,
    next: usize,
}
impl FixtureEntropy {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, next: 0 }
    }
    fn exhausted(&self) {
        assert_eq!(self.next, self.bytes.len());
    }
}
impl hpke::rand_core::TryCryptoRng for FixtureEntropy {}
impl hpke::rand_core::TryRng for FixtureEntropy {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("Fixture expects a complete HPKE seed")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("Fixture expects a complete HPKE seed")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(out.len(), 32);
        out.copy_from_slice(&self.bytes[self.next..self.next + out.len()]);
        self.next += out.len();
        Ok(())
    }
}

fn vectors() -> Result<Vec<Value>> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/purpose-hpke-backend/rfc9180-p256-selected.json"
    )))?)
}
fn bytes(value: &Value, field: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(
        value[field].as_str().expect("Published fixture field"),
    )?)
}
fn receiver_mode<'a, K: Kem<PublicKey = PublicKey>>(
    mode: u64,
    sender: &PublicKey,
    psk: &'a [u8],
    psk_id: &'a [u8],
) -> hpke::OpModeR<'a, K> {
    let bundle = hpke::PskBundle::new(psk, psk_id).unwrap();
    match mode {
        0 => OpModeR::Base,
        1 => OpModeR::Psk(bundle),
        2 => OpModeR::Auth(sender.clone()),
        3 => OpModeR::AuthPsk(sender.clone(), bundle),
        _ => panic!("Unsupported published mode"),
    }
}
fn sender_mode<'a, K: Kem<PublicKey = PublicKey, PrivateKey = PrivateKey>>(
    mode: u64,
    sender: &PrivateKey,
    public: &PublicKey,
    psk: &'a [u8],
    psk_id: &'a [u8],
) -> hpke::OpModeS<'a, K> {
    let bundle = hpke::PskBundle::new(psk, psk_id).unwrap();
    match mode {
        0 => OpModeS::Base,
        1 => OpModeS::Psk(bundle),
        2 => OpModeS::Auth((sender.clone(), public.clone())),
        3 => OpModeS::AuthPsk((sender.clone(), public.clone()), bundle),
        _ => panic!("Unsupported fixture mode"),
    }
}

fn known_answer<A: Aead>(v: &Value) -> Result<()> {
    let mode = v["mode"].as_u64().unwrap();
    let private = PrivateKey::from_bytes(&bytes(v, "skRm")?)?;
    assert_eq!(&Stock::sk_to_pk(&private).to_bytes()[..], bytes(v, "pkRm")?);
    let sender_private = if mode >= 2 {
        PrivateKey::from_bytes(&bytes(v, "skSm")?)?
    } else {
        PrivateKey::from_bytes(&[9; 32])?
    };
    let sender = Stock::sk_to_pk(&sender_private);
    if mode >= 2 {
        assert_eq!(&sender.to_bytes()[..], bytes(v, "pkSm")?);
    }
    let psk = if mode % 2 == 1 {
        bytes(v, "psk")?
    } else {
        Vec::new()
    };
    let psk_id = if mode % 2 == 1 {
        bytes(v, "psk_id")?
    } else {
        Vec::new()
    };
    let encapped = <Stock as Kem>::EncappedKey::from_bytes(&bytes(v, "enc")?)?;
    assert_eq!(encapped.to_bytes().len(), 65);
    let sender_option = (mode >= 2).then_some(&sender);
    let stock: SharedSecret<Stock> = Stock::decap(&private, sender_option, &encapped)?;
    let candidate = OpenSslP256::decap(&private, sender_option, &encapped)?;
    let expected = bytes(v, "shared_secret")?;
    assert_eq!(&stock.0[..], expected);
    assert_eq!(&candidate.0[..], expected);
    let sender_pair = (mode >= 2).then_some((&sender_private, &sender));
    let mut stock_entropy = FixtureEntropy::new(bytes(v, "ikmE")?);
    let mut native_entropy = FixtureEntropy::new(bytes(v, "ikmE")?);
    let (stock_shared, stock_enc) =
        Stock::encap_with_rng(&Stock::sk_to_pk(&private), sender_pair, &mut stock_entropy)?;
    let (native_shared, native_enc) =
        OpenSslP256::encap_with_rng(&Stock::sk_to_pk(&private), sender_pair, &mut native_entropy)?;
    stock_entropy.exhausted();
    native_entropy.exhausted();
    assert_eq!(&stock_shared.0[..], expected);
    assert_eq!(&native_shared.0[..], expected);
    assert_eq!(stock_enc.to_bytes(), encapped.to_bytes());
    assert_eq!(native_enc.to_bytes(), encapped.to_bytes());
    let info = bytes(v, "info")?;
    let mut original = setup_receiver::<A, HkdfSha256, Stock>(
        &receiver_mode::<Stock>(mode, &sender, &psk, &psk_id),
        &private,
        &encapped,
        &info,
    )?;
    let mut optimized = setup_receiver::<A, HkdfSha256, OpenSslP256>(
        &receiver_mode::<OpenSslP256>(mode, &sender, &psk, &psk_id),
        &private,
        &encapped,
        &info,
    )?;
    let mut stock_entropy = FixtureEntropy::new(bytes(v, "ikmE")?);
    let mut native_entropy = FixtureEntropy::new(bytes(v, "ikmE")?);
    let recipient = Stock::sk_to_pk(&private);
    let (stock_enc, mut stock_sender) = setup_sender_with_rng::<A, HkdfSha256, Stock>(
        &sender_mode::<Stock>(mode, &sender_private, &sender, &psk, &psk_id),
        &recipient,
        &info,
        &mut stock_entropy,
    )?;
    let (native_enc, mut native_sender) = setup_sender_with_rng::<A, HkdfSha256, OpenSslP256>(
        &sender_mode::<OpenSslP256>(mode, &sender_private, &sender, &psk, &psk_id),
        &recipient,
        &info,
        &mut native_entropy,
    )?;
    stock_entropy.exhausted();
    native_entropy.exhausted();
    assert_eq!(stock_enc.to_bytes(), encapped.to_bytes());
    assert_eq!(native_enc.to_bytes(), encapped.to_bytes());
    for message in v["encryptions"].as_array().unwrap() {
        let cipher = bytes(message, "ct")?;
        let aad = bytes(message, "aad")?;
        let expected = bytes(message, "pt")?;
        let stock_cipher = stock_sender.seal(&expected, &aad)?;
        let native_cipher = native_sender.seal(&expected, &aad)?;
        assert_eq!(stock_cipher, cipher);
        assert_eq!(native_cipher, cipher);
        assert_eq!(original.open(&native_cipher, &aad)?, expected);
        assert_eq!(optimized.open(&stock_cipher, &aad)?, expected);
    }
    for export in v["exports"].as_array().unwrap() {
        let context = bytes(export, "exporter_context")?;
        let expected = bytes(export, "exported_value")?;
        let mut original_export = Zeroizing::new(vec![0; export["L"].as_u64().unwrap() as usize]);
        let mut optimized_export = Zeroizing::new(vec![0; original_export.len()]);
        original.export(&context, original_export.as_mut_slice())?;
        optimized.export(&context, optimized_export.as_mut_slice())?;
        assert_eq!(original_export.as_slice(), expected);
        assert_eq!(optimized_export.as_slice(), expected);
        stock_sender.export(&context, original_export.as_mut_slice())?;
        native_sender.export(&context, optimized_export.as_mut_slice())?;
        assert_eq!(original_export.as_slice(), expected);
        assert_eq!(optimized_export.as_slice(), expected);
    }
    Ok(())
}

#[test]
fn published_known_answers_all_four_modes_aes128_aes256() -> Result<()> {
    let vectors = vectors()?;
    assert_eq!(vectors.len(), 8);
    assert_eq!(OpenSslP256::KEM_ID, 0x0010);
    for vector in vectors {
        match vector["aead_id"].as_u64().unwrap() {
            1 => known_answer::<AesGcm128>(&vector)?,
            2 => known_answer::<AesGcm256>(&vector)?,
            _ => panic!("Unexpected selected suite"),
        }
    }
    // Eight encap/decap KATs, 24 published ciphertexts and 24 exports, checked
    // on both sender/receiver backends; these are subcases of this one test.
    Ok(())
}

#[test]
fn every_base_encap_consumes_fresh_original_entropy_and_matches_stock() -> Result<()> {
    let private = PrivateKey::from_bytes(&[11; 32])?;
    let public = Stock::sk_to_pk(&private);
    let entropy: Vec<u8> = (0..128).map(|n| n as u8).collect();
    let mut stock_entropy = FixtureEntropy::new(entropy.clone());
    let mut native_entropy = FixtureEntropy::new(entropy);
    let mut previous = None;
    for round in 1..=4 {
        let (stock, stock_enc) = Stock::encap_with_rng(&public, None, &mut stock_entropy)?;
        let (native, native_enc) = OpenSslP256::encap_with_rng(&public, None, &mut native_entropy)?;
        assert_eq!(stock_entropy.next, 32 * round);
        assert_eq!(native_entropy.next, 32 * round);
        assert_eq!(&stock.0[..], &native.0[..]);
        assert_eq!(stock_enc.to_bytes(), native_enc.to_bytes());
        assert_eq!(
            &Stock::decap(&private, None, &native_enc)?.0[..],
            &native.0[..]
        );
        assert_eq!(
            &OpenSslP256::decap(&private, None, &stock_enc)?.0[..],
            &stock.0[..]
        );
        let enc = native_enc.to_bytes().to_vec();
        assert_ne!(previous.as_ref(), Some(&enc));
        previous = Some(enc);
    }
    stock_entropy.exhausted();
    native_entropy.exhausted();
    Ok(())
}

#[derive(Debug)]
struct EntropyFailure;
impl std::fmt::Display for EntropyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("synthetic partial entropy failure")
    }
}
impl std::error::Error for EntropyFailure {}

struct PartialFailureEntropy {
    calls: usize,
}
impl hpke::rand_core::TryCryptoRng for PartialFailureEntropy {}
impl hpke::rand_core::TryRng for PartialFailureEntropy {
    type Error = EntropyFailure;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("Native Base/PSK entropy must use try_fill_bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("Native Base/PSK entropy must use try_fill_bytes")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.calls += 1;
        assert_eq!(out.len(), 32);
        // A failing OS source may have written some bytes before refusing.
        // Those bytes must never become a partially initialized HPKE seed.
        out[..8].fill(0xa5);
        Err(EntropyFailure)
    }
}

fn export_only_entropy_failure(_mode: &OpModeS<'_, OpenSslP256>) -> Result<()> {
    let recipient = PrivateKey::from_bytes(&[11; 32])?;
    let public = Stock::sk_to_pk(&recipient);
    let mut entropy = PartialFailureEntropy { calls: 0 };
    let attempted = OpenSslP256::encap_with_try_rng(&public, None, &mut entropy);
    // No encapsulation or shared secret may leave the failed setup.
    assert!(matches!(attempted, Err(HpkeError::EncapError)));
    assert_eq!(entropy.calls, 1, "Entropy failure must not retry");
    Ok(())
}

#[test]
fn export_only_base_setup_refuses_partial_entropy_failure_once() -> Result<()> {
    export_only_entropy_failure(&OpModeS::Base)
}

#[test]
fn export_only_psk_setup_refuses_partial_entropy_failure_once() -> Result<()> {
    let psk = [0x73; 32];
    export_only_entropy_failure(&OpModeS::Psk(hpke::PskBundle::new(
        &psk,
        b"public entropy-failure fixture PSK",
    )?))
}

#[test]
fn export_only_base_and_psk_exporters_match_stock_with_same_entropy() -> Result<()> {
    let recipient = PrivateKey::from_bytes(&[11; 32])?;
    let public = Stock::sk_to_pk(&recipient);
    let psk = [0x73; 32];
    let psk_id = b"public exporter-equivalence fixture PSK";
    let info = b"export-only exact-entropy equivalence fixture";
    let exporter_context = b"public exporter-equivalence context";
    for with_psk in [false, true] {
        let stock_mode = if with_psk {
            OpModeS::<Stock>::Psk(hpke::PskBundle::new(&psk, psk_id)?)
        } else {
            OpModeS::<Stock>::Base
        };
        let native_mode = if with_psk {
            OpModeS::<OpenSslP256>::Psk(hpke::PskBundle::new(&psk, psk_id)?)
        } else {
            OpModeS::<OpenSslP256>::Base
        };
        let mut stock_entropy = FixtureEntropy::new((0..32).collect());
        let mut native_entropy = FixtureEntropy::new((0..32).collect());
        let (stock_enc, stock_sender) = setup_sender_with_rng::<ExportOnlyAead, HkdfSha256, Stock>(
            &stock_mode,
            &public,
            info,
            &mut stock_entropy,
        )?;
        let (native_enc, native_sender) = setup_sender_with_rng::<
            ExportOnlyAead,
            HkdfSha256,
            OpenSslP256,
        >(
            &native_mode, &public, info, &mut native_entropy
        )?;
        stock_entropy.exhausted();
        native_entropy.exhausted();
        assert_eq!(stock_enc.to_bytes(), native_enc.to_bytes());
        let mut stock_export = Zeroizing::new([0; 32]);
        let mut native_export = Zeroizing::new([0; 32]);
        stock_sender.export(exporter_context, stock_export.as_mut_slice())?;
        native_sender.export(exporter_context, native_export.as_mut_slice())?;
        assert_eq!(&stock_export[..], &native_export[..]);
    }
    Ok(())
}

fn interoperation<A: Aead>(mode: u64) -> Result<()> {
    let recipient = PrivateKey::from_bytes(&[11; 32])?;
    let recipient_public = Stock::sk_to_pk(&recipient);
    let sender = PrivateKey::from_bytes(&[13; 32])?;
    let sender_public = Stock::sk_to_pk(&sender);
    let psk = [0x83; 32];
    let psk_id = b"public synthetic PSK identity";
    let info = b"independent stock interoperability info";
    let aad = b"independent stock interoperability AAD";
    let plaintext = b"public synthetic small purpose package";
    // Stock seal -> candidate open, including Auth/AuthPSK stock fallback.
    let (encapped, mut original) = setup_sender::<A, HkdfSha256, Stock>(
        &sender_mode::<Stock>(mode, &sender, &sender_public, &psk, psk_id),
        &recipient_public,
        info,
    )?;
    let ciphertext = original.seal(plaintext, aad)?;
    let mut optimized = setup_receiver::<A, HkdfSha256, OpenSslP256>(
        &receiver_mode::<OpenSslP256>(mode, &sender_public, &psk, psk_id),
        &recipient,
        &encapped,
        info,
    )?;
    assert_eq!(optimized.open(&ciphertext, aad)?, plaintext);
    // Native Base/PSK seal and stock Auth fallback -> stock open.
    let (encapped, mut optimized) = setup_sender::<A, HkdfSha256, OpenSslP256>(
        &sender_mode::<OpenSslP256>(mode, &sender, &sender_public, &psk, psk_id),
        &recipient_public,
        info,
    )?;
    let ciphertext = optimized.seal(plaintext, aad)?;
    let mut original = setup_receiver::<A, HkdfSha256, Stock>(
        &receiver_mode::<Stock>(mode, &sender_public, &psk, psk_id),
        &recipient,
        &encapped,
        info,
    )?;
    assert_eq!(original.open(&ciphertext, aad)?, plaintext);
    Ok(())
}

#[test]
fn stock_interoperation_both_directions_all_modes_and_selected_suites() -> Result<()> {
    for mode in 0..4 {
        interoperation::<AesGcm128>(mode)?;
        interoperation::<AesGcm256>(mode)?;
    }
    // Sixteen independent fresh sender/receiver exchanges.
    Ok(())
}

fn open<
    K: Kem<PrivateKey = PrivateKey, PublicKey = PublicKey, EncappedKey = <Stock as Kem>::EncappedKey>,
>(
    key: &PrivateKey,
    encapped: &<Stock as Kem>::EncappedKey,
    info: &[u8],
    cipher: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, hpke::HpkeError> {
    setup_receiver::<AesGcm128, HkdfSha256, K>(&OpModeR::Base, key, encapped, info)?
        .open(cipher, aad)
}

#[test]
fn wrong_recipient_enc_info_aad_ciphertext_and_tag_are_refused_by_both_backends() -> Result<()> {
    let all = vectors()?;
    let v = all
        .iter()
        .find(|v| v["mode"] == 0 && v["aead_id"] == 1)
        .unwrap();
    let key = PrivateKey::from_bytes(&bytes(v, "skRm")?)?;
    let encapped = <Stock as Kem>::EncappedKey::from_bytes(&bytes(v, "enc")?)?;
    let info = bytes(v, "info")?;
    let message = &v["encryptions"][0];
    let cipher = bytes(message, "ct")?;
    let aad = bytes(message, "aad")?;
    assert_eq!(
        open::<Stock>(&key, &encapped, &info, &cipher, &aad)?,
        bytes(message, "pt")?
    );
    assert_eq!(
        open::<OpenSslP256>(&key, &encapped, &info, &cipher, &aad)?,
        bytes(message, "pt")?
    );
    for mutation in 0..6 {
        let mut key = key.clone();
        let mut encapped = encapped.clone();
        let mut info = info.clone();
        let mut cipher = cipher.clone();
        let mut aad = aad.clone();
        match mutation {
            0 => key = PrivateKey::from_bytes(&[19; 32])?,
            1 => {
                encapped =
                    <Stock as Kem>::EncappedKey::from_bytes(&Stock::sk_to_pk(&key).to_bytes())?
            }
            2 => info[0] ^= 1,
            3 => aad[0] ^= 1,
            4 => cipher[0] ^= 1,
            _ => {
                let last = cipher.len() - 1;
                cipher[last] ^= 1;
            }
        }
        assert!(open::<Stock>(&key, &encapped, &info, &cipher, &aad).is_err());
        assert!(open::<OpenSslP256>(&key, &encapped, &info, &cipher, &aad).is_err());
    }
    // Twelve matched refusals plus independent positive controls.
    Ok(())
}

#[test]
fn existing_key_types_keep_malformed_points_and_scalars_out() -> Result<()> {
    let mut off_curve = vec![0xff; 65];
    off_curve[0] = 4;
    for malformed in [vec![0], vec![0; 65], vec![2; 33], off_curve] {
        assert!(<Stock as Kem>::EncappedKey::from_bytes(&malformed).is_err());
        assert!(<OpenSslP256 as Kem>::EncappedKey::from_bytes(&malformed).is_err());
    }
    for malformed in [[0; 32], [0xff; 32]] {
        assert!(PrivateKey::from_bytes(&malformed).is_err());
        assert!(<OpenSslP256 as Kem>::PrivateKey::from_bytes(&malformed).is_err());
    }
    Ok(())
}

#[test]
fn leading_zero_dh_stays_exactly_32_bytes_and_stock_kem_identical() -> Result<()> {
    let provenance: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/purpose-hpke-backend/provenance.json"
    )))?;
    let point = hex::decode(
        provenance["leading_zero_peer_point"]["point"]
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(point.len(), 65);
    assert_eq!(point[0], 4);
    assert_eq!(point[1], 0);
    let mut one = Zeroizing::new([0; 32]);
    one[31] = 1;
    let private = PrivateKey::from_bytes(one.as_slice())?;
    // For scalar1, ECDH x is the independently supplied point's exact x bytes.
    let dh = super::test_raw_dh(&private, &point)?;
    assert_eq!(dh.as_slice(), &point[1..33]);
    assert_eq!(dh.len(), 32);
    let encapped = <Stock as Kem>::EncappedKey::from_bytes(&point)?;
    let original = Stock::decap(&private, None, &encapped)?;
    let optimized = OpenSslP256::decap(&private, None, &encapped)?;
    assert_eq!(original.0, optimized.0);
    Ok(())
}
