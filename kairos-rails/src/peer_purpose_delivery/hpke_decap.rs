//! Private Base/PSK P-256 backend: fallible 32-byte ephemeral entropy followed
//! by stock RFC9180 DeriveKeyPair, key schedule, AEAD and wire types.
//! Auth/AuthPSK retain stock encapsulation and its infallible RNG behavior.
use anyhow::{ensure, Result};
use hpke::{
    kdf::{HkdfSha256, Kdf},
    kem::{DhP256HkdfSha256 as Stock, SharedSecret},
    rand_core::{CryptoRng, TryCryptoRng, TryRng},
    Deserializable, HpkeError, Kem, Serializable,
};
use openssl::{
    bn::{BigNum, BigNumContext},
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{PKey, Private},
};
use zeroize::Zeroizing;

pub struct OpenSslP256;

// The safe openssl BigNum wrapper frees with BN_free. Clear the local scalar on
// every return/error first; new_secure also requests secure-cleared storage.
// ECKey/PKey own secret copies are cleared by OpenSSL's EC_KEY_free.
struct PrivateScalar(BigNum);
impl Drop for PrivateScalar {
    fn drop(&mut self) {
        self.0.clear();
    }
}

fn private_key(secret: &<Stock as Kem>::PrivateKey) -> Result<(PKey<Private>, [u8; 65])> {
    let mut raw = Zeroizing::new([0; 32]);
    secret.write_exact(raw.as_mut_slice());
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut context = BigNumContext::new_secure()?;
    let mut scalar = PrivateScalar(BigNum::new_secure()?);
    scalar.0.copy_from_slice(raw.as_slice())?;
    scalar.0.set_const_time();
    let mut public = EcPoint::new(&group)?;
    public.mul_generator2(&group, &scalar.0, &mut context)?;
    let encoded = public.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    ensure!(
        encoded.len() == 65 && encoded[0] == 4,
        "Invalid recipient point"
    );
    let mut public_bytes = [0; 65];
    public_bytes.copy_from_slice(&encoded);
    let pair = EcKey::from_private_components(&group, &scalar.0, &public)?;
    pair.check_key()?;
    ensure!(
        pair.private_key().is_const_time(),
        "Private key lacks constant-time flag"
    );
    Ok((PKey::from_ec_key(pair)?, public_bytes))
}

fn dh(private: &PKey<Private>, encoded: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        encoded.len() == 65 && encoded[0] == 4,
        "Invalid peer point length or form"
    );
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut context = BigNumContext::new_secure()?;
    let public = EcPoint::from_bytes(&group, encoded, &mut context)?;
    ensure!(
        !public.is_infinity(&group) && public.is_on_curve(&group, &mut context)?,
        "Invalid peer point"
    );
    ensure!(
        public.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)? == encoded,
        "Noncanonical peer point"
    );
    let peer = EcKey::from_public_key(&group, &public)?;
    peer.check_key()?;
    let peer = PKey::from_ec_key(peer)?;
    let mut deriver = Deriver::new(private)?;
    deriver.set_peer(&peer)?;
    ensure!(deriver.len()? == 32, "Unexpected P-256 DH length");
    let mut shared = Zeroizing::new([0; 32]);
    ensure!(
        deriver.derive(shared.as_mut_slice())? == 32,
        "Truncated P-256 DH result"
    );
    Ok(shared)
}

fn copied_shared(secret: SharedSecret<Stock>) -> SharedSecret<OpenSslP256> {
    let mut result = SharedSecret::<OpenSslP256>::default();
    result.0.copy_from_slice(&secret.0[..]);
    result
}

impl OpenSslP256 {
    /// Fallible-entropy Base/PSK encapsulation: refuses even partial OS entropy
    /// failure cleanly without panicking before deriving any ephemeral scalar.
    pub(crate) fn encap_with_try_rng<R: TryCryptoRng + TryRng>(
        recipient: &<Self as Kem>::PublicKey,
        sender: Option<(&<Self as Kem>::PrivateKey, &<Self as Kem>::PublicKey)>,
        rng: &mut R,
    ) -> Result<(SharedSecret<Self>, <Self as Kem>::EncappedKey), HpkeError> {
        if sender.is_some() {
            let mut ikm = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(ikm.as_mut_slice())
                .map_err(|_| HpkeError::EncapError)?;
            return Self::encap_from_ikm(recipient, sender, ikm.as_slice());
        }
        // Preserve the library's exact 32-byte IKM and DeriveKeyPair path,
        // refusing even a partial entropy fill before deriving any key.
        let mut ikm = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(ikm.as_mut_slice())
            .map_err(|_| HpkeError::EncapError)?;
        Self::encap_from_ikm(recipient, None, ikm.as_slice())
    }

    fn encap_from_ikm(
        recipient: &<Self as Kem>::PublicKey,
        sender: Option<(&<Self as Kem>::PrivateKey, &<Self as Kem>::PublicKey)>,
        ikm: &[u8],
    ) -> Result<(SharedSecret<Self>, <Self as Kem>::EncappedKey), HpkeError> {
        if sender.is_some() {
            struct FixedSeed<'a>(&'a [u8]);
            impl hpke::rand_core::TryRng for FixedSeed<'_> {
                type Error = core::convert::Infallible;
                fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                    unreachable!("HPKE Auth encap reads 32-byte seed via fill_bytes")
                }
                fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                    unreachable!("HPKE Auth encap reads 32-byte seed via fill_bytes")
                }
                fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                    dst.copy_from_slice(&self.0[..dst.len()]);
                    Ok(())
                }
            }
            impl hpke::rand_core::TryCryptoRng for FixedSeed<'_> {}
            let mut fixed = FixedSeed(ikm);
            return Stock::encap_with_rng(recipient, sender, &mut fixed)
                .map(|(secret, encapped)| (copied_shared(secret), encapped));
        }
        // Stock encap also discards this first computed public key.
        let (ephemeral, _) = Stock::derive_keypair(ikm);
        (|| -> Result<(SharedSecret<Self>, <Self as Kem>::EncappedKey)> {
            // Every OpenSSL secret object is local to this one operation.
            let (private, ephemeral_public) = private_key(&ephemeral)?;
            let recipient_public = recipient.to_bytes();
            let shared = dh(&private, &recipient_public[..])?;
            let mut kem_context = [0; 130];
            kem_context[..65].copy_from_slice(&ephemeral_public);
            kem_context[65..].copy_from_slice(&recipient_public[..]);
            let mut result = SharedSecret::<Self>::default();
            <HkdfSha256 as Kdf>::extract_and_expand(
                shared.as_slice(),
                b"KEM\x00\x10",
                &kem_context,
                &mut result.0[..],
            )
            .map_err(|_| anyhow::anyhow!("HPKE shared-secret expansion failed"))?;
            let encapped = <Self as Kem>::EncappedKey::from_bytes(&ephemeral_public)?;
            Ok((result, encapped))
        })()
        .map_err(|_| HpkeError::EncapError)
    }
}

impl Kem for OpenSslP256 {
    type PublicKey = <Stock as Kem>::PublicKey;
    type PrivateKey = <Stock as Kem>::PrivateKey;
    type EncappedKey = <Stock as Kem>::EncappedKey;
    type NSecret = <Stock as Kem>::NSecret;
    const KEM_ID: u16 = Stock::KEM_ID;

    fn sk_to_pk(secret: &Self::PrivateKey) -> Self::PublicKey {
        Stock::sk_to_pk(secret)
    }
    fn derive_keypair(ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        Stock::derive_keypair(ikm)
    }
    fn encap(
        recipient: &Self::PublicKey,
        sender: Option<(&Self::PrivateKey, &Self::PublicKey)>,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        Self::encap_with_try_rng(recipient, sender, &mut getrandom::SysRng)
    }
    fn encap_with_rng(
        recipient: &Self::PublicKey,
        sender: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        rng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        // Auth modes retain the original complete stock implementation.
        if sender.is_some() {
            return Stock::encap_with_rng(recipient, sender, rng)
                .map(|(secret, encapped)| (copied_shared(secret), encapped));
        }
        Self::encap_with_try_rng(recipient, None, rng)
    }
    fn decap(
        recipient: &Self::PrivateKey,
        sender: Option<&Self::PublicKey>,
        encapped: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        // Preserve the complete generic trait contract without implementing a
        // second AuthDecap: Auth and AuthPSK use unchanged stock code.
        if sender.is_some() {
            return Stock::decap(recipient, sender, encapped).map(copied_shared);
        }
        (|| -> Result<SharedSecret<Self>> {
            let (private, recipient_public) = private_key(recipient)?;
            let enc = encapped.to_bytes();
            let dh = dh(&private, &enc[..])?;
            let mut kem_context = [0; 130];
            kem_context[..65].copy_from_slice(&enc[..]);
            kem_context[65..].copy_from_slice(&recipient_public);
            let mut result = SharedSecret::<Self>::default();
            // Existing library's exact RFC9180 ExtractAndExpand; the entire
            // HPKE key schedule, AEAD, nonce/sequence and errors remain stock.
            <HkdfSha256 as Kdf>::extract_and_expand(
                dh.as_slice(),
                b"KEM\x00\x10",
                &kem_context,
                &mut result.0[..],
            )
            .map_err(|_| anyhow::anyhow!("HPKE shared-secret expansion failed"))?;
            Ok(result)
        })()
        .map_err(|_| HpkeError::DecapError)
    }
}

#[cfg(test)]
pub(super) fn test_raw_dh(
    secret: &<Stock as Kem>::PrivateKey,
    peer: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let (private, _) = private_key(secret)?;
    dh(&private, peer)
}

#[cfg(test)]
#[path = "hpke_decap_tests.rs"]
mod tests;
