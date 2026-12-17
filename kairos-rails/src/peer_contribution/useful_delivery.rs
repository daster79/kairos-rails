//! Exact requested-content fulfillment, not a network-route or global utility proof.
//! Three distinct selected keys represent roles, not independent people/operators.
//! The recipient checks actual bounded bytes before explicitly accepting them.
use crate::{
    peer_chronos::object,
    peer_governance::{Digest, PublicKey, Signature, TorrentHash},
    peer_private_file::PrivateFile,
    peer_turns::{Scope, MAX_VALUE},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub mod coalesced;

pub const MAX_USEFUL_DELIVERY_BYTES: usize = 16 * 1024;
pub const MAX_DELIVERY_PROOF_BYTES: usize = 32 * 1024;
const MAX_LIFETIME_MS: u64 = 300_000;

fn sign<T: Serialize>(domain: &[u8], value: &T, key: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = key.sign(&signed_bytes(domain, value)?);
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()))
}
fn signed_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(value)?);
    ensure!(
        bytes.len() <= 4096,
        "Delivery claims exceed bounded contract"
    );
    Ok(bytes)
}
fn verify<T: Serialize>(
    domain: &[u8],
    value: &T,
    signature: &Signature,
    key: &PublicKey,
) -> Result<()> {
    VerifyingKey::from_sec1_bytes(&hex::decode(key.as_str())?)?
        .verify(
            &signed_bytes(domain, value)?,
            &EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?,
        )
        .context("Invalid selected delivery-role signature")
}

/// These pins are independently selected before reading an incoming proof.
/// Release is receipt metadata; this type grants no release/execution approval.
pub struct DeliverySelection {
    scope: Scope,
    recipient: PublicKey,
    release: Digest,
    torrent: TorrentHash,
    content: Digest,
    bytes: u64,
}
impl DeliverySelection {
    pub fn new(
        scope: Scope,
        recipient: PublicKey,
        release: Digest,
        torrent: TorrentHash,
        content: Digest,
        bytes: u64,
    ) -> Result<Self> {
        scope.validate()?;
        ensure!(
            scope.member != scope.issuer && recipient != scope.member && recipient != scope.issuer,
            "Delivery requires three distinct independently selected role keys"
        );
        ensure!(
            (1..=MAX_USEFUL_DELIVERY_BYTES as u64).contains(&bytes),
            "Requested delivery exceeds bounded positive bytes"
        );
        Ok(Self {
            scope,
            recipient,
            release,
            torrent,
            content,
            bytes,
        })
    }
    fn check(&self, request: &SignedDeliveryRequest, at_ms: u64) -> Result<()> {
        request.check(&self.scope, at_ms)?;
        let c = &request.claims;
        ensure!(
            c.recipient == self.recipient
                && c.release == self.release
                && c.torrent == self.torrent
                && c.content == self.content
                && c.bytes == self.bytes,
            "Delivery differs from independently selected request pins"
        );
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestClaims {
    version: u8,
    account_scope: Digest,
    provider: PublicKey,
    recipient: PublicKey,
    release: Digest,
    torrent: TorrentHash,
    nonce: Digest,
    content: Digest,
    bytes: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDeliveryRequest {
    #[serde(deserialize_with = "object")]
    claims: RequestClaims,
    signature: Signature,
}
impl SignedDeliveryRequest {
    pub fn issue(
        selection: &DeliverySelection,
        nonce: Digest,
        issued_at_ms: u64,
        expires_at_ms: u64,
        recipient: &SigningKey,
    ) -> Result<Self> {
        ensure!(
            PublicKey::from_signing_key(recipient) == selection.recipient,
            "Request signer differs from selected recipient"
        );
        let claims = RequestClaims {
            version: 1,
            account_scope: selection.scope.id()?,
            provider: selection.scope.member.clone(),
            recipient: selection.recipient.clone(),
            release: selection.release.clone(),
            torrent: selection.torrent.clone(),
            nonce,
            content: selection.content.clone(),
            bytes: selection.bytes,
            issued_at_ms,
            expires_at_ms,
        };
        let signature = sign(b"kairos-useful-delivery-request-v1\0", &claims, recipient)?;
        let request = Self { claims, signature };
        selection.check(&request, issued_at_ms)?;
        Ok(request)
    }
    pub fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(signed_bytes(
            b"kairos-useful-delivery-request-id-v1\0",
            &self.claims,
        )?))
    }
    fn check(&self, scope: &Scope, at_ms: u64) -> Result<()> {
        scope.validate()?;
        let c = &self.claims;
        ensure!(
            c.version == 1
                && c.account_scope == scope.id()?
                && c.provider == scope.member
                && c.provider != scope.issuer
                && c.recipient != c.provider
                && c.recipient != scope.issuer,
            "Delivery request differs from selected account and distinct roles"
        );
        ensure!(
            (1..=MAX_USEFUL_DELIVERY_BYTES as u64).contains(&c.bytes)
                && c.issued_at_ms <= at_ms
                && at_ms < c.expires_at_ms
                && c.expires_at_ms <= MAX_VALUE
                && c.expires_at_ms - c.issued_at_ms <= MAX_LIFETIME_MS
                && c.expires_at_ms <= scope.policy.window_end(c.issued_at_ms)?
                && scope.policy.window_start(c.issued_at_ms)?
                    == scope.policy.window_start(at_ms)?,
            "Delivery request is oversized, stale or outside its original bounded window"
        );
        verify(
            b"kairos-useful-delivery-request-v1\0",
            c,
            &self.signature,
            &c.recipient,
        )
    }
    fn event(&self) -> Result<Digest> {
        // Event identity survives re-signing or changing time/content labels for
        // one nonce. It is not a content ID that can be reused as a second job.
        Ok(Digest::hash(signed_bytes(
            b"kairos-useful-delivery-event-v1\0",
            &(
                &self.claims.account_scope,
                &self.claims.provider,
                &self.claims.recipient,
                &self.claims.nonce,
            ),
        )?))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseClaims {
    request: Digest,
    provider: PublicKey,
    content: Digest,
    bytes: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDeliveryResponse {
    #[serde(deserialize_with = "object")]
    claims: ResponseClaims,
    signature: Signature,
}
impl SignedDeliveryResponse {
    pub fn issue(
        selection: &DeliverySelection,
        request: &SignedDeliveryRequest,
        bytes: &[u8],
        provider: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        selection.check(request, at_ms)?;
        ensure!(
            PublicKey::from_signing_key(provider) == selection.scope.member,
            "Delivery response signer differs from selected provider"
        );
        check_content(request, bytes)?;
        let claims = ResponseClaims {
            request: request.id()?,
            provider: selection.scope.member.clone(),
            content: Digest::hash(bytes),
            bytes: bytes.len() as u64,
        };
        Ok(Self {
            signature: sign(b"kairos-useful-delivery-response-v1\0", &claims, provider)?,
            claims,
        })
    }
    fn id(&self) -> Result<Digest> {
        Ok(Digest::hash(signed_bytes(
            b"kairos-useful-delivery-response-id-v1\0",
            &self.claims,
        )?))
    }
    fn check(&self, request: &SignedDeliveryRequest) -> Result<()> {
        let c = &self.claims;
        ensure!(
            c.request == request.id()?
                && c.provider == request.claims.provider
                && c.content == request.claims.content
                && c.bytes == request.claims.bytes,
            "Delivery response differs from exact requested object"
        );
        verify(
            b"kairos-useful-delivery-response-v1\0",
            c,
            &self.signature,
            &c.provider,
        )
    }
}
fn check_content(request: &SignedDeliveryRequest, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_USEFUL_DELIVERY_BYTES
            && bytes.len() as u64 == request.claims.bytes
            && Digest::hash(bytes) == request.claims.content,
        "Actual received bytes do not fulfill exact selected request"
    );
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptanceClaims {
    request: Digest,
    response: Digest,
    accepted_at_ms: u64,
}
/// Complete bounded original proof. Parsing is not verification or approval.
/// Contains the actual received bytes; callers must retain it privately.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProof {
    version: u8,
    #[serde(deserialize_with = "object")]
    request: SignedDeliveryRequest,
    #[serde(deserialize_with = "object")]
    response: SignedDeliveryResponse,
    received_bytes: String,
    #[serde(deserialize_with = "object")]
    acceptance: AcceptanceClaims,
    recipient_signature: Signature,
}
impl DeliveryProof {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(self.version == 1, "Unsupported useful delivery proof");
        self.bytes()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_DELIVERY_PROOF_BYTES,
            "Delivery proof exceeds bounded envelope"
        );
        Ok(bytes)
    }
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_DELIVERY_PROOF_BYTES && bytes.first() == Some(&b'{'),
            "Delivery proof requires bounded canonical object"
        );
        let proof: Self = serde_json::from_slice(bytes)?;
        ensure!(
            proof.canonical_bytes()? == bytes,
            "Noncanonical delivery proof"
        );
        Ok(proof)
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.received_bytes.len() <= MAX_USEFUL_DELIVERY_BYTES.div_ceil(3) * 4,
            "Encoded delivery bytes exceed bound"
        );
        let bytes = URL_SAFE_NO_PAD.decode(&self.received_bytes)?;
        ensure!(
            bytes.len() <= MAX_USEFUL_DELIVERY_BYTES
                && URL_SAFE_NO_PAD.encode(&bytes) == self.received_bytes,
            "Noncanonical or oversized delivery bytes"
        );
        Ok(bytes)
    }
    pub fn id(&self) -> Result<Digest> {
        let mut bytes = b"kairos-useful-delivery-proof-v1\0".to_vec();
        bytes.extend(self.canonical_bytes()?);
        Ok(Digest::hash(bytes))
    }
    pub(crate) fn check(&self, scope: &Scope, at_ms: u64) -> Result<DeliveryFact> {
        self.canonical_bytes()?;
        self.request.check(scope, at_ms)?;
        self.response.check(&self.request)?;
        check_content(&self.request, &self.bytes()?)?;
        ensure!(
            self.acceptance.request == self.request.id()?
                && self.acceptance.response == self.response.id()?
                && self.request.claims.issued_at_ms <= self.acceptance.accepted_at_ms
                && self.acceptance.accepted_at_ms <= at_ms
                && self.acceptance.accepted_at_ms < self.request.claims.expires_at_ms,
            "Recipient acceptance differs from actual requested delivery or time"
        );
        verify(
            b"kairos-useful-delivery-acceptance-v1\0",
            &self.acceptance,
            &self.recipient_signature,
            &self.request.claims.recipient,
        )?;
        Ok(DeliveryFact {
            event: self.request.event()?,
            bytes: self.request.claims.bytes,
            release: self.request.claims.release.clone(),
            torrent: self.request.claims.torrent.clone(),
            accepted_at_ms: self.acceptance.accepted_at_ms,
        })
    }
}
pub(crate) struct DeliveryFact {
    pub event: Digest,
    pub bytes: u64,
    pub release: Digest,
    pub torrent: TorrentHash,
    pub accepted_at_ms: u64,
}

/// Checked fulfillment token; no Clone or Deserialize bypasses verification.
/// Completion establishes requested content fulfillment only, not the route,
/// continuous availability, CPU use, independent operators or universal value.
pub struct VerifiedUsefulDelivery {
    proof: DeliveryProof,
}
impl VerifiedUsefulDelivery {
    /// Check a received complete proof against separately selected pins and its
    /// original signed window before the issuer reviews it. Parsing alone is
    /// not verification. This needs no recipient secret and grants no current
    /// execution authority, transport attribution or automatic earning.
    pub fn verify_selected_proof(
        selection: &DeliverySelection,
        proof: DeliveryProof,
        at_ms: u64,
    ) -> Result<Self> {
        selection.check(&proof.request, at_ms)?;
        proof.check(&selection.scope, at_ms)?;
        Ok(Self { proof })
    }

    pub fn accept(
        selection: &DeliverySelection,
        request: &SignedDeliveryRequest,
        response: &SignedDeliveryResponse,
        received_bytes: &[u8],
        recipient: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        selection.check(request, at_ms)?;
        ensure!(
            PublicKey::from_signing_key(recipient) == selection.recipient,
            "Acceptance signer differs from selected recipient"
        );
        response.check(request)?;
        check_content(request, received_bytes)?;
        let acceptance = AcceptanceClaims {
            request: request.id()?,
            response: response.id()?,
            accepted_at_ms: at_ms,
        };
        let proof = DeliveryProof {
            version: 1,
            request: request.clone(),
            response: response.clone(),
            received_bytes: URL_SAFE_NO_PAD.encode(received_bytes),
            recipient_signature: sign(
                b"kairos-useful-delivery-acceptance-v1\0",
                &acceptance,
                recipient,
            )?,
            acceptance,
        };
        proof.check(&selection.scope, at_ms)?;
        Ok(Self { proof })
    }
    /// Accept one already-staged protected ciphertext file under the original
    /// signed request. The caller independently selects the object and role
    /// pins. This checks fulfillment without attributing a transport route.
    pub fn accept_from_private_file(
        selection: &DeliverySelection,
        request: &SignedDeliveryRequest,
        response: &SignedDeliveryResponse,
        received_file: &Path,
        recipient: &SigningKey,
        at_ms: u64,
    ) -> Result<Self> {
        Self::accept_from_private_file_with(
            selection,
            request,
            response,
            received_file,
            recipient,
            at_ms,
            || Ok(()),
        )
    }

    fn accept_from_private_file_with(
        selection: &DeliverySelection,
        request: &SignedDeliveryRequest,
        response: &SignedDeliveryResponse,
        received_file: &Path,
        recipient: &SigningKey,
        at_ms: u64,
        after_acceptance: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let bound = usize::try_from(selection.bytes)?;
        let mut held = PrivateFile::open(received_file, false)?;
        let captured = match held.read_zeroizing(bound) {
            Ok(bytes) => bytes,
            Err(error) => {
                // Observe the retained descriptor again even on bounded-read
                // refusal. A later successful read cannot recover this attempt.
                held.read_zeroizing(bound)?;
                return Err(error);
            }
        };
        let accepted = Self::accept(selection, request, response, &captured, recipient, at_ms);
        let after = after_acceptance();
        let observed = held.read_zeroizing(bound)?;
        ensure!(
            observed.as_slice() == captured.as_slice(),
            "Retained received ciphertext changed during delivery acceptance"
        );
        after?;
        accepted
    }

    /// Export the complete private proof, including received bytes. Another
    /// process must recheck it against its own separately selected pins.
    pub fn into_proof(self) -> DeliveryProof {
        self.proof
    }
}

#[cfg(all(test, unix))]
mod private_file_acceptance_tests {
    use super::*;
    use crate::{
        peer_segmented_library::{tests::Fixture as ArchiveFixture, ENVELOPE_OVERHEAD},
        peer_turns::Policy,
    };
    use std::{fs, path::PathBuf};

    const ACCEPTED_AT: u64 = 1_000;
    const EXPIRES_AT: u64 = 2_000;

    struct Fixture {
        _directory: tempfile::TempDir,
        received_file: PathBuf,
        ciphertext: Vec<u8>,
        recipient: SigningKey,
        selection: DeliverySelection,
        request: SignedDeliveryRequest,
        response: SignedDeliveryResponse,
    }

    impl Fixture {
        fn new(text: &str) -> Result<Self> {
            let fixture = ArchiveFixture::new(0, text)?;
            let archive = fixture.open()?;
            archive.authorize_current(&fixture.checkpoint)?;
            let page =
                archive.verify_page(&fixture.root, &fixture.encrypted_page, &fixture.proof)?;
            let selected = &page.descriptors()[0];
            let provider = SigningKey::from_slice(&[82; 32])?;
            let recipient = SigningKey::from_slice(&[73; 32])?;
            let issuer = SigningKey::from_slice(&[71; 32])?;
            let scope = Scope {
                room: fixture.pin.context.room.clone(),
                member: PublicKey::from_signing_key(&provider),
                issuer: PublicKey::from_signing_key(&issuer),
                policy: Policy::new(0, 3)?,
            };
            let selection = DeliverySelection::new(
                scope,
                PublicKey::from_signing_key(&recipient),
                archive.release_id().clone(),
                fixture.pin.release.torrent_infohash.clone(),
                selected.ciphertext_sha256.clone(),
                u64::from(selected.ciphertext_bytes),
            )?;
            let request = SignedDeliveryRequest::issue(
                &selection,
                Digest::hash("one selected ciphertext delivery"),
                500,
                EXPIRES_AT,
                &recipient,
            )?;
            let response = SignedDeliveryResponse::issue(
                &selection,
                &request,
                &fixture.chunk,
                &provider,
                750,
            )?;

            let directory = tempfile::tempdir()?;
            let received_file = directory.path().canonicalize()?.join("chunk-0.iqs");
            PrivateFile::open(&received_file, true)?
                .write_new(&fixture.chunk, MAX_USEFUL_DELIVERY_BYTES)?;
            Ok(Self {
                _directory: directory,
                received_file,
                ciphertext: fixture.chunk,
                recipient,
                selection,
                request,
                response,
            })
        }

        fn independently_selected(&self, scope: Scope) -> Result<DeliverySelection> {
            DeliverySelection::new(
                scope,
                self.selection.recipient.clone(),
                self.selection.release.clone(),
                self.selection.torrent.clone(),
                self.selection.content.clone(),
                self.selection.bytes,
            )
        }

        fn accept(
            &self,
            selection: &DeliverySelection,
            at_ms: u64,
        ) -> Result<VerifiedUsefulDelivery> {
            VerifiedUsefulDelivery::accept_from_private_file(
                selection,
                &self.request,
                &self.response,
                &self.received_file,
                &self.recipient,
                at_ms,
            )
        }
    }

    #[test]
    fn useful_delivery_private_file_reopens_exact_selected_proof_at_ciphertext_limit() -> Result<()>
    {
        let text = "a".repeat(MAX_USEFUL_DELIVERY_BYTES - ENVELOPE_OVERHEAD);
        let fixture = Fixture::new(&text)?;
        assert_eq!(fixture.ciphertext.len(), MAX_USEFUL_DELIVERY_BYTES);
        let verified = fixture.accept(&fixture.selection, ACCEPTED_AT)?;
        let wire = verified.into_proof().canonical_bytes()?;
        let independently_selected =
            fixture.independently_selected(fixture.selection.scope.clone())?;
        let parsed = DeliveryProof::parse_canonical(&wire)?;
        assert_eq!(parsed.bytes()?, fixture.ciphertext);
        let reverified = VerifiedUsefulDelivery::verify_selected_proof(
            &independently_selected,
            parsed,
            ACCEPTED_AT + 1,
        )?;
        assert_eq!(reverified.into_proof().canonical_bytes()?, wire);

        let mut foreign_scope = fixture.selection.scope.clone();
        foreign_scope.room = "other-segmented-room".into();
        let foreign_selection = fixture.independently_selected(foreign_scope)?;
        assert!(fixture.accept(&foreign_selection, ACCEPTED_AT).is_err());
        assert!(fixture.accept(&fixture.selection, EXPIRES_AT).is_err());
        assert!(VerifiedUsefulDelivery::verify_selected_proof(
            &foreign_selection,
            DeliveryProof::parse_canonical(&wire)?,
            ACCEPTED_AT + 1,
        )
        .is_err());
        assert!(VerifiedUsefulDelivery::verify_selected_proof(
            &independently_selected,
            DeliveryProof::parse_canonical(&wire)?,
            EXPIRES_AT,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn useful_delivery_private_file_refuses_wrong_short_and_oversized_ciphertext() -> Result<()> {
        let fixture = Fixture::new("One small selected encrypted object.")?;
        let mut wrong = fixture.ciphertext.clone();
        wrong[0] ^= 1;
        let mut oversized = fixture.ciphertext.clone();
        oversized.push(0);
        let short = &fixture.ciphertext[..fixture.ciphertext.len() - 1];
        assert!(oversized.len() < MAX_USEFUL_DELIVERY_BYTES);

        for invalid in [wrong.as_slice(), short, oversized.as_slice()] {
            fs::write(&fixture.received_file, invalid)?;
            assert!(fixture.accept(&fixture.selection, ACCEPTED_AT).is_err());
        }
        Ok(())
    }

    #[test]
    fn useful_delivery_private_file_rechecks_changed_bytes_after_acceptance_and_refusal(
    ) -> Result<()> {
        let fixture = Fixture::new("Only the retained exact ciphertext can be accepted.")?;
        let mut changed = fixture.ciphertext.clone();
        changed[0] ^= 1;
        for at_ms in [ACCEPTED_AT, EXPIRES_AT] {
            fs::write(&fixture.received_file, &fixture.ciphertext)?;
            let error = VerifiedUsefulDelivery::accept_from_private_file_with(
                &fixture.selection,
                &fixture.request,
                &fixture.response,
                &fixture.received_file,
                &fixture.recipient,
                at_ms,
                || {
                    fs::write(&fixture.received_file, &changed)?;
                    Ok(())
                },
            )
            .err()
            .context("A changed retained file must fail either outcome")?;
            assert!(error
                .to_string()
                .contains("Retained received ciphertext changed during delivery acceptance"));
        }
        Ok(())
    }
}
