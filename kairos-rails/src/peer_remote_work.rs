//! Authenticated fixed-task exchange over an independently encrypted transport.
//!
//! This module opens no connection and starts no process. Integration must hold
//! the actual healthy governance and current consent/session gates through each
//! admission/publication, derive fresh work scopes from its own process, and
//! compare the outer authenticated transport identity with the signed identity.
//! Offers do not authorize work. Only explicitly pinned ordinary peer keys do.
//! Requests contain exact approved text, never code, paths to execute or keys.
//! Signature and citation checks cannot establish search quality, actual
//! CPU consumption or eligibility for credit.
use crate::{
    peer_governance::{Checkpoint, Digest, PublicKey, Signature},
    peer_library::Snapshot,
    peer_work::{TaskInput, TaskOutput, TaskResult},
};
use anyhow::{ensure, Context as AnyhowContext, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey, VerifyingKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

pub const VERSION: u8 = 1;
/// Signed plaintext JSON; leaves room for a base64 encrypted 256-KiB frame.
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;
pub const MAX_REPLY_BYTES: usize = 160 * 1024;
pub const MAX_REQUEST_LIFETIME_MS: u64 = 30_000;
pub const MAX_TRUSTED_PEERS: usize = 16;
pub const MAX_HISTORY: usize = 32;
pub const MAX_RETAINED_BYTES: usize = 4 * 1024 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const REQUEST_DOMAIN: &str = "kairos-remote-fixed-task-request-v1";
const REPLY_DOMAIN: &str = "kairos-remote-fixed-task-reply-v1";

macro_rules! remote_error {
    ($name:ident, $text:literal) => {
        #[derive(Debug, Clone, Copy)]
        pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($text)
            }
        }
        impl Error for $name {}
    };
}
remote_error!(
    RemoteBusy,
    "One remote task is already pending; no tasks are queued"
);
remote_error!(
    StaleRemoteWork,
    "Remote task authority, work scope or deadline changed"
);
remote_error!(
    RemoteReplay,
    "A retained remote job or result conflicts with its prior binding"
);
remote_error!(
    RemoteHistoryFull,
    "Bounded remote replay history is full; no unexpired history is evicted"
);

fn bounded<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(raw.len() <= max, "Remote fixed-task JSON exceeds its bound");
    Ok(raw)
}
fn message<T: Serialize>(domain: &str, value: &T, max: usize) -> Result<Vec<u8>> {
    let raw = bounded(value, max)?;
    let mut bytes = Vec::with_capacity(domain.len() + 1 + raw.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend(raw);
    Ok(bytes)
}
fn parse<T: DeserializeOwned + Serialize>(raw: &[u8], max: usize) -> Result<T> {
    ensure!(
        raw.len() <= max && raw.first() == Some(&b'{'),
        "Remote fixed-task input requires bounded canonical JSON"
    );
    let value: T = serde_json::from_slice(raw)?;
    ensure!(
        serde_json::to_vec(&value)? == raw,
        "Remote fixed-task JSON must use canonical typed encoding"
    );
    Ok(value)
}
fn sign<T: Serialize>(domain: &str, value: &T, max: usize, key: &SigningKey) -> Result<Signature> {
    let signature: EcdsaSignature = key.sign(&message(domain, value, max)?);
    let signature = signature.normalize_s();
    Signature::parse(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}
fn verify<T: Serialize>(
    domain: &str,
    value: &T,
    max: usize,
    key: &PublicKey,
    signature: &Signature,
) -> Result<()> {
    PublicKey::parse(key.as_str())?;
    Signature::parse(signature.as_str())?;
    let verifier = VerifyingKey::from_sec1_bytes(&hex::decode(key.as_str())?)?;
    verifier
        .verify(
            &message(domain, value, max)?,
            &EcdsaSignature::from_slice(&URL_SAFE_NO_PAD.decode(signature.as_str())?)?,
        )
        .context("Invalid remote fixed-task signature")
}
fn clock(now_ms: u64) -> Result<()> {
    ensure!(
        now_ms <= MAX_SAFE_INTEGER - MAX_REQUEST_LIFETIME_MS,
        "Remote clock exceeds representation bound"
    );
    Ok(())
}

/// Process-fresh challenge plus the actual local work cancellation generation.
/// Neither field may be taken from an untrusted offer or received request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkScope {
    pub id: Digest,
    pub generation: u64,
}
impl WorkScope {
    pub fn new(id: Digest, generation: u64) -> Result<Self> {
        ensure!(
            generation <= MAX_SAFE_INTEGER,
            "Remote generation exceeds representation bound"
        );
        Ok(Self { id, generation })
    }
    fn validate(&self) -> Result<()> {
        Self::new(self.id.clone(), self.generation).map(|_| ())
    }
}

/// Construct inside the caller's healthy-journal/consent lock for each action.
/// A verified but historical Checkpoint is not a freshness oracle. The caller
/// must supply the actual current checkpoint, not the frozen audit projection.
pub struct Context<'a> {
    checkpoint: &'a Checkpoint,
    library: &'a Snapshot,
    identity: &'a PublicKey,
    work: &'a WorkScope,
    trusted_peers: &'a BTreeSet<PublicKey>,
}
impl<'a> Context<'a> {
    pub fn new(
        checkpoint: &'a Checkpoint,
        library: &'a Snapshot,
        identity: &'a PublicKey,
        work: &'a WorkScope,
        trusted_peers: &'a BTreeSet<PublicKey>,
    ) -> Result<Self> {
        work.validate()?;
        PublicKey::parse(identity.as_str())?;
        ensure!(
            trusted_peers.len() <= MAX_TRUSTED_PEERS && !trusted_peers.contains(identity),
            "Use at most 16 explicitly trusted other remote-work peers"
        );
        for peer in trusted_peers {
            PublicKey::parse(peer.as_str())?;
        }
        let approval = library
            .approval()
            .context("Remote work requires an approved startup snapshot")?;
        let release = checkpoint
            .release()
            .context("Remote work requires a selected approved release")?;
        // Approved startup binding already checked the package room against
        // this genesis; the exact genesis digest cryptographically pins it.
        if checkpoint.genesis_id() != &approval.genesis_id
            || release.id()? != approval.release_id
            || release.approved_documents != approval.approved_documents
        {
            return Err(StaleRemoteWork.into());
        }
        Ok(Self {
            checkpoint,
            library,
            identity,
            work,
            trusted_peers,
        })
    }
    pub fn identity(&self) -> &PublicKey {
        self.identity
    }
    pub fn work_scope(&self) -> &WorkScope {
        self.work
    }
    fn release_id(&self) -> Result<Digest> {
        self.checkpoint
            .release()
            .context("Selected release unavailable")?
            .id()
    }
    fn current_common(&self, request: &RequestClaims) -> Result<bool> {
        Ok(request.room == self.checkpoint.room()
            && request.genesis == *self.checkpoint.genesis_id()
            && request.checkpoint == *self.checkpoint.id()
            && request.epoch == self.checkpoint.epoch()
            && request.input.release_id == self.release_id()?)
    }
    fn current(&self, request: &RequestClaims, direction: Direction) -> Result<bool> {
        let local = match direction {
            Direction::Incoming => {
                request.recipient == *self.identity
                    && request.recipient_work == *self.work
                    && self.trusted_peers.contains(&request.sender)
            }
            Direction::Outgoing => {
                request.sender == *self.identity
                    && request.sender_work == *self.work
                    && self.trusted_peers.contains(&request.recipient)
            }
        };
        Ok(local && self.current_common(request)?)
    }
    fn exact_input(&self, input: &TaskInput) -> Result<()> {
        input.validate()?;
        for supplied in &input.documents {
            let approved = self
                .library
                .documents()
                .iter()
                .find(|doc| doc.id == supplied.id.as_str())
                .context("Remote task document unavailable in the approved startup cache")?;
            ensure!(
                supplied.title == approved.title
                    && supplied.source == approved.source
                    && supplied.version.as_str() == approved.version
                    && supplied.text == approved.text,
                "Remote task document differs from the approved startup cache"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestClaims {
    pub version: u8,
    pub room: String,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub epoch: u64,
    pub sender: PublicKey,
    pub recipient: PublicKey,
    pub sender_work: WorkScope,
    pub recipient_work: WorkScope,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub input: TaskInput,
}
impl RequestClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION && crate::valid_id(&self.room) && self.sender != self.recipient,
            "Invalid remote request version, room or identities"
        );
        self.sender_work.validate()?;
        self.recipient_work.validate()?;
        clock(self.issued_at_ms)?;
        clock(self.expires_at_ms)?;
        ensure!(
            self.expires_at_ms > self.issued_at_ms
                && self.expires_at_ms - self.issued_at_ms <= MAX_REQUEST_LIFETIME_MS,
            "Remote request lifetime must be positive and at most 30 seconds"
        );
        self.input.validate()?;
        ensure!(
            self.input.generation == self.recipient_work.generation,
            "Remote input generation must match the executing recipient"
        );
        bounded(self, MAX_REQUEST_BYTES)?;
        Ok(())
    }
    fn at(&self, now_ms: u64) -> Result<()> {
        clock(now_ms)?;
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err(StaleRemoteWork.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    pub claims: RequestClaims,
    pub signature: Signature,
}
impl SignedRequest {
    pub fn issue(
        context: &Context<'_>,
        recipient: &PublicKey,
        recipient_work: WorkScope,
        input: TaskInput,
        issued_at_ms: u64,
        expires_at_ms: u64,
        key: &SigningKey,
    ) -> Result<Self> {
        ensure!(
            PublicKey::from_signing_key(key) == *context.identity,
            "Remote request signer differs from the actual sender identity"
        );
        let claims = RequestClaims {
            version: VERSION,
            room: context.checkpoint.room().into(),
            genesis: context.checkpoint.genesis_id().clone(),
            checkpoint: context.checkpoint.id().clone(),
            epoch: context.checkpoint.epoch(),
            sender: context.identity.clone(),
            recipient: recipient.clone(),
            sender_work: context.work.clone(),
            recipient_work,
            issued_at_ms,
            expires_at_ms,
            input,
        };
        claims.validate()?;
        ensure!(
            context.trusted_peers.contains(recipient),
            "Remote recipient is not explicitly trusted"
        );
        if !context.current_common(&claims)? {
            return Err(StaleRemoteWork.into());
        }
        context.exact_input(&claims.input)?;
        let request = Self {
            signature: sign(REQUEST_DOMAIN, &claims, MAX_REQUEST_BYTES, key)?,
            claims,
        };
        request.to_bytes()?;
        Ok(request)
    }
    pub fn id(&self) -> Result<Digest> {
        self.claims.validate()?;
        Ok(Digest::hash(message(
            REQUEST_DOMAIN,
            &self.claims,
            MAX_REQUEST_BYTES,
        )?))
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self, MAX_REQUEST_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let request: Self = parse(raw, MAX_REQUEST_BYTES)?;
        request.claims.validate()?;
        Ok(request)
    }
    /// Authenticate a retained historical request without renewing its expiry,
    /// admission, consent or execution authority. Used only for cleanup recovery.
    pub fn verify_signature(&self) -> Result<()> {
        self.to_bytes()?;
        verify(
            REQUEST_DOMAIN,
            &self.claims,
            MAX_REQUEST_BYTES,
            &self.claims.sender,
            &self.signature,
        )
    }
    fn check(&self, context: &Context<'_>, direction: Direction, now_ms: u64) -> Result<()> {
        self.verify_signature()?;
        self.claims.at(now_ms)?;
        if !context.current(&self.claims, direction)? {
            return Err(StaleRemoteWork.into());
        }
        context.exact_input(&self.claims.input)
    }
    /// Call only after outer encryption/signature/admission checks. Matching this
    /// key prevents a relay from being mistaken for the task's authorized owner.
    pub fn verify_receiver(
        &self,
        context: &Context<'_>,
        authenticated_sender: &PublicKey,
        now_ms: u64,
    ) -> Result<()> {
        ensure!(
            *authenticated_sender == self.claims.sender,
            "Remote request differs from authenticated transport sender"
        );
        self.check(context, Direction::Incoming, now_ms)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyClaims {
    pub version: u8,
    pub request_id: Digest,
    pub room: String,
    pub genesis: Digest,
    pub checkpoint: Digest,
    pub epoch: u64,
    pub responder: PublicKey,
    pub requester: PublicKey,
    pub sender_work: WorkScope,
    pub recipient_work: WorkScope,
    pub issued_at_ms: u64,
    pub output: TaskOutput,
}
impl ReplyClaims {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && crate::valid_id(&self.room)
                && self.responder != self.requester,
            "Invalid remote reply version, room or identities"
        );
        PublicKey::parse(self.responder.as_str())?;
        PublicKey::parse(self.requester.as_str())?;
        self.sender_work.validate()?;
        self.recipient_work.validate()?;
        clock(self.issued_at_ms)?;
        ensure!(
            self.output.version == VERSION
                && self.output.generation == self.recipient_work.generation,
            "Invalid remote reply output version or generation"
        );
        Digest::parse(self.request_id.as_str())?;
        Digest::parse(self.genesis.as_str())?;
        Digest::parse(self.checkpoint.as_str())?;
        Digest::parse(self.output.job_id.as_str())?;
        Digest::parse(self.output.release_id.as_str())?;
        Digest::parse(self.output.input_id.as_str())?;
        ensure!(
            self.output.cpu_micros <= (crate::peer_work::MAX_CPU_SECONDS + 1) * 1_000_000
                && self.output.wall_micros <= (crate::peer_work::MAX_WALL_MS + 1000) * 1000,
            "Remote work telemetry exceeds task bounds"
        );
        match &self.output.result {
            TaskResult::CitedSearch { hits } => {
                ensure!(
                    hits.len() <= crate::peer_work::MAX_HITS,
                    "Remote work result exceeds hit limit"
                );
                let mut quotes = BTreeSet::new();
                for hit in hits {
                    ensure!(
                        hit.title.len() <= 1024 && hit.source.len() <= 1024,
                        "Work citation metadata exceeds limit"
                    );
                    ensure!(
                        hit.paragraph > 0 && hit.start < hit.end && hit.text.len() <= 4800,
                        "Invalid work quotation bounds"
                    );
                    let text_utf16 = crate::search::utf16_len(&hit.text);
                    ensure!(
                        text_utf16 <= 1200 && hit.end - hit.start == text_utf16,
                        "Invalid work quotation UTF-16 span"
                    );
                    ensure!(
                        quotes.insert((&hit.id, hit.start, hit.end)),
                        "Duplicate work quotation"
                    );
                }
            }

        }
        bounded(&self.output, crate::peer_work::MAX_OUTPUT_BYTES)?;
        bounded(self, MAX_REPLY_BYTES)?;
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReply {
    pub claims: ReplyClaims,
    pub signature: Signature,
}
impl SignedReply {
    pub fn issue(
        request: &SignedRequest,
        output: TaskOutput,
        context: &Context<'_>,
        now_ms: u64,
        key: &SigningKey,
    ) -> Result<Self> {
        request.check(context, Direction::Incoming, now_ms)?;
        ensure!(
            PublicKey::from_signing_key(key) == *context.identity,
            "Remote reply signer differs from the actual worker identity"
        );
        output.verify(&request.claims.input)?;
        let claims = ReplyClaims {
            version: VERSION,
            request_id: request.id()?,
            room: request.claims.room.clone(),
            genesis: request.claims.genesis.clone(),
            checkpoint: request.claims.checkpoint.clone(),
            epoch: request.claims.epoch,
            responder: context.identity.clone(),
            requester: request.claims.sender.clone(),
            sender_work: request.claims.sender_work.clone(),
            recipient_work: request.claims.recipient_work.clone(),
            issued_at_ms: now_ms,
            output,
        };
        claims.validate()?;
        let reply = Self {
            signature: sign(REPLY_DOMAIN, &claims, MAX_REPLY_BYTES, key)?,
            claims,
        };
        reply.to_bytes()?;
        Ok(reply)
    }
    pub fn id(&self) -> Result<Digest> {
        self.claims.validate()?;
        Ok(Digest::hash(message(
            REPLY_DOMAIN,
            &self.claims,
            MAX_REPLY_BYTES,
        )?))
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        bounded(self, MAX_REPLY_BYTES)
    }
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let reply: Self = parse(raw, MAX_REPLY_BYTES)?;
        reply.claims.validate()?;
        Ok(reply)
    }
    pub fn verify_requester(
        &self,
        request: &SignedRequest,
        context: &Context<'_>,
        authenticated_worker: &PublicKey,
        now_ms: u64,
    ) -> Result<()> {
        request.check(context, Direction::Outgoing, now_ms)?;
        self.to_bytes()?;
        let reply = &self.claims;
        ensure!(
            *authenticated_worker == reply.responder
                && reply.responder == request.claims.recipient
                && reply.requester == request.claims.sender,
            "Remote reply differs from authenticated worker/requester identities"
        );
        ensure!(
            reply.version == VERSION
                && reply.request_id == request.id()?
                && reply.room == request.claims.room
                && reply.genesis == request.claims.genesis
                && reply.checkpoint == request.claims.checkpoint
                && reply.epoch == request.claims.epoch
                && reply.sender_work == request.claims.sender_work
                && reply.recipient_work == request.claims.recipient_work,
            "Remote reply request binding mismatch"
        );
        ensure!(
            reply.issued_at_ms >= request.claims.issued_at_ms
                && reply.issued_at_ms < request.claims.expires_at_ms
                && reply.issued_at_ms <= now_ms,
            "Remote reply timestamp outside request lifetime"
        );
        verify(
            REPLY_DOMAIN,
            reply,
            MAX_REPLY_BYTES,
            &reply.responder,
            &self.signature,
        )?;
        reply.output.verify(&request.claims.input)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    New { request_id: Digest },
    DuplicatePending { request_id: Digest },
    DuplicateCompleted { reply: Box<SignedReply> },
    DuplicateCanceled { request_id: Digest },
}
#[derive(Clone)]
enum State {
    Pending,
    Completed(Box<SignedReply>),
    Canceled,
}
struct Record {
    request: SignedRequest,
    id: Digest,
    state: State,
    request_bytes: usize,
    reply_bytes: usize,
}
#[derive(Default)]
struct Book {
    records: BTreeMap<(PublicKey, Digest), Record>,
    last_now_ms: Option<u64>,
}
impl Book {
    fn retained_bytes(&self) -> usize {
        self.records
            .values()
            .map(|r| r.request_bytes + r.reply_bytes)
            .sum()
    }
    fn refresh(&mut self, context: &Context<'_>, direction: Direction, now_ms: u64) -> Result<()> {
        clock(now_ms)?;
        ensure!(
            self.last_now_ms.is_none_or(|last| now_ms >= last),
            "Remote replay clock moved backwards"
        );
        self.last_now_ms = Some(now_ms);
        self.records
            .retain(|_, record| record.request.claims.expires_at_ms > now_ms);
        for record in self.records.values_mut() {
            if matches!(record.state, State::Pending)
                && !context.current(&record.request.claims, direction)?
            {
                record.state = State::Canceled;
            }
        }
        Ok(())
    }
    fn begin(
        &mut self,
        request: &SignedRequest,
        context: &Context<'_>,
        direction: Direction,
        now_ms: u64,
    ) -> Result<Admission> {
        request.check(context, direction, now_ms)?;
        self.refresh(context, direction, now_ms)?;
        let id = request.id()?;
        let slot = (
            request.claims.sender.clone(),
            request.claims.input.job_id.clone(),
        );
        if let Some(record) = self.records.get(&slot) {
            if record.id != id {
                return Err(RemoteReplay.into());
            }
            return Ok(match &record.state {
                State::Pending => Admission::DuplicatePending { request_id: id },
                State::Completed(reply) => Admission::DuplicateCompleted {
                    reply: reply.clone(),
                },
                State::Canceled => Admission::DuplicateCanceled { request_id: id },
            });
        }
        if self
            .records
            .values()
            .any(|record| matches!(record.state, State::Pending))
        {
            return Err(RemoteBusy.into());
        }
        let request_bytes = request.to_bytes()?.len();
        if self.records.len() >= MAX_HISTORY
            // Reserve the bounded reply before any real child starts. There is
            // one pending request, so no per-record reservation state is needed.
            || self.retained_bytes() + request_bytes + MAX_REPLY_BYTES > MAX_RETAINED_BYTES
        {
            return Err(RemoteHistoryFull.into());
        }
        self.records.insert(
            slot,
            Record {
                request: request.clone(),
                id: id.clone(),
                state: State::Pending,
                request_bytes,
                reply_bytes: 0,
            },
        );
        Ok(Admission::New { request_id: id })
    }
    fn request(&self, id: &Digest) -> Result<SignedRequest> {
        self.records
            .values()
            .find(|record| record.id == *id)
            .map(|record| record.request.clone())
            .context(StaleRemoteWork)
    }
    fn finish(&mut self, id: &Digest, reply: &SignedReply) -> Result<()> {
        let reply_bytes = reply.to_bytes()?.len();
        let retained = self.retained_bytes();
        let record = self
            .records
            .values_mut()
            .find(|record| record.id == *id)
            .context(StaleRemoteWork)?;
        match &record.state {
            State::Canceled => return Err(StaleRemoteWork.into()),
            State::Completed(previous) => {
                if previous.id()? != reply.id()? {
                    return Err(RemoteReplay.into());
                }
                return Ok(());
            }
            State::Pending => {}
        }
        if retained + reply_bytes > MAX_RETAINED_BYTES {
            return Err(RemoteHistoryFull.into());
        }
        record.reply_bytes = reply_bytes;
        record.state = State::Completed(Box::new(reply.clone()));
        Ok(())
    }
    fn cancel(&mut self, id: &Digest) -> bool {
        if let Some(record) = self.records.values_mut().find(|record| record.id == *id) {
            if matches!(record.state, State::Pending) {
                record.state = State::Canceled;
                return true;
            }
        }
        false
    }
    fn pending(&self) -> Option<Digest> {
        self.records
            .values()
            .find(|record| matches!(record.state, State::Pending))
            .map(|record| record.id.clone())
    }
}

/// Volatile, one-active-request replay state. Restart must use a fresh work
/// scope. A failed child admission must be canceled; a duplicate never retries it.
#[derive(Default)]
pub struct Inbox {
    book: Book,
}
impl Inbox {
    pub fn new() -> Self {
        Self::default()
    }
    /// Repair stale/expired replay bookkeeping using a fresh actual context.
    /// This does not cancel, observe or reap a child. Integration must keep its
    /// real worker owner state authoritative even after a record is pruned.
    pub fn reconcile(&mut self, context: &Context<'_>, now_ms: u64) -> Result<()> {
        self.book.refresh(context, Direction::Incoming, now_ms)
    }
    pub fn admit(
        &mut self,
        request: &SignedRequest,
        context: &Context<'_>,
        authenticated_sender: &PublicKey,
        now_ms: u64,
    ) -> Result<Admission> {
        ensure!(
            *authenticated_sender == request.claims.sender,
            "Remote request differs from authenticated transport sender"
        );
        self.book
            .begin(request, context, Direction::Incoming, now_ms)
    }
    pub fn complete(
        &mut self,
        request_id: &Digest,
        output: TaskOutput,
        context: &Context<'_>,
        now_ms: u64,
        key: &SigningKey,
    ) -> Result<SignedReply> {
        self.book.refresh(context, Direction::Incoming, now_ms)?;
        let request = self.book.request(request_id)?;
        if let Some(record) = self
            .book
            .records
            .values()
            .find(|record| record.id == *request_id)
        {
            match &record.state {
                State::Canceled => return Err(StaleRemoteWork.into()),
                State::Completed(previous) => {
                    request.check(context, Direction::Incoming, now_ms)?;
                    ensure!(
                        PublicKey::from_signing_key(key) == *context.identity,
                        "Remote completion signer differs from worker"
                    );
                    if previous.claims.output != output {
                        return Err(RemoteReplay.into());
                    }
                    return Ok((**previous).clone());
                }
                State::Pending => {}
            }
        }
        let reply = SignedReply::issue(&request, output, context, now_ms, key)?;
        self.book.finish(request_id, &reply)?;
        Ok(reply)
    }
    /// Bookkeeping only: caller must separately cancel and reap the real child.
    /// Allowed even while authority is unavailable so revocation cannot wait.
    pub fn cancel(&mut self, request_id: &Digest) -> bool {
        self.book.cancel(request_id)
    }
    pub fn pending(&self) -> Option<Digest> {
        self.book.pending()
    }
    pub fn retained_requests(&self) -> usize {
        self.book.records.len()
    }
    pub fn retained_bytes(&self) -> usize {
        self.book.retained_bytes()
    }
}

/// One pending remote request, with current-context checks before publishing a
/// reply. Lost/canceled requests never automatically resend or become rewards.
#[derive(Default)]
pub struct Outbox {
    book: Book,
}
impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(
        &mut self,
        request: &SignedRequest,
        context: &Context<'_>,
        now_ms: u64,
    ) -> Result<Admission> {
        self.book
            .begin(request, context, Direction::Outgoing, now_ms)
    }
    pub fn accept(
        &mut self,
        reply: &SignedReply,
        context: &Context<'_>,
        authenticated_worker: &PublicKey,
        now_ms: u64,
    ) -> Result<Admission> {
        self.book.refresh(context, Direction::Outgoing, now_ms)?;
        let request = self.book.request(&reply.claims.request_id)?;
        reply.verify_requester(&request, context, authenticated_worker, now_ms)?;
        let existing = self
            .book
            .records
            .values()
            .find(|record| record.id == reply.claims.request_id)
            .context(StaleRemoteWork)?;
        match &existing.state {
            State::Canceled => return Err(StaleRemoteWork.into()),
            State::Completed(previous) => {
                if previous.id()? != reply.id()? {
                    return Err(RemoteReplay.into());
                }
                return Ok(Admission::DuplicateCompleted {
                    reply: previous.clone(),
                });
            }
            State::Pending => {}
        }
        self.book.finish(&reply.claims.request_id, reply)?;
        Ok(Admission::New {
            request_id: reply.claims.request_id.clone(),
        })
    }
    /// Bookkeeping only; remote cancellation must be sent through an separately
    /// authenticated control or enforced by the recipient's bounded deadline.
    pub fn cancel(&mut self, request_id: &Digest) -> bool {
        self.book.cancel(request_id)
    }
    pub fn pending(&self) -> Option<Digest> {
        self.book.pending()
    }
    pub fn retained_requests(&self) -> usize {
        self.book.records.len()
    }
    pub fn retained_bytes(&self) -> usize {
        self.book.retained_bytes()
    }
}

