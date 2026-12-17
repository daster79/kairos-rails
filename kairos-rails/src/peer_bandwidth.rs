//! Optional, per-process pacing of Ting's encrypted peer-wire application bytes.
//!
//! Each direction shares a one-second token bucket across limiter clones.
//! Reservations happen before bounded socket reads/writes, include frame length
//! headers, and never refund failed, partial or canceled I/O. A waiting caller
//! owns no future allowance. The caller retains its existing transport deadline.
//!
//! This limits application-byte reservation admission, not NIC throughput or
//! another torrent client's transfers. Already charged I/O can finish together
//! after a network stall: each active transfer has at most one precharged chunk,
//! bounded by eight KiB and its configured one-second rate. Protocol/network
//! overhead, loopback HTTP, other room processes and other applications are not
//! accounted for here. Omitted directions remain unlimited.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::Instant,
};

pub const MAX_RATE_KIB_PER_SEC: u64 = 1_073_741_824;
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_CHUNK_BYTES: usize = 8 * 1024;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub upload_kib_per_sec: Option<u64>,
    pub download_kib_per_sec: Option<u64>,
}
impl Policy {
    pub fn new(upload_kib_per_sec: Option<u64>, download_kib_per_sec: Option<u64>) -> Result<Self> {
        let policy = Self {
            upload_kib_per_sec,
            download_kib_per_sec,
        };
        policy.validate()?;
        Ok(policy)
    }
    pub fn validate(&self) -> Result<()> {
        for rate in [self.upload_kib_per_sec, self.download_kib_per_sec]
            .into_iter()
            .flatten()
        {
            ensure!(
                (1..=MAX_RATE_KIB_PER_SEC).contains(&rate),
                "Peer-wire rate must be a positive bounded KiB/s value"
            );
            rate.checked_mul(1024)
                .context("Peer-wire byte rate overflow")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub scope: &'static str,
    pub upload_kib_per_sec: Option<u64>,
    pub download_kib_per_sec: Option<u64>,
    pub token_burst_seconds: u8,
    pub maximum_chunk_bytes: usize,
    pub profile_caps_applied: bool,
    pub sharing_blocked: bool,
    pub upload_blocked: bool,
    pub download_blocked: bool,
}

#[derive(Debug)]
struct Bucket {
    bytes_per_second: u64,
    /// Integer nanobyte credits avoid low-rate rounding or floating-point drift.
    credits: u128,
    last: Instant,
}
impl Bucket {
    fn new(bytes_per_second: u64, now: Instant) -> Self {
        Self {
            bytes_per_second,
            credits: u128::from(bytes_per_second) * NANOS_PER_SECOND,
            last: now,
        }
    }
    /// Return a bounded retry delay, or consume this chunk now. No future debt.
    fn take_or_delay(&mut self, bytes: usize, now: Instant) -> Result<Option<Duration>> {
        ensure!(
            bytes > 0 && bytes <= MAX_CHUNK_BYTES && u64::try_from(bytes)? <= self.bytes_per_second,
            "Peer-wire chunk exceeds its allowance"
        );
        let elapsed = now
            .checked_duration_since(self.last)
            .context("Peer-wire clock regressed")?;
        let capacity = u128::from(self.bytes_per_second) * NANOS_PER_SECOND;
        self.credits = self
            .credits
            .saturating_add(
                elapsed
                    .as_nanos()
                    .saturating_mul(u128::from(self.bytes_per_second)),
            )
            .min(capacity);
        self.last = now;
        let requested = u128::try_from(bytes)? * NANOS_PER_SECOND;
        if self.credits >= requested {
            self.credits -= requested;
            return Ok(None);
        }
        let missing = requested - self.credits;
        let rate = u128::from(self.bytes_per_second);
        let delay = missing.div_ceil(rate);
        Ok(Some(Duration::from_nanos(u64::try_from(delay)?)))
    }
}

#[derive(Clone, Debug)]
struct Direction {
    chunk_bytes: usize,
    bucket: Option<Arc<Mutex<Bucket>>>,
}
impl Direction {
    fn new(rate: Option<u64>) -> Result<Self> {
        let Some(rate) = rate else {
            return Ok(Self {
                chunk_bytes: MAX_CHUNK_BYTES,
                bucket: None,
            });
        };
        let bytes_per_second = rate
            .checked_mul(1024)
            .context("Peer-wire byte rate overflow")?;
        Ok(Self {
            chunk_bytes: usize::try_from(bytes_per_second.min(MAX_CHUNK_BYTES as u64))?,
            bucket: Some(Arc::new(Mutex::new(Bucket::new(
                bytes_per_second,
                Instant::now(),
            )))),
        })
    }
    async fn reserve(&self, bytes: usize) -> Result<()> {
        let Some(bucket) = &self.bucket else {
            return Ok(());
        };
        loop {
            // This synchronous decision ends before any sleep or socket I/O.
            let delay = {
                bucket
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Peer-wire limiter unavailable"))?
                    .take_or_delay(bytes, Instant::now())?
            };
            let Some(delay) = delay else {
                return Ok(());
            };
            tokio::time::sleep(delay).await;
        }
    }
    fn empty(rate: u64) -> Result<Self> {
        let direction = Self::new(Some(rate))?;
        // Explicit profile changes never refill spent capacity or grant another
        // one-second burst. Normal monotonic refill remains bounded.
        if let Some(bucket) = &direction.bucket {
            bucket
                .lock()
                .map_err(|_| anyhow::anyhow!("Peer-wire limiter unavailable"))?
                .credits = 0;
        }
        Ok(direction)
    }
}

#[derive(Clone, Debug)]
struct ProfileCaps {
    upload_kib_per_sec: u64,
    download_kib_per_sec: u64,
    upload: Option<Direction>,
    download: Option<Direction>,
}
#[derive(Clone, Debug, Default)]
struct ProfileState {
    revision: u64,
    applied: bool,
    blocked: bool,
    caps: Option<ProfileCaps>,
}

/// Clone one limiter for every inbound, sync, task, probe and cleanup connection.
#[derive(Clone, Debug)]
pub struct Limiter {
    policy: Policy,
    upload: Direction,
    download: Direction,
    // Existing connection clones see the same selected-profile cap. Immutable
    // startup buckets still retain their original ceiling and spent capacity.
    profile: Arc<Mutex<ProfileState>>,
}
impl Default for Limiter {
    fn default() -> Self {
        Self::new(Policy::default()).expect("Unlimited peer-wire policy is valid")
    }
}
impl Limiter {
    pub fn new(policy: Policy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            upload: Direction::new(policy.upload_kib_per_sec)?,
            download: Direction::new(policy.download_kib_per_sec)?,
            policy,
            profile: Arc::new(Mutex::new(ProfileState::default())),
        })
    }
    /// Explicitly apply the selected profile to this managed peer-wire scope.
    /// This includes every connection using these clones, not third-party torrent
    /// traffic or NIC overhead. A charged chunk may already be in flight.
    pub fn apply_profile(&self, budget: &crate::peer_profiles::Budget) -> Result<()> {
        budget.validate()?;
        let minimum = |requested: u64, ceiling: Option<u64>| {
            ceiling.map_or(requested, |ceiling| requested.min(ceiling))
        };
        let upload = minimum(budget.upload_kib_per_sec, self.policy.upload_kib_per_sec);
        let download = minimum(
            budget.download_kib_per_sec,
            self.policy.download_kib_per_sec,
        );
        let mut state = self
            .profile
            .lock()
            .map_err(|_| anyhow::anyhow!("Peer-wire profile unavailable"))?;
        let blocked = !budget.enabled;
        if state.applied
            && state.blocked == blocked
            && state.caps.as_ref().is_some_and(|caps| {
                caps.upload_kib_per_sec == upload && caps.download_kib_per_sec == download
            })
        {
            return Ok(());
        }
        let revision = state
            .revision
            .checked_add(1)
            .context("Peer-wire profile revision overflow")?;
        let caps = ProfileCaps {
            upload_kib_per_sec: upload,
            download_kib_per_sec: download,
            upload: if upload > 0 {
                Some(Direction::empty(upload)?)
            } else {
                None
            },
            download: if download > 0 {
                Some(Direction::empty(download)?)
            } else {
                None
            },
        };
        *state = ProfileState {
            revision,
            applied: true,
            blocked,
            caps: Some(caps),
        };
        Ok(())
    }
    pub fn view(&self) -> View {
        let profile = self.profile.lock().ok();
        let caps = profile.as_ref().and_then(|state| state.caps.as_ref());
        let paused = profile.as_ref().is_none_or(|state| state.blocked);
        let upload_blocked = paused || caps.is_some_and(|caps| caps.upload_kib_per_sec == 0);
        let download_blocked = paused || caps.is_some_and(|caps| caps.download_kib_per_sec == 0);
        View {
            scope: "ting_peer_wire_application_byte_reservations_per_process",
            upload_kib_per_sec: caps.map_or(self.policy.upload_kib_per_sec, |caps| {
                Some(caps.upload_kib_per_sec)
            }),
            download_kib_per_sec: caps.map_or(self.policy.download_kib_per_sec, |caps| {
                Some(caps.download_kib_per_sec)
            }),
            token_burst_seconds: 1,
            maximum_chunk_bytes: MAX_CHUNK_BYTES,
            profile_caps_applied: profile.as_ref().is_some_and(|state| state.applied),
            sharing_blocked: upload_blocked && download_blocked,
            upload_blocked,
            download_blocked,
        }
    }
    async fn reserve_chunk(&self, upload: bool, remaining: usize) -> Result<usize> {
        let base = if upload { &self.upload } else { &self.download };
        let (revision, profile) = {
            let state = self
                .profile
                .lock()
                .map_err(|_| anyhow::anyhow!("Peer-wire profile unavailable"))?;
            ensure!(
                !state.blocked,
                "Managed peer-wire sharing is paused or a selected transfer cap is zero"
            );
            let profile = state
                .caps
                .as_ref()
                .map(|caps| -> Result<Direction> {
                    let direction = if upload {
                        caps.upload.clone()
                    } else {
                        caps.download.clone()
                    };
                    direction
                        .context("The selected managed peer-wire direction is paused by a zero cap")
                })
                .transpose()?;
            (state.revision, profile)
        };
        let bytes = remaining.min(base.chunk_bytes).min(
            profile
                .as_ref()
                .map_or(MAX_CHUNK_BYTES, |direction| direction.chunk_bytes),
        );
        base.reserve(bytes).await?;
        self.check_profile_revision(revision)?;
        if let Some(profile) = profile {
            profile.reserve(bytes).await?;
            self.check_profile_revision(revision)?;
        }
        Ok(bytes)
    }
    fn check_profile_revision(&self, revision: u64) -> Result<()> {
        let state = self
            .profile
            .lock()
            .map_err(|_| anyhow::anyhow!("Peer-wire profile unavailable"))?;
        ensure!(
            state.revision == revision && !state.blocked,
            "Selected peer-wire caps changed during reservation"
        );
        Ok(())
    }
    async fn read_exact<R: AsyncRead + Unpin>(
        &self,
        stream: &mut R,
        bytes: &mut [u8],
    ) -> Result<()> {
        let mut read = 0;
        while read < bytes.len() {
            let count = self.reserve_chunk(false, bytes.len() - read).await?;
            stream.read_exact(&mut bytes[read..read + count]).await?;
            read += count;
        }
        Ok(())
    }
    async fn write_all<W: AsyncWrite + Unpin>(&self, stream: &mut W, bytes: &[u8]) -> Result<()> {
        let mut written = 0;
        while written < bytes.len() {
            let count = self.reserve_chunk(true, bytes.len() - written).await?;
            stream.write_all(&bytes[written..written + count]).await?;
            written += count;
        }
        Ok(())
    }
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &self,
        stream: &mut R,
        max_frame: usize,
    ) -> Result<Vec<u8>> {
        frame_limit(max_frame)?;
        let mut header = [0u8; 4];
        self.read_exact(stream, &mut header).await?;
        let length = usize::try_from(u32::from_be_bytes(header))?;
        ensure!(length > 0 && length <= max_frame, "Invalid frame length");
        // Only a validated, protocol-bounded frame can allocate its payload.
        let mut raw = vec![0u8; length];
        self.read_exact(stream, &mut raw).await?;
        Ok(raw)
    }
    pub async fn write_frame<W: AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        payload: &[u8],
        max_frame: usize,
    ) -> Result<()> {
        frame_limit(max_frame)?;
        ensure!(
            !payload.is_empty() && payload.len() <= max_frame,
            "Frame exceeds limit"
        );
        let header = u32::try_from(payload.len())?.to_be_bytes();
        self.write_all(stream, &header).await?;
        self.write_all(stream, payload).await
    }
}
fn frame_limit(max_frame: usize) -> Result<()> {
    ensure!(
        (1..=MAX_FRAME_BYTES).contains(&max_frame),
        "Invalid peer-wire frame bound"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractional_refill_is_monotonic_bounded_and_waits_do_not_reserve_future_allowance(
    ) -> Result<()> {
        let start = Instant::now();
        let mut bucket = Bucket::new(1024, start);
        assert_eq!(bucket.take_or_delay(1024, start)?, None);
        assert_eq!(
            bucket.take_or_delay(1, start)?,
            Some(Duration::from_nanos(976_563))
        );
        let later = start + Duration::from_nanos(976_562);
        assert_eq!(
            bucket.take_or_delay(1, later)?,
            Some(Duration::from_nanos(1))
        );
        assert_eq!(
            bucket.take_or_delay(1, later + Duration::from_nanos(1))?,
            None
        );
        assert!(bucket.take_or_delay(1, start).is_err());
        assert_eq!(
            bucket.take_or_delay(1024, start + Duration::from_secs(3600))?,
            None
        );
        assert_eq!(
            bucket.take_or_delay(1, start + Duration::from_secs(3600))?,
            Some(Duration::from_nanos(976_563))
        );
        assert!(bucket
            .take_or_delay(1025, start + Duration::from_secs(3601))
            .is_err());
        Ok(())
    }

    #[test]
    fn maximum_rate_has_checked_exact_capacity_without_wrapping_refill() -> Result<()> {
        let start = Instant::now();
        let mut bucket = Bucket::new(MAX_RATE_KIB_PER_SEC * 1024, start);
        let capacity = bucket.credits;
        bucket.take_or_delay(MAX_CHUNK_BYTES, start)?;
        assert_eq!(
            capacity - bucket.credits,
            MAX_CHUNK_BYTES as u128 * NANOS_PER_SECOND
        );
        bucket.take_or_delay(1, start + Duration::from_secs(3600))?;
        assert_eq!(bucket.credits, capacity - NANOS_PER_SECOND);
        Ok(())
    }
}
