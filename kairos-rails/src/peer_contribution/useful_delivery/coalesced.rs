//! Share one foreground-owned delivery among compatible original requests.
use super::{
    check_content, DeliverySelection, SignedDeliveryRequest, SignedDeliveryResponse,
    VerifiedUsefulDelivery,
};
use anyhow::{ensure, Error, Result};
use futures_util::{
    future::{BoxFuture, Shared},
    FutureExt,
};
use p256::ecdsa::SigningKey;
use std::{collections::BTreeSet, future::Future, sync::Arc};

pub const MAX_COALESCED_DELIVERY_WAITERS: usize = 8;

struct FetchedDelivery {
    response: SignedDeliveryResponse,
    bytes: Arc<[u8]>,
}

type FetchResult = Result<Arc<FetchedDelivery>, Arc<dyn std::error::Error + Send + Sync>>;
type SharedFetch<'a> = Shared<BoxFuture<'a, FetchResult>>;

/// The foreground original owns the only proof-capable handle for this fetch.
pub struct OriginalDeliveryWaiter<'a>(JoinedDeliveryWaiter<'a>);

/// Holds one original request and a share of the in-flight fetch. Dropping this
/// handle or its receive future releases only this waiter's share.
pub struct JoinedDeliveryWaiter<'a> {
    selection: &'a DeliverySelection,
    request: SignedDeliveryRequest,
    fetch: SharedFetch<'a>,
}

/// Start one lazy fetch using the explicitly selected foreground original.
/// Supply a bounded fetch future that returns the provider response and actual
/// bytes. Each joined request must match the same independently selected pins.
/// The fetch is polled by the remaining waiters and is dropped with the last.
pub fn coalesce_delivery_fetch<'a, F>(
    selection: &'a DeliverySelection,
    original: SignedDeliveryRequest,
    joined: Vec<SignedDeliveryRequest>,
    at_ms: u64,
    fetch: impl FnOnce(SignedDeliveryRequest) -> F + Send + 'a,
) -> Result<(OriginalDeliveryWaiter<'a>, Vec<JoinedDeliveryWaiter<'a>>)>
where
    F: Future<Output = Result<(SignedDeliveryResponse, Vec<u8>)>> + Send + 'a,
{
    ensure!(
        !joined.is_empty() && joined.len() < MAX_COALESCED_DELIVERY_WAITERS,
        "Coalesced delivery requires a bounded set of distinct waiters"
    );
    selection.check(&original, at_ms)?;
    let mut events = BTreeSet::from([original.event()?]);
    for request in &joined {
        selection.check(request, at_ms)?;
        ensure!(
            events.insert(request.event()?),
            "Coalesced delivery waiter repeats an original request event"
        );
    }

    let dispatched = original.clone();
    let fetch = async move {
        let (response, bytes) = fetch(dispatched.clone()).await?;
        response.check(&dispatched)?;
        check_content(&dispatched, &bytes)?;
        Ok(Arc::new(FetchedDelivery {
            response,
            bytes: bytes.into(),
        }))
    }
    .map(|result: Result<_>| result.map_err(|error| Arc::from(error.into_boxed_dyn_error())))
    .boxed()
    .shared();

    let joined = joined
        .into_iter()
        .map(|request| JoinedDeliveryWaiter {
            selection,
            request,
            fetch: fetch.clone(),
        })
        .collect();
    Ok((
        OriginalDeliveryWaiter(JoinedDeliveryWaiter {
            selection,
            request: original,
            fetch,
        }),
        joined,
    ))
}

impl OriginalDeliveryWaiter<'_> {
    /// Consume this waiter, checking the original request at completion time.
    pub async fn accept(
        self,
        recipient: &SigningKey,
        now_ms: impl FnOnce() -> u64,
    ) -> Result<(VerifiedUsefulDelivery, Arc<[u8]>)> {
        let JoinedDeliveryWaiter {
            selection,
            request,
            fetch,
        } = self.0;
        let fetched = fetch.await.map_err(Error::new)?;
        let accepted = VerifiedUsefulDelivery::accept(
            selection,
            &request,
            &fetched.response,
            &fetched.bytes,
            recipient,
            now_ms(),
        )?;
        Ok((accepted, fetched.bytes.clone()))
    }
}

impl JoinedDeliveryWaiter<'_> {
    /// Return this waiter's original request and the verified shared bytes.
    pub async fn receive(
        self,
        now_ms: impl FnOnce() -> u64,
    ) -> Result<(SignedDeliveryRequest, Arc<[u8]>)> {
        let fetched = self.fetch.await.map_err(Error::new)?;
        self.selection.check(&self.request, now_ms())?;
        Ok((self.request, fetched.bytes.clone()))
    }
}
