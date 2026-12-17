use anyhow::{Context, Result};
use kairos_rails::peer_bandwidth::{Limiter, Policy, MAX_FRAME_BYTES, MAX_RATE_KIB_PER_SEC};
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::Instant,
};

async fn sockets() -> Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (client, accepted) = tokio::try_join!(TcpStream::connect(address), listener.accept())?;
    Ok((client, accepted.0))
}

async fn transfer(writer: Limiter, reader: Limiter, payload: Vec<u8>) -> Result<Vec<u8>> {
    let (mut outgoing, mut incoming) = sockets().await?;
    let (_, received) = tokio::try_join!(
        writer.write_frame(&mut outgoing, &payload, MAX_FRAME_BYTES),
        reader.read_frame(&mut incoming, MAX_FRAME_BYTES),
    )?;
    Ok(received)
}

#[test]
fn rates_are_optional_explicit_and_bounded_and_view_contains_only_public_scope() -> Result<()> {
    let unlimited = Limiter::default().view();
    assert!(unlimited.upload_kib_per_sec.is_none() && unlimited.download_kib_per_sec.is_none());
    assert_eq!(unlimited.token_burst_seconds, 1);
    assert_eq!(unlimited.maximum_chunk_bytes, 8192);
    for rate in [0, MAX_RATE_KIB_PER_SEC + 1, u64::MAX] {
        assert!(Policy::new(Some(rate), None).is_err());
        assert!(Policy::new(None, Some(rate)).is_err());
        assert!(Limiter::new(Policy {
            upload_kib_per_sec: Some(rate),
            download_kib_per_sec: None
        })
        .is_err());
    }
    assert!(Policy::new(Some(1), Some(MAX_RATE_KIB_PER_SEC)).is_ok());
    let view = serde_json::to_value(Limiter::new(Policy::new(Some(1), Some(2))?)?.view())?;
    assert_eq!(
        view["scope"],
        "ting_peer_wire_application_byte_reservations_per_process"
    );
    assert_eq!(view["upload_kib_per_sec"], 1);
    assert_eq!(view["download_kib_per_sec"], 2);
    let raw = serde_json::to_string(&view)?;
    assert!(!raw.contains("directory") && !raw.contains("/proc") && !raw.contains("secret"));
    assert!(
        serde_json::from_str::<Policy>(r#"{"upload_kib_per_sec":1,"upload_kib_per_sec":2}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<Policy>(r#"{"upload_kib_per_sec":1,"extra":true}"#).is_err());
    Ok(())
}

#[tokio::test]
async fn unlimited_wire_preserves_exact_framing_and_fragmented_headers() -> Result<()> {
    let payload = vec![0xa5; 32 * 1024];
    assert_eq!(
        transfer(Limiter::default(), Limiter::default(), payload.clone()).await?,
        payload
    );
    let (mut sender, mut receiver) = sockets().await?;
    let header = 5u32.to_be_bytes();
    let write = async {
        for byte in header {
            sender.write_all(&[byte]).await?;
            tokio::task::yield_now().await;
        }
        sender.write_all(b"hello").await?;
        Ok::<_, anyhow::Error>(())
    };
    let limiter = Limiter::default();
    let (_, received) =
        tokio::try_join!(write, limiter.read_frame(&mut receiver, MAX_FRAME_BYTES))?;
    assert_eq!(received, b"hello");
    Ok(())
}

#[tokio::test]
async fn cloned_upload_budget_paces_concurrent_real_connections_and_charges_headers() -> Result<()>
{
    let limiter = Limiter::new(Policy::new(Some(1), None)?)?;
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for byte in [1, 2, 3] {
        let writer = limiter.clone();
        tasks.spawn(async move {
            let payload = vec![byte; 700];
            let actual = transfer(writer, Limiter::default(), payload.clone()).await?;
            assert_eq!(actual, payload);
            Ok::<_, anyhow::Error>(())
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    // 3*(700+4) bytes, one 1024-byte burst: at least 1.0625 seconds of refill.
    assert!(started.elapsed() >= Duration::from_millis(1000));

    // One configured direction must not impose a cap on the other direction.
    let started = Instant::now();
    let payload = vec![0xbb; 4096];
    assert_eq!(
        transfer(Limiter::default(), limiter, payload.clone()).await?,
        payload
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    Ok(())
}

#[tokio::test]
async fn cloned_download_budget_paces_concurrent_real_connections() -> Result<()> {
    let limiter = Limiter::new(Policy::new(None, Some(1))?)?;
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for byte in [4, 5, 6] {
        let reader = limiter.clone();
        tasks.spawn(async move {
            let payload = vec![byte; 700];
            let actual = transfer(Limiter::default(), reader, payload.clone()).await?;
            assert_eq!(actual, payload);
            Ok::<_, anyhow::Error>(())
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(started.elapsed() >= Duration::from_millis(1000));
    Ok(())
}

struct ReadWitness {
    stream: TcpStream,
    signal: Option<oneshot::Sender<()>>,
}
impl AsyncRead for ReadWitness {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 1020 {
            if let Some(signal) = self.signal.take() {
                let _ = signal.send(());
            }
        }
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

#[tokio::test]
async fn canceling_a_real_partial_read_keeps_its_precharged_download_capacity() -> Result<()> {
    let (mut sender, receiver) = sockets().await?;
    let (mut next_sender, mut next_receiver) = sockets().await?;
    sender.write_all(&1020u32.to_be_bytes()).await?;
    sender.write_all(&[0x11]).await?;
    let (signal, reached) = oneshot::channel();
    let mut observed = ReadWitness {
        stream: receiver,
        signal: Some(signal),
    };
    let limiter = Limiter::new(Policy::new(None, Some(1))?)?;
    let started = Instant::now();
    let first_limiter = limiter.clone();
    let reading = tokio::spawn(async move {
        first_limiter
            .read_frame(&mut observed, MAX_FRAME_BYTES)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), reached).await??;
    reading.abort();
    assert!(reading.await.is_err_and(|error| error.is_cancelled()));
    let payload = vec![0x33; 508];
    let unlimited = Limiter::default();
    let (_, actual) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::try_join!(
            unlimited.write_frame(&mut next_sender, &payload, MAX_FRAME_BYTES),
            limiter.read_frame(&mut next_receiver, MAX_FRAME_BYTES)
        )
    })
    .await??;
    assert_eq!(actual, payload);
    // The aborted 1024-byte reservation was not returned; the next frame costs512.
    assert!(started.elapsed() >= Duration::from_millis(450));
    Ok(())
}

struct PartialWriteWitness {
    stream: TcpStream,
    signal: Option<oneshot::Sender<()>>,
    stalled: bool,
}
impl AsyncWrite for PartialWriteWitness {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.stalled {
            return Poll::Pending;
        }
        if bytes.len() == 1020 {
            match Pin::new(&mut self.stream).poll_write(cx, &bytes[..1]) {
                Poll::Ready(Ok(1)) => {
                    self.stalled = true;
                    if let Some(signal) = self.signal.take() {
                        let _ = signal.send(());
                    }
                    Poll::Ready(Ok(1))
                }
                other => other,
            }
        } else {
            Pin::new(&mut self.stream).poll_write(cx, bytes)
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn canceling_a_real_partial_write_keeps_its_precharged_upload_capacity() -> Result<()> {
    let (sender, mut receiver) = sockets().await?;
    let (mut next_sender, mut next_receiver) = sockets().await?;
    let (signal, reached) = oneshot::channel();
    let mut observed = PartialWriteWitness {
        stream: sender,
        signal: Some(signal),
        stalled: false,
    };
    let limiter = Limiter::new(Policy::new(Some(1), None)?)?;
    let started = Instant::now();
    let first_limiter = limiter.clone();
    let writing = tokio::spawn(async move {
        first_limiter
            .write_frame(&mut observed, &[0x44; 1020], MAX_FRAME_BYTES)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), reached).await??;
    writing.abort();
    assert!(writing.await.is_err_and(|error| error.is_cancelled()));
    let mut actual_partial = [0u8; 5];
    receiver.read_exact(&mut actual_partial).await?;
    assert_eq!(&actual_partial[..4], &1020u32.to_be_bytes());
    assert_eq!(actual_partial[4], 0x44);
    let payload = vec![0x55; 508];
    let unlimited = Limiter::default();
    let (_, actual) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::try_join!(
            limiter.write_frame(&mut next_sender, &payload, MAX_FRAME_BYTES),
            unlimited.read_frame(&mut next_receiver, MAX_FRAME_BYTES)
        )
    })
    .await??;
    assert_eq!(actual, payload);
    assert!(started.elapsed() >= Duration::from_millis(450));
    Ok(())
}

#[tokio::test]
async fn lost_connection_does_not_refund_a_reserved_payload_or_report_an_empty_frame() -> Result<()>
{
    let (mut sender, mut receiver) = sockets().await?;
    let (mut next_sender, mut next_receiver) = sockets().await?;
    sender.write_all(&1000u32.to_be_bytes()).await?;
    sender.write_all(&[0x22; 5]).await?;
    sender.shutdown().await?;
    let limiter = Limiter::new(Policy::new(None, Some(1))?)?;
    let started = Instant::now();
    let error = limiter
        .read_frame(&mut receiver, MAX_FRAME_BYTES)
        .await
        .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<io::Error>()
            .context("I/O loss required")?
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    let payload = vec![0x66; 508];
    let unlimited = Limiter::default();
    let (_, actual) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::try_join!(
            unlimited.write_frame(&mut next_sender, &payload, MAX_FRAME_BYTES),
            limiter.read_frame(&mut next_receiver, MAX_FRAME_BYTES)
        )
    })
    .await??;
    assert_eq!(actual, payload);
    assert!(started.elapsed() >= Duration::from_millis(430));
    Ok(())
}

#[tokio::test]
async fn malformed_lengths_reject_before_payload_io_and_invalid_outgoing_frames_write_nothing(
) -> Result<()> {
    for length in [0, MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
        let (mut sender, mut receiver) = sockets().await?;
        sender.write_all(&length.to_be_bytes()).await?;
        sender.write_all(&[0x77]).await?;
        let limiter = Limiter::new(Policy::new(None, Some(1))?)?;
        assert!(limiter
            .read_frame(&mut receiver, MAX_FRAME_BYTES)
            .await
            .is_err());
        assert_eq!(receiver.read_u8().await?, 0x77);
    }
    for (payload, limit) in [
        (vec![], MAX_FRAME_BYTES),
        (vec![1; 17], 16),
        (vec![1], 0),
        (vec![1], MAX_FRAME_BYTES + 1),
    ] {
        let (mut sender, mut receiver) = sockets().await?;
        assert!(Limiter::default()
            .write_frame(&mut sender, &payload, limit)
            .await
            .is_err());
        sender.shutdown().await?;
        assert_eq!(
            receiver.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    Ok(())
}
