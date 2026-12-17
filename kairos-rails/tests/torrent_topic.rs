use anyhow::Result;

#[test]
fn torrent_topic_resolution_is_exact_and_accepts_base32_and_v2() -> Result<()> {
    use kairos_rails::discovery::magnet_infohash;
    assert_eq!(
        magnet_infohash(&format!("magnet:?xt=urn:btih:{}", "A".repeat(40)))?,
        "a".repeat(40)
    );
    assert_eq!(
        magnet_infohash(&format!("magnet:?xt=urn:btih:{}", "a".repeat(32)))?,
        "00".repeat(20)
    );
    assert_eq!(
        magnet_infohash(&format!("magnet:?xt=urn:btmh:1220{}", "B".repeat(64)))?,
        "b".repeat(64)
    );
    for invalid in [
        format!(
            "magnet:?xt=urn:btih:{}&xt=urn:btih:{}",
            "a".repeat(40),
            "b".repeat(40)
        ),
        format!("magnet:?xt=urn:btih:{}&xt=urn:other:topic", "a".repeat(40)),
        format!("magnet://untrusted.example/?xt=urn:btih:{}", "a".repeat(40)),
        format!("magnet:?xt=urn:btih:{}#private-invitation", "a".repeat(40)),
        format!("magnet:?xt=urn:btih:{}", "1".repeat(32)),
    ] {
        assert!(magnet_infohash(&invalid).is_err());
    }
    Ok(())
}
