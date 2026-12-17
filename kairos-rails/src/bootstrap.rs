//! Small public directory torrents: the entry point before choosing an interest room.
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;

pub fn opener_html(url: &str, title: &str, index: Option<&Value>) -> Result<String> {
    let mut url = crate::discovery::feed_url(url)?;
    ensure!(
        crate::discovery::loopback(&url),
        "The portable opener targets the local Ting companion"
    );
    let mut extra = String::new();
    if let Some(index) = index {
        let bytes = serde_json::to_vec(index)?;
        if bytes.len() <= 50_000 {
            url.set_fragment(Some(&format!(
                "catalogue={}",
                URL_SAFE_NO_PAD.encode(bytes)
            )));
        } else {
            extra = "<p>Import 00-index.kairos.json in the room index to load this catalogue.</p>"
                .into();
        }
    }
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    Ok(format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>{}</title><body><h1>Kairos · Ting</h1><p>A common interest. A library and room we build together.</p><p><a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></p><p>Keep the installed Ting companion running. Any torrent client can download this opener. Encrypted rooms need their private invitation.</p>{}<p>Room entries are signed. Torrent files contain data; this opener runs no downloaded program.</p></body></html>",escape(title),escape(url.as_str()),escape(title),extra))
}
