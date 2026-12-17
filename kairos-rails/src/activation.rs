//! User-authorized torrent activation. Torrent metadata never executes code.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use url::Url;

pub type FailureCallback = Box<dyn FnOnce() + Send + 'static>;
type Opener = dyn Fn(&str, FailureCallback) -> Result<()> + Send + Sync;
type RecentLaunches = Mutex<HashMap<String, Arc<i64>>>;
pub struct Launcher {
    opener: Arc<Opener>,
    recent: Arc<RecentLaunches>,
}
impl Default for Launcher {
    fn default() -> Self {
        Self::with_observed_opener(open_observed)
    }
}
impl Launcher {
    pub fn forget(&self, hash: &str) {
        if let Ok(mut recent) = self.recent.lock() {
            recent.remove(hash);
        }
    }
    pub fn with_opener(opener: impl Fn(&str) -> Result<()> + Send + Sync + 'static) -> Self {
        Self::with_observed_opener(move |url, _on_failure| opener(url))
    }
    pub fn with_observed_opener(
        opener: impl Fn(&str, FailureCallback) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            opener: Arc::new(opener),
            recent: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    pub fn launch(&self, hash: &str, url: &str, at: i64) -> Result<bool> {
        self.launch_observed(hash, url, at, || {})
    }
    /// Observe a later opener failure without treating a successful relay exit as a failure.
    pub fn launch_observed(
        &self,
        hash: &str,
        url: &str,
        at: i64,
        on_failure: impl FnOnce() + Send + 'static,
    ) -> Result<bool> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| anyhow::anyhow!("Activation state unavailable"))?;
        recent.retain(|_, seen| at.saturating_sub(**seen) < 2000);
        // The tracker and a client adapter can see the same start event simultaneously.
        if recent.contains_key(hash) {
            return Ok(false);
        }
        ensure!(
            recent.len() < 20,
            "Too many room windows requested; try again shortly"
        );
        // Identity also distinguishes a newer launch with the same millisecond timestamp.
        let launch = Arc::new(at);
        recent.insert(hash.into(), launch.clone());
        drop(recent);
        let launches = self.recent.clone();
        let failed_hash = hash.to_owned();
        let failed_launch = launch.clone();
        let callback = Box::new(move || {
            forget_launch(&launches, &failed_hash, &failed_launch);
            on_failure();
        });
        if let Err(e) = (self.opener)(url, callback) {
            forget_launch(&self.recent, hash, &launch);
            return Err(e);
        }
        Ok(true)
    }
}

fn forget_launch(recent: &RecentLaunches, hash: &str, launch: &Arc<i64>) {
    if let Ok(mut recent) = recent.lock() {
        if recent
            .get(hash)
            .is_some_and(|current| Arc::ptr_eq(current, launch))
        {
            recent.remove(hash);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub hash: String,
    pub room_url: String,
}

pub fn torrent_hash(value: &str) -> Result<String> {
    ensure!(
        [40, 64].contains(&value.len()) && value.bytes().all(|c| c.is_ascii_hexdigit()),
        "Expected a torrent's hexadecimal infohash"
    );
    Ok(value.to_ascii_lowercase())
}

pub fn room_url(value: &str) -> Result<String> {
    let mut url = crate::discovery::feed_url(value)?;
    let pairs: Vec<_> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    ensure!(
        pairs.len() == 1 && pairs[0].0 == "room" && crate::valid_id(&pairs[0].1),
        "Use a public room URL with only ?room=ID; keep invitation keys private"
    );
    url.query_pairs_mut().append_pair("popout", "1");
    Ok(url.to_string())
}

fn validate_binding(binding: &Binding) -> Result<()> {
    torrent_hash(&binding.hash)?;
    // Saved URLs include our generated presentation flag.
    let mut url = Url::parse(&binding.room_url)?;
    let pairs: Vec<_> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    ensure!(
        pairs.len() == 2 && pairs[1].0 == "popout" && pairs[1].1 == "1",
        "Invalid saved room URL"
    );
    url.query_pairs_mut()
        .clear()
        .append_pair(&pairs[0].0, &pairs[0].1);
    ensure!(
        room_url(url.as_str())? == binding.room_url,
        "Invalid saved room binding"
    );
    Ok(())
}

impl Binding {
    /// Check declared tracker scope against the user's saved room authorization.
    /// Missing scope remains compatible with clients announcing a saved hash.
    pub fn validate_announce(&self, announce: &crate::tracker::Announce) -> Result<()> {
        validate_binding(self)?;
        ensure!(
            !announce.directory && torrent_hash(&announce.hash)? == self.hash,
            "Announce differs from saved room torrent"
        );
        let url = Url::parse(&self.room_url)?;
        let room = url
            .query_pairs()
            .find(|(key, _)| key == "room")
            .map(|(_, value)| value.into_owned())
            .context("Saved room ID required")?;
        ensure!(
            announce
                .room
                .as_deref()
                .is_none_or(|declared| declared == room),
            "Announce differs from saved room scope"
        );
        Ok(())
    }
}

fn open_lock_file(dir: &Path) -> Result<fs::File> {
    let mut lock_options = fs::OpenOptions::new();
    lock_options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    Ok(lock_options.open(dir.join("torrent-rooms.lock"))?)
}

fn load_unlocked(dir: &Path) -> Result<Vec<Binding>> {
    let file = dir.join("torrent-rooms.json");
    if !file.exists() {
        return Ok(vec![]);
    }
    let bindings: Vec<Binding> =
        serde_json::from_value(crate::library::read_json(&file, 1_000_000)?)?;
    ensure!(
        bindings.len() <= 1000,
        "Use at most 1000 local torrent bindings"
    );
    for binding in &bindings {
        validate_binding(binding)?;
    }
    Ok(bindings)
}

pub fn load(dir: &Path) -> Result<Vec<Binding>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    let lock = open_lock_file(dir)?;
    let _lock = crate::peer_process_lock::ProcessLock::blocking(lock)?;
    load_unlocked(dir)
}

pub fn attach(dir: &Path, hash: &str, value: &str) -> Result<()> {
    let binding = Binding {
        hash: torrent_hash(hash)?,
        room_url: room_url(value)?,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    // The lock must cover the read as well as replacement. An atomic rename alone
    // loses other bindings when the tracker, panel, or CLI attach concurrently.
    // Keep a separate stable file: locking the replaced JSON inode is insufficient.
    let lock = open_lock_file(dir)?;
    let _lock = crate::peer_process_lock::ProcessLock::blocking(lock)?;
    let mut bindings = load_unlocked(dir)?;
    bindings.retain(|b| b.hash != binding.hash);
    bindings.push(binding);
    ensure!(
        bindings.len() <= 1000,
        "Use at most 1000 local torrent bindings"
    );
    let temp = dir.join(format!("torrent-rooms-{}.tmp", crate::id()));
    let result: Result<()> = (|| {
        let mut output_options = fs::OpenOptions::new();
        output_options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            output_options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let mut output = output_options.open(&temp)?;
        serde_json::to_writer_pretty(&mut output, &bindings)?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temp, dir.join("torrent-rooms.json"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub fn descriptor_url(source: &Path, host: &str) -> Result<String> {
    let file = if source.is_dir() {
        source.join("room.json")
    } else {
        source.to_owned()
    };
    let value = crate::library::read_json(&file, 10000)?;
    ensure!(
        value["format"] == "kairos-encrypted-library-v1",
        "Unsupported room descriptor"
    );
    let room = value["room"].as_str().context("Room ID required")?;
    ensure!(crate::valid_id(room), "Invalid room ID");
    let mut url = crate::discovery::feed_url(host)?;
    ensure!(url.query().is_none(), "Room host must not contain a query");
    url.query_pairs_mut().append_pair("room", room);
    room_url(url.as_str())
}

#[derive(Default)]
pub struct Tracker {
    active: HashMap<String, bool>,
}
impl Tracker {
    pub fn poll(&mut self, torrents: &Value, bindings: &[Binding]) -> Result<Vec<Binding>> {
        let torrents = torrents
            .as_array()
            .context("Invalid torrent client response")?;
        let mut present = HashSet::new();
        let mut events = vec![];
        for torrent in torrents {
            let Some(hash) = torrent["hash"].as_str() else {
                continue;
            };
            let hash = hash.to_ascii_lowercase();
            let Some(binding) = bindings.iter().find(|b| b.hash == hash) else {
                continue;
            };
            present.insert(hash.clone());
            let active = matches!(
                torrent["state"].as_str().unwrap_or_default(),
                "uploading"
                    | "stalledUP"
                    | "forcedUP"
                    | "downloading"
                    | "stalledDL"
                    | "forcedDL"
                    | "metaDL"
                    | "forcedMetaDL"
                    | "checkingDL"
                    | "checkingUP"
                    | "checkingResumeData"
                    | "moving"
            );
            let previous = self.active.insert(hash, active).unwrap_or(false);
            if active && !previous {
                events.push(binding.clone());
            }
        }
        self.active.retain(|hash, _| present.contains(hash));
        Ok(events)
    }
    pub fn retry(&mut self, hash: &str) {
        self.active.insert(hash.to_owned(), false);
    }
}

fn window_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_remove("TING_DEVICE_KEY_PASSPHRASE")
        .env_remove("TING_GOVERNOR_PASSPHRASE")
        .env_remove("TING_DELIVERY_PASSPHRASE")
        .env_remove("TING_EVENT_AUTHOR_PASSPHRASE");
    command
}

#[cfg(any(test, target_os = "macos"))]
fn macos_window_command(url: &str) -> Command {
    // The caller validated the URL; select the system opener without PATH lookup.
    let mut command = window_command("/usr/bin/open");
    command.arg(url);
    command
}

pub fn open(value: &str) -> Result<()> {
    open_observed(value, || {})
}

pub fn open_observed(value: &str, on_failure: impl FnOnce() + Send + 'static) -> Result<()> {
    let url = crate::discovery::feed_url(value)?;
    open_validated_url(&url, on_failure)
}

fn native_control_url(value: &str) -> Result<Url> {
    ensure!(value.len() <= 512, "Invalid native control URL");
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "http"
            && url.host() == Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none(),
        "Native control requires its literal IPv4 loopback root URL"
    );
    let port = url
        .port_or_known_default()
        .context("Native control port required")?;
    let token = url
        .fragment()
        .and_then(|fragment| fragment.strip_prefix("control_token="))
        .context("Native control fragment required")?;
    ensure!(
        port != 0
            && token.len() == 64
            && token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && value == format!("http://127.0.0.1:{port}/#control_token={token}"),
        "Native control requires an exact explicit port and random token fragment"
    );
    Ok(url)
}

/// Fixed local native-control URL only. Public feed/room URLs remain fragment-free.
pub(crate) fn open_native_control(value: &str) -> Result<()> {
    open_native_control_observed(value, || {})
}

pub(crate) fn open_native_control_observed(
    value: &str,
    on_failure: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let url = native_control_url(value)?;
    open_validated_url(&url, on_failure)
}

fn open_validated_url(url: &Url, on_failure: impl FnOnce() + Send + 'static) -> Result<()> {
    // Direct arguments, never shell interpolation or torrent-supplied programs.
    #[cfg(target_os = "linux")]
    for browser in ["chromium", "chromium-browser", "google-chrome"] {
        match window_command(browser)
            .arg(format!("--app={}", url.as_str()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => return observe_child_startup(child, on_failure),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut command = window_command("xdg-open");
        command.arg(url.as_str());
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = macos_window_command(url.as_str());
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = window_command("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler").arg(url.as_str());
        command
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    anyhow::bail!("No window opener implemented for this platform");
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        observe_child_startup(child, on_failure)
    }
}

/// Check startup briefly, then reap the opener without terminating its browser.
/// A successful child exit can relay the URL to an existing browser; neither a
/// successful exit nor a still-running child proves that a window is visible.
pub fn observe_child_startup(
    mut child: Child,
    on_failure: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(
                    status.success(),
                    "The room window opener exited unsuccessfully"
                );
                return Ok(());
            }
            Err(error) => {
                // Keep ownership until wait completes even when the startup check failed.
                reap_opener(child, None);
                return Err(error).context("Could not check the room window opener");
            }
            Ok(None) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            reap_opener(child, Some(Box::new(on_failure)));
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn reap_opener(mut child: Child, on_failure: Option<FailureCallback>) {
    std::thread::spawn(move || {
        let failed = match child.wait() {
            Ok(status) if status.success() => false,
            Ok(_) => {
                eprintln!("The room window opener failed; open the local room view manually.");
                true
            }
            Err(_) => {
                eprintln!(
                    "Could not wait for the room window opener; use the local room view manually."
                );
                true
            }
        };
        if failed {
            if let Some(on_failure) = on_failure {
                on_failure();
            }
        }
    });
}

#[cfg(test)]
mod device_secret_tests {
    use super::*;

    #[test]
    fn native_control_url_requires_exact_current_listener_shape() -> Result<()> {
        let token = "ab".repeat(32);
        for port in [80, 49152, 65535] {
            let value = format!("http://127.0.0.1:{port}/#control_token={token}");
            let selected = native_control_url(&value)?;
            assert_eq!(selected.host_str(), Some("127.0.0.1"));
            assert_eq!(selected.port_or_known_default(), Some(port));
            assert_eq!(
                selected.fragment(),
                Some(format!("control_token={token}").as_str())
            );
            assert!(crate::discovery::feed_url(&value).is_err());
        }
        for refused in [
            format!("https://127.0.0.1:49152/#control_token={token}"),
            format!("http://localhost:49152/#control_token={token}"),
            format!("http://127.0.0.2:49152/#control_token={token}"),
            format!("http://[::1]:49152/#control_token={token}"),
            format!("http://192.0.2.1:49152/#control_token={token}"),
            format!("http://127.1:49152/#control_token={token}"),
            format!("http://user@127.0.0.1:49152/#control_token={token}"),
            format!("http://:secret@127.0.0.1:49152/#control_token={token}"),
            format!("http://127.0.0.1:0/#control_token={token}"),
            format!("http://127.0.0.1/#control_token={token}"),
            format!("http://127.0.0.1:49152/other#control_token={token}"),
            format!("http://127.0.0.1:49152/?room=other#control_token={token}"),
            "http://127.0.0.1:49152/".to_owned(),
            format!("http://127.0.0.1:49152/#other_token={token}"),
            format!("http://127.0.0.1:49152/#control_token={token}&other=value"),
            format!("http://127.0.0.1:49152/#control_token={}", "AB".repeat(32)),
            format!("http://127.0.0.1:49152/#control_token={}", "ab".repeat(31)),
            format!("http://127.0.0.1:49152/#control_token={}", "ab".repeat(33)),
            format!(
                "http://127.0.0.1:49152/#control_token={}",
                "%61%62".repeat(32)
            ),
            format!(" http://127.0.0.1:49152/#control_token={token}"),
        ] {
            assert!(native_control_url(&refused).is_err());
        }
        Ok(())
    }

    #[test]
    fn native_control_opener_argument_preserves_fragment_and_removes_credentials() -> Result<()> {
        use std::ffi::OsStr;

        let value = format!("http://127.0.0.1:49152/#control_token={}", "ab".repeat(32));
        let selected = native_control_url(&value)?;
        let command = macos_window_command(selected.as_str());
        assert_eq!(command.get_program(), OsStr::new("/usr/bin/open"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![OsStr::new(&value)]
        );
        let environment = command.get_envs().collect::<Vec<_>>();
        for key in [
            "TING_DEVICE_KEY_PASSPHRASE",
            "TING_GOVERNOR_PASSPHRASE",
            "TING_DELIVERY_PASSPHRASE",
            "TING_EVENT_AUTHOR_PASSPHRASE",
        ] {
            assert!(environment.contains(&(OsStr::new(key), None)));
        }
        Ok(())
    }

    #[test]
    fn macos_window_builder_uses_system_opener_and_one_argument() {
        use std::ffi::OsStr;

        let url = "http://127.0.0.1:49152/local/room?token=synthetic&room=synthetic";
        let command = macos_window_command(url);
        assert_eq!(command.get_program(), OsStr::new("/usr/bin/open"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![OsStr::new(url)]
        );
        let environment = command.get_envs().collect::<Vec<_>>();
        for key in [
            "TING_DEVICE_KEY_PASSPHRASE",
            "TING_GOVERNOR_PASSPHRASE",
            "TING_DELIVERY_PASSPHRASE",
            "TING_EVENT_AUTHOR_PASSPHRASE",
        ] {
            assert!(environment.contains(&(OsStr::new(key), None)));
        }
    }

    #[test]
    fn private_window_command_environment_fixture() -> Result<()> {
        let Ok(mode) = std::env::var("TING_WINDOW_DEVICE_KEY_TEST") else {
            return Ok(());
        };
        if mode == "child" {
            for key in [
                "TING_DEVICE_KEY_PASSPHRASE",
                "TING_GOVERNOR_PASSPHRASE",
                "TING_DELIVERY_PASSPHRASE",
                "TING_EVENT_AUTHOR_PASSPHRASE",
            ] {
                assert!(
                    std::env::var_os(key).is_none(),
                    "Owned child inherited a key credential"
                );
            }
            return Ok(());
        }
        ensure!(mode == "parent", "Unsupported private window fixture mode");
        assert_eq!(
            std::env::var("TING_DEVICE_KEY_PASSPHRASE")?,
            "synthetic-window-device-password"
        );
        for (key, expected) in [
            (
                "TING_DEVICE_KEY_PASSPHRASE",
                "synthetic-window-device-password",
            ),
            (
                "TING_GOVERNOR_PASSPHRASE",
                "synthetic-window-governor-password",
            ),
            (
                "TING_DELIVERY_PASSPHRASE",
                "synthetic-window-delivery-password",
            ),
            (
                "TING_EVENT_AUTHOR_PASSPHRASE",
                "synthetic-window-event-author-password",
            ),
        ] {
            assert_eq!(std::env::var(key)?, expected);
        }
        let executable = std::env::current_exe()?;
        let output = window_command(
            executable
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("Fixture path must be UTF-8"))?,
        )
        .args([
            "--exact",
            "activation::device_secret_tests::private_window_command_environment_fixture",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("TING_WINDOW_DEVICE_KEY_TEST", "child")
        .output()?;
        assert!(
            output.status.success(),
            "Window helper inherited device passphrase or fixture failed"
        );
        Ok(())
    }

    #[test]
    fn owned_window_builder_strips_device_password_without_opening_a_browser() -> Result<()> {
        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "activation::device_secret_tests::private_window_command_environment_fixture",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("TING_WINDOW_DEVICE_KEY_TEST", "parent")
            .envs([
                (
                    "TING_DEVICE_KEY_PASSPHRASE",
                    "synthetic-window-device-password",
                ),
                (
                    "TING_GOVERNOR_PASSPHRASE",
                    "synthetic-window-governor-password",
                ),
                (
                    "TING_DELIVERY_PASSPHRASE",
                    "synthetic-window-delivery-password",
                ),
                (
                    "TING_EVENT_AUTHOR_PASSPHRASE",
                    "synthetic-window-event-author-password",
                ),
            ])
            .output()?;
        assert!(
            output.status.success(),
            "Owned window environment fixture failed"
        );
        for value in [
            "synthetic-window-device-password",
            "synthetic-window-governor-password",
            "synthetic-window-delivery-password",
            "synthetic-window-event-author-password",
        ] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(value));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(value));
        }
        Ok(())
    }
}
