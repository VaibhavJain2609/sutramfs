//! Lifecycle of the `sutramfsd` sidecar and the gRPC client that talks to it.
//!
//! On app start we pick a free loopback port, spawn the bundled sidecar with
//! `--listen 127.0.0.1:<port>`, and capture its stdout/stderr into a small
//! ring buffer (surfaced through the `health` command).
//!
//! The sidecar must never outlive the app. It is killed (and reaped) on
//! `RunEvent::ExitRequested`/`Exit`, when the main window is destroyed, on
//! SIGTERM/SIGINT/SIGHUP (lib.rs), on a main-thread panic, and when `Daemon`
//! is dropped. For exits no handler sees (SIGKILL, e.g. `tauri dev`
//! restarting the app, or a crash), a tiny `/bin/sh` watchdog in its own
//! process group polls the app's PID and kills the sidecar once it is gone.
//! TODO(APP-001/APP-002): a daemon-side check (exit on stdin EOF or parent
//! PID change) would remove the need for the watchdog; needs sutram-fsd.
//!
//! Setting `SUTRAMFSD_ADDR=host:port` skips the spawn and attaches
//! to an already-running daemon instead (useful when hacking on sutram-fsd).

use std::collections::{HashMap, VecDeque};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tauri::AppHandle;
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;
use tonic::transport::{Channel, Endpoint};

use crate::pb::sutram_fs_client::SutramFsClient;

/// Same cap the Node client used (`grpc.max_receive_message_length`).
const MAX_DECODE: usize = 64 * 1024 * 1024;
/// How long the first request waits for a freshly spawned daemon.
const READY_BUDGET: Duration = Duration::from_secs(15);
const LOG_LINES: usize = 200;

pub type Client = SutramFsClient<Channel>;

pub struct Daemon {
    addr: Mutex<String>,
    managed: Mutex<bool>,
    child: Arc<Mutex<Option<CommandChild>>>,
    /// Parent-death watchdog for the sidecar (unix only).
    watchdog: Mutex<Option<std::process::Child>>,
    /// Set by the event pump when the spawned sidecar terminates.
    exited: Arc<AtomicBool>,
    log: Arc<Mutex<VecDeque<String>>>,
    client: tokio::sync::Mutex<Option<Client>>,
    /// Mount handle -> evidence image path, so save targets can be checked
    /// against every image under examination.
    mounts: Mutex<HashMap<String, PathBuf>>,
}

impl Default for Daemon {
    fn default() -> Self {
        Self {
            addr: Mutex::new(String::new()),
            managed: Mutex::new(false),
            child: Arc::new(Mutex::new(None)),
            watchdog: Mutex::new(None),
            exited: Arc::new(AtomicBool::new(false)),
            log: Arc::new(Mutex::new(VecDeque::with_capacity(LOG_LINES))),
            client: tokio::sync::Mutex::new(None),
            mounts: Mutex::new(HashMap::new()),
        }
    }
}

fn push_log(buf: &Mutex<VecDeque<String>>, line: impl Into<String>) {
    let mut b = buf.lock().unwrap_or_else(|e| e.into_inner());
    if b.len() >= LOG_LINES {
        b.pop_front();
    }
    b.push_back(line.into());
}

/// The sidecar slot, for the panic hook (managed state is never dropped on
/// a main-thread panic, so `RunEvent::Exit` would not run).
static SIDECAR: OnceLock<Arc<Mutex<Option<CommandChild>>>> = OnceLock::new();

/// Kill the sidecar's process group and wait for it (reap). Idempotent.
fn kill_slot(slot: &Mutex<Option<CommandChild>>) {
    if let Some(child) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = child.kill();
    }
}

/// Watchdog script: `$1` = app PID, `$2` = sidecar PID (its own process
/// group). Once the app is gone, kill the sidecar's group, but only if that
/// PID still runs sutramfsd (guards against PID reuse).
#[cfg(unix)]
const WATCHDOG_SH: &str = r#"while kill -0 "$1" 2>/dev/null; do sleep 1; done
case "$(ps -o command= -p "$2" 2>/dev/null)" in
  *sutramfsd*) kill -KILL -- "-$2" 2>/dev/null || kill -KILL "$2" 2>/dev/null ;;
esac"#;

#[cfg(unix)]
fn spawn_watchdog(sidecar_pid: u32) -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    Command::new("/bin/sh")
        .args(["-c", WATCHDOG_SH, "sutramfsd-watchdog"])
        .arg(std::process::id().to_string())
        .arg(sidecar_pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Own group: a terminal ^C to the app's group must not kill the
        // watchdog before it has done its job.
        .process_group(0)
        .spawn()
}

fn free_loopback_port() -> std::io::Result<u16> {
    // Bind :0, read the port, release it for the daemon. There is a small
    // window where another process could grab it, and nothing authenticates
    // the daemon we then connect to (see README "Known gaps").
    // TODO(APP-001/APP-002): serve sutramfsd over a UDS / named pipe or
    // hand it a per-launch auth token; both need sutram-fsd changes.
    // Until then `client()` at least fails fast once our child has exited
    // instead of retrying against whatever now owns the port.
    let l = TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

impl Daemon {
    /// A handle on an already-running daemon (no sidecar is spawned or
    /// killed). Used by `SUTRAMFSD_ADDR` and by the integration tests.
    pub fn external(addr: impl Into<String>) -> Self {
        let d = Self::default();
        *d.addr.lock().unwrap() = addr.into();
        d
    }

    pub fn addr(&self) -> String {
        self.addr.lock().unwrap().clone()
    }

    pub fn managed(&self) -> bool {
        *self.managed.lock().unwrap()
    }

    pub fn log_tail(&self, n: usize) -> Vec<String> {
        let b = self.log.lock().unwrap_or_else(|e| e.into_inner());
        b.iter().skip(b.len().saturating_sub(n)).cloned().collect()
    }

    /// Spawn the sidecar (or record an external address). Called from
    /// `setup`, before any window can issue a command.
    pub fn start(&self, app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
        if let Ok(ext) = std::env::var("SUTRAMFSD_ADDR") {
            push_log(&self.log, format!("using external sutramfsd at {ext} (SUTRAMFSD_ADDR)"));
            *self.addr.lock().unwrap() = ext;
            *self.managed.lock().unwrap() = false;
            return Ok(());
        }

        let addr = format!("127.0.0.1:{}", free_loopback_port()?);
        push_log(&self.log, format!("spawning sidecar sutramfsd --listen {addr}"));
        let (mut rx, child) = app
            .shell()
            .sidecar("sutramfsd")?
            .args(["--listen", addr.as_str()])
            // Own process group, killed as a group; also killed if the
            // CommandChild is ever dropped without an explicit kill.
            .set_process_group(true)
            .kill_on_drop(true)
            .spawn()?;
        let sidecar_pid = child.pid();

        let log = Arc::clone(&self.log);
        let exited = Arc::clone(&self.exited);
        tauri::async_runtime::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match ev {
                    CommandEvent::Stdout(b) | CommandEvent::Stderr(b) => {
                        push_log(&log, String::from_utf8_lossy(&b).trim_end().to_string())
                    }
                    CommandEvent::Error(e) => push_log(&log, format!("sidecar error: {e}")),
                    CommandEvent::Terminated(t) => {
                        exited.store(true, Ordering::SeqCst);
                        push_log(&log, format!("sutramfsd exited code={:?} signal={:?}", t.code, t.signal))
                    }
                    _ => {}
                }
            }
        });

        *self.addr.lock().unwrap() = addr;
        *self.managed.lock().unwrap() = true;
        *self.child.lock().unwrap() = Some(child);

        #[cfg(unix)]
        match spawn_watchdog(sidecar_pid) {
            Ok(w) => *self.watchdog.lock().unwrap_or_else(|e| e.into_inner()) = Some(w),
            Err(e) => push_log(&self.log, format!("sidecar watchdog not started: {e}")),
        }
        #[cfg(not(unix))]
        let _ = sidecar_pid; // Windows: kill_on_drop + exit handlers only.

        // Kill the sidecar on any panic that escapes to the main thread
        // (worker panics are caught and do not end the app).
        if SIDECAR.set(Arc::clone(&self.child)).is_ok() {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if std::thread::current().name() == Some("main") {
                    if let Some(slot) = SIDECAR.get() {
                        kill_slot(slot);
                    }
                }
                prev(info);
            }));
        }
        Ok(())
    }

    /// Remember which image a mount handle was opened from.
    pub fn remember_mount(&self, id: &str, image: &str) {
        let mut m = self.mounts.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() < 4096 {
            m.insert(id.to_string(), PathBuf::from(image));
        }
    }

    pub fn forget_mount(&self, id: &str) {
        self.mounts.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    /// Every evidence image currently mounted (save targets must not be one).
    pub fn mounted_images(&self) -> Vec<PathBuf> {
        let m = self.mounts.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<PathBuf> = m.values().cloned().collect();
        v.sort();
        v.dedup();
        v
    }

    /// Kill the sidecar. Idempotent; called on `RunEvent::Exit`.
    pub fn shutdown(&self) {
        if self.child.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            push_log(&self.log, "stopping sutramfsd");
        }
        kill_slot(&self.child);
        if let Some(mut w) = self.watchdog.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = w.kill();
            let _ = w.wait();
        }
    }

    /// PID of the managed sidecar, if one is running (for tests/diagnostics).
    pub fn sidecar_pid(&self) -> Option<u32> {
        self.child.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(CommandChild::pid)
    }

    /// A connected client, waiting up to READY_BUDGET for the daemon to come
    /// up on first use. tonic channels reconnect on their own afterwards.
    pub async fn client(&self) -> Result<Client, String> {
        let mut slot = self.client.lock().await;
        // Never reuse (reconnect) a channel once our sidecar is gone: the
        // released port may now belong to another process.
        if self.exited.load(Ordering::SeqCst) {
            *slot = None;
            return Err(format!(
                "sutramfsd has exited; restart the app. Recent daemon output: {}",
                self.log_tail(8).join(" | ")
            ));
        }
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let addr = self.addr();
        if addr.is_empty() {
            return Err("sutramfsd not started".into());
        }
        let endpoint = Endpoint::from_shared(format!("http://{addr}"))
            .map_err(|e| e.to_string())?
            .connect_timeout(Duration::from_secs(1));

        let deadline = Instant::now() + READY_BUDGET;
        let channel = loop {
            // Our sidecar died: whatever answers on its port now is not it.
            if self.exited.load(Ordering::SeqCst) {
                return Err(format!(
                    "sutramfsd exited before it became ready. Recent daemon output: {}",
                    self.log_tail(8).join(" | ")
                ));
            }
            match endpoint.connect().await {
                Ok(ch) => break ch,
                Err(e) if Instant::now() > deadline => {
                    return Err(format!(
                        "sutramfsd did not become ready at {addr}: {e}. Recent daemon output: {}",
                        self.log_tail(8).join(" | ")
                    ));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        };
        let c = SutramFsClient::new(channel).max_decoding_message_size(MAX_DECODE);
        *slot = Some(c.clone());
        Ok(c)
    }
}

impl Drop for Daemon {
    /// Covers exit paths where the managed state is dropped without a
    /// `RunEvent::Exit` (e.g. a failed `setup`).
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn alive(pid: u32) -> bool {
        Command::new("/bin/kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
    }

    /// The watchdog kills the "sidecar" once the watched parent PID is gone,
    /// and leaves unrelated processes (PID-reuse guard) alone.
    #[test]
    fn watchdog_kills_sidecar_when_parent_dies() {
        use std::os::unix::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("sutram-wd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A stand-in whose command line contains "sutramfsd".
        let fake = dir.join("sutramfsd-fake");
        std::fs::copy("/bin/sleep", &fake).unwrap();
        let mut side = Command::new(&fake).arg("60").process_group(0).spawn().unwrap();
        let mut other = Command::new("/bin/sleep").arg("60").process_group(0).spawn().unwrap();
        let mut parent = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let run = |target: u32| {
            Command::new("/bin/sh")
                .args(["-c", WATCHDOG_SH, "wd", &parent.id().to_string(), &target.to_string()])
                .spawn()
                .unwrap()
        };
        let mut w1 = run(side.id());
        let mut w2 = run(other.id());
        std::thread::sleep(Duration::from_millis(300));
        assert!(alive(side.id()));
        parent.kill().unwrap();
        parent.wait().unwrap();
        w1.wait().unwrap();
        w2.wait().unwrap();
        let st = side.wait().unwrap();
        assert!(!st.success(), "sidecar stand-in should have been killed");
        assert!(alive(other.id()), "non-sutramfsd PID must not be killed");
        let _ = other.kill();
        let _ = other.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
