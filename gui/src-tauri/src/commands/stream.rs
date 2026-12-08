//! Shared plumbing for streaming commands (walk, journal, remnants).
//!
//! Streams emit the same objects the NDJSON routes produce (entries,
//! `{__log}`, `{__error}`, `{__done, code}`) and finish with `{__end}` so the
//! frontend knows every queued message has been delivered. Each stream can
//! be registered under a client-chosen id so `cancel_stream` can stop it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tauri::ipc::Channel;
use tauri::State;

/// Where stream objects go. Returns false once the receiver is gone.
pub type Sink = Arc<dyn Fn(Value) -> bool + Send + Sync>;

pub fn channel_sink(ch: Channel<Value>) -> Sink {
    Arc::new(move |v| ch.send(v).is_ok())
}

pub fn end(sink: &Sink) {
    let _ = sink(json!({ "__end": true }));
}

/// Cancellation flag shared between a running stream and `cancel_stream`.
/// Besides the flag (polled by blocking engine work), async pumps can await
/// [`Cancel::cancelled`] so a cancel takes effect even while the daemon is
/// slow to produce the next message.
#[derive(Clone, Default)]
pub struct Cancel(Arc<CancelInner>);

#[derive(Default)]
struct CancelInner {
    flag: AtomicBool,
    notify: tokio::sync::Notify,
}

impl Cancel {
    pub fn is_set(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }
    pub fn set(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }
    /// Resolves once `set` has been called (immediately if it already was).
    pub async fn cancelled(&self) {
        loop {
            let n = self.0.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.is_set() {
                return;
            }
            n.await;
        }
    }
    fn same(&self, other: &Cancel) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// In-flight streams keyed by client-chosen id, plus ids cancelled before
/// their stream registered (the webview can abort before the command runs).
#[derive(Default)]
pub struct Streams(Mutex<StreamsInner>);

#[derive(Default)]
struct StreamsInner {
    live: HashMap<String, Cancel>,
    early: VecDeque<String>,
}

/// Upper bound on concurrently registered stream ids (defensive: ids come
/// from the webview).
const MAX_STREAMS: usize = 256;
const MAX_ID_LEN: usize = 128;

impl Streams {
    pub fn register(&self, id: Option<&str>) -> Cancel {
        let c = Cancel::default();
        if let Some(id) = id.filter(|i| !i.is_empty() && i.len() <= MAX_ID_LEN) {
            let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = m.early.iter().position(|e| e == id) {
                m.early.remove(i);
                c.set();
            }
            if m.live.len() < MAX_STREAMS {
                m.live.insert(id.to_string(), c.clone());
            }
        }
        c
    }

    /// Unregister `id`, but only if it still maps to this stream's `Cancel`
    /// (a newer stream may have reused the id).
    pub fn remove(&self, id: Option<&str>, cancel: &Cancel) {
        if let Some(id) = id {
            let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if m.live.get(id).is_some_and(|c| c.same(cancel)) {
                m.live.remove(id);
            }
        }
    }

    pub fn cancel(&self, id: &str) {
        if id.is_empty() || id.len() > MAX_ID_LEN {
            return;
        }
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = m.live.get(id) {
            c.set();
        } else {
            if m.early.len() >= MAX_STREAMS {
                m.early.pop_front();
            }
            m.early.push_back(id.to_string());
        }
    }
}

#[tauri::command]
pub fn cancel_stream(stream_id: String, streams: State<'_, Streams>) {
    streams.cancel(&stream_id);
}

/// Back-compat name used by older frontends.
#[tauri::command]
pub fn cancel_walk(walk_id: String, streams: State<'_, Streams>) {
    streams.cancel(&walk_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_before_register_is_honoured() {
        let s = Streams::default();
        s.cancel("a");
        assert!(s.register(Some("a")).is_set());
        assert!(!s.register(Some("b")).is_set());
    }

    #[test]
    fn stale_remove_keeps_newer_stream_cancellable() {
        let s = Streams::default();
        let old = s.register(Some("x"));
        let new = s.register(Some("x"));
        s.remove(Some("x"), &old);
        s.cancel("x");
        assert!(new.is_set());
        assert!(!old.is_set());
    }

    #[test]
    fn cancelled_wakes_a_waiter() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let c = Cancel::default();
            let c2 = c.clone();
            let t = tokio::spawn(async move { c2.cancelled().await });
            tokio::task::yield_now().await;
            c.set();
            tokio::time::timeout(std::time::Duration::from_secs(2), t).await.unwrap().unwrap();
            // Already set: resolves immediately.
            c.cancelled().await;
        });
    }
}
