//! Tauri commands replacing the Next.js API routes in the desktop build.
//!
//! Each command returns the same JSON shape as the route it replaces
//! (`apps/desktop/app/api/<name>/route.ts`), so `apps/desktop/lib/api.ts` can
//! switch transports without the pages noticing. Errors are returned as plain
//! strings; the frontend adapter wraps them in `Error`.
//!
//! | module   | commands                                              | backing            |
//! |----------|-------------------------------------------------------|--------------------|
//! | core     | health detect mount unmount walk journal              | gRPC (sutramfsd)   |
//! | data     | read_entry hash save_entry export_entries             | gRPC Read + Rust   |
//! | carve    | carve                                                 | gRPC Mount+Carve   |
//! | engine   | parts android remnants rebuild                        | sutram crates      |
//! | local    | fs_list fs_read fs_device pick_image save_image_range | std::fs / diskutil |
//! | stream   | cancel_stream cancel_walk                             | -                  |

pub mod carve;
pub mod core;
pub mod data;
pub mod dest;
pub mod engine;
pub mod local;
pub mod stream;

use std::path::Path;

use crate::pb;

/// Longest path string accepted from the webview.
pub const MAX_PATH_LEN: usize = 4096;

pub(crate) fn status_msg(s: tonic::Status) -> String {
    if s.message().is_empty() {
        s.code().to_string()
    } else {
        s.message().to_string()
    }
}

pub(crate) fn path_ref(path: String, offset: u64, length: u64) -> pb::ImageRef {
    pb::ImageRef {
        source: Some(pb::image_ref::Source::Path(path)),
        offset,
        length,
    }
}

/// Mount handle ids are short opaque tokens.
pub(crate) fn check_handle(h: &str) -> Result<(), String> {
    if h.is_empty() {
        return Err("handle required".into());
    }
    if h.len() > 256 || h.chars().any(char::is_control) {
        return Err("invalid handle".into());
    }
    Ok(())
}

/// Paths of evidence images / devices / directories chosen by the user:
/// non-empty, bounded, absolute, no NUL. Existence is checked by whoever
/// opens them (the daemon or std::fs), which gives better error messages.
pub(crate) fn check_image_path(p: &str) -> Result<(), String> {
    if p.is_empty() {
        return Err("path required".into());
    }
    if p.len() > MAX_PATH_LEN || p.contains('\0') {
        return Err("invalid path".into());
    }
    if !Path::new(p).is_absolute() {
        return Err(format!("expected an absolute path, got '{p}'"));
    }
    Ok(())
}

/// Paths *inside* a mounted filesystem (as reported by walk).
///
/// Control characters other than NUL are deliberately allowed: they are
/// legitimate (if hostile) in-image names, and an examiner must still be
/// able to read and export such a file. Safety comes from sanitizing at
/// every sink instead: `data::safe_file_name` for host file names and
/// [`escape_line`] for manifest/log text.
pub(crate) fn check_fs_path(p: &str) -> Result<(), String> {
    if p.len() > MAX_PATH_LEN || p.contains('\0') {
        return Err("invalid path".into());
    }
    Ok(())
}

/// Characters that can break or visually reorder a line of text: C0/C1
/// controls, DEL, line/paragraph separators, bidi marks, embeddings,
/// overrides and isolates, and the BOM / zero-width no-break space.
pub fn is_line_hazard(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

/// Make an untrusted string safe to interpolate into one line of a text
/// file (export manifests): `\` and every [`is_line_hazard`] character are
/// written as escapes (`\n`, `\r`, `\t`, `\xNN`, `\u{NNNN}`).
pub fn escape_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_line_hazard(c) => {
                let n = c as u32;
                if n < 0x100 {
                    out.push_str(&format!("\\x{n:02x}"));
                } else {
                    out.push_str(&format!("\\u{{{n:04x}}}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Run blocking parser work on hostile input, turning a panic into an
/// error instead of unwinding into (or, with panic=abort, killing) the app.
pub(crate) fn catch_panic<T>(what: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            Err(format!("{what}: the parser crashed on this image ({msg})"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_line_neutralises_line_breaks_and_bidi() {
        let hostile = "a\nb\rc\u{2028}d\u{202E}e\u{2066}f\u{85}g\\h\u{1b}[31m";
        let e = escape_line(hostile);
        assert!(!e.chars().any(is_line_hazard), "{e:?}");
        assert_eq!(e, "a\\nb\\rc\\u{2028}d\\u{202e}e\\u{2066}f\\x85g\\\\h\\x1b[31m");
        assert_eq!(escape_line("plain/path.txt"), "plain/path.txt");
    }

    #[test]
    fn catch_panic_turns_panic_into_error() {
        let r: Result<(), String> = catch_panic("parts", || panic!("boom"));
        let e = r.unwrap_err();
        assert!(e.contains("parts") && e.contains("boom"), "{e}");
        assert_eq!(catch_panic("ok", || Ok::<_, String>(7)), Ok(7));
    }
}
