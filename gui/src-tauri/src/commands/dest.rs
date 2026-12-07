//! Safe save destinations.
//!
//! A save target picked in a native dialog may be an existing file, and in
//! the worst case the evidence image itself. Writes therefore:
//!  * refuse a destination that is (dev/inode-wise) one of the protected
//!    sources, or that exists but is not a regular file (device nodes, dirs);
//!  * go to a temp file in the destination's directory and are renamed over
//!    the target only after every byte was written and synced, so a failed
//!    save never truncates or deletes a pre-existing file.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// True when `a` and `b` resolve to the same file: same device and inode on
/// unix (catches hard links and symlinks), same canonical path elsewhere.
pub fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }
}

/// Reject `dest` if it is one of `protected` (evidence sources) or exists
/// as something other than a regular file. A missing `dest` is fine.
pub fn check_dest<P: AsRef<Path>>(dest: &Path, protected: &[P]) -> Result<(), String> {
    let Ok(md) = fs::metadata(dest) else {
        // Missing, or a dangling symlink: rename() replaces the link itself.
        return Ok(());
    };
    if !md.is_file() {
        return Err(format!("{} exists and is not a regular file; choose another name", dest.display()));
    }
    if protected.iter().any(|p| same_file(dest, p.as_ref())) {
        return Err(format!(
            "{} is the evidence image being examined; refusing to overwrite it",
            dest.display()
        ));
    }
    Ok(())
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh, exclusively created temp file next to `dest`.
pub fn temp_beside(dest: &Path) -> Result<(PathBuf, File), String> {
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let stem = dest.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let stem: String = stem.chars().take(64).collect();
    for _ in 0..64 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{stem}.sutram-partial-{}-{n}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    Err(format!("{}: could not create a temporary file", dir.display()))
}

/// Move a completed temp file over `dest` (atomic on the same filesystem).
pub fn commit(tmp: &Path, dest: &Path) -> Result<(), String> {
    fs::rename(tmp, dest).map_err(|e| {
        let _ = fs::remove_file(tmp);
        format!("{}: {e}", dest.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sutram-dest-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn refuses_source_and_aliases() {
        let d = scratch("alias");
        let img = d.join("evidence.dd");
        fs::write(&img, b"evidence").unwrap();
        assert!(check_dest(&img, &[&img]).is_err());
        // Different spelling of the same path.
        let alt = d.join(".").join("evidence.dd");
        assert!(check_dest(&alt, &[&img]).is_err());
        #[cfg(unix)]
        {
            let link = d.join("link.dd");
            std::os::unix::fs::symlink(&img, &link).unwrap();
            assert!(check_dest(&link, &[&img]).is_err());
            let hard = d.join("hard.dd");
            fs::hard_link(&img, &hard).unwrap();
            assert!(check_dest(&hard, &[&img]).is_err());
        }
        // Other existing files and missing files are fine; directories are not.
        let other = d.join("other.bin");
        fs::write(&other, b"x").unwrap();
        assert!(check_dest(&other, &[&img]).is_ok());
        assert!(check_dest(&d.join("new.bin"), &[&img]).is_ok());
        assert!(check_dest(&d, &[&img]).is_err());
        assert_eq!(fs::read(&img).unwrap(), b"evidence");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn temp_then_commit_replaces_only_on_success() {
        let d = scratch("commit");
        let dest = d.join("out.bin");
        fs::write(&dest, b"original").unwrap();
        // Abandoned temp (failure path): original untouched.
        let (tmp, mut f) = temp_beside(&dest).unwrap();
        f.write_all(b"partial").unwrap();
        drop(f);
        fs::remove_file(&tmp).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"original");
        // Success path.
        let (tmp, mut f) = temp_beside(&dest).unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        commit(&tmp, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!tmp.exists());
        let _ = fs::remove_dir_all(&d);
    }
}
