//! Crash-durable, atomic file replacement for key material and bootstrap
//! state: the signer's FROST key share, and what the operator binaries write
//! (`admin-setup`'s admin seed and credential, `dkg-setup`'s issuer file).
//!
//! One crate, so the coordinator and every signer share a single audited
//! implementation instead of copies that can drift apart.
//!
//! `std::fs::write` truncates the destination and writes into it in place:
//! a crash part-way leaves a torn file, and even a completed write may still
//! be sitting in the page cache. [`write_durably`] follows the POSIX recipe
//! instead:
//!
//! 1. Write a fresh temporary file in the destination's own directory
//!    (`rename` is atomic only within one filesystem). It is created with
//!    `O_EXCL` under a random name, so an existing file or symlink is never
//!    reused or followed, and it carries its final permission bits from
//!    creation - there is no window where secret bytes sit in a
//!    world-readable file.
//! 2. `fsync` the file, so its contents are on stable storage.
//! 3. `rename` it over the destination. Readers see the old file or the new
//!    one, never a mix.
//! 4. `fsync` the parent directory. The rename is a change to the
//!    directory, not the file; until the directory is synced, a crash can
//!    still lose the new name even though `rename` already returned.
//!
//! Any failure before the rename removes the temporary file.
//!
//! [`write_once_durably`] is the create-only variant for secrets generated
//! on first run: it never replaces an existing file, so concurrent first
//! starts converge on whichever complete file was published first.
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use uuid::Uuid;

/// Atomically replaces `path` with `contents`, durably, creating the file
/// with permission bits `mode` (further narrowed, never widened, by the
/// process umask).
///
/// Returns an error if the parent directory `fsync` fails even though the
/// rename already happened: the caller must not report success for a write
/// that may not survive a crash.
pub fn write_durably(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path has no file name",
        )
    })?;

    let mut tmp_name = OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp-{}", Uuid::new_v4().simple()));
    let tmp_path = parent.join(tmp_name);

    let staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .and_then(|mut file| {
            file.write_all(contents)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp_path, path));
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    File::open(parent)?.sync_all()
}

/// Publishes `contents` at `path` only if nothing is there yet, durably.
///
/// For first-run generated secrets (the OPAQUE server config, the RS256
/// key) that several processes may try to create at once. Unlike
/// [`write_durably`] it never replaces an existing file: the complete,
/// synced temporary file is hard-linked into place, which fails atomically
/// if another process already published one. Losing that race is not an
/// error - the caller must then reload `path` (with [`read_published`])
/// and use what is there, so every process converges on one value.
pub fn write_once_durably(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path has no file name",
        )
    })?;

    let mut tmp_name = OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp-{}", Uuid::new_v4().simple()));
    let tmp_path = parent.join(tmp_name);

    let published = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .and_then(|mut file| {
            file.write_all(contents)?;
            file.sync_all()
        })
        .and_then(|()| match fs::hard_link(&tmp_path, path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            other => other,
        })
        .and_then(|()| File::open(parent)?.sync_all());
    let cleanup = fs::remove_file(&tmp_path);
    published.and(cleanup)
}

/// Reads a file another process may have just published with
/// [`write_once_durably`], syncing its directory first so the name being
/// read cannot be one a crash could still roll back.
pub fn read_published(path: &Path) -> io::Result<Vec<u8>> {
    let bytes = fs::read(path)?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(parent)?.sync_all()?;
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("durable-file-{}", Uuid::new_v4().simple()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn writes_contents_with_owner_only_permissions_and_leaves_no_temp_file() {
        let dir = scratch_dir();
        let path = dir.join("admin-private-key");
        write_durably(&path, b"seed", 0o600).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"seed");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(entries(&dir), vec!["admin-private-key".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replaces_an_existing_file_whole() {
        let dir = scratch_dir();
        let path = dir.join("issuer-frost.json");
        fs::write(&path, b"a much longer previous body that must not survive").unwrap();
        write_durably(&path, b"new", 0o644).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(entries(&dir), vec!["issuer-frost.json".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_rename_removes_the_temp_file_and_reports_the_error() {
        let dir = scratch_dir();
        // A non-empty directory at the destination makes the rename fail.
        let path = dir.join("occupied");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("child"), b"x").unwrap();

        assert!(write_durably(&path, b"never lands", 0o600).is_err());
        assert_eq!(entries(&dir), vec!["occupied".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn publish_once_keeps_the_first_complete_file() {
        let dir = scratch_dir();
        let path = dir.join("issuer-secret.age");
        write_once_durably(&path, b"first", 0o600).unwrap();
        write_once_durably(&path, b"second", 0o600).unwrap();

        assert_eq!(read_published(&path).unwrap(), b"first");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(entries(&dir), vec!["issuer-secret.age".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_publishers_converge_on_one_complete_file() {
        let dir = scratch_dir();
        let path = dir.join("issuer-secret.age");
        let start = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0u8..8)
            .map(|i| {
                let path = path.clone();
                let start = std::sync::Arc::clone(&start);
                std::thread::spawn(move || {
                    let body = vec![i; 64 * 1024];
                    start.wait();
                    write_once_durably(&path, &body, 0o600).unwrap();
                    read_published(&path).unwrap()
                })
            })
            .collect();
        let seen: Vec<Vec<u8>> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        let persisted = fs::read(&path).unwrap();
        assert_eq!(
            persisted.len(),
            64 * 1024,
            "the published file must be whole"
        );
        assert!(
            persisted.iter().all(|b| *b == persisted[0]),
            "the published file must be one writer's bytes, not a mix"
        );
        assert!(seen.iter().all(|s| *s == persisted));
        assert_eq!(entries(&dir), vec!["issuer-secret.age".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }
}
