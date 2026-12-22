// SPDX-License-Identifier: MIT OR Apache-2.0

//! Confined store root directory handle (`internal/fsroot` parity).
//!
//! Every relative path is validated to prevent escaping the root (`..`, leading
//! slashes, backslashes, drive prefixes, and symlinks are refused), and every
//! directory/file opened through `Root` is checked for ownership and
//! owner-only permissions.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::sys::imp;

/// Filesystem verification options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Admit `tmpfs` on Linux (used in test harnesses).
    pub allow_tmpfs: bool,
    /// Admit `overlayfs` on Linux (used in container test harnesses).
    pub allow_overlay: bool,
}

/// Internal classification of `fsroot` failures before mapping to [`Error`].
#[derive(Debug)]
pub(crate) enum FsRootError {
    NotDir,
    NotRegular,
    MultipleLink,
    Symlink,
    ParentSymlink,
    LeafVanished,
    Owner,
    Perm,
    FsType,
    Path,
    Io(&'static str, io::Error),
}

impl FsRootError {
    /// Maps to the public error. A refusal keeps the outcome marker: met after
    /// a durable step (`indeterminate`), it is `store_invalid` with an
    /// indeterminate outcome.
    pub(crate) fn into_store_error(self, default_op: &'static str, indeterminate: bool) -> Error {
        let refused = |detail: &str| {
            if indeterminate {
                Error::StoreInvalidAfterProgress(detail.to_owned())
            } else {
                Error::store_invalid(detail)
            }
        };
        match self {
            Self::NotDir => refused("not a directory"),
            Self::NotRegular => refused("store entry is not a regular file"),
            Self::MultipleLink => refused("hardlinked file refused"),
            Self::Symlink => refused("symlink"),
            Self::ParentSymlink => refused("parent is a symlink"),
            Self::LeafVanished => refused("leaf vanished during open"),
            Self::Owner => refused("wrong owner"),
            Self::Perm => refused("group or other permissions"),
            Self::FsType => refused("filesystem type not allowed"),
            Self::Path => refused("path is outside the store root"),
            Self::Io(op, e) => Error::io(
                if op.is_empty() { default_op } else { op },
                &e,
                indeterminate,
            ),
        }
    }

    pub(crate) fn into_open_root_error(self) -> Error {
        if self.is_not_found() {
            return Error::store_invalid("not found");
        }
        self.into_store_error("open", false)
    }

    /// Maps an [`Root::open_or_create`] failure: missing parent stays
    /// determinate `Error::Io { op: "open", class: IoClass::NotFound }`, while
    /// structural/permission/symlink/filesystem refusals map to
    /// `Error::StoreInvalid`.
    pub(crate) fn into_open_or_create_error(self) -> Error {
        self.into_store_error("open", false)
    }

    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, Self::Io(_, e) if e.kind() == io::ErrorKind::NotFound)
    }

    #[allow(dead_code)]
    pub(crate) fn is_structural(&self) -> bool {
        matches!(
            self,
            Self::NotDir
                | Self::NotRegular
                | Self::MultipleLink
                | Self::Symlink
                | Self::ParentSymlink
                | Self::LeafVanished
                | Self::Owner
                | Self::Perm
                | Self::FsType
                | Self::Path
        )
    }
}

/// Summary of root-directory entries classified using raw OS names (non-UTF-8
/// names set `has_other` rather than failing the listing).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RootEntryScan {
    pub(crate) has_store: bool,
    pub(crate) has_lock: bool,
    pub(crate) has_known_artifact: bool,
    pub(crate) has_other: bool,
}

impl RootEntryScan {
    #[allow(dead_code)]
    pub(crate) fn observe_raw(&mut self, raw: &[u8]) {
        match raw {
            b"STORE" => self.has_store = true,
            b"lock" => self.has_lock = true,
            b"attempt.key" | b"diag.key" | b"profile.json" | b"streams" | b"bodies" => {
                self.has_known_artifact = true;
            }
            _ => self.has_other = true,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn observe_str(&mut self, name: Option<&str>) {
        let Some(s) = name else {
            self.has_other = true;
            return;
        };
        #[cfg(windows)]
        {
            if s.eq_ignore_ascii_case("STORE") {
                self.has_store = true;
            } else if s.eq_ignore_ascii_case("lock") {
                self.has_lock = true;
            } else if s.eq_ignore_ascii_case("attempt.key")
                || s.eq_ignore_ascii_case("diag.key")
                || s.eq_ignore_ascii_case("profile.json")
                || s.eq_ignore_ascii_case("streams")
                || s.eq_ignore_ascii_case("bodies")
            {
                self.has_known_artifact = true;
            } else {
                self.has_other = true;
            }
        }
        #[cfg(not(windows))]
        {
            self.observe_raw(s.as_bytes());
        }
    }
}

/// Confined handle to a verified store root directory returned by
/// [`Root::open_or_create`], carrying an optional parent durability barrier.
pub(crate) struct EnsuredRoot {
    pub(crate) root: Root,
    parent_sync: Option<imp::ParentSync>,
}

impl EnsuredRoot {
    /// Flush the parent directory entry if it was not already synced during
    /// creation.
    pub(crate) fn sync_parent(&mut self) -> Result<(), FsRootError> {
        if let Some(ps) = self.parent_sync.take() {
            ps.sync()?;
        }
        Ok(())
    }

    /// Release any retained parent directory handle and return the confined `Root`.
    pub(crate) fn into_root(self) -> Root {
        self.root
    }
}

/// Confined handle to a verified store root directory.
pub(crate) struct Root {
    #[cfg(unix)]
    inner: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: imp::WinRoot,
}

impl Root {
    /// Open `dir` as a confined store root after verifying ownership, mode/DACL,
    /// and filesystem type.
    pub(crate) fn open(dir: &Path, opts: Options) -> Result<Self, FsRootError> {
        let clean = clean_root_target(dir)?;
        let meta = match std::fs::symlink_metadata(&clean) {
            Ok(m) => m,
            Err(e) => return Err(classify_root_stat_err(&clean, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(FsRootError::Symlink);
        }
        if !meta.is_dir() {
            return Err(FsRootError::NotDir);
        }
        let inner = imp::open_root_dir(&clean, opts).map_err(|e| match e {
            FsRootError::Io(_, ioe) => classify_root_stat_err(&clean, ioe),
            other => other,
        })?;
        Ok(Self { inner })
    }

    /// Ensure the single leaf directory `dir` exists inside an existing
    /// non-symlink parent directory (never creating ancestors and never
    /// mutating permissions/DACLs of pre-existing entries), and open `dir` as
    /// a verified confined `Root`.
    pub(crate) fn open_or_create(dir: &Path, opts: Options) -> Result<EnsuredRoot, FsRootError> {
        let clean = clean_root_target(dir)?;
        if has_dot_dot_segment(&clean) {
            return Err(FsRootError::Path);
        }
        let (parent, leaf) = split_parent_leaf(&clean)?;
        let (inner, parent_sync) = imp::open_or_create_leaf(&clean, &parent, &leaf, opts)?;
        Ok(EnsuredRoot {
            root: Self { inner },
            parent_sync,
        })
    }

    /// Classify entries in the root directory using raw OS names so non-UTF-8
    /// filenames set `has_other` rather than failing the listing.
    pub(crate) fn scan_root_entries(&self, opts: Options) -> Result<RootEntryScan, FsRootError> {
        imp::scan_root_entries(&self.inner, opts)
    }

    /// Check whether a single top-level entry exists inside the root without
    /// following symlinks.
    pub(crate) fn lstat_exists(&self, name: &str, opts: Options) -> Result<bool, FsRootError> {
        let parts = clean_parts(name)?;
        if parts.len() != 1 {
            return Err(FsRootError::Path);
        }
        imp::lstat_exists_in_root(&self.inner, parts[0], opts)
    }

    /// Verify a relative entry (`want_dir == true` for directory, `false` for regular file)
    /// and return its byte size.
    pub(crate) fn stat_verified(
        &self,
        rel: &str,
        want_dir: bool,
        opts: Options,
    ) -> Result<u64, FsRootError> {
        if rel == "." && want_dir {
            return imp::stat_verified(&self.inner, &[], true, opts);
        }
        let parts = clean_parts(rel)?;
        imp::stat_verified(&self.inner, &parts, want_dir, opts)
    }

    /// Open a verified regular file for reading and return `(File, size)`.
    pub(crate) fn open_verified(
        &self,
        rel: &str,
        opts: Options,
    ) -> Result<(File, u64), FsRootError> {
        let parts = clean_parts(rel)?;
        imp::open_verified_read(&self.inner, &parts, opts)
    }

    /// Create a new regular file (`O_CREAT | O_EXCL`) with owner-only `mode`.
    pub(crate) fn create_exclusive(
        &self,
        rel: &str,
        mode: u32,
        opts: Options,
    ) -> Result<File, FsRootError> {
        let parts = clean_parts(rel)?;
        imp::create_exclusive(&self.inner, &parts, mode, opts)
    }

    /// Open an existing verified regular file for appending (`O_WRONLY | O_APPEND`).
    pub(crate) fn open_append(&self, rel: &str, opts: Options) -> Result<File, FsRootError> {
        let parts = clean_parts(rel)?;
        imp::open_append(&self.inner, &parts, opts)
    }

    /// Open an existing verified regular file for writing without `O_APPEND` (used for rollback truncate).
    pub(crate) fn open_write(&self, rel: &str, opts: Options) -> Result<File, FsRootError> {
        let parts = clean_parts(rel)?;
        imp::open_write(&self.inner, &parts, opts)
    }

    /// Open or create the store `LOCK` file (`0o600`) inside the confined root.
    pub(crate) fn open_lock_file(&self, rel: &str, opts: Options) -> Result<File, FsRootError> {
        let parts = clean_parts(rel)?;
        imp::open_lock_file(&self.inner, &parts, opts)
    }

    /// Open an existing store lock file read-only inside the confined root
    /// without creating it.
    pub(crate) fn open_lock_file_read_only(
        &self,
        rel: &str,
        opts: Options,
    ) -> Result<File, FsRootError> {
        let parts = clean_parts(rel)?;
        imp::open_lock_file_read_only(&self.inner, &parts, opts)
    }

    /// Create or verify a subdirectory with mode `0o700`.
    pub(crate) fn mkdir(&self, rel: &str, opts: Options) -> Result<(), FsRootError> {
        let parts = clean_parts(rel)?;
        imp::mkdir_verified(&self.inner, &parts, opts)
    }

    /// Rename a relative file inside the root.
    pub(crate) fn rename(
        &self,
        old_rel: &str,
        new_rel: &str,
        opts: Options,
    ) -> Result<(), FsRootError> {
        let old_parts = clean_parts(old_rel)?;
        let new_parts = clean_parts(new_rel)?;
        imp::rename_in_root(&self.inner, &old_parts, &new_parts, opts)
    }

    /// Unlink a relative file inside the root.
    pub(crate) fn remove(&self, rel: &str, opts: Options) -> Result<(), FsRootError> {
        let parts = clean_parts(rel)?;
        imp::remove_in_root(&self.inner, &parts, opts)
    }

    /// `fsync` a relative directory inside the root (`"."` for the root itself).
    pub(crate) fn sync_dir(&self, rel: &str, opts: Options) -> Result<(), FsRootError> {
        if rel == "." {
            return imp::sync_dir_in_root(&self.inner, &[], opts);
        }
        let parts = clean_parts(rel)?;
        imp::sync_dir_in_root(&self.inner, &parts, opts)
    }

    /// `fsync` the root directory itself.
    #[allow(dead_code)]
    pub(crate) fn sync(&self, opts: Options) -> Result<(), FsRootError> {
        self.sync_dir(".", opts)
    }

    /// Read sorted entry names in a relative directory (`"."` for the root itself).
    pub(crate) fn read_dir_names(
        &self,
        rel: &str,
        opts: Options,
    ) -> Result<Vec<String>, FsRootError> {
        if rel == "." {
            return imp::read_dir_names_in_root(&self.inner, &[], opts);
        }
        let parts = clean_parts(rel)?;
        imp::read_dir_names_in_root(&self.inner, &parts, opts)
    }

    /// Check whether a verified directory has zero entries (`"."` for the root
    /// itself) without requiring entry names to be valid UTF-8.
    pub(crate) fn is_dir_empty(&self, rel: &str, opts: Options) -> Result<bool, FsRootError> {
        if rel == "." {
            return imp::is_dir_empty_in_root(&self.inner, &[], opts);
        }
        let parts = clean_parts(rel)?;
        imp::is_dir_empty_in_root(&self.inner, &parts, opts)
    }
}

/// Strips trailing path separators and trailing `/.` segments lexically without
/// resolving `..` or following symlinks, so `"link/"` and `"link/."` inspect
/// the symlink itself rather than dereferencing it.
fn clean_root_target(dir: &Path) -> Result<PathBuf, FsRootError> {
    if dir.as_os_str().is_empty() {
        return Err(FsRootError::Path);
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = dir.as_os_str().as_bytes();
        let floor = usize::from(bytes.first() == Some(&b'/'));
        let mut end = bytes.len();
        loop {
            while end > floor && end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            if end >= floor + 2 && bytes[end - 1] == b'.' && bytes[end - 2] == b'/' {
                end -= 1;
                continue;
            }
            break;
        }
        Ok(PathBuf::from(OsStr::from_bytes(&bytes[..end])))
    }
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        let is_sep = |c: u16| c == u16::from(b'/') || c == u16::from(b'\\');
        let mut floor = 0usize;
        if wide.len() >= 2 && wide[1] == u16::from(b':') {
            floor = 2;
            if wide.len() > 2 && is_sep(wide[2]) {
                floor = 3;
            }
        } else if wide.first().copied().is_some_and(is_sep) {
            floor = 1;
        }
        let mut end = wide.len();
        loop {
            while end > floor && end > 1 && is_sep(wide[end - 1]) {
                end -= 1;
            }
            if end >= floor + 2 && wide[end - 1] == u16::from(b'.') && is_sep(wide[end - 2]) {
                end -= 1;
                continue;
            }
            break;
        }
        Ok(PathBuf::from(OsString::from_wide(&wide[..end])))
    }
}

pub(crate) fn classify_root_stat_err(clean: &Path, err: io::Error) -> FsRootError {
    if imp::is_symlink_loop(&err) {
        return FsRootError::Symlink;
    }
    if err.kind() == io::ErrorKind::NotADirectory {
        return FsRootError::NotDir;
    }
    if err.kind() == io::ErrorKind::NotFound {
        for anc in clean.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            match std::fs::symlink_metadata(anc) {
                Ok(am) => {
                    if am.file_type().is_symlink() {
                        match std::fs::metadata(anc) {
                            Ok(tm) if !tm.is_dir() => return FsRootError::NotDir,
                            Ok(_) => {}
                            Err(te)
                                if te.kind() == io::ErrorKind::NotFound
                                    || imp::is_symlink_loop(&te) =>
                            {
                                return FsRootError::Symlink;
                            }
                            Err(te) if te.kind() == io::ErrorKind::NotADirectory => {
                                return FsRootError::NotDir;
                            }
                            Err(te) => return FsRootError::Io("stat", te),
                        }
                    } else if !am.is_dir() {
                        return FsRootError::NotDir;
                    }
                    if !anc
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        break;
                    }
                }
                Err(ae) if imp::is_symlink_loop(&ae) => {
                    return FsRootError::Symlink;
                }
                Err(ae) if ae.kind() == io::ErrorKind::NotADirectory => {
                    return FsRootError::NotDir;
                }
                Err(ae) if ae.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => break,
            }
        }
    }
    FsRootError::Io("stat", err)
}

fn clean_parts(rel: &str) -> Result<Vec<&str>, FsRootError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('\0')
    {
        return Err(FsRootError::Path);
    }
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(FsRootError::Path);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(FsRootError::Path);
    }
    Ok(parts)
}

fn has_dot_dot_segment(clean: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        clean
            .as_os_str()
            .as_bytes()
            .split(|&b| b == b'/')
            .any(|seg| seg == b"..")
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = clean.as_os_str().encode_wide().collect();
        wide.split(|&c| c == u16::from(b'/') || c == u16::from(b'\\'))
            .any(|seg| seg == [u16::from(b'.'), u16::from(b'.')])
    }
}

fn split_parent_leaf(clean: &Path) -> Result<(PathBuf, std::ffi::OsString), FsRootError> {
    if clean.as_os_str().is_empty() {
        return Err(FsRootError::Path);
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = clean.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(FsRootError::Path);
        }
        let floor = usize::from(bytes.first() == Some(&b'/'));
        if bytes.len() <= floor {
            return Err(FsRootError::Path);
        }
        let sep_idx = bytes[floor..]
            .iter()
            .rposition(|&b| b == b'/')
            .map(|i| floor + i);
        let (parent_bytes, leaf_bytes) = match sep_idx {
            None => {
                if floor == 0 {
                    (&b"."[..], bytes)
                } else {
                    (&bytes[..floor], &bytes[floor..])
                }
            }
            Some(idx) => {
                let mut pend = idx;
                while pend > floor && bytes[pend - 1] == b'/' {
                    pend -= 1;
                }
                (&bytes[..pend], &bytes[idx + 1..])
            }
        };
        if leaf_bytes.is_empty()
            || leaf_bytes == b"."
            || leaf_bytes == b".."
            || leaf_bytes.contains(&b'/')
            || leaf_bytes.contains(&b'\\')
            || leaf_bytes.contains(&b':')
            || leaf_bytes.contains(&0)
        {
            return Err(FsRootError::Path);
        }
        let parent = clean_root_target(Path::new(OsStr::from_bytes(parent_bytes)))?;
        Ok((parent, OsStr::from_bytes(leaf_bytes).to_os_string()))
    }
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = clean.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(FsRootError::Path);
        }
        let is_sep = |c: u16| c == u16::from(b'/') || c == u16::from(b'\\');
        let floor = if wide.len() >= 2 && wide[1] == u16::from(b':') {
            if wide.len() == 2 || !is_sep(wide[2]) {
                // Refuse bare drive ("C:") and drive-relative ("C:store").
                return Err(FsRootError::Path);
            }
            3usize
        } else if wide.len() >= 2 && is_sep(wide[0]) && is_sep(wide[1]) {
            // UNC prefix \\server\share\... — refuse bare \\server or \\server\share.
            let mut i = 2;
            while i < wide.len() && !is_sep(wide[i]) {
                i += 1;
            }
            if i >= wide.len() {
                return Err(FsRootError::Path);
            }
            i += 1;
            while i < wide.len() && !is_sep(wide[i]) {
                i += 1;
            }
            if i >= wide.len() {
                return Err(FsRootError::Path);
            }
            i + 1
        } else if wide.first().copied().is_some_and(is_sep) {
            1usize
        } else {
            0usize
        };
        if wide.len() <= floor {
            return Err(FsRootError::Path);
        }
        let sep_idx = wide[floor..]
            .iter()
            .rposition(|&c| is_sep(c))
            .map(|i| floor + i);
        let (parent_wide, leaf_wide) = match sep_idx {
            None => {
                if floor == 0 {
                    (vec![u16::from(b'.')], wide.as_slice())
                } else {
                    (wide[..floor].to_vec(), &wide[floor..])
                }
            }
            Some(idx) => {
                let mut pend = idx;
                while pend > floor && is_sep(wide[pend - 1]) {
                    pend -= 1;
                }
                (wide[..pend].to_vec(), &wide[idx + 1..])
            }
        };
        if leaf_wide.is_empty()
            || leaf_wide == [u16::from(b'.')]
            || leaf_wide == [u16::from(b'.'), u16::from(b'.')]
            || leaf_wide
                .iter()
                .any(|&c| is_sep(c) || c == u16::from(b':') || c == 0)
        {
            return Err(FsRootError::Path);
        }
        let parent_os = OsString::from_wide(&parent_wide);
        let parent = clean_root_target(Path::new(&parent_os))?;
        Ok((parent, OsString::from_wide(leaf_wide)))
    }
}
