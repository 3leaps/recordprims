// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests for `crates/recordprims`, mirroring `store_test.go`, `body_test.go`,
//! `body_unix_test.go`, `internal/fsroot/fsroot_test.go`, `internal/lock/lock_test.go`,
//! and `internal/jfile/jfile_test.go`.

use std::fs;
use std::io::{self, Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use crate::body::{
    body_file, digest_hex, BodyStateKind, Provenance, PublicationLease, RemoveBodyOutcome,
    RemoveBodyReason, RemoveBodyRequest, DEFAULT_PENDING_BODY_TTL, DIR_BODY_INCARNATION,
    DIR_BODY_SHA256, DIR_BODY_TMP,
};
use crate::error::{is_indeterminate, Error, ErrorCode};
use crate::fsroot::{self, FsRootError, Root};
use crate::instant::{format_instant, parse_instant, Clock, Instant};
use crate::jfile::{Appender, JFileError};
use crate::lock::FileLock;
#[cfg(unix)]
use crate::store::FILE_DIAG_KEY;
use crate::store::{
    hex_encode, init, open, BodyRef, InitOptions, OpenOptions, Store, DEFAULT_BODY_REMOVAL_STREAM,
    DEFAULT_IDEMPOTENCY_WINDOW, FILE_ATTEMPT_KEY, FILE_LOCK, FILE_STORE, KEY_LEN,
};
use crate::stream::{Mode, RetireReason, UseClosure, Write, WriteOutcome};
use crate::wire::MAX_SAFE_INTEGER;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_fs() -> fsroot::Options {
    fsroot::Options {
        allow_tmpfs: true,
        allow_overlay: true,
    }
}

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new() -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("random");
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "recordprims-rust-test-{}-{}-{}",
            std::process::id(),
            n,
            hex_encode(&raw)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            let tmp_dir = self.path.join("bodies").join("tmp");
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StepClock {
    now: Mutex<Instant>,
}

impl StepClock {
    fn new(initial: Instant) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(initial),
        })
    }

    fn advance(&self, d: Duration) {
        let mut g = self.now.lock().unwrap();
        *g = g.saturating_add(d);
    }
}

impl Clock for StepClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }
}

fn open_body_store() -> (Store, TempStoreDir, Arc<StepClock>) {
    let td = TempStoreDir::new();
    let t0 = parse_instant("2026-10-25T12:00:00.000000Z").unwrap();
    let clk = StepClock::new(t0);
    init(
        td.path(),
        InitOptions {
            clock: Some(clk.clone()),
            fs: test_fs(),
            ..Default::default()
        },
    )
    .expect("init");
    let store = open(
        td.path(),
        OpenOptions {
            clock: Some(clk.clone()),
            fs: test_fs(),
            ..Default::default()
        },
    )
    .expect("open");
    (store, td, clk)
}

fn digest_of(b: &[u8]) -> String {
    let sum = Sha256::digest(b);
    format!("sha256:{}", hex_encode(&sum))
}

fn put(s: &Store, b: &[u8]) -> (BodyRef, PublicationLease) {
    s.put_body(Cursor::new(b), "application/octet-stream")
        .expect("put_body")
}

fn state_of(s: &Store, b: &[u8]) -> BodyStateKind {
    s.inner
        .with_lock(|| {
            let desig = s.inner.read_designated_state()?;
            let d = digest_of(b);
            let st = s
                .inner
                .eval_body_state(&desig, digest_hex(&d), b.len() as i64)?;
            Ok(st.kind)
        })
        .expect("state_of")
}

fn test_prov() -> Provenance {
    Provenance {
        actor_kind: "process".into(),
        actor: "test".into(),
        ..Default::default()
    }
}

fn remove_req(b: &[u8]) -> RemoveBodyRequest {
    RemoveBodyRequest {
        digest: digest_of(b),
        length: b.len() as i64,
        complete_incarnation: None,
        reason: RemoveBodyReason::Retention,
        provenance: test_prov(),
        authorization: None,
    }
}

fn remove(s: &Store, b: &[u8]) -> RemoveBodyOutcome {
    s.remove_body(&remove_req(b)).expect("remove_body").outcome
}

fn expire(clk: &StepClock) {
    clk.advance(DEFAULT_PENDING_BODY_TTL + Duration::from_secs(1));
}

fn fail_at(s: &Store, phase: &'static str) {
    let fired = Arc::new(AtomicBool::new(false));
    s.set_hook(Some(Arc::new(move |p| {
        if p == phase && !fired.swap(true, Ordering::SeqCst) {
            return Err(Error::Io {
                op: "write",
                class: crate::error::IoClass::Other,
                indeterminate: false,
            });
        }
        Ok(())
    })));
}

fn set_incarnation(s: &Store, b: &[u8], n: u64) {
    s.inner
        .with_lock(|| {
            s.inner.ensure_body_dirs()?;
            let d = digest_of(b);
            s.inner.write_incarnation(digest_hex(&d), n)
        })
        .expect("set_incarnation");
}

#[test]
fn test_init_open_round_trip() {
    let (s, _td, _clk) = open_body_store();
    assert_eq!(s.store_id().len(), 32);
    assert_eq!(s.idempotency_window(), DEFAULT_IDEMPOTENCY_WINDOW);
    assert_eq!(s.inner.attempt_key.len(), KEY_LEN);
    assert_eq!(s.inner.diag_key.len(), KEY_LEN);
    let prof = s.profile();
    assert_eq!(prof.runtime.stratum, "journal-files");
    assert_eq!(
        prof.runtime.body_removal_stream,
        DEFAULT_BODY_REMOVAL_STREAM
    );
    assert_eq!(prof.runtime.commit_strategy, "fsync_file_and_dir");
}

#[test]
fn test_open_refuses_v1_store_format() {
    let (s, td, _) = open_body_store();
    drop(s);
    let p = td.path().join(FILE_STORE);
    fs::write(
        &p,
        r#"{"format":"recordprims-fs/v1","store_id":"0123456789abcdef0123456789abcdef","key_generation":1,"created_at":"2026-11-10T00:00:00.000000Z","idempotency_window_ms":60000}"#,
    )
    .unwrap();
    let err = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .expect_err("want error");
    assert_eq!(err.code(), ErrorCode::StoreInvalid);
    assert!(
        err.to_string().contains("pre-journal store format"),
        "got {err}"
    );
}

#[test]
fn test_init_records_custom_window_and_refuses_non_empty() {
    let td = TempStoreDir::new();
    init(
        td.path(),
        InitOptions {
            idempotency_window: Some(Duration::from_secs(60)),
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();
    let s = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(s.idempotency_window(), Duration::from_secs(60));

    let err = init(
        td.path(),
        InitOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreInvalid);
}

#[test]
fn test_store_ids_are_unique_and_key_tampering_refused() {
    let (a, td_a, _) = open_body_store();
    let (b, _td_b, _) = open_body_store();
    assert_ne!(a.store_id(), b.store_id());
    assert_ne!(a.inner.attempt_key, b.inner.attempt_key);
    drop(a);

    fs::write(td_a.path().join(FILE_ATTEMPT_KEY), b"short").unwrap();
    let err = open(
        td_a.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreInvalid);
}

#[cfg(unix)]
#[test]
fn test_open_refuses_permissive_key_and_hardlinked_file() {
    use std::os::unix::fs::PermissionsExt;
    let (s, td, _) = open_body_store();
    drop(s);
    let diag_path = td.path().join(FILE_DIAG_KEY);
    fs::set_permissions(&diag_path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreInvalid);
    fs::set_permissions(&diag_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Hardlink check: link attempt.key to another name inside the store root.
    let link_path = td.path().join("extra.link");
    fs::hard_link(td.path().join(FILE_ATTEMPT_KEY), &link_path).unwrap();
    let err = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreInvalid);
}

/// A refusal is `store_invalid` and keeps the caller's outcome marker; an
/// ordinary I/O failure stays an `Io` error with its marker. Matches the Go
/// twin's `ioErr`.
#[test]
fn refusal_mapping_keeps_outcome_marker() {
    for ind in [false, true] {
        for refusal in [
            FsRootError::NotDir,
            FsRootError::NotRegular,
            FsRootError::MultipleLink,
            FsRootError::Symlink,
            FsRootError::Owner,
            FsRootError::Perm,
            FsRootError::FsType,
            FsRootError::Path,
        ] {
            let err = refusal.into_store_error("open", ind);
            assert_eq!(err.code(), ErrorCode::StoreInvalid, "{err}");
            assert_eq!(is_indeterminate(&err), ind, "{err}");
            assert!(err.io_error().is_none(), "{err}");
            assert!(
                err.to_string().starts_with("recordprims: invalid store: "),
                "{err}"
            );
        }
        let err = FsRootError::Io("read", io::Error::from(io::ErrorKind::PermissionDenied))
            .into_store_error("open", ind);
        assert_ne!(err.code(), ErrorCode::StoreInvalid);
        assert!(err.io_error().is_some());
        assert_eq!(is_indeterminate(&err), ind);
    }
}

#[test]
fn test_errors_carry_no_path() {
    let td = TempStoreDir::new();
    let err = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    let dir_str = td.path().to_string_lossy();
    let base_str = td.path().file_name().unwrap().to_string_lossy();
    assert!(
        !msg.contains(dir_str.as_ref()) && !msg.contains(base_str.as_ref()),
        "error discloses path: {msg}"
    );
}

#[test]
fn test_with_lock_is_exclusive_between_handles() {
    let (a, td, _) = open_body_store();
    let b = open(
        td.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();
    let (tx_held, rx_held) = std::sync::mpsc::channel();
    let (tx_done, rx_done) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        a.inner
            .with_lock(|| {
                tx_held.send(()).unwrap();
                rx_done.recv().unwrap();
                Ok(())
            })
            .unwrap();
    });
    rx_held.recv().unwrap();
    let err = b.inner.with_lock(|| Ok(())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Locked);
    tx_done.send(()).unwrap();
    handle.join().unwrap();
}

#[test]
fn test_parse_instant_canonical_spelling() {
    let cases = [
        ("2026-10-20T00:00:01.000000Z", true),
        ("2026-10-25T13:00:00.123456Z", true),
        ("2024-02-29T12:00:00.000000Z", true),
        ("0001-01-01T00:00:00.000000Z", true),
        ("9999-12-31T23:59:59.999999Z", true),
        ("2026-10-20T00:00:03Z", false),
        ("2026-10-20T00:00:01.25Z", false),
        ("2026-10-20T00:00:03.0000000Z", false),
        ("2026-10-25T13:00:00.1234567Z", false),
        ("2026-10-20T00:00:01.000000+00:00", false),
        ("2026-10-20t00:00:01.000000Z", false),
        ("2026-10-20T00:00:01.000000z", false),
        ("2026-10-20 00:00:01.000000Z", false),
        ("2026-10-20T00:00:01,000000Z", false),
        (" 2026-10-20T00:00:01.000000Z", false),
        ("2026-10-20T00:00:01.000000Z\n", false),
        ("2026-02-30T00:00:01.000000Z", false),
        ("2026-02-29T00:00:01.000000Z", false),
        ("2026-10-20T24:00:00.000000Z", false),
        ("2026-10-20T23:60:00.000000Z", false),
        ("2026-12-31T23:59:60.000000Z", false),
        ("2026-13-01T00:00:00.000000Z", false),
        ("2026-00-01T00:00:00.000000Z", false),
        ("2026-10-00T00:00:00.000000Z", false),
        ("0000-01-01T00:00:00.000000Z", false),
        ("\u{ff12}026-10-20T00:00:01.000000Z", false),
        ("", false),
    ];
    for (inp, ok) in cases {
        match parse_instant(inp) {
            Ok(inst) => {
                assert!(ok, "expected {inp:?} to be rejected");
                assert_eq!(format_instant(inst), inp);
            }
            Err(e) => {
                assert!(!ok, "expected {inp:?} to be accepted, got {e}");
                assert_eq!(e.code(), ErrorCode::Schema);
            }
        }
    }
}

#[test]
fn test_put_body_publishes_available_with_lease_and_empty_body() {
    let (s, td, _) = open_body_store();
    let b = b"hello body";
    let (r, l) = put(&s, b);
    assert_eq!(r.digest, digest_of(b));
    assert_eq!(r.length, b.len() as i64);
    assert_eq!(r.media_type, "application/octet-stream");
    assert_eq!(l.digest, r.digest);
    assert_eq!(l.id.len(), 32);
    assert_eq!(state_of(&s, b), BodyStateKind::Available);

    let h = digest_hex(&r.digest);
    let stored = fs::read(
        td.path()
            .join("bodies")
            .join("sha256")
            .join(&h[..2])
            .join(h),
    )
    .unwrap();
    assert_eq!(stored, b);
    let tmp_entries: Vec<_> = fs::read_dir(td.path().join("bodies").join("tmp"))
        .unwrap()
        .collect();
    assert!(tmp_entries.is_empty());

    let (empty_ref, _) = put(&s, b"");
    assert_eq!(empty_ref.length, 0);
    assert_eq!(empty_ref.digest, digest_of(b""));
}

#[test]
fn test_put_body_refuses_bad_media_type() {
    let (s, _td, _clk) = open_body_store();
    for mt in ["", "text", "Text/plain", "text/plain; charset=utf-8"] {
        let err = s.put_body(Cursor::new(b"x"), mt).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Schema);
    }
}

#[test]
fn test_put_body_twice_keeps_incarnation_and_issues_second_lease() {
    let (s, _td, _clk) = open_body_store();
    let b = b"same";
    let (_, l1) = put(&s, b);
    let (_, l2) = put(&s, b);
    assert_ne!(l1.id, l2.id);
    let d = digest_of(b);
    let (n, _) = s.inner.read_incarnation(digest_hex(&d)).unwrap();
    assert_eq!(n, 1);
}

#[test]
fn test_remove_body_lifecycle_and_leases() {
    let (s, td, clk) = open_body_store();
    assert_eq!(remove(&s, b"never"), RemoveBodyOutcome::Absent);

    let mut req = remove_req(b"never");
    req.complete_incarnation = Some(1);
    assert_eq!(
        s.remove_body(&req).unwrap().outcome,
        RemoveBodyOutcome::Superseded
    );

    let b = b"leased";
    put(&s, b);
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Pending);
    expire(&clk);
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Removed);
    assert_eq!(state_of(&s, b), BodyStateKind::Removed);
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Absent);

    // Republish -> incarnation 2
    put(&s, b);
    expire(&clk);
    let mut old_req = remove_req(b);
    old_req.complete_incarnation = Some(1);
    assert_eq!(
        s.remove_body(&old_req).unwrap().outcome,
        RemoveBodyOutcome::Superseded
    );
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Removed);

    // ProtectionUnknown when an unreadable/empty stream dir exists
    let b2 = b"prot";
    put(&s, b2);
    expire(&clk);
    fs::create_dir_all(td.path().join("streams").join("0123")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            td.path().join("streams").join("0123"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    assert_eq!(remove(&s, b2), RemoveBodyOutcome::ProtectionUnknown);
}

#[test]
fn test_corrupt_and_missing_body_detection() {
    let (s, td, clk) = open_body_store();
    let b = b"pristine";
    let (r, _) = put(&s, b);
    expire(&clk);
    let h = digest_hex(&r.digest);
    let p = td
        .path()
        .join("bodies")
        .join("sha256")
        .join(&h[..2])
        .join(h);
    fs::write(&p, b"tampered").unwrap();
    assert_eq!(state_of(&s, b), BodyStateKind::Corrupt);
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Conflict);
    let err = s.put_body(Cursor::new(b), "text/plain").unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreInvalid);

    let (s2, td2, clk2) = open_body_store();
    let b2 = b"vanishes";
    let (r2, _) = put(&s2, b2);
    expire(&clk2);
    let h2 = digest_hex(&r2.digest);
    fs::remove_file(
        td2.path()
            .join("bodies")
            .join("sha256")
            .join(&h2[..2])
            .join(h2),
    )
    .unwrap();
    assert_eq!(state_of(&s2, b2), BodyStateKind::IntegrityLoss);
    assert_eq!(remove(&s2, b2), RemoveBodyOutcome::Missing);
}

#[test]
fn test_crash_recovery_and_fault_hooks() {
    let (s, td, clk) = open_body_store();
    let b = b"half removed";
    put(&s, b);
    expire(&clk);
    fail_at(&s, "remove.tombstone_fsynced");
    let err = s.remove_body(&remove_req(b)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BodyIncomplete);
    assert_eq!(err.body_incomplete_state(), Some("removal_pending"));
    assert!(is_indeterminate(&err));
    assert_eq!(remove(&s, b), RemoveBodyOutcome::Removed);

    // Put after removal_started advances incarnation
    let b2 = b"resurrected";
    put(&s, b2);
    expire(&clk);
    fail_at(&s, "remove.tombstone_fsynced");
    let _ = s.remove_body(&remove_req(b2));
    s.set_hook(None);
    put(&s, b2);
    let d2 = digest_of(b2);
    let h2 = digest_hex(&d2);
    assert_eq!(s.inner.read_incarnation(h2).unwrap().0, 2);
    assert_eq!(state_of(&s, b2), BodyStateKind::Available);

    // Deleted counter uses journal bound + 1
    expire(&clk);
    assert_eq!(remove(&s, b2), RemoveBodyOutcome::Removed);
    fs::remove_file(td.path().join("bodies").join("incarnation").join(h2)).unwrap();
    put(&s, b2);
    assert_eq!(s.inner.read_incarnation(h2).unwrap().0, 3);

    // Crash between rename and body_published leaves publishing; retry completes
    let b3 = b"half published";
    fail_at(&s, "body.dir_fsynced");
    let err = s.put_body(Cursor::new(b3), "text/plain").unwrap_err();
    assert_eq!(err.body_incomplete_state(), Some("publishing"));
    assert_eq!(remove(&s, b3), RemoveBodyOutcome::Pending);
    let phases = Arc::new(Mutex::new(Vec::new()));
    let phases_clone = phases.clone();
    s.set_hook(Some(Arc::new(move |p| {
        phases_clone.lock().unwrap().push(p.to_owned());
        Ok(())
    })));
    put(&s, b3);
    assert_eq!(state_of(&s, b3), BodyStateKind::Available);
    let d3 = digest_of(b3);
    assert_eq!(s.inner.read_incarnation(digest_hex(&d3)).unwrap().0, 1);
    let recorded = phases.lock().unwrap().clone();
    let pub_idx = recorded
        .iter()
        .position(|x| x == "body.published_written")
        .unwrap();
    let lease_idx = recorded
        .iter()
        .position(|x| x == "body.lease_written")
        .unwrap();
    assert!(pub_idx < lease_idx);
}

#[test]
fn test_incarnation_exhaustion_and_ceiling() {
    let (s, _td, _clk) = open_body_store();
    let b = b"exhausted";
    set_incarnation(&s, b, MAX_SAFE_INTEGER as u64);
    assert_eq!(state_of(&s, b), BodyStateKind::Unpublished);
    let err = s.put_body(Cursor::new(b), "text/plain").unwrap_err();
    assert_eq!(err.code(), ErrorCode::Schema);
    assert!(!is_indeterminate(&err));

    let b_last = b"last";
    set_incarnation(&s, b_last, (MAX_SAFE_INTEGER as u64) - 1);
    put(&s, b_last);
    let d_last = digest_of(b_last);
    assert_eq!(
        s.inner.read_incarnation(digest_hex(&d_last)).unwrap().0,
        MAX_SAFE_INTEGER as u64
    );
    // Republishing live body at ceiling succeeds without increment
    put(&s, b_last);
    assert_eq!(state_of(&s, b_last), BodyStateKind::Available);
}

#[test]
fn test_put_body_refuses_length_above_ceiling() {
    let (s, _td, _clk) = open_body_store();
    s.inner.max_body_length.store(4, Ordering::SeqCst);
    let res_ok = s.put_body(Cursor::new(b"1234"), "text/plain");
    let res_err = s.put_body(Cursor::new(b"12345"), "text/plain");
    s.inner
        .max_body_length
        .store(MAX_SAFE_INTEGER, Ordering::SeqCst);

    res_ok.expect("at ceiling should succeed");
    let err = res_err.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Schema);
    assert!(!is_indeterminate(&err));
    assert_eq!(state_of(&s, b"12345"), BodyStateKind::Unpublished);
}

struct PanicReader {
    remaining: usize,
}

impl Read for PanicReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            panic!("reader panic");
        }
        let k = buf.len().min(self.remaining);
        buf[..k].fill(b'x');
        self.remaining -= k;
        Ok(k)
    }
}

#[test]
fn test_put_body_panic_removes_staged_file() {
    let b = b"panic body";
    for phase in [
        "reader",
        "body.tmp_written",
        "body.tmp_fsynced",
        "body.incarnation_written",
        "body.renamed",
    ] {
        let (s, _td, _clk) = open_body_store();
        if phase != "reader" {
            let target = phase.to_owned();
            s.set_hook(Some(Arc::new(move |p| {
                if p == target {
                    panic!("hook panic");
                }
                Ok(())
            })));
        }
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            if phase == "reader" {
                let _ = s.put_body(
                    PanicReader {
                        remaining: 100 << 10,
                    },
                    "application/octet-stream",
                );
            } else {
                let _ = s.put_body(Cursor::new(b), "application/octet-stream");
            }
        }));
        assert!(panicked.is_err(), "expected panic at {phase}");
        s.set_hook(None);
        let names = s
            .inner
            .root
            .read_dir_names(DIR_BODY_TMP, s.inner.fso)
            .unwrap();
        assert!(
            names.is_empty(),
            "staged files left after panic at {phase}: {names:?}"
        );
        put(&s, b);
        assert_eq!(state_of(&s, b), BodyStateKind::Available);
    }
}

#[cfg(unix)]
#[test]
fn test_staging_cleanup_failure_reporting() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return;
    }

    // 1. Determinate refusal after staging + failed cleanup -> Schema with unlink IoError
    let (s, td, _) = open_body_store();
    let b = b"orphan";
    set_incarnation(&s, b, MAX_SAFE_INTEGER as u64);
    let tmp_dir = td.path().join("bodies").join("tmp");
    let tmp_dir_clone = tmp_dir.clone();
    s.set_hook(Some(Arc::new(move |p| {
        if p == "body.tmp_fsynced" {
            fs::set_permissions(&tmp_dir_clone, fs::Permissions::from_mode(0o500)).unwrap();
        }
        Ok(())
    })));
    let err = s.put_body(Cursor::new(b), "text/plain").unwrap_err();
    s.set_hook(None);
    fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err.code(), ErrorCode::Schema);
    assert!(!is_indeterminate(&err));
    assert_eq!(err.io_error().map(|(op, _)| op), Some("unlink"));
    assert_eq!(
        s.inner
            .root
            .read_dir_names(DIR_BODY_TMP, s.inner.fso)
            .unwrap()
            .len(),
        1
    );

    // 2. Indeterminate failure after durable step + failed cleanup -> indeterminate BodyIncomplete with unlink IoError
    let (s2, td2, _) = open_body_store();
    let b2 = b"mid publication";
    let tmp_dir2 = td2.path().join("bodies").join("tmp");
    let tmp_dir2_clone = tmp_dir2.clone();
    s2.set_hook(Some(Arc::new(move |p| {
        if p == "body.incarnation_fsynced" {
            fs::set_permissions(&tmp_dir2_clone, fs::Permissions::from_mode(0o500)).unwrap();
            return Err(Error::Io {
                op: "fsync",
                class: crate::error::IoClass::Other,
                indeterminate: true,
            });
        }
        Ok(())
    })));
    let err2 = s2.put_body(Cursor::new(b2), "text/plain").unwrap_err();
    s2.set_hook(None);
    fs::set_permissions(&tmp_dir2, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err2.code(), ErrorCode::BodyIncomplete);
    assert!(is_indeterminate(&err2));
    assert_eq!(err2.io_error().map(|(op, _)| op), Some("unlink"));
    put(&s2, b2);
    assert_eq!(state_of(&s2, b2), BodyStateKind::Available);
}

#[test]
fn test_fsroot_lock_and_jfile_primitives() {
    let td = TempStoreDir::new();
    let root = Root::open(td.path(), test_fs()).unwrap();

    // Path traversal refused
    assert!(matches!(
        root.open_verified("../escape", test_fs()),
        Err(FsRootError::Path)
    ));
    assert!(matches!(
        root.open_verified("/abs", test_fs()),
        Err(FsRootError::Path)
    ));

    // Lock acquisition and contention
    let f1 = root.open_lock_file("lock", test_fs()).unwrap();
    let f2 = root.open_lock_file("lock", test_fs()).unwrap();
    let g1 = FileLock::acquire(&f1, Duration::ZERO).unwrap();
    assert!(FileLock::acquire(&f2, Duration::ZERO).is_err());
    g1.release().unwrap();
    let g2 = FileLock::acquire(&f2, Duration::ZERO).unwrap();
    g2.release().unwrap();

    // JFile cut-verified append
    let app = Appender::new(test_fs());
    let jf = root
        .create_exclusive("journal.ndjson", 0o600, test_fs())
        .unwrap();
    jf.sync_all().unwrap();
    drop(jf);
    app.append(&root, "journal.ndjson", 0, b"{\"seq\":1}\n", true)
        .unwrap();
    assert!(matches!(
        app.append(&root, "journal.ndjson", 0, b"{\"seq\":2}\n", true),
        Err(JFileError::CutMismatch)
    ));
    app.append(&root, "journal.ndjson", 10, b"{\"seq\":2}\n", true)
        .unwrap();
    let _ = DIR_BODY_SHA256;
    let _ = DIR_BODY_INCARNATION;
    let _ = body_file("0000");
}

#[cfg(unix)]
#[test]
fn test_unix_fifo_refused_without_blocking() {
    let td = TempStoreDir::new();
    let root = Root::open(td.path(), test_fs()).unwrap();
    let fifo_path = td.path().join("pipe.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    assert!(matches!(
        root.open_verified("pipe.fifo", test_fs()),
        Err(FsRootError::NotRegular)
    ));
    assert!(matches!(
        root.open_append("pipe.fifo", test_fs()),
        Err(FsRootError::NotRegular)
    ));
    assert!(matches!(
        root.open_write("pipe.fifo", test_fs()),
        Err(FsRootError::NotRegular)
    ));
    assert!(matches!(
        root.open_lock_file("pipe.fifo", test_fs()),
        Err(FsRootError::NotRegular)
    ));
}

// ---- Streams (stream.go parity for plain streams) ----

mod streams {
    use super::*;
    use crate::store::{stream_dir, Pin};
    use crate::stream::{
        Continues, FrameHeader, FrameReader, Mode, ProtectionRequest, ReleaseOutcome, ReleaseSink,
        RetireOutcome, RetireReason, UseClosure, UsePurpose, UseRequest, Write, WriteOutcome,
    };

    fn record(stream: &str, rid: &str, rev: u64) -> Vec<u8> {
        format!(
            r#"{{"v":1,"stream":"{stream}","record_id":"{rid}","revision":{rev},"payload_contract":"contract: example/v0","payload":{{"n":{rev}}},"provenance":{{"actor_kind":"process","actor":"test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#
        )
        .into_bytes()
    }

    fn write(stream: &str, rid: &str, key: &str) -> Write {
        Write {
            record: record(stream, rid, 1),
            idempotency_key: key.to_owned(),
            ..Write::default()
        }
    }

    fn serve() -> UseRequest {
        UseRequest {
            purpose: UsePurpose::Serve,
            selection: Vec::new(),
            closure: UseClosure::MetadataOnly,
        }
    }

    fn store_with_record() -> (Store, TempStoreDir, Arc<StepClock>) {
        let (s, td, clk) = open_body_store();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let r = st.append(&write("obs.t", "a", "k1")).unwrap();
        assert_eq!(r.outcome, WriteOutcome::Appended);
        (s, td, clk)
    }

    fn protection(
        stream: &str,
        key: &str,
        action: &str,
        rid: &str,
        digest_hex: &str,
        extra: &str,
    ) -> ProtectionRequest {
        ProtectionRequest {
            raw: format!(
                r#"{{"v":1,"stream":"{stream}","idempotency_key":"{key}","action":"{action}"{extra},"target":{{"stream":"{stream}","record_id":"{rid}","revision":1,"digest":"sha256:{digest_hex}"}},"scope":"record","reason":"{reason}","evidence":{{"ref":"case-1","digest":"sha256:{e}"}},"observed_at":"2026-01-01T00:00:00.000000Z","provenance":{{"actor_kind":"process","actor":"test"}}}}"#,
                e = "e".repeat(64),
                reason = if action == "restore" { "hold_released" } else { "security_hold" },
            )
            .into_bytes(),
        }
    }

    #[test]
    fn retire_unkeyed_and_keyed_outcomes() {
        let (s, _td, clk) = store_with_record();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        st.append(&write("obs.t", "b", "k2")).unwrap();

        clk.advance(Duration::from_secs(1));
        let r = st.retire("a", RetireReason::Withdrawn, None).unwrap();
        assert_eq!(
            (r.outcome, r.seq, r.receipt),
            (RetireOutcome::Retired, Some(4), None)
        );
        let at = r.at.unwrap();
        clk.advance(Duration::from_secs(1));
        let again = st.retire("a", RetireReason::Operator, None).unwrap();
        assert_eq!(again.outcome, RetireOutcome::AlreadyRetired);
        assert_eq!((again.seq, again.at), (Some(4), Some(at)));
        assert_eq!(
            st.retire("zz", RetireReason::Withdrawn, None)
                .unwrap()
                .outcome,
            RetireOutcome::NoRecord
        );
        assert!(st.head("a").unwrap().unwrap().retired);
        assert_eq!(
            st.append(&Write {
                record: record("obs.t", "a", 1),
                idempotency_key: "k3".into(),
                ..Write::default()
            })
            .unwrap()
            .outcome,
            WriteOutcome::RetiredRecord
        );

        let keyed = st
            .retire("b", RetireReason::Retention, Some("k-r"))
            .unwrap();
        assert_eq!(
            (keyed.outcome, keyed.seq),
            (RetireOutcome::Retired, Some(5))
        );
        clk.advance(Duration::from_secs(1));
        let replay = st
            .retire("b", RetireReason::Retention, Some("k-r"))
            .unwrap();
        assert_eq!(replay, keyed, "a keyed replay returns the stored receipt");
        assert_eq!(
            st.retire("b", RetireReason::Retention, Some("k2"))
                .unwrap()
                .outcome,
            RetireOutcome::IdempotencyConflict
        );
        assert_eq!(
            st.retire("zz", RetireReason::Retention, Some("k-z"))
                .unwrap()
                .outcome,
            RetireOutcome::TargetNotFound
        );
        assert!(matches!(
            st.retire("bad id", RetireReason::Withdrawn, None),
            Err(Error::Schema(_))
        ));
        assert!(matches!(
            st.retire("b", RetireReason::Withdrawn, Some(&"k".repeat(257))),
            Err(Error::Schema(_))
        ));
        assert_eq!(st.head("b").unwrap().unwrap().pin.revision, 1);

        // An empty key is an unkeyed retirement, as in Go.
        clk.advance(Duration::from_secs(1));
        st.append(&write("obs.t", "c", "k4")).unwrap();
        clk.advance(Duration::from_secs(1));
        let empty = st.retire("c", RetireReason::Withdrawn, Some("")).unwrap();
        assert_eq!(
            (empty.outcome, empty.receipt),
            (RetireOutcome::Retired, None)
        );
        assert!(st.head("c").unwrap().unwrap().retired);
        assert_eq!(
            st.retire("c", RetireReason::Withdrawn, Some(""))
                .unwrap()
                .outcome,
            RetireOutcome::AlreadyRetired
        );
        assert_eq!(
            st.retire("zz", RetireReason::Withdrawn, Some(""))
                .unwrap()
                .outcome,
            RetireOutcome::NoRecord
        );
    }

    #[test]
    fn protect_hold_refuses_export_until_restored() {
        let (s, _td, clk) = store_with_record();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        let pin = st.head("a").unwrap().unwrap().pin;
        let dhex = pin.digest.strip_prefix("sha256:").unwrap().to_owned();
        let export = UseRequest {
            purpose: UsePurpose::Export,
            selection: vec![pin],
            closure: UseClosure::MetadataOnly,
        };

        clk.advance(Duration::from_secs(1));
        let hold = protection("obs.t", "k-h", "tombstone", "a", &dhex, "");
        let rc = st.protect(&hold).unwrap();
        assert_eq!((rc.outcome.as_str(), rc.seq), ("tombstoned", Some(3)));
        clk.advance(Duration::from_secs(1));
        assert_eq!(
            st.protect(&hold).unwrap(),
            rc,
            "replay returns the stored receipt"
        );
        let res = st.release(&export, None).unwrap();
        assert_eq!(res.outcome, ReleaseOutcome::Refused);
        assert_eq!(res.refusal_reason.as_deref(), Some("protected_use"));

        let ghost = protection("obs.t", "k-g", "tombstone", "zz", &dhex, "");
        let rej = st.protect(&ghost).unwrap();
        assert_eq!(rej.outcome, "rejected");
        assert_eq!(rej.reason.as_deref(), Some("target_not_found"));
        assert_eq!(rej.seq, None);
        assert!(matches!(
            st.protect(&protection("obs.other", "k-x", "tombstone", "a", &dhex, "")),
            Err(Error::Schema(_))
        ));
        assert!(matches!(
            st.protect(&ProtectionRequest {
                raw: b"{}".to_vec()
            }),
            Err(Error::Schema(_))
        ));

        let restore = protection("obs.t", "k-u", "restore", "a", &dhex, r#","restores":3"#);
        let un = st.protect(&restore).unwrap();
        assert_eq!((un.outcome.as_str(), un.seq), ("untombstoned", Some(4)));
        assert_eq!(
            st.release(&export, None).unwrap().outcome,
            ReleaseOutcome::Released
        );
    }

    #[derive(Default)]
    struct Frames(Vec<Pin>);

    impl ReleaseSink for Frames {
        fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            let mut b = Vec::new();
            r.read_to_end(&mut b).unwrap();
            self.0.push(h.pin.clone());
            Ok(())
        }
    }

    #[test]
    fn explicit_selection_applies_to_every_purpose() {
        let (s, _td, clk) = open_body_store();
        let st = s.open_stream("sel", Mode::Revisioned, None).unwrap();
        let mut pins = std::collections::HashMap::new();
        for id in ["plain", "other", "retired", "held"] {
            clk.advance(Duration::from_secs(1));
            let rc = st.append(&write("sel", id, &format!("k-{id}"))).unwrap();
            pins.insert(id, rc.pin.unwrap());
        }
        clk.advance(Duration::from_secs(1));
        st.retire("retired", RetireReason::Withdrawn, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let held = pins["held"].clone();
        let hex = held.digest.strip_prefix("sha256:").unwrap().to_owned();
        let hold = st
            .protect(&protection("sel", "k-hold", "tombstone", "held", &hex, ""))
            .unwrap();
        assert_eq!(hold.outcome, "tombstoned");

        for purpose in [UsePurpose::Serve, UsePurpose::Export, UsePurpose::Reuse] {
            for closure in [UseClosure::MetadataOnly, UseClosure::FullContent] {
                let req = |selection: Vec<Pin>| UseRequest {
                    purpose,
                    selection,
                    closure,
                };
                let mut sink = Frames::default();
                let res = st
                    .release(&req(vec![pins["plain"].clone()]), Some(&mut sink))
                    .unwrap();
                assert_eq!(res.outcome, ReleaseOutcome::Released, "{purpose:?}");
                assert_eq!(sink.0, vec![pins["plain"].clone()], "{purpose:?}");
                assert_eq!(res.omitted.len(), 3, "{purpose:?}");

                let mut sink = Frames::default();
                let res = st
                    .release(
                        &req(vec![pins["plain"].clone(), held.clone()]),
                        Some(&mut sink),
                    )
                    .unwrap();
                assert_eq!(res.outcome, ReleaseOutcome::Refused, "{purpose:?} held");
                assert_eq!(res.refusal_reason.as_deref(), Some("protected_use"));
                assert!(sink.0.is_empty(), "{purpose:?} held delivered frames");

                let mut sink = Frames::default();
                let res = st
                    .release(&req(vec![pins["retired"].clone()]), Some(&mut sink))
                    .unwrap();
                if purpose == UsePurpose::Serve {
                    assert_eq!(res.outcome, ReleaseOutcome::Refused, "serve retired");
                    assert_eq!(res.refusal_reason.as_deref(), Some("protected_use"));
                    assert!(sink.0.is_empty(), "serve retired delivered frames");
                } else {
                    assert_eq!(res.outcome, ReleaseOutcome::Released, "{purpose:?} retired");
                    assert_eq!(sink.0.len(), 1);
                }
            }
        }

        for (purpose, want) in [
            (UsePurpose::Serve, 2),
            (UsePurpose::Export, 3),
            (UsePurpose::Reuse, 3),
        ] {
            let mut sink = Frames::default();
            let res = st
                .release(
                    &UseRequest {
                        purpose,
                        selection: Vec::new(),
                        closure: UseClosure::MetadataOnly,
                    },
                    Some(&mut sink),
                )
                .unwrap();
            assert_eq!(res.outcome, ReleaseOutcome::Released, "{purpose:?}");
            assert_eq!(sink.0.len(), want, "{purpose:?} empty selection");
            assert_eq!(res.omitted.len(), 4 - want, "{purpose:?} omitted");
        }
    }

    struct Reenter<'a> {
        store: &'a Store,
        open_err: Option<Error>,
        open_existing_err: Option<Error>,
        close_err: Option<Error>,
    }
    impl ReleaseSink for Reenter<'_> {
        fn frame(&mut self, _: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            let mut b = Vec::new();
            r.read_to_end(&mut b).unwrap();
            self.open_err = self
                .store
                .open_stream("obs.t", Mode::Revisioned, None)
                .err();
            self.open_existing_err = self
                .store
                .open_existing_stream("obs.t", Mode::Revisioned, None)
                .err();
            self.close_err = self.store.close().err();
            Ok(())
        }
    }

    #[test]
    fn release_sink_reentry_is_refused() {
        let (s, _td, _clk) = store_with_record();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        let mut sink = Reenter {
            store: &s,
            open_err: None,
            open_existing_err: None,
            close_err: None,
        };
        let res = st.release(&serve(), Some(&mut sink)).unwrap();
        assert_eq!(sink.open_err, Some(Error::SinkReentered));
        assert_eq!(sink.open_existing_err, Some(Error::SinkReentered));
        assert_eq!(sink.close_err, Some(Error::SinkReentered));
        assert_eq!(res.outcome, ReleaseOutcome::Released);
        // The guard is cleared after release: the store is usable again.
        s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
    }

    struct Failing;
    impl ReleaseSink for Failing {
        fn frame(&mut self, _: &FrameHeader, _: &mut FrameReader<'_>) -> Result<(), Error> {
            Err(Error::Schema("caller detail".into()))
        }
    }

    struct Skipping;
    impl ReleaseSink for Skipping {
        fn frame(&mut self, _: &FrameHeader, _: &mut FrameReader<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Consumes the first frame fully, then fails on the next.
    struct FailSecond {
        seen: usize,
    }
    impl ReleaseSink for FailSecond {
        fn frame(&mut self, _: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            self.seen += 1;
            if self.seen == 2 {
                return Err(Error::Schema("caller detail".into()));
            }
            let mut b = Vec::new();
            r.read_to_end(&mut b).unwrap();
            Ok(())
        }
    }

    #[test]
    fn release_sink_error_keeps_progress() {
        let (s, _td, clk) = store_with_record();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        st.append(&write("obs.t", "b", "k2")).unwrap();
        let mut sink = FailSecond { seen: 0 };
        let res = st.release(&serve(), Some(&mut sink)).unwrap();
        assert_eq!(res.sink_error, Some(Error::SinkError));
        assert_eq!(res.outcome, ReleaseOutcome::Uncertain);
        assert_eq!(res.frames_completed, 1);
        assert_eq!(res.frame_in_flight, Some(1));
        let first = res.released_through_pin.expect("first frame delivered");
        assert_eq!(first.record_id, "a");
        assert_eq!(res.selection.len(), 2);
    }

    #[test]
    fn release_sink_error_and_short_read() {
        let (s, _td, _clk) = store_with_record();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        let res = st.release(&serve(), Some(&mut Failing)).unwrap();
        assert_eq!(res.sink_error, Some(Error::SinkError));
        assert_eq!(res.outcome, ReleaseOutcome::Uncertain);
        assert_eq!(res.frame_in_flight, Some(0));
        assert_eq!(res.frames_completed, 0);
        assert_eq!(res.released_through_pin, None);
        let res = st.release(&serve(), Some(&mut Skipping)).unwrap();
        assert_eq!(res.sink_error, None, "a short read is not a sink error");
        assert_eq!(res.outcome, ReleaseOutcome::Uncertain);
        assert_eq!(res.frame_in_flight, Some(0));
        assert_eq!(res.frames_completed, 0);
    }

    /// Records each frame's kind after reading it fully; fails on frame
    /// `fail_at` when set.
    #[derive(Default)]
    struct Kinds {
        kinds: Vec<crate::stream::FrameKind>,
        bodies: Vec<Vec<u8>>,
        fail_at: Option<usize>,
    }

    impl ReleaseSink for Kinds {
        fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            self.kinds.push(h.kind);
            if self.fail_at == Some(h.index) {
                return Err(Error::Schema("caller detail".into()));
            }
            let mut b = Vec::new();
            r.read_to_end(&mut b).unwrap();
            self.bodies.push(b);
            Ok(())
        }
    }

    struct ReadServedFixture {
        s: Store,
        _td: TempStoreDir,
        pins: std::collections::HashMap<&'static str, Pin>,
        body: Vec<u8>,
    }

    /// A stream with a plain record (two revisions), a record with a body, a
    /// retired record and a record whose revision is held.
    fn read_served_fixture() -> ReadServedFixture {
        let (s, td, clk) = open_body_store();
        let body = b"served-body-bytes".to_vec();
        let mut pins = std::collections::HashMap::new();
        {
            let st = s.open_stream("rs", Mode::Revisioned, None).unwrap();
            let mut add = |name: &'static str, w: Write| {
                clk.advance(Duration::from_secs(1));
                pins.insert(name, st.append(&w).unwrap().pin.unwrap());
            };
            add("plain1", write("rs", "plain", "k-plain1"));
            let p1 = record("rs", "plain", 2);
            let sup = format!(
                r#","supersedes":{{"revision":1,"digest":"{}"}}"#,
                st.head("plain").unwrap().unwrap().pin.digest
            );
            let mut rec2 = String::from_utf8(p1).unwrap();
            rec2 = rec2.replacen(
                r#","payload_contract""#,
                &format!(r#"{sup},"payload_contract""#),
                1,
            );
            add(
                "plain2",
                Write {
                    record: rec2.into_bytes(),
                    idempotency_key: "k-plain2".into(),
                    ..Write::default()
                },
            );
            let (bref, lease) = put(&s, &body);
            let rec = String::from_utf8(record("rs", "body", 1))
                .unwrap()
                .replacen(
                    r#""payload":{"n":1}"#,
                    &format!(
                        r#""body":{{"digest":"{}","length":{},"media_type":"{}"}}"#,
                        bref.digest, bref.length, bref.media_type
                    ),
                    1,
                );
            add(
                "body",
                Write {
                    record: rec.into_bytes(),
                    idempotency_key: "k-body".into(),
                    lease: Some(lease),
                    ..Write::default()
                },
            );
            add("retired", write("rs", "retired", "k-retired"));
            add("held", write("rs", "held", "k-held"));
            clk.advance(Duration::from_secs(1));
            st.retire("retired", RetireReason::Withdrawn, None).unwrap();
            clk.advance(Duration::from_secs(1));
            let hex = pins["held"]
                .digest
                .strip_prefix("sha256:")
                .unwrap()
                .to_owned();
            let rc = st
                .protect(&protection("rs", "k-hold", "tombstone", "held", &hex, ""))
                .unwrap();
            assert_eq!(rc.outcome, "tombstoned");
        }
        ReadServedFixture {
            s,
            _td: td,
            pins,
            body,
        }
    }

    #[test]
    fn read_served_delivers_exactly_the_pin() {
        use crate::stream::{FrameKind, ServedReadOutcome};
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let rec = [FrameKind::Record];
        let both = [FrameKind::Record, FrameKind::Body];
        for (name, closure, want) in [
            ("plain1", UseClosure::MetadataOnly, &rec[..]),
            ("plain1", UseClosure::FullContent, &rec[..]),
            ("plain2", UseClosure::FullContent, &rec[..]),
            ("body", UseClosure::MetadataOnly, &rec[..]),
            ("body", UseClosure::FullContent, &both[..]),
        ] {
            let mut sink = Kinds::default();
            let got = st
                .read_served(&f.pins[name], closure, Some(&mut sink))
                .unwrap();
            assert_eq!(got.outcome, ServedReadOutcome::Served, "{name}/{closure:?}");
            assert_eq!(got.reason, None);
            assert!(got.cut.is_some());
            assert_eq!(got.frames, want.len(), "{name}/{closure:?}");
            assert_eq!(got.delivery, Some(ReleaseOutcome::Released));
            assert_eq!(got.frames_completed, want.len());
            assert_eq!(got.frame_in_flight, None);
            assert_eq!(got.sink_error, None);
            assert_eq!(sink.kinds, want, "{name}/{closure:?}");
            if want.len() == 2 {
                assert_eq!(sink.bodies[1], f.body);
            }
        }
    }

    /// Appends revision 1 of `rid` on `st` referencing a stored copy of
    /// `body`, and returns its pin.
    fn append_body_record(s: &Store, st: &crate::stream::Stream, rid: &str, body: &[u8]) -> Pin {
        let (bref, lease) = put(s, body);
        let rec = String::from_utf8(record(st.id(), rid, 1))
            .unwrap()
            .replacen(
                r#""payload":{"n":1}"#,
                &format!(
                    r#""body":{{"digest":"{}","length":{},"media_type":"{}"}}"#,
                    bref.digest, bref.length, bref.media_type
                ),
                1,
            );
        st.append(&Write {
            record: rec.into_bytes(),
            idempotency_key: format!("k-{rid}"),
            lease: Some(lease),
            ..Write::default()
        })
        .unwrap()
        .pin
        .unwrap()
    }

    /// Counts body-file reads and the bytes they took.
    fn count_body_reads(s: &Store) -> Arc<std::sync::Mutex<(usize, usize)>> {
        let n = Arc::new(std::sync::Mutex::new((0usize, 0usize)));
        let c = n.clone();
        s.set_hook(Some(Arc::new(move |p| {
            if let Some(k) = p.strip_prefix("body.read:") {
                let mut g = c.lock().unwrap();
                g.0 += 1;
                g.1 += k.parse::<usize>().unwrap();
            }
            Ok(())
        })));
        n
    }

    #[test]
    fn release_refusal_reads_no_body() {
        use crate::stream::ServedReadOutcome;
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let held = append_body_record(&f.s, &st, "held-body", b"held body bytes");
        let hex = held.digest.strip_prefix("sha256:").unwrap().to_owned();
        let rc = st
            .protect(&protection(
                "rs",
                "k-hold-body",
                "tombstone",
                "held-body",
                &hex,
                "",
            ))
            .unwrap();
        assert_eq!(rc.outcome, "tombstoned");

        let reads = count_body_reads(&f.s);
        let got = st
            .read_served(&held, UseClosure::FullContent, Some(&mut Kinds::default()))
            .unwrap();
        assert_eq!(got.outcome, ServedReadOutcome::NotServed);
        let res = st
            .release(
                &UseRequest {
                    purpose: UsePurpose::Export,
                    selection: vec![f.pins["body"].clone(), held.clone()],
                    closure: UseClosure::FullContent,
                },
                Some(&mut Kinds::default()),
            )
            .unwrap();
        assert_eq!(res.refusal_reason.as_deref(), Some("protected_use"));
        assert_eq!(
            *reads.lock().unwrap(),
            (0, 0),
            "refused releases read bodies"
        );

        let got = st
            .read_served(
                &f.pins["body"],
                UseClosure::FullContent,
                Some(&mut Kinds::default()),
            )
            .unwrap();
        assert_eq!((got.outcome, got.frames), (ServedReadOutcome::Served, 2));
        assert_eq!(*reads.lock().unwrap(), (1, f.body.len()));
        f.s.set_hook(None);
    }

    #[test]
    fn release_reads_each_body_once() {
        let (s, _td, clk) = open_body_store();
        let st = s.open_stream("shared", Mode::Revisioned, None).unwrap();
        let body = b"one shared body";
        let mut pins = Vec::new();
        for i in 0..3 {
            clk.advance(Duration::from_secs(1));
            pins.push(append_body_record(&s, &st, &format!("r{i}"), body));
        }
        let reads = count_body_reads(&s);
        let mut sink = Kinds::default();
        let res = st
            .release(
                &UseRequest {
                    purpose: UsePurpose::Serve,
                    selection: pins,
                    closure: UseClosure::FullContent,
                },
                Some(&mut sink),
            )
            .unwrap();
        assert_eq!(
            (res.outcome, res.frames_completed),
            (ReleaseOutcome::Released, 6)
        );
        assert_eq!(*reads.lock().unwrap(), (1, body.len()));
        for i in [1, 3, 5] {
            assert_eq!(sink.bodies[i], body);
        }
        s.set_hook(None);
    }

    #[test]
    fn read_served_without_sink_evaluates_only() {
        use crate::stream::ServedReadOutcome;
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let got = st
            .read_served(&f.pins["body"], UseClosure::FullContent, None)
            .unwrap();
        assert_eq!(got.outcome, ServedReadOutcome::Served);
        assert_eq!(
            (got.frames, got.delivery, got.frames_completed),
            (2, None, 0)
        );
        let got = st
            .read_served(&f.pins["held"], UseClosure::FullContent, None)
            .unwrap();
        assert_eq!(got.outcome, ServedReadOutcome::NotServed);
        assert_eq!((got.frames, got.delivery), (0, None));
    }

    /// Held, retired, absent and digest-mismatched pins give one public
    /// result at the same cut and never call the sink.
    #[test]
    fn read_served_denials_are_indistinguishable() {
        use crate::stream::ServedReadOutcome;
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let mut wrong_digest = f.pins["plain2"].clone();
        wrong_digest.digest = f.pins["plain1"].digest.clone();
        let mut other_digest = f.pins["plain1"].clone();
        other_digest.digest = digest_of(b"nothing");
        let mut absent_rev = f.pins["plain2"].clone();
        absent_rev.revision = 3;
        let mut absent_rec = f.pins["plain1"].clone();
        absent_rec.record_id = "never-written".into();
        let mut other_stream = f.pins["plain1"].clone();
        other_stream.stream = "elsewhere".into();
        let cases = [
            f.pins["held"].clone(),
            f.pins["retired"].clone(),
            wrong_digest,
            other_digest,
            absent_rev,
            absent_rec,
            other_stream,
        ];
        for closure in [UseClosure::MetadataOnly, UseClosure::FullContent] {
            let mut first = None;
            for pin in &cases {
                let mut sink = Kinds::default();
                let got = st.read_served(pin, closure, Some(&mut sink)).unwrap();
                assert_eq!(got.outcome, ServedReadOutcome::NotServed, "{pin:?}");
                assert!(got.cut.is_some());
                assert!(sink.kinds.is_empty(), "{pin:?} called the sink");
                match &first {
                    None => first = Some(got),
                    Some(want) => assert_eq!(&got, want, "{pin:?}"),
                }
            }
        }
    }

    /// Under full content a revision whose body cannot be delivered reads
    /// the same as an absent pin; under metadata only it is served.
    #[test]
    fn read_served_undeliverable_body_is_not_served() {
        use crate::stream::ServedReadOutcome;
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let dig = digest_of(&f.body);
        let h = dig.strip_prefix("sha256:").unwrap();
        fs::remove_file(f._td.path().join(crate::body::body_file(h))).unwrap();
        let mut absent = f.pins["body"].clone();
        absent.record_id = "never-written".into();
        let mut results = Vec::new();
        for pin in [f.pins["body"].clone(), absent] {
            let mut sink = Kinds::default();
            let got = st
                .read_served(&pin, UseClosure::FullContent, Some(&mut sink))
                .unwrap();
            assert_eq!(got.outcome, ServedReadOutcome::NotServed, "{pin:?}");
            assert!(sink.kinds.is_empty());
            results.push(got);
        }
        assert_eq!(results[0], results[1]);
        let mut sink = Kinds::default();
        let got = st
            .read_served(&f.pins["body"], UseClosure::MetadataOnly, Some(&mut sink))
            .unwrap();
        assert_eq!((got.outcome, got.frames), (ServedReadOutcome::Served, 1));
        assert_eq!(sink.kinds.len(), 1);
    }

    #[test]
    fn read_served_rejects_malformed_pins() {
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        let good = f.pins["plain1"].clone();
        let mutate = |m: &dyn Fn(&mut Pin)| {
            let mut p = good.clone();
            m(&mut p);
            p
        };
        for pin in [
            mutate(&|p| p.stream = String::new()),
            mutate(&|p| p.stream = "Upper".into()),
            mutate(&|p| p.record_id = String::new()),
            mutate(&|p| p.revision = 0),
            mutate(&|p| p.revision = 1u64 << 53),
            mutate(&|p| p.revision = u64::MAX),
            mutate(&|p| p.digest = "sha256:abc".into()),
            mutate(&|p| p.digest = p.digest.to_uppercase()),
        ] {
            let mut sink = Kinds::default();
            assert!(
                matches!(
                    st.read_served(&pin, UseClosure::MetadataOnly, Some(&mut sink)),
                    Err(Error::Schema(_))
                ),
                "{pin:?}"
            );
            assert!(sink.kinds.is_empty());
        }
    }

    #[test]
    fn read_served_sink_failure_reports_progress() {
        use crate::stream::ServedReadOutcome;
        let f = read_served_fixture();
        let st = f.s.open_stream("rs", Mode::Revisioned, None).unwrap();
        for fail_at in [0usize, 1] {
            let mut sink = Kinds {
                fail_at: Some(fail_at),
                ..Kinds::default()
            };
            let got = st
                .read_served(&f.pins["body"], UseClosure::FullContent, Some(&mut sink))
                .unwrap();
            assert_eq!(got.outcome, ServedReadOutcome::Served);
            assert_eq!(got.sink_error, Some(Error::SinkError));
            assert_eq!(got.frames, 2);
            assert_eq!(got.delivery, Some(ReleaseOutcome::Uncertain));
            assert_eq!(got.frames_completed, fail_at);
            assert_eq!(got.frame_in_flight, Some(fail_at));
            assert_eq!(sink.kinds.len(), fail_at + 1);
        }
    }

    /// A stream whose journal cannot be replayed is refused for every pin
    /// with protection_unavailable and no cut.
    #[test]
    fn read_served_invalid_journal_has_no_cut() {
        use crate::stream::ServedReadOutcome;
        let (s, td, clk) = open_body_store();
        let st = s.open_stream("rs-bad", Mode::SingleRevision, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let pin = st
            .append(&write("rs-bad", "doc-1", "k-1"))
            .unwrap()
            .pin
            .unwrap();
        let jpath = td.path().join(stream_dir("rs-bad")).join("journal.ndjson");
        let mut raw = fs::read(&jpath).unwrap();
        raw.extend_from_slice(b"{\"not\":\"an entry\"}\n");
        fs::write(&jpath, &raw).unwrap();
        let absent = Pin {
            stream: "rs-bad".into(),
            record_id: "never-written".into(),
            revision: 1,
            digest: digest_of(b""),
        };
        for pin in [pin, absent] {
            let mut sink = Kinds::default();
            let got = st
                .read_served(&pin, UseClosure::MetadataOnly, Some(&mut sink))
                .unwrap();
            assert_eq!(got.outcome, ServedReadOutcome::Refused, "{pin:?}");
            assert_eq!(got.reason.as_deref(), Some("protection_unavailable"));
            assert_eq!((got.cut, got.frames), (None, 0));
            assert!(sink.kinds.is_empty());
        }
    }

    #[test]
    fn torn_tail_is_reported_not_repaired() {
        let (s, td, _clk) = store_with_record();
        let jpath = td.path().join(stream_dir("obs.t")).join("journal.ndjson");
        let mut raw = fs::read(&jpath).unwrap();
        let good = raw.len();
        raw.extend_from_slice(b"{\"v\":1,\"seq\":3");
        fs::write(&jpath, &raw).unwrap();
        let st = s.open_stream("obs.t", Mode::Revisioned, None);
        match st {
            Err(Error::DamagedTail {
                last_cut_seq,
                last_cut_offset,
                damaged_bytes_count,
                ..
            }) => {
                assert_eq!(last_cut_seq, 2);
                assert_eq!(last_cut_offset, good as i64);
                assert_eq!(damaged_bytes_count, (raw.len() - good) as i64);
            }
            other => panic!("want damaged tail, got {other:?}"),
        }
        assert_eq!(fs::read(&jpath).unwrap(), raw, "replay must not repair");
    }

    #[test]
    fn sealed_and_continuation_streams_are_refused() {
        let (s, td, _clk) = store_with_record();
        // Unknown source stream or unsupported capability returns ContinuationUnsupported.
        assert_eq!(
            s.open_stream(
                "obs.next",
                Mode::Revisioned,
                Some(Continues {
                    capability: "contract: durable-record/v1".into(),
                    stream: "obs.missing".into(),
                    cut_seq: 2,
                    cut_digest: format!("sha256:{}", "0".repeat(64)),
                }),
            )
            .unwrap_err(),
            Error::ContinuationUnsupported
        );
        // Existing source stream with mismatched cut digest returns JournalInvalid("continuation").
        assert_eq!(
            s.open_stream(
                "obs.next",
                Mode::Revisioned,
                Some(Continues {
                    capability: "contract: durable-record/v1".into(),
                    stream: "obs.t".into(),
                    cut_seq: 2,
                    cut_digest: format!("sha256:{}", "0".repeat(64)),
                }),
            )
            .unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        for (marker, want_err) in [
            ("SEALED", Error::StreamSealed),
            (
                "stream-seal.json",
                Error::JournalInvalid {
                    reason: "continuation".into(),
                },
            ),
            (
                "reclaimed.json",
                Error::JournalInvalid {
                    reason: "continuation".into(),
                },
            ),
        ] {
            let p = td.path().join(stream_dir("obs.t")).join(marker);
            // Written through the store root, so the file carries the
            // owner-only permissions (Unix) or DACL (Windows) it verifies.
            crate::store::write_file_durable(
                &s.inner.root,
                &format!("{}/{marker}", stream_dir("obs.t")),
                b"{}",
                s.inner.fso,
            )
            .unwrap();
            assert_eq!(st.head("a").unwrap_err(), want_err, "{marker}");
            assert_eq!(
                st.retire("a", RetireReason::Withdrawn, None).unwrap_err(),
                want_err,
                "{marker}"
            );
            let hold = protection("obs.t", "k-h", "tombstone", "a", &"0".repeat(64), "");
            assert_eq!(st.protect(&hold).unwrap_err(), want_err, "{marker}");
            let res = st.release(&serve(), None).unwrap();
            assert_eq!(res.outcome, ReleaseOutcome::Refused, "{marker}");
            fs::remove_file(&p).unwrap();
        }
        assert!(st.head("a").unwrap().is_some());
    }

    #[test]
    fn tampered_index_is_rebuilt_from_the_journal() {
        let (s, td, _clk) = store_with_record();
        let idx = td.path().join(stream_dir("obs.t")).join("heads.idx");
        let want = fs::read(&idx).unwrap();
        fs::write(&idx, b"{\"entries\":[]}\n").unwrap();
        let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
        assert!(st.head("a").unwrap().is_some());
        assert_eq!(fs::read(&idx).unwrap(), want);
    }

    #[test]
    fn designated_stream_and_mode_mismatch_are_refused() {
        let (s, _td, _clk) = store_with_record();
        assert!(matches!(
            s.open_stream(DEFAULT_BODY_REMOVAL_STREAM, Mode::Revisioned, None),
            Err(Error::Schema(_))
        ));
        assert!(matches!(
            s.open_stream("obs.t", Mode::SingleRevision, None),
            Err(Error::Schema(_))
        ));
    }

    /// A store entry the root refuses (symlink, group or other permission
    /// bits) is `store_invalid` wherever it is met, matching the Go twin.
    #[cfg(unix)]
    #[test]
    fn stream_path_refusals_are_store_invalid() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        type Tamper = fn(&Path);
        let cases: [(&str, Tamper); 4] = [
            ("journal mode 0640", |root| {
                let j = root.join(stream_dir("obs.t")).join("journal.ndjson");
                std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o640)).unwrap();
            }),
            ("stream dir symlink", |root| {
                let sdir = root.join(stream_dir("obs.t"));
                let real = sdir.with_extension("real");
                std::fs::rename(&sdir, &real).unwrap();
                symlink(real.file_name().unwrap(), &sdir).unwrap();
            }),
            ("streams dir symlink", |root| {
                let sd = root.join("streams");
                let real = root.with_extension("streams-real");
                std::fs::rename(&sd, &real).unwrap();
                symlink(&real, &sd).unwrap();
            }),
            ("journal symlink", |root| {
                let j = root.join(stream_dir("obs.t")).join("journal.ndjson");
                let real = j.with_extension("real");
                std::fs::rename(&j, &real).unwrap();
                symlink(real.file_name().unwrap(), &j).unwrap();
            }),
        ];
        for (name, tamper) in cases {
            let (s, td, clk) = store_with_record();
            let st = s.open_stream("obs.t", Mode::Revisioned, None).unwrap();
            tamper(&td.path);
            let code = |r: Result<(), Error>| r.err().map(|e| e.code());
            assert_eq!(
                code(s.open_stream("obs.t", Mode::Revisioned, None).map(|_| ())),
                Some(ErrorCode::StoreInvalid),
                "{name}: open_stream"
            );
            assert_eq!(
                code(st.release(&serve(), None).map(|_| ())),
                Some(ErrorCode::StoreInvalid),
                "{name}: release"
            );
            clk.advance(Duration::from_secs(1));
            assert_eq!(
                code(st.append(&write("obs.t", "b", "k2")).map(|_| ())),
                Some(ErrorCode::StoreInvalid),
                "{name}: append"
            );
            let real = td.path.with_extension("streams-real");
            if real.exists() {
                std::fs::remove_dir_all(&real).unwrap();
            }
        }
    }
}

mod producer_instant {
    use super::*;
    use crate::instant::{normalize_producer_instant, producer_instant};
    use crate::stream::{Mode, Write, WriteOutcome};
    use crate::wire::{self, Kind, Node};
    use std::time::UNIX_EPOCH;

    /// testdata/producer-instant.json, shared with the Go tests.
    /// `None` outside a repository checkout; see `checkout_root`.
    fn vectors() -> Option<Node> {
        let path = crate::conformance::checkout_root()?.join("testdata/producer-instant.json");
        let raw = fs::read(&path).unwrap();
        let v = wire::parse_json(&raw).unwrap();
        for list in ["spellings", "native", "record_digests"] {
            assert!(!v.get(list).unwrap().elems.is_empty(), "{list} is empty");
        }
        Some(v)
    }

    fn text<'a>(n: &'a Node, k: &str) -> &'a str {
        n.get(k).map_or("", |v| v.str_val.as_str())
    }

    fn refused(n: &Node) -> bool {
        n.get("refused")
            .is_some_and(|v| v.kind == Kind::Bool && v.bool_val)
    }

    #[test]
    fn spellings_match_the_shared_vectors() {
        let Some(v) = vectors() else { return };
        for c in &v.get("spellings").unwrap().elems {
            let (name, input) = (text(c, "name"), text(c, "input"));
            let got = normalize_producer_instant(input);
            if refused(c) {
                assert!(
                    matches!(got, Err(Error::Schema(_))),
                    "{name}: {input:?} = {got:?}, want a Schema refusal"
                );
                continue;
            }
            let out = got.unwrap_or_else(|e| panic!("{name}: {input:?}: {e:?}"));
            assert_eq!(out, text(c, "canonical"), "{name}");
            assert!(parse_instant(&out).is_ok(), "{name}: output not canonical");
            assert_eq!(normalize_producer_instant(&out).unwrap(), out, "{name}");
            // A lenient spelling never passes the strict wire parser.
            assert_eq!(parse_instant(input).is_ok(), input == out, "{name}");
        }
    }

    #[test]
    fn native_values_match_the_shared_vectors() {
        let Some(v) = vectors() else { return };
        let mut unrepresentable = Vec::new();
        for c in &v.get("native").unwrap().elems {
            let name = text(c, "name");
            let secs: i64 = c.get("unix_seconds").unwrap().token.parse().unwrap();
            let nanos: u32 = c.get("nanos").unwrap().token.parse().unwrap();
            let t = if secs >= 0 {
                UNIX_EPOCH + Duration::new(secs.unsigned_abs(), nanos)
            } else {
                UNIX_EPOCH - Duration::new(secs.unsigned_abs(), 0) + Duration::new(0, nanos)
            };
            // SystemTime resolution is platform-defined (100 ns on Windows).
            // A vector the platform cannot hold exactly is not this
            // platform's input; the Go tests and the other vectors cover it.
            let want_ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
            let held_ns = match t.duration_since(UNIX_EPOCH) {
                Ok(d) => i128::try_from(d.as_nanos()).unwrap(),
                Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap(),
            };
            if held_ns != want_ns {
                unrepresentable.push(name.to_owned());
                continue;
            }
            let got = producer_instant(t);
            if refused(c) {
                assert!(
                    matches!(got, Err(Error::Schema(_))),
                    "{name}: {got:?}, want a Schema refusal"
                );
            } else {
                assert_eq!(got.unwrap(), text(c, "canonical"), "{name}");
            }
        }
        // Only values with a nonzero remainder below 100 ns may be
        // unrepresentable, and only where SystemTime counts 100 ns steps
        // (Windows). The "in 100 ns steps" vectors keep a sub-microsecond
        // remainder there, so refusal is still exercised on every platform.
        if cfg!(windows) {
            assert_eq!(
                unrepresentable,
                [
                    "sub-microsecond remainder",
                    "one nanosecond",
                    "sub-microsecond remainder before 1970"
                ],
                "unrepresentable vectors"
            );
        } else {
            assert!(
                unrepresentable.is_empty(),
                "unrepresentable vectors: {unrepresentable:?}"
            );
        }
        // The store clock still truncates; the producer path refuses.
        let t = UNIX_EPOCH + Duration::new(1_795_435_200, 123_456_789);
        assert_eq!(
            format_instant(Instant::from_system_time(t)),
            "2026-11-23T12:00:00.123456Z"
        );
        assert!(producer_instant(t).is_err());
    }

    fn record_with(tmpl: &Node, at: &str) -> Vec<u8> {
        let mut rec = tmpl.clone();
        let payload = rec.fields.iter_mut().find(|m| m.name == "payload").unwrap();
        let obs = payload
            .value
            .fields
            .iter_mut()
            .find(|m| m.name == "observed_at")
            .unwrap();
        obs.value = Node::string(at);
        wire::encode(&rec)
    }

    #[test]
    fn record_digest_does_not_depend_on_the_input_spelling() {
        let Some(v) = vectors() else { return };
        for c in &v.get("record_digests").unwrap().elems {
            let (s, _td, clk) = open_body_store();
            let st = s
                .open_stream("obs.producer", Mode::Revisioned, None)
                .unwrap();
            let tmpl = c.get("record").unwrap();
            let mut first = None;
            for input in &c.get("inputs").unwrap().elems {
                let at = normalize_producer_instant(&input.str_val).unwrap();
                assert_eq!(at, text(c, "canonical"));
                clk.advance(Duration::from_secs(1));
                let rc = st
                    .append(&Write {
                        record: record_with(tmpl, &at),
                        idempotency_key: "k-producer".into(),
                        ..Write::default()
                    })
                    .unwrap();
                assert_eq!(rc.outcome, WriteOutcome::Appended, "{}", input.str_val);
                assert_eq!(
                    rc.pin.as_ref().unwrap().digest,
                    text(c, "record_digest"),
                    "{}",
                    input.str_val
                );
                match &first {
                    None => first = Some(rc),
                    Some(f) => assert_eq!(&rc, f, "replay returns the original receipt"),
                }
            }
        }
    }
}

#[test]
fn test_init_precreates_lock_file_and_fs_options() {
    let td = TempStoreDir::new();
    init(
        td.path(),
        InitOptions {
            fs: crate::FsOptions {
                allow_tmpfs: true,
                allow_overlay: true,
            },
            ..Default::default()
        },
    )
    .unwrap();
    let lock_meta = fs::symlink_metadata(td.path().join(FILE_LOCK)).unwrap();
    assert!(lock_meta.file_type().is_file());
    assert_eq!(lock_meta.len(), 0);

    let s = crate::open_existing(
        td.path(),
        OpenOptions {
            fs: crate::FsOptions {
                allow_tmpfs: true,
                allow_overlay: true,
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(s.inner.fso.allow_overlay);
    assert!(s.inner.fso.allow_tmpfs);
    s.close().unwrap();
}

#[test]
fn test_open_existing_and_open_existing_stream_semantics() {
    let base = TempStoreDir::new();
    let missing = base.path().join("absent-store");

    // Missing path: open returns StoreInvalid, open_existing returns StoreNotFound.
    let err_open = open(
        &missing,
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_open.code(), ErrorCode::StoreInvalid);

    let err_exist = crate::open_existing(
        &missing,
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_exist, Error::StoreNotFound);
    assert_eq!(err_exist.code(), ErrorCode::StoreNotFound);
    assert!(!is_indeterminate(&err_exist));
    assert!(!err_exist
        .to_string()
        .contains(&missing.display().to_string()));
    assert!(!missing.exists());

    // Valid empty 0700 directory -> StoreNotFound, left untouched.
    let empty_dir = TempStoreDir::new();
    let err_empty = crate::open_existing(
        empty_dir.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_empty, Error::StoreNotFound);
    assert!(fs::read_dir(empty_dir.path()).unwrap().next().is_none());

    // Non-empty directory without STORE (interrupted Init / stray entry) MUST stay StoreInvalid, never StoreNotFound.
    let half_dir = TempStoreDir::new();
    fs::write(half_dir.path().join(FILE_ATTEMPT_KEY), [0u8; KEY_LEN]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            half_dir.path().join(FILE_ATTEMPT_KEY),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let err_half = crate::open_existing(
        half_dir.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_half.code(), ErrorCode::StoreInvalid);
    assert_ne!(err_half.code(), ErrorCode::StoreNotFound);

    // Regular file at dir or as ancestor -> StoreInvalid.
    let file_path = base.path().join("not-a-dir");
    fs::write(&file_path, b"x").unwrap();
    let file_dotdot_missing = PathBuf::from(format!("{}/../missing", file_path.display()));
    for p in [&file_path, &file_path.join("child"), &file_dotdot_missing] {
        let err_file = crate::open_existing(
            p,
            OpenOptions {
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err_file.code(), ErrorCode::StoreInvalid);
    }

    // Symlink to valid dir, dangling symlink (with/without trailing slash or /.), and dangling ancestor -> StoreInvalid, never StoreNotFound.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let sym = base.path().join("dangling-link");
        std::os::unix::fs::symlink(base.path().join("nowhere"), &sym).unwrap();
        let valid_target = TempStoreDir::new();
        let valid_link = base.path().join("valid-link");
        std::os::unix::fs::symlink(valid_target.path(), &valid_link).unwrap();
        let s_sym = sym.to_str().unwrap();
        let s_val = valid_link.to_str().unwrap();
        for p in [
            sym.clone(),
            PathBuf::from(format!("{s_sym}/")),
            PathBuf::from(format!("{s_sym}/.")),
            sym.join("child"),
            PathBuf::from(format!("{s_sym}/../missing")),
            valid_link.clone(),
            PathBuf::from(format!("{s_val}/")),
            PathBuf::from(format!("{s_val}/.")),
        ] {
            let err_sym = crate::open_existing(
                &p,
                OpenOptions {
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err_sym.code(), ErrorCode::StoreInvalid, "path={p:?}");
        }

        // Non-UTF-8 byte filename on filesystems that allow raw byte names (e.g., Linux tmpfs/ext4; APFS rejects with EILSEQ).
        let raw_dir = TempStoreDir::new();
        let non_utf8 = raw_dir.path().join(OsStr::from_bytes(b"bad-\xff-name"));
        if fs::write(&non_utf8, b"x").is_ok() {
            let err_raw = crate::open_existing(
                raw_dir.path(),
                OpenOptions {
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err_raw.code(), ErrorCode::StoreInvalid);
        }
    }

    // Initialize empty_dir cleanly after StoreNotFound, then open_existing succeeds.
    init(
        empty_dir.path(),
        InitOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();
    let s = crate::open_existing(
        empty_dir.path(),
        OpenOptions {
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();

    // Missing stream -> StreamNotFound, and does not create stream directory on disk.
    let streams_before: Vec<_> = fs::read_dir(empty_dir.path().join("streams"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let err_s = s
        .open_existing_stream("obs.absent", Mode::SingleRevision, None)
        .unwrap_err();
    assert_eq!(err_s, Error::StreamNotFound);
    assert_eq!(err_s.code(), ErrorCode::StreamNotFound);
    assert!(!is_indeterminate(&err_s));
    let err_s_owned = s
        .open_existing_stream_owned("obs.absent", Mode::SingleRevision, None)
        .unwrap_err();
    assert_eq!(err_s_owned, Error::StreamNotFound);
    let streams_after: Vec<_> = fs::read_dir(empty_dir.path().join("streams"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(streams_before, streams_after);

    // Designated body-removal stream is refused with Schema, never StreamNotFound.
    let err_desig = s
        .open_existing_stream(DEFAULT_BODY_REMOVAL_STREAM, Mode::SingleRevision, None)
        .unwrap_err();
    assert_eq!(err_desig.code(), ErrorCode::Schema);

    // Create stream, then open_existing_stream succeeds without creating .idx files, and refuses mismatched mode without creating .idx files.
    let _created = s
        .open_stream("obs.present", Mode::SingleRevision, None)
        .unwrap();
    let present_dir = empty_dir
        .path()
        .join(crate::store::stream_dir("obs.present"));
    let opened = s
        .open_existing_stream("obs.present", Mode::SingleRevision, None)
        .unwrap();
    assert_eq!(opened.id(), "obs.present");
    assert_eq!(opened.mode(), Mode::SingleRevision);
    let err_mode = s
        .open_existing_stream("obs.present", Mode::Revisioned, None)
        .unwrap_err();
    assert_eq!(err_mode.code(), ErrorCode::Schema);
    for idx in ["heads.idx", "keys.idx", "records.idx"] {
        assert!(!present_dir.join(idx).exists(), "unexpected {idx}");
    }

    // Permissive stream directory -> StoreInvalid on open_existing_stream and open_stream.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&present_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            s.open_existing_stream("obs.present", Mode::SingleRevision, None)
                .unwrap_err()
                .code(),
            ErrorCode::StoreInvalid
        );
        assert_eq!(
            s.open_stream("obs.present", Mode::SingleRevision, None)
                .unwrap_err()
                .code(),
            ErrorCode::StoreInvalid
        );
        fs::set_permissions(&present_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Existing stream directory missing journal.ndjson -> StoreInvalid.
    let broken_dir = empty_dir
        .path()
        .join(crate::store::stream_dir("obs.broken"));
    fs::create_dir(&broken_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&broken_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(
        s.open_existing_stream("obs.broken", Mode::SingleRevision, None)
            .unwrap_err()
            .code(),
        ErrorCode::StoreInvalid
    );
    assert_eq!(
        s.open_stream("obs.broken", Mode::SingleRevision, None)
            .unwrap_err()
            .code(),
        ErrorCode::StoreInvalid
    );

    // Closed store takes precedence over designated-stream check.
    s.close().unwrap();
    assert_eq!(
        s.open_existing_stream(DEFAULT_BODY_REMOVAL_STREAM, Mode::SingleRevision, None)
            .unwrap_err(),
        Error::Closed
    );
}

#[test]
fn test_owned_stream_survives_store_drop_and_respects_close() {
    let (s, td, clk) = open_body_store();
    let owned = s
        .open_stream_owned("obs.owned", Mode::Revisioned, None)
        .unwrap();
    assert_eq!(owned.id(), "obs.owned");
    assert_eq!(owned.mode(), Mode::Revisioned);

    // Drop the originating Store completely while keeping OwnedStream alive.
    drop(s);

    let rec_json = br#"{"v":1,"stream":"obs.owned","record_id":"r-1","revision":1,"payload_contract":"contract: example/v0","payload":{"n":1},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}"#;
    let rc = owned
        .append(&Write {
            record: rec_json.to_vec(),
            idempotency_key: "k-owned-1".into(),
            ..Write::default()
        })
        .unwrap();
    assert_eq!(rc.outcome, WriteOutcome::Appended);
    let pin = rc.pin.clone().unwrap();

    let h = owned.head("r-1").unwrap().expect("head present");
    assert_eq!(h.pin, pin);
    assert_eq!(owned.revisions("r-1").unwrap().len(), 1);

    let served = owned
        .read_served(&pin, UseClosure::MetadataOnly, None)
        .unwrap();
    assert_eq!(served.outcome, crate::ServedReadOutcome::Served);

    clk.advance(Duration::from_secs(1));
    let recon = owned.reconcile("k-owned-1", clk.now()).unwrap();
    assert_eq!(recon.result, "found");

    // Between operations, the advisory file lock is NOT held by OwnedStream: a second
    // Store handle on the same directory can open_existing_stream_owned and read cleanly.
    let s2 = crate::open_existing(
        td.path(),
        OpenOptions {
            clock: Some(clk.clone()),
            fs: test_fs(),
            ..Default::default()
        },
    )
    .unwrap();
    let owned2 = s2
        .open_existing_stream_owned("obs.owned", Mode::Revisioned, None)
        .unwrap();
    assert_eq!(owned2.head("r-1").unwrap().unwrap().pin, pin);

    // Explicit s2.close() marks the shared StoreInner closed so owned2 refuses subsequent ops with Closed.
    s2.close().unwrap();
    assert_eq!(owned2.head("r-1").unwrap_err(), Error::Closed);

    // Meanwhile `owned` (from the first Store instance, which was dropped without close()) remains usable
    // until `owned` itself is dropped.
    clk.advance(Duration::from_secs(1));
    let ret = owned
        .retire("r-1", RetireReason::Operator, Some("k-ret-1"))
        .unwrap();
    assert_eq!(ret.outcome, crate::RetireOutcome::Retired);
    drop(owned);
}

mod compaction_tests {
    use super::*;
    use crate::store::stream_dir;
    use crate::{
        is_indeterminate, Authorization, CompactedRecord, CompactionFaultPhase, CompactionOutcome,
        CompactionRefusalReason, CompactionRequest, Continues, Mode, Pin, ProtectionRequest,
        ReclaimOutcome, ReclaimRefusalReason, ReclaimRequest, ReleaseOutcome, RemoveBodyOutcome,
        RemoveBodyReason, RemoveBodyRequest, RestrictionReview, RestrictionReviewOutcome,
        RetireReason, SealOutcome, SealRefusalReason, SealStreamRequest, SourcePin, UseClosure,
        UsePurpose, UseRequest, Write, WriteOutcome,
    };
    use std::io::Cursor;

    fn op_prov() -> Provenance {
        Provenance {
            actor_kind: "human".into(),
            actor: "ops-1".into(),
            supervisor: String::new(),
            model: String::new(),
            tool: "cli".into(),
        }
    }

    fn op_auth() -> Authorization {
        Authorization {
            r#ref: "ticket-2026-001".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
        }
    }

    fn rec_json(
        stream: &str,
        id: &str,
        rev: u64,
        payload: &str,
        body: Option<&BodyRef>,
    ) -> Vec<u8> {
        let mut s = format!(
            r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev},"provenance":{{"actor_kind":"process","actor":"writer"}},"classification":{{"retention":"standard","sensitivity":"0-public"}},"payload_contract":"contract: test/v1","#
        );
        if let Some(b) = body {
            s.push_str(&format!(
                r#""body":{{"digest":"{}","length":{},"media_type":"{}"}}"#,
                b.digest, b.length, b.media_type
            ));
        } else {
            s.push_str(&format!(r#""payload":{payload}"#));
        }
        s.push('}');
        s.into_bytes()
    }

    fn prot_hold(stream: &str, key: &str, pin: &Pin) -> ProtectionRequest {
        let raw = format!(
            r#"{{"v":1,"stream":"{stream}","idempotency_key":"{key}","action":"tombstone","scope":"revision","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"reason":"security_hold","evidence":{{"ref":"ticket-hold","digest":"sha256:{}"}},"observed_at":"2026-10-25T12:00:00.000000Z","provenance":{{"actor_kind":"human","actor":"ops-1"}}}}"#,
            pin.stream,
            pin.record_id,
            pin.revision,
            pin.digest,
            "b".repeat(64)
        );
        ProtectionRequest {
            raw: raw.into_bytes(),
        }
    }

    fn setup_store() -> (Store, TempStoreDir, Arc<StepClock>) {
        open_body_store()
    }

    #[test]
    fn seal_stream_fences_writes_and_refuses_holds_or_obligations() {
        let (s, td, clk) = setup_store();
        let st = s.open_stream("s.src", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let r1 = st
            .append(&Write {
                record: rec_json("s.src", "r-1", 1, r#"{"k":1}"#, None),
                idempotency_key: "k-1".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r1.outcome, WriteOutcome::Appended);
        let pin1 = r1.pin.clone().unwrap();

        // Pending obligations refuse sealing.
        let ob_res = s
            .seal_stream(&SealStreamRequest {
                stream: "s.src".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: vec!["audit-pending".into()],
            })
            .unwrap();
        assert_eq!(ob_res.outcome, SealOutcome::Refused);
        assert_eq!(
            ob_res.refusal_reason,
            Some(SealRefusalReason::ObligationPending)
        );

        // Active hold refuses sealing.
        clk.advance(Duration::from_secs(1));
        let pr = st.protect(&prot_hold("s.src", "k-hold", &pin1)).unwrap();
        assert_eq!(pr.outcome, "tombstoned");
        let held_res = s
            .seal_stream(&SealStreamRequest {
                stream: "s.src".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap();
        assert_eq!(held_res.outcome, SealOutcome::Refused);
        assert_eq!(held_res.refusal_reason, Some(SealRefusalReason::SourceHeld));

        // Restore hold, then seal succeeds.
        let hold_seq = pr.seq.unwrap();
        clk.advance(Duration::from_secs(1));
        let restore_raw = format!(
            r#"{{"v":1,"stream":"s.src","idempotency_key":"k-rest","action":"restore","restores":{hold_seq},"scope":"revision","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"reason":"hold_released","evidence":{{"ref":"ticket-rest","digest":"sha256:{}"}},"observed_at":"2026-10-25T12:00:00.000000Z","provenance":{{"actor_kind":"human","actor":"ops-1"}}}}"#,
            pin1.stream,
            pin1.record_id,
            pin1.revision,
            pin1.digest,
            "c".repeat(64)
        );
        let rr = st
            .protect(&ProtectionRequest {
                raw: restore_raw.into_bytes(),
            })
            .unwrap();
        assert_eq!(rr.outcome, "untombstoned");

        clk.advance(Duration::from_secs(1));
        let sealed = s
            .seal_stream(&SealStreamRequest {
                stream: "s.src".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap();
        assert_eq!(sealed.outcome, SealOutcome::Sealed);
        let seal = sealed.seal.expect("seal doc");
        assert_eq!(seal.stream, "s.src");
        assert_eq!(seal.cut_seq, 4);

        // Idempotent retry returns AlreadySealed with identical seal digest.
        let again = s
            .seal_stream(&SealStreamRequest {
                stream: "s.src".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap();
        assert_eq!(again.outcome, SealOutcome::AlreadySealed);
        assert_eq!(again.seal.unwrap().seal_digest, seal.seal_digest);

        // VerifyStreamSeal succeeds.
        let verified = s.verify_stream_seal("s.src").unwrap().expect("seal found");
        assert_eq!(verified.seal_digest, seal.seal_digest);

        // Writes are fenced, reads still work on a live sealed stream.
        clk.advance(Duration::from_secs(1));
        assert_eq!(
            st.append(&Write {
                record: rec_json("s.src", "r-2", 1, r#"{"k":2}"#, None),
                idempotency_key: "k-2".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::StreamSealed
        );
        assert_eq!(
            st.retire("r-1", RetireReason::Operator, None).unwrap_err(),
            Error::StreamSealed
        );
        assert!(st.head("r-1").unwrap().is_some());
        let rel = st
            .release(
                &UseRequest {
                    purpose: UsePurpose::Serve,
                    selection: Vec::new(),
                    closure: UseClosure::MetadataOnly,
                },
                None,
            )
            .unwrap();
        assert_eq!(rel.outcome, ReleaseOutcome::Released);

        // Tampering stream-seal.json fails verification.
        let seal_path = td.path().join(stream_dir("s.src")).join("stream-seal.json");
        let mut bytes = fs::read(&seal_path).unwrap();
        bytes[0] = b' ';
        fs::write(&seal_path, &bytes).unwrap();
        assert!(matches!(
            s.verify_stream_seal("s.src"),
            Err(Error::JournalInvalid { .. })
        ));
    }

    #[test]
    fn continuation_review_and_inherited_retirement() {
        let (s, _td, clk) = setup_store();
        let src = s.open_stream("s.v1", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let r1 = src
            .append(&Write {
                record: rec_json("s.v1", "keep", 1, r#"{"v":1}"#, None),
                idempotency_key: "k-1".into(),
                ..Default::default()
            })
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let _r2 = src
            .append(&Write {
                record: rec_json("s.v1", "gone", 1, r#"{"v":2}"#, None),
                idempotency_key: "k-2".into(),
                ..Default::default()
            })
            .unwrap();
        clk.advance(Duration::from_secs(1));
        src.retire("gone", RetireReason::Withdrawn, None).unwrap();

        clk.advance(Duration::from_secs(1));
        let sealed = s
            .seal_stream(&SealStreamRequest {
                stream: "s.v1".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap();
        let seal = sealed.seal.unwrap();

        clk.advance(Duration::from_secs(1));
        let cont = Continues {
            capability: "contract: durable-record/v1".into(),
            stream: "s.v1".into(),
            cut_seq: seal.cut_seq,
            cut_digest: seal.cut_digest.clone(),
        };
        let dst = s
            .open_stream_owned("s.v2", Mode::Revisioned, Some(cont.clone()))
            .unwrap();

        // Inherited retirement refuses appending `gone` on continuation.
        clk.advance(Duration::from_secs(1));
        let ret_append = dst
            .append(&Write {
                record: rec_json("s.v2", "gone", 1, r#"{"v":9}"#, None),
                idempotency_key: "k-gone".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ret_append.outcome, WriteOutcome::RetiredRecord);

        // Import `keep` with imported_from.
        let src_pin = r1.pin.clone().unwrap();
        clk.advance(Duration::from_secs(1));
        let imp_rc = dst
            .append(&Write {
                record: rec_json("s.v2", "keep", 1, r#"{"v":1}"#, None),
                idempotency_key: "k-imp".into(),
                imported_from: Some(SourcePin {
                    capability: "contract: durable-record/v1".into(),
                    pin: src_pin.clone(),
                }),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(imp_rc.outcome, WriteOutcome::Appended);
        let dst_pin = imp_rc.pin.clone().unwrap();

        // Head & revisions carry imported_from.
        let h = dst.head("keep").unwrap().unwrap();
        assert_eq!(h.imported_from.as_ref().unwrap().pin, src_pin);
        let revs = dst.revisions("keep").unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].imported_from.as_ref().unwrap().pin, src_pin);

        // Before review: review_pending == true and release refused.
        let cs = dst.continuation_state().unwrap();
        assert!(cs.is_continuation);
        assert!(cs.review_pending);
        assert!(cs.source_sealed);
        assert_eq!(
            cs.source_seal_digest.as_deref(),
            Some(seal.seal_digest.as_str())
        );
        let rel_before = dst
            .release(
                &UseRequest {
                    purpose: UsePurpose::Serve,
                    selection: Vec::new(),
                    closure: UseClosure::MetadataOnly,
                },
                None,
            )
            .unwrap();
        assert_eq!(rel_before.outcome, ReleaseOutcome::Refused);
        assert_eq!(
            rel_before.refusal_reason.as_deref(),
            Some("restrictions_pending")
        );

        // Stale destination cut is rejected with StaleReview.
        let bad_rev = RestrictionReview {
            source_cut_seq: seal.cut_seq,
            source_cut_digest: seal.cut_digest.clone(),
            source_state_digest: cs.source_state_digest.clone().unwrap(),
            destination_cut_seq: cs.destination_cut_seq + 1,
            destination_applied_state_digest: cs.destination_applied_state_digest.clone(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
        };
        assert_eq!(
            dst.establish_restrictions(&bad_rev).unwrap_err(),
            Error::StaleReview
        );

        // Valid review completes and idempotent retry returns AlreadyCompleted.
        let rev = RestrictionReview {
            source_cut_seq: seal.cut_seq,
            source_cut_digest: seal.cut_digest.clone(),
            source_state_digest: cs.source_state_digest.unwrap(),
            destination_cut_seq: cs.destination_cut_seq,
            destination_applied_state_digest: cs.destination_applied_state_digest,
            reviewer: op_prov(),
            authorization: op_auth(),
            note: "reviewed".into(),
        };
        clk.advance(Duration::from_secs(1));
        let r_res = dst.establish_restrictions(&rev).unwrap();
        assert_eq!(r_res.outcome, RestrictionReviewOutcome::Completed);
        let r_again = dst.establish_restrictions(&rev).unwrap();
        assert_eq!(r_again.outcome, RestrictionReviewOutcome::AlreadyCompleted);
        assert_eq!(r_again.seq, r_res.seq);

        // Release now succeeds and resolve_source_pin maps src_pin -> dst_pin.
        let rel_after = dst
            .release(
                &UseRequest {
                    purpose: UsePurpose::Serve,
                    selection: Vec::new(),
                    closure: UseClosure::MetadataOnly,
                },
                None,
            )
            .unwrap();
        assert_eq!(rel_after.outcome, ReleaseOutcome::Released);
        assert_eq!(dst.resolve_source_pin(&src_pin).unwrap(), Some(dst_pin));
    }

    #[test]
    fn compaction_fault_resume_reclaim_archive_multihop_and_body_removal() {
        let (s, td, clk) = setup_store();

        // Publish two bodies: one preserved across compaction, one on a retired record.
        let (b_keep, lease_keep) = s.put_body(Cursor::new(b"keep-body"), "text/plain").unwrap();
        let (b_drop, lease_drop) = s.put_body(Cursor::new(b"drop-body"), "text/plain").unwrap();

        let s1 = s.open_stream("s.1", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let p1_keep = s1
            .append(&Write {
                record: rec_json("s.1", "r-keep", 1, r#"{"n":1}"#, Some(&b_keep)),
                idempotency_key: "k-1".into(),
                lease: Some(lease_keep),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let _p1_drop = s1
            .append(&Write {
                record: rec_json("s.1", "r-drop", 1, r#"{"n":2}"#, Some(&b_drop)),
                idempotency_key: "k-2".into(),
                lease: Some(lease_drop),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();

        // Compaction without dropping or retiring r-drop refuses with UnretiredRecordDropped.
        clk.advance(Duration::from_secs(1));
        let dropped_refusal = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.1".into(),
                destination_stream: "s.2".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.2", "r-keep", 1, r#"{"n":1}"#, Some(&b_keep)),
                    source_pin: p1_keep.clone(),
                    idempotency_key: "imp-1".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: false,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        assert_eq!(dropped_refusal.outcome, CompactionOutcome::Refused);
        assert_eq!(
            dropped_refusal.refusal_reason,
            Some(CompactionRefusalReason::UnretiredRecordDropped)
        );

        // Even with allow_drop_unretired, dropping an unretired body refuses with ExternalBodyUnpreserved.
        let body_refusal = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.1".into(),
                destination_stream: "s.2".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.2", "r-keep", 1, r#"{"n":1}"#, Some(&b_keep)),
                    source_pin: p1_keep.clone(),
                    idempotency_key: "imp-1".into(),
                }],
                allow_drop_unretired: true,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: false,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        assert_eq!(body_refusal.outcome, CompactionOutcome::Refused);
        assert_eq!(
            body_refusal.refusal_reason,
            Some(CompactionRefusalReason::ExternalBodyUnpreserved)
        );

        // Retire r-drop so only r-keep + b_keep need preservation.
        clk.advance(Duration::from_secs(1));
        s1.retire("r-drop", RetireReason::Retention, None).unwrap();

        // Exercise crash-resume across all 4 fault phases, then succeed with reclaim + archive.
        let archive_dir = td.path().join("cold-archive");
        let base_req = CompactionRequest {
            source_stream: "s.1".into(),
            destination_stream: "s.2".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.2", "r-keep", 1, r#"{"n":1}"#, Some(&b_keep)),
                source_pin: p1_keep.clone(),
                idempotency_key: "imp-1".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: "compact-1-to-2".into(),
            reclaim_predecessor: true,
            archive_dir: archive_dir.to_string_lossy().into_owned(),
            fault_hook: None,
        };

        for (fault_phase, want_phase_name) in [
            (CompactionFaultPhase::AfterSourceSeal, "sealing_source"),
            (
                CompactionFaultPhase::AfterDestinationOpen,
                "opening_destination",
            ),
            (
                CompactionFaultPhase::AfterRecordImports,
                "importing_records",
            ),
            (
                CompactionFaultPhase::AfterRestrictionReview,
                "reviewing_restrictions",
            ),
        ] {
            clk.advance(Duration::from_secs(1));
            let mut req = base_req.clone();
            req.fault_hook = Some(Arc::new(move |p| {
                if p == fault_phase {
                    Err(Error::io(
                        "write",
                        &std::io::Error::other("simulated fault"),
                        true,
                    ))
                } else {
                    Ok(())
                }
            }));
            let err = s.seal_and_compact_stream(&req).unwrap_err();
            assert!(is_indeterminate(&err), "fault at {fault_phase:?}");
            assert!(
                matches!(err, Error::CompactionIncomplete { ref phase, .. } if phase == want_phase_name),
                "unexpected err for {fault_phase:?}: {err:?}"
            );
        }

        // Final resume completes compaction + reclamation + cold archive.
        clk.advance(Duration::from_secs(1));
        let c12 = s.seal_and_compact_stream(&base_req).unwrap();
        assert_eq!(c12.outcome, CompactionOutcome::Compacted);
        let rec12 = c12.reclaimed.expect("reclaim result");
        assert_eq!(rec12.outcome, ReclaimOutcome::Reclaimed);
        assert!(rec12.reclaimed_journal_bytes > 0);
        assert!(Path::new(rec12.archived_journal_path.as_ref().unwrap()).exists());
        assert!(Path::new(rec12.archived_seal_path.as_ref().unwrap()).exists());
        assert!(!td
            .path()
            .join(stream_dir("s.1"))
            .join("journal.ndjson")
            .exists());
        assert!(td
            .path()
            .join(stream_dir("s.1"))
            .join("reclaimed.json")
            .exists());

        // Idempotent compaction retry reports AlreadyCompacted + AlreadyReclaimed.
        let c12_again = s.seal_and_compact_stream(&base_req).unwrap();
        assert_eq!(c12_again.outcome, CompactionOutcome::AlreadyCompacted);
        assert_eq!(
            c12_again.reclaimed.unwrap().outcome,
            ReclaimOutcome::AlreadyReclaimed
        );

        // VerifyStreamSeal still succeeds on reclaimed predecessor s.1!
        assert!(s.verify_stream_seal("s.1").unwrap().is_some());

        // Body removal: b_keep is still referenced (by s.1 reclaimed summary AND s.2),
        // while b_drop was retired before s.1 reclamation and can now be removed!
        clk.advance(Duration::from_secs(1));
        let rem_keep = s
            .remove_body(&RemoveBodyRequest {
                digest: b_keep.digest.clone(),
                length: b_keep.length,
                complete_incarnation: None,
                reason: RemoveBodyReason::Retention,
                provenance: op_prov(),
                authorization: None,
            })
            .unwrap();
        assert_eq!(rem_keep.outcome, RemoveBodyOutcome::StillReferenced);
        clk.advance(Duration::from_secs(1));
        let rem_drop = s
            .remove_body(&RemoveBodyRequest {
                digest: b_drop.digest.clone(),
                length: b_drop.length,
                complete_incarnation: None,
                reason: RemoveBodyReason::Retention,
                provenance: op_prov(),
                authorization: None,
            })
            .unwrap();
        assert_eq!(rem_drop.outcome, RemoveBodyOutcome::Removed);

        // Multi-hop compaction: s.2 -> s.3 with s.2 also reclaimed!
        let p2_keep = c12.imported_pins[0].destination_pin.clone();
        clk.advance(Duration::from_secs(1));
        let c23 = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.2".into(),
                destination_stream: "s.3".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.3", "r-keep", 1, r#"{"n":1}"#, Some(&b_keep)),
                    source_pin: p2_keep.clone(),
                    idempotency_key: "imp-2".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: "compact-2-to-3".into(),
                reclaim_predecessor: true,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        assert_eq!(c23.outcome, CompactionOutcome::Compacted);
        let p3_keep = c23.imported_pins[0].destination_pin.clone();

        // Transitive ResolveSourcePin across two reclaimed hops: s.1 -> s.3, s.2 -> s.3, s.3 -> s.3!
        let s3 = s
            .open_existing_stream_owned("s.3", Mode::Revisioned, c23.continues)
            .unwrap();
        assert_eq!(
            s3.resolve_source_pin(&p1_keep).unwrap(),
            Some(p3_keep.clone())
        );
        assert_eq!(
            s3.resolve_source_pin(&p2_keep).unwrap(),
            Some(p3_keep.clone())
        );
        assert_eq!(s3.resolve_source_pin(&p3_keep).unwrap(), Some(p3_keep));

        // StorageUsage reflects reclaimed predecessors, active s.3, and remaining body.
        let s3_usage = s3.storage_usage().unwrap();
        assert_eq!(s3_usage.stream, "s.3");
        assert!(!s3_usage.sealed);
        assert!(!s3_usage.reclaimed);
        assert!(s3_usage.logical_journal_bytes > 0);

        let store_usage = s.storage_usage().unwrap();
        assert_eq!(store_usage.body_bytes, b_keep.length);
        assert!(store_usage.seal_metadata_bytes > 0);
        assert!(store_usage
            .streams
            .iter()
            .any(|u| u.stream == "s.1" && u.sealed && u.reclaimed && u.logical_journal_bytes == 0));
        assert!(store_usage
            .streams
            .iter()
            .any(|u| u.stream == "s.2" && u.sealed && u.reclaimed && u.logical_journal_bytes == 0));

        // Reclaim refusal on unsealed stream s.3.
        let unsealed_rec = s
            .reclaim_sealed_ancestor(&ReclaimRequest {
                predecessor_stream: "s.3".into(),
                successor_stream: "s.4".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(unsealed_rec.outcome, ReclaimOutcome::Refused);
        assert_eq!(
            unsealed_rec.refusal_reason,
            Some(ReclaimRefusalReason::SourceNotSealed)
        );
    }

    fn write_reclaimed_with_mac(s: &Store, stream_id: &str, mut doc_val: crate::wire::Node) {
        let diag_key = crate::store::read_file_verified(
            &s.inner.root,
            crate::store::FILE_DIAG_KEY,
            s.inner.fso,
            crate::store::KEY_LEN as i64,
        )
        .unwrap();
        doc_val.fields.retain(|m| m.name != "mac");
        let mut no_mac = crate::canon::canonicalize(&crate::wire::encode(&doc_val)).unwrap();
        no_mac.push(b'\n');
        let mac = crate::index::hmac_sha256(
            &diag_key,
            &[b"recordprims/reclaimed_predecessor/v1\n", &no_mac],
        );
        doc_val.fields.push(crate::wire::Member {
            name: "mac".into(),
            value: crate::wire::Node::string(format!("hmac-sha256:{}", hex_encode(&mac))),
        });
        let mut final_bytes = crate::canon::canonicalize(&crate::wire::encode(&doc_val)).unwrap();
        final_bytes.push(b'\n');
        s.inner
            .write_index_file_atomic(&stream_dir(stream_id), "reclaimed.json", &final_bytes)
            .unwrap();
    }

    #[test]
    fn cyclic_tampered_stream_seals_fail_closed() {
        let (s, td, clk) = setup_store();
        let src = s.open_stream("s.base", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        src.append(&Write {
            record: rec_json("s.base", "r-1", 1, r#"{"n":1}"#, None),
            idempotency_key: "k-base".into(),
            ..Default::default()
        })
        .unwrap();
        clk.advance(Duration::from_secs(1));
        let base_seal = s
            .seal_stream(&SealStreamRequest {
                stream: "s.base".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap()
            .seal
            .unwrap();
        let base_cont = Continues {
            capability: "contract: durable-record/v1".into(),
            stream: "s.base".into(),
            cut_seq: base_seal.cut_seq,
            cut_digest: base_seal.cut_digest.clone(),
        };

        // Create two continuation streams s.cyc1 and s.cyc2, review and seal both.
        let mut seals = Vec::new();
        for sid in ["s.cyc1", "s.cyc2"] {
            clk.advance(Duration::from_secs(1));
            let st = s
                .open_stream(sid, Mode::Revisioned, Some(base_cont.clone()))
                .unwrap();
            let cs = st.continuation_state().unwrap();
            clk.advance(Duration::from_secs(1));
            st.establish_restrictions(&RestrictionReview {
                source_cut_seq: base_seal.cut_seq,
                source_cut_digest: base_seal.cut_digest.clone(),
                source_state_digest: cs.source_state_digest.unwrap(),
                destination_cut_seq: cs.destination_cut_seq,
                destination_applied_state_digest: cs.destination_applied_state_digest,
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
            })
            .unwrap();
            clk.advance(Duration::from_secs(1));
            let seal = s
                .seal_stream(&SealStreamRequest {
                    stream: sid.into(),
                    provenance: op_prov(),
                    authorization: op_auth(),
                    pending_obligations: Vec::new(),
                })
                .unwrap()
                .seal
                .unwrap();
            seals.push(seal);
        }

        // Tamper s.cyc1 and s.cyc2 seals to mutually reference each other in ancestor_seals.
        // Because seal_digest is computed over the file contents, we build a 2-cycle by
        // checking that verify_sealed_stream_state rejects the cycle before recursing indefinitely.
        // Specifically, point s.cyc1's ancestor_seals to s.cyc2 (with s.cyc2's real digest),
        // then point s.cyc2's ancestor_seals to s.cyc1 (with s.cyc1's newly-written digest) —
        // even a 1-step back-edge into the active seen set is caught deterministically.
        let mut s1_node = crate::wire::parse_json(&seals[0].raw).unwrap();
        let s2_ref = crate::wire::Node::object(vec![
            crate::wire::Member {
                name: "store".into(),
                value: crate::wire::Node::string(s.store_id()),
            },
            crate::wire::Member {
                name: "capability".into(),
                value: crate::wire::Node::string("contract: durable-record/v1"),
            },
            crate::wire::Member {
                name: "stream".into(),
                value: crate::wire::Node::string("s.cyc2"),
            },
            crate::wire::Member {
                name: "cut_seq".into(),
                value: crate::wire::Node::uint(seals[1].cut_seq),
            },
            crate::wire::Member {
                name: "seal_digest".into(),
                value: crate::wire::Node::string(&seals[1].seal_digest),
            },
        ]);
        for m in &mut s1_node.fields {
            if m.name == "ancestor_seals" {
                m.value = crate::wire::Node::array(vec![s2_ref.clone()]);
            }
        }
        let s1_canon = crate::canon::canonicalize(&crate::wire::encode(&s1_node)).unwrap();
        let s1_dig = format!("sha256:{}", hex_encode(&Sha256::digest(&s1_canon)));
        let mut s1_file = s1_canon.clone();
        s1_file.push(b'\n');
        fs::write(
            td.path()
                .join(stream_dir("s.cyc1"))
                .join("stream-seal.json"),
            &s1_file,
        )
        .unwrap();

        // Point s.cyc2 to s.cyc1's new digest (creating a live A -> B -> A seal cycle on disk).
        let mut s2_node = crate::wire::parse_json(&seals[1].raw).unwrap();
        let s1_ref = crate::wire::Node::object(vec![
            crate::wire::Member {
                name: "store".into(),
                value: crate::wire::Node::string(s.store_id()),
            },
            crate::wire::Member {
                name: "capability".into(),
                value: crate::wire::Node::string("contract: durable-record/v1"),
            },
            crate::wire::Member {
                name: "stream".into(),
                value: crate::wire::Node::string("s.cyc1"),
            },
            crate::wire::Member {
                name: "cut_seq".into(),
                value: crate::wire::Node::uint(seals[0].cut_seq),
            },
            crate::wire::Member {
                name: "seal_digest".into(),
                value: crate::wire::Node::string(&s1_dig),
            },
        ]);
        for m in &mut s2_node.fields {
            if m.name == "ancestor_seals" {
                m.value = crate::wire::Node::array(vec![s1_ref.clone()]);
            }
        }
        let mut s2_file = crate::canon::canonicalize(&crate::wire::encode(&s2_node)).unwrap();
        s2_file.push(b'\n');
        fs::write(
            td.path()
                .join(stream_dir("s.cyc2"))
                .join("stream-seal.json"),
            &s2_file,
        )
        .unwrap();

        assert_eq!(
            s.verify_stream_seal("s.cyc2").unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
    }

    #[test]
    fn cyclic_reclaimed_successor_chain_fails_closed() {
        let (s, td, clk) = setup_store();
        let (bref, lease) = s
            .put_body(Cursor::new(b"cyclic-body"), "text/plain")
            .unwrap();
        let s1 = s.open_stream("s.c1", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let p1 = s1
            .append(&Write {
                record: rec_json("s.c1", "r-1", 1, r#"{"n":1}"#, Some(&bref)),
                idempotency_key: "k-1".into(),
                lease: Some(lease),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let c12 = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.c1".into(),
                destination_stream: "s.c2".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.c2", "r-1", 1, r#"{"n":1}"#, Some(&bref)),
                    source_pin: p1,
                    idempotency_key: "imp-1".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: true,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        let p2 = c12.imported_pins[0].destination_pin.clone();
        clk.advance(Duration::from_secs(1));
        s.seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.c2".into(),
            destination_stream: "s.c3".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.c3", "r-1", 1, r#"{"n":1}"#, Some(&bref)),
                source_pin: p2,
                idempotency_key: "imp-2".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();

        // Point s.c2's reclaimed.json successor_stream back to s.c1 (2-node cycle) with valid MAC.
        let r2_path = td.path().join(stream_dir("s.c2")).join("reclaimed.json");
        let mut r2_node = crate::wire::parse_json(&fs::read(&r2_path).unwrap()).unwrap();
        for m in &mut r2_node.fields {
            if m.name == "successor_stream" {
                m.value = crate::wire::Node::string("s.c1");
            }
        }
        write_reclaimed_with_mac(&s, "s.c2", r2_node);

        // remove_body must fail closed with ProtectionUnknown (no stack overflow).
        clk.advance(Duration::from_secs(1));
        let rem = s
            .remove_body(&RemoveBodyRequest {
                digest: bref.digest.clone(),
                length: bref.length,
                complete_incarnation: None,
                reason: RemoveBodyReason::Retention,
                provenance: op_prov(),
                authorization: None,
            })
            .unwrap();
        assert_eq!(rem.outcome, RemoveBodyOutcome::ProtectionUnknown);

        // Self-successor in reclaimed.json is also rejected by verify_stream_seal.
        let r1_path = td.path().join(stream_dir("s.c1")).join("reclaimed.json");
        let mut r1_node = crate::wire::parse_json(&fs::read(&r1_path).unwrap()).unwrap();
        for m in &mut r1_node.fields {
            if m.name == "successor_stream" {
                m.value = crate::wire::Node::string("s.c1");
            }
        }
        write_reclaimed_with_mac(&s, "s.c1", r1_node);
        assert_eq!(
            s.verify_stream_seal("s.c1").unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
    }

    #[test]
    fn reclaimed_doc_unlisted_continues_stream_rejected() {
        let (s, td, clk) = setup_store();
        // Create an unrelated clean sealed stream s.other, plus s.a -> s.b -> s.c where s.b is reclaimed.
        let other = s.open_stream("s.other", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        other
            .append(&Write {
                record: rec_json("s.other", "r-o", 1, r#"{"n":0}"#, None),
                idempotency_key: "k-o".into(),
                ..Default::default()
            })
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let other_seal = s
            .seal_stream(&SealStreamRequest {
                stream: "s.other".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap()
            .seal
            .unwrap();

        let sa = s.open_stream("s.a", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let pa = sa
            .append(&Write {
                record: rec_json("s.a", "r-1", 1, r#"{"n":1}"#, None),
                idempotency_key: "k-a".into(),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let cab = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.a".into(),
                destination_stream: "s.b".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.b", "r-1", 1, r#"{"n":1}"#, None),
                    source_pin: pa,
                    idempotency_key: "imp-a".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: true,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        let pb = cab.imported_pins[0].destination_pin.clone();
        clk.advance(Duration::from_secs(1));
        s.seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.b".into(),
            destination_stream: "s.c".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.c", "r-1", 1, r#"{"n":1}"#, None),
                source_pin: pb,
                idempotency_key: "imp-b".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();

        // Replace s.b's stream-seal.json ancestor_seals with [s.other] (cardinality 1 == 1),
        // and re-MAC s.b's reclaimed.json pointing continues_stream to "s.unsealed" while
        // updating seal_digest to match the tampered seal.
        let b_seal_path = td.path().join(stream_dir("s.b")).join("stream-seal.json");
        let mut b_seal_node = crate::wire::parse_json(&fs::read(&b_seal_path).unwrap()).unwrap();
        let other_ref = crate::wire::Node::object(vec![
            crate::wire::Member {
                name: "store".into(),
                value: crate::wire::Node::string(s.store_id()),
            },
            crate::wire::Member {
                name: "capability".into(),
                value: crate::wire::Node::string("contract: durable-record/v1"),
            },
            crate::wire::Member {
                name: "stream".into(),
                value: crate::wire::Node::string("s.other"),
            },
            crate::wire::Member {
                name: "cut_seq".into(),
                value: crate::wire::Node::uint(other_seal.cut_seq),
            },
            crate::wire::Member {
                name: "seal_digest".into(),
                value: crate::wire::Node::string(&other_seal.seal_digest),
            },
        ]);
        for m in &mut b_seal_node.fields {
            if m.name == "ancestor_seals" {
                m.value = crate::wire::Node::array(vec![other_ref.clone()]);
            }
        }
        let b_seal_canon = crate::canon::canonicalize(&crate::wire::encode(&b_seal_node)).unwrap();
        let new_b_dig = format!("sha256:{}", hex_encode(&Sha256::digest(&b_seal_canon)));
        let mut b_seal_file = b_seal_canon;
        b_seal_file.push(b'\n');
        fs::write(&b_seal_path, &b_seal_file).unwrap();

        let b_rec_path = td.path().join(stream_dir("s.b")).join("reclaimed.json");
        let mut b_rec_node = crate::wire::parse_json(&fs::read(&b_rec_path).unwrap()).unwrap();
        for m in &mut b_rec_node.fields {
            if m.name == "continues_stream" {
                m.value = crate::wire::Node::string("s.unsealed");
            } else if m.name == "seal_digest" {
                m.value = crate::wire::Node::string(&new_b_dig);
            }
        }
        write_reclaimed_with_mac(&s, "s.b", b_rec_node);

        assert_eq!(
            s.verify_stream_seal("s.b").unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn reclaim_archive_dir_dangling_symlink_trailing_slash_is_store_invalid() {
        let (s, td, clk) = setup_store();
        let s1 = s.open_stream("s.sym1", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let p1 = s1
            .append(&Write {
                record: rec_json("s.sym1", "r-1", 1, r#"{"n":1}"#, None),
                idempotency_key: "k-1".into(),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();
        clk.advance(Duration::from_secs(1));
        s.seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.sym1".into(),
            destination_stream: "s.sym2".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.sym2", "r-1", 1, r#"{"n":1}"#, None),
                source_pin: p1,
                idempotency_key: "imp-1".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
            reclaim_predecessor: false,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();

        let dangling = td.path().join("dangling-arch");
        std::os::unix::fs::symlink(td.path().join("does-not-exist"), &dangling).unwrap();
        let with_slash = format!("{}/", dangling.display());
        let err = s
            .reclaim_sealed_ancestor(&ReclaimRequest {
                predecessor_stream: "s.sym1".into(),
                successor_stream: "s.sym2".into(),
                archive_dir: with_slash,
                pending_obligations: Vec::new(),
            })
            .unwrap_err();
        assert!(
            matches!(err, Error::StoreInvalid(_)),
            "want StoreInvalid for dangling symlink archive_dir with trailing slash, got {err:?}"
        );
    }

    #[test]
    fn seal_stream_reclaimed_fast_path_authenticates_reclaimed_state() {
        // Verifies SealStream on an already-reclaimed stream rejects:
        // (1) invalid reclaimed.json MAC, (2) shape-valid substituted stream-seal.json,
        // and (3) invalidated ancestor seal/reclaimed state.
        let (s, td, clk) = setup_store();
        let s1 = s.open_stream("s.rs1", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let p1 = s1
            .append(&Write {
                record: rec_json("s.rs1", "r-1", 1, r#"{"n":1}"#, None),
                idempotency_key: "k-1".into(),
                ..Default::default()
            })
            .unwrap()
            .pin
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let c12 = s
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "s.rs1".into(),
                destination_stream: "s.rs2".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("s.rs2", "r-1", 1, r#"{"n":1}"#, None),
                    source_pin: p1,
                    idempotency_key: "imp-1".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: true,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        let p2 = c12.imported_pins[0].destination_pin.clone();
        clk.advance(Duration::from_secs(1));
        s.seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.rs2".into(),
            destination_stream: "s.rs3".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.rs3", "r-1", 1, r#"{"n":1}"#, None),
                source_pin: p2,
                idempotency_key: "imp-2".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();

        let seal_req = |sid: &str| SealStreamRequest {
            stream: sid.into(),
            provenance: op_prov(),
            authorization: op_auth(),
            pending_obligations: Vec::new(),
        };

        // Baseline: valid reclaimed stream returns AlreadySealed.
        assert_eq!(
            s.seal_stream(&seal_req("s.rs2")).unwrap().outcome,
            SealOutcome::AlreadySealed
        );

        let r2_path = td.path().join(stream_dir("s.rs2")).join("reclaimed.json");
        let s2_path = td.path().join(stream_dir("s.rs2")).join("stream-seal.json");
        let r1_path = td.path().join(stream_dir("s.rs1")).join("reclaimed.json");
        let orig_r2 = fs::read(&r2_path).unwrap();
        let orig_s2 = fs::read(&s2_path).unwrap();
        let orig_r1 = fs::read(&r1_path).unwrap();

        // Case 1: invalid MAC on s.rs2/reclaimed.json must fail closed.
        let mut bad_mac = crate::wire::parse_json(&orig_r2).unwrap();
        for m in &mut bad_mac.fields {
            if m.name == "mac" {
                m.value = crate::wire::Node::string(format!("hmac-sha256:{}", "0".repeat(64)));
            }
        }
        let mut bad_mac_bytes = crate::canon::canonicalize(&crate::wire::encode(&bad_mac)).unwrap();
        bad_mac_bytes.push(b'\n');
        fs::write(&r2_path, &bad_mac_bytes).unwrap();
        assert_eq!(
            s.seal_stream(&seal_req("s.rs2")).unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
        fs::write(&r2_path, &orig_r2).unwrap();

        // Case 2: shape-valid substituted stream-seal.json (different sealed_at -> different seal_digest)
        // must fail closed because it no longer matches reclaimed.json's authenticated seal_digest.
        let mut alt_seal = crate::wire::parse_json(&orig_s2).unwrap();
        for m in &mut alt_seal.fields {
            if m.name == "sealed_at" {
                m.value = crate::wire::Node::string("2026-10-25T12:59:59.000000Z");
            }
        }
        let mut alt_seal_bytes =
            crate::canon::canonicalize(&crate::wire::encode(&alt_seal)).unwrap();
        alt_seal_bytes.push(b'\n');
        fs::write(&s2_path, &alt_seal_bytes).unwrap();
        assert_eq!(
            s.seal_stream(&seal_req("s.rs2")).unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
        fs::write(&s2_path, &orig_s2).unwrap();

        // Case 3: invalidated ancestor (s.rs1/reclaimed.json corrupted) must fail closed on s.rs2.
        fs::write(&r1_path, b"{}\n").unwrap();
        assert_eq!(
            s.seal_stream(&seal_req("s.rs2")).unwrap_err(),
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
        fs::write(&r1_path, &orig_r1).unwrap();
        assert_eq!(
            s.seal_stream(&seal_req("s.rs2")).unwrap().outcome,
            SealOutcome::AlreadySealed
        );
    }
}

mod readonly_tests {
    use super::*;
    use crate::error::{DamagedTailKind, IoClass};
    use crate::store::{stream_dir, stream_hash, DIR_STREAMS};
    use crate::{
        open_existing, open_read_only, open_snapshot, Authorization, CompactedRecord,
        CompactionOutcome, CompactionRequest, FrameHeader, FrameKind, FrameReader, Mode,
        ReadOnlyOptions, ReadOnlyStore, ReleaseOutcome, ReleaseSink, SealOutcome,
        SealStreamRequest, ServedReadOutcome, SnapshotOptions, UseClosure, UsePurpose, UseRequest,
        Write, WriteOutcome,
    };
    use std::io::Write as _;

    struct FnSink<F>(F);

    impl<F> ReleaseSink for FnSink<F>
    where
        F: FnMut(&FrameHeader, &[u8]) -> Result<(), Error>,
    {
        fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            let mut b = Vec::new();
            r.read_to_end(&mut b)
                .map_err(|e| Error::io("read", &e, false))?;
            (self.0)(h, &b)
        }
    }

    fn op_prov() -> Provenance {
        Provenance {
            actor_kind: "human".into(),
            actor: "ops-ro-test".into(),
            supervisor: String::new(),
            model: String::new(),
            tool: "test".into(),
        }
    }

    fn op_auth() -> Authorization {
        Authorization {
            r#ref: "ticket-ro-1".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
        }
    }

    fn rec_json(
        stream: &str,
        id: &str,
        rev: u64,
        payload: &str,
        body: Option<&BodyRef>,
    ) -> Vec<u8> {
        let mut s = format!(
            r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev},"provenance":{{"actor_kind":"process","actor":"ro-test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}},"payload_contract":"contract: test/v1","#
        );
        if let Some(b) = body {
            s.push_str(&format!(
                r#""body":{{"digest":"{}","length":{},"media_type":"{}"}}"#,
                b.digest, b.length, b.media_type
            ));
        } else {
            s.push_str(&format!(r#""payload":{{"v":"{payload}"}}"#));
        }
        s.push('}');
        s.into_bytes()
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dst, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let sp = entry.path();
            let dp = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir_recursive(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&dp, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
        }
    }

    fn write_0600(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn assert_sanitized(err: &Error, dir: &Path, sh: &str) {
        let msg = err.to_string();
        let dir_s = dir.to_string_lossy();
        assert!(
            !msg.contains(dir_s.as_ref()),
            "error leaked store path {dir_s:?}: {msg:?}"
        );
        if !sh.is_empty() {
            assert!(
                !msg.contains(sh),
                "error leaked stream digest {sh:?}: {msg:?}"
            );
        }
    }

    #[test]
    fn open_read_only_and_snapshot_full_surface() {
        // Use a deterministic historical timestamp far from wall clock to prove
        // injected `clock` works on `open_read_only` and `open_snapshot` (e.g. `reconcile`).
        let (rw, td, clk) = open_body_store();
        assert!(rw.list_streams().unwrap().is_empty());

        let body_bytes = b"hello rust read-only body";
        let (bref, lease) = rw
            .put_body(Cursor::new(body_bytes.as_slice()), "text/plain")
            .unwrap();

        let z_st = rw
            .open_stream("z.live", Mode::SingleRevision, None)
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let z_rec = z_st
            .append(&Write {
                record: rec_json("z.live", "r-z", 1, "", Some(&bref)),
                idempotency_key: "k-z-1".into(),
                lease: Some(lease),
                imported_from: None,
            })
            .unwrap();
        assert_eq!(z_rec.outcome, WriteOutcome::Appended);
        let z_pin = z_rec.pin.unwrap();

        let a_st = rw.open_stream("a.sealed", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let a_rec = a_st
            .append(&Write {
                record: rec_json("a.sealed", "r-a", 1, "v1", None),
                idempotency_key: "k-a-1".into(),
                ..Write::default()
            })
            .unwrap();
        assert_eq!(a_rec.outcome, WriteOutcome::Appended);
        clk.advance(Duration::from_secs(1));
        let seal_res = rw
            .seal_stream(&SealStreamRequest {
                stream: "a.sealed".into(),
                provenance: op_prov(),
                authorization: op_auth(),
                pending_obligations: Vec::new(),
            })
            .unwrap();
        assert_eq!(seal_res.outcome, SealOutcome::Sealed);

        let pred_st = rw.open_stream("m.pred", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let p_rec = pred_st
            .append(&Write {
                record: rec_json("m.pred", "r-m", 1, "orig", None),
                idempotency_key: "k-m-1".into(),
                ..Write::default()
            })
            .unwrap();
        let p_pin = p_rec.pin.unwrap();
        clk.advance(Duration::from_secs(1));
        let comp = rw
            .seal_and_compact_stream(&CompactionRequest {
                source_stream: "m.pred".into(),
                destination_stream: "m.succ".into(),
                mode: Mode::Revisioned,
                records: vec![CompactedRecord {
                    record: rec_json("m.succ", "r-m", 1, "orig", None),
                    source_pin: p_pin.clone(),
                    idempotency_key: "k-imp-1".into(),
                }],
                allow_drop_unretired: false,
                pending_obligations: Vec::new(),
                reviewer: op_prov(),
                authorization: op_auth(),
                note: String::new(),
                reclaim_predecessor: true,
                archive_dir: String::new(),
                fault_hook: None,
            })
            .unwrap();
        assert_eq!(comp.outcome, CompactionOutcome::Compacted);

        let verify_ro = |ro: ReadOnlyStore| {
            assert_eq!(ro.store_id(), rw.store_id());
            assert_eq!(ro.idempotency_window(), rw.idempotency_window());
            assert_eq!(ro.profile().runtime.stratum, "journal-files");

            let list = ro.list_streams().unwrap();
            let ids: Vec<&str> = list.iter().map(|s| s.id.as_str()).collect();
            assert_eq!(ids, vec!["a.sealed", "m.pred", "m.succ", "z.live"]);

            assert_eq!(list[0].mode, Some(Mode::Revisioned));
            assert!(list[0].sealed && !list[0].reclaimed && list[0].continues.is_none());

            assert_eq!(list[1].mode, None);
            assert!(list[1].sealed && list[1].reclaimed && list[1].continues.is_none());

            assert_eq!(list[2].mode, Some(Mode::Revisioned));
            assert!(!list[2].sealed && !list[2].reclaimed);
            assert_eq!(
                list[2].continues.as_ref().map(|c| c.stream.as_str()),
                Some("m.pred")
            );

            assert_eq!(list[3].mode, Some(Mode::SingleRevision));
            assert!(!list[3].sealed && !list[3].reclaimed && list[3].continues.is_none());

            assert_eq!(
                ro.open_existing_stream("no.such.stream").unwrap_err(),
                Error::StreamNotFound
            );
            assert!(matches!(
                ro.open_existing_stream(DEFAULT_BODY_REMOVAL_STREAM),
                Err(Error::Schema(_))
            ));
            assert_eq!(
                ro.open_existing_stream("m.pred").unwrap_err(),
                Error::StreamSealed
            );

            let ro_z = ro.open_existing_stream("z.live").unwrap();
            assert_eq!(ro_z.id(), "z.live");
            assert_eq!(ro_z.mode(), Mode::SingleRevision);

            let owned_z = ro.open_existing_stream_owned("z.live").unwrap();
            assert_eq!(owned_z.id(), "z.live");
            assert_eq!(owned_z.mode(), Mode::SingleRevision);

            let ro_a = ro.open_existing_stream("a.sealed").unwrap();
            assert_eq!(ro_a.mode(), Mode::Revisioned);
            let ro_succ = ro.open_existing_stream("m.succ").unwrap();

            assert_eq!(ro_z.head("r-z").unwrap().unwrap().pin, z_pin);
            assert_eq!(owned_z.revisions("r-z").unwrap().len(), 1);
            assert_eq!(
                owned_z.reconcile("k-z-1", clk.now()).unwrap().result,
                "found"
            );

            let mut got_frames = 0usize;
            let mut got_body = Vec::new();
            let mut sink = FnSink(|h: &FrameHeader, b: &[u8]| {
                got_frames += 1;
                if h.kind == FrameKind::Body {
                    got_body.extend_from_slice(b);
                }
                Ok(())
            });
            let rel = owned_z
                .release(
                    &UseRequest {
                        purpose: UsePurpose::Serve,
                        selection: Vec::new(),
                        closure: UseClosure::FullContent,
                    },
                    Some(&mut sink),
                )
                .unwrap();
            assert_eq!(rel.outcome, ReleaseOutcome::Released);
            assert_eq!(got_frames, 2);
            assert_eq!(got_body, body_bytes);

            let sr = ro_z
                .read_served(&z_pin, UseClosure::MetadataOnly, None)
                .unwrap();
            assert_eq!(sr.outcome, ServedReadOutcome::Served);
            assert_eq!(sr.frames, 1);

            let seal = ro.verify_stream_seal("a.sealed").unwrap().unwrap();
            assert_eq!(seal.stream, "a.sealed");
            let cs = ro_succ.continuation_state().unwrap();
            assert!(cs.is_continuation && !cs.review_pending);
            let resolved = ro_succ.resolve_source_pin(&p_pin).unwrap().unwrap();
            assert_eq!(resolved.stream, "m.succ");
            let su = ro_a.storage_usage().unwrap();
            assert!(su.sealed && su.logical_journal_bytes > 0);
            let stu = ro.storage_usage().unwrap();
            assert_eq!(stu.body_bytes, body_bytes.len() as i64);

            // Drop borrowed stream refs, then test OwnedReadOnlyStream close fencing.
            drop(ro_z);
            drop(ro_a);
            drop(ro_succ);

            ro.close().unwrap();
            assert_eq!(ro.list_streams().unwrap_err(), Error::Closed);
            assert_eq!(owned_z.head("r-z").unwrap_err(), Error::Closed);
        };

        let ro = open_read_only(
            td.path(),
            ReadOnlyOptions {
                clock: Some(clk.clone()),
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        verify_ro(ro);

        // OwnedReadOnlyStream survives dropping ReadOnlyStore (without close).
        let ro_drop = open_read_only(
            td.path(),
            ReadOnlyOptions {
                clock: Some(clk.clone()),
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        let owned_keep = ro_drop.open_existing_stream_owned("z.live").unwrap();
        drop(ro_drop);
        assert_eq!(owned_keep.head("r-z").unwrap().unwrap().pin, z_pin);

        // Snapshot open without lock file.
        let snap_td = TempStoreDir::new();
        copy_dir_recursive(td.path(), snap_td.path());
        fs::remove_file(snap_td.path().join(FILE_LOCK)).unwrap();
        let snap = open_snapshot(
            snap_td.path(),
            SnapshotOptions {
                clock: Some(clk.clone()),
                fs: test_fs(),
            },
        )
        .unwrap();
        verify_ro(snap);
        assert!(
            !snap_td.path().join(FILE_LOCK).exists(),
            "open_snapshot must not create lock"
        );
    }

    #[test]
    fn open_read_only_missing_lock_refuses_without_fallback() {
        let (rw, td, _) = open_body_store();
        drop(rw);
        let lock_path = td.path().join(FILE_LOCK);
        fs::remove_file(&lock_path).unwrap();

        let err = open_read_only(
            td.path(),
            ReadOnlyOptions {
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            Error::Io {
                op: "lock",
                class: IoClass::NotFound,
                indeterminate: false,
            }
        );
        assert!(!is_indeterminate(&err));
        assert!(
            !lock_path.exists(),
            "open_read_only must not create missing lock file"
        );

        let snap = open_snapshot(
            td.path(),
            SnapshotOptions {
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        snap.close().unwrap();
    }

    #[test]
    fn open_read_only_shared_lock_contention_and_delivery_scope() {
        let (rw, td, _) = open_body_store();
        let st = rw
            .open_stream("obs.lock", Mode::SingleRevision, None)
            .unwrap();
        st.append(&Write {
            record: rec_json("obs.lock", "r-1", 1, "hello", None),
            idempotency_key: "k-1".into(),
            ..Write::default()
        })
        .unwrap();
        drop(rw);

        let root = Root::open(td.path(), test_fs()).unwrap();
        let lf = root.open_lock_file(FILE_LOCK, test_fs()).unwrap();
        let ex_guard = FileLock::acquire(&lf, Duration::ZERO).unwrap();

        // Open-time LOCK_SH contention fails fast with Error::Locked.
        assert_eq!(
            open_read_only(
                td.path(),
                ReadOnlyOptions {
                    lock_timeout: Duration::ZERO,
                    fs: test_fs(),
                    ..Default::default()
                }
            )
            .unwrap_err(),
            Error::Locked
        );
        drop(ex_guard);
        drop(lf);

        // Concurrent external LOCK_SH allows open_read_only and reads in parallel.
        let rf = root.open_lock_file_read_only(FILE_LOCK, test_fs()).unwrap();
        let sh_guard = FileLock::acquire_shared(&rf, Duration::ZERO).unwrap();
        let ro = open_read_only(
            td.path(),
            ReadOnlyOptions {
                lock_timeout: Duration::ZERO,
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        let rs = ro.open_existing_stream("obs.lock").unwrap();
        assert!(rs.head("r-1").unwrap().is_some());
        drop(sh_guard);
        drop(rf);

        // LOCK_SH is held across the entire ReleaseSink callback: writer is excluded,
        // while a second ReadOnlyStore reads concurrently.
        let ro2 = open_read_only(
            td.path(),
            ReadOnlyOptions {
                lock_timeout: Duration::ZERO,
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        let mut checked = false;
        let mut sink = FnSink(|_: &FrameHeader, _: &[u8]| {
            checked = true;
            let wf = root.open_lock_file(FILE_LOCK, test_fs()).unwrap();
            assert!(
                matches!(FileLock::acquire(&wf, Duration::ZERO), Err(None)),
                "writer LOCK_EX must fail while ReadOnlyStream::release holds LOCK_SH"
            );
            assert_eq!(ro2.list_streams().unwrap().len(), 1);
            Ok(())
        });
        let rel = rs
            .release(
                &UseRequest {
                    purpose: UsePurpose::Serve,
                    selection: Vec::new(),
                    closure: UseClosure::MetadataOnly,
                },
                Some(&mut sink),
            )
            .unwrap();
        assert_eq!(rel.outcome, ReleaseOutcome::Released);
        assert!(checked);

        // After release returns, LOCK_EX succeeds immediately.
        let wf = root.open_lock_file(FILE_LOCK, test_fs()).unwrap();
        let ex_after = FileLock::acquire(&wf, Duration::ZERO).unwrap();
        ex_after.release().unwrap();
    }

    #[test]
    fn read_only_zero_write_and_archival_permissions() {
        let (rw, td, _) = open_body_store();
        let st = rw
            .open_stream("obs.zero", Mode::SingleRevision, None)
            .unwrap();
        st.append(&Write {
            record: rec_json("obs.zero", "r-1", 1, "ok", None),
            idempotency_key: "k-1".into(),
            ..Write::default()
        })
        .unwrap();
        drop(rw);

        let sdir = td.path().join(stream_dir("obs.zero"));
        for idx in ["heads.idx", "keys.idx", "records.idx"] {
            let _ = fs::remove_file(sdir.join(idx));
        }
        let stale_tmp = sdir.join(".tmp-stale-test");
        write_0600(&stale_tmp, b"keep-me");

        #[cfg(unix)]
        let mut locked_dirs = Vec::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fn walk(dir: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
                dirs.push(dir.to_path_buf());
                for e in fs::read_dir(dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        walk(&p, dirs, files);
                    } else {
                        files.push(p);
                    }
                }
            }
            let mut files = Vec::new();
            walk(td.path(), &mut locked_dirs, &mut files);
            for f in &files {
                fs::set_permissions(f, fs::Permissions::from_mode(0o400)).unwrap();
            }
            for d in locked_dirs.iter().rev() {
                fs::set_permissions(d, fs::Permissions::from_mode(0o500)).unwrap();
            }
        }

        let ro = open_read_only(
            td.path(),
            ReadOnlyOptions {
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ro.list_streams().unwrap().len(), 1);
        let rs = ro.open_existing_stream("obs.zero").unwrap();
        assert!(rs.head("r-1").unwrap().is_some());
        rs.release(
            &UseRequest {
                purpose: UsePurpose::Serve,
                selection: Vec::new(),
                closure: UseClosure::MetadataOnly,
            },
            None,
        )
        .unwrap();
        drop(rs);
        ro.close().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in &locked_dirs {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
            }
            fn restore_files(dir: &Path) {
                for e in fs::read_dir(dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        restore_files(&p);
                    } else {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                    }
                }
            }
            restore_files(td.path());
        }

        for idx in ["heads.idx", "keys.idx", "records.idx"] {
            assert!(!sdir.join(idx).exists(), "must not recreate {idx}");
        }
        assert_eq!(fs::read(&stale_tmp).unwrap(), b"keep-me");
    }

    #[test]
    fn open_snapshot_damaged_tail_option_b1_and_reentry_refused() {
        let (rw, td, _) = open_body_store();
        let st = rw
            .open_stream("obs.re", Mode::SingleRevision, None)
            .unwrap();
        st.append(&Write {
            record: rec_json("obs.re", "r-1", 1, "ok", None),
            idempotency_key: "k-1".into(),
            ..Write::default()
        })
        .unwrap();
        drop(rw);

        // Reentry refused on both open_read_only and open_snapshot.
        for ro in [
            open_read_only(
                td.path(),
                ReadOnlyOptions {
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap(),
            open_snapshot(
                td.path(),
                SnapshotOptions {
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap(),
        ] {
            let owned = ro.open_existing_stream_owned("obs.re").unwrap();
            let ro_c = ro.clone();
            let owned_c = owned.clone();
            let mut sink = FnSink(|_: &FrameHeader, _: &[u8]| {
                assert_eq!(owned_c.head("r-1").unwrap_err(), Error::SinkReentered);
                assert_eq!(ro_c.list_streams().unwrap_err(), Error::SinkReentered);
                assert_eq!(ro_c.close().unwrap_err(), Error::SinkReentered);
                Ok(())
            });
            let res = owned
                .release(
                    &UseRequest {
                        purpose: UsePurpose::Serve,
                        selection: Vec::new(),
                        closure: UseClosure::MetadataOnly,
                    },
                    Some(&mut sink),
                )
                .unwrap();
            assert_eq!(res.outcome, ReleaseOutcome::Released);
            ro.close().unwrap();
        }

        // Option B1: torn tail in crash-consistent snapshot fails closed with DamagedTail.
        let jpath = td.path().join(stream_dir("obs.re")).join("journal.ndjson");
        let mut f = fs::OpenOptions::new().append(true).open(&jpath).unwrap();
        f.write_all(br#"{"v":1,"seq":3,"partial":true"#).unwrap();
        drop(f);

        let snap = open_snapshot(
            td.path(),
            SnapshotOptions {
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            snap.open_existing_stream("obs.re"),
            Err(Error::DamagedTail {
                kind: DamagedTailKind::TornLine,
                last_cut_seq: 2,
                ..
            })
        ));
    }

    #[test]
    fn list_streams_fail_closed_precedence_and_sanitized_errors() {
        let (rw, td, clk) = open_body_store();
        for sid in ["b.0", "a.2", "a.10", "a.1"] {
            rw.open_stream(sid, Mode::SingleRevision, None).unwrap();
        }
        let ids: Vec<String> = rw
            .list_streams()
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids, vec!["a.1", "a.10", "a.2", "b.0"]);

        // Crash-overlap reclaimed precedence: valid reclaimed + leftover journal -> reclaimed.
        let pred = rw.open_stream("s.pred", Mode::Revisioned, None).unwrap();
        clk.advance(Duration::from_secs(1));
        let rc = pred
            .append(&Write {
                record: rec_json("s.pred", "r-1", 1, "x", None),
                idempotency_key: "k-1".into(),
                ..Write::default()
            })
            .unwrap();
        let pred_sh = stream_hash("s.pred");
        let pred_dir = td.path().join(DIR_STREAMS).join(&pred_sh);
        let saved_journal = fs::read(pred_dir.join("journal.ndjson")).unwrap();
        clk.advance(Duration::from_secs(1));
        rw.seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.pred".into(),
            destination_stream: "s.succ".into(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec_json("s.succ", "r-1", 1, "x", None),
                source_pin: rc.pin.unwrap(),
                idempotency_key: "k-imp".into(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: op_prov(),
            authorization: op_auth(),
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();
        write_0600(&pred_dir.join("journal.ndjson"), &saved_journal);
        let list = rw.list_streams().unwrap();
        let pred_info = list.iter().find(|s| s.id == "s.pred").unwrap();
        assert!(pred_info.reclaimed && pred_info.sealed && pred_info.mode.is_none());

        // Tampered reclaimed.json with valid leftover journal.ndjson -> fail closed, no fallback!
        let saved_reclaimed = fs::read(pred_dir.join("reclaimed.json")).unwrap();
        write_0600(&pred_dir.join("reclaimed.json"), br#"{"v":1,"mac":"bad"}"#);
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &pred_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "continuation".into(),
            }
        );
        write_0600(&pred_dir.join("reclaimed.json"), &saved_reclaimed);
        fs::remove_file(pred_dir.join("journal.ndjson")).unwrap();

        // SEALED quarantine fails closed.
        let q_sh = stream_hash("a.1");
        let q_sealed = td.path().join(DIR_STREAMS).join(&q_sh).join("SEALED");
        write_0600(&q_sealed, b"quarantined\n");
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &q_sh);
        assert_eq!(err, Error::StreamSealed);
        fs::remove_file(&q_sealed).unwrap();

        // Hash mismatch, CRLF, missing LF, empty, stray file -> all fail closed & sanitized.
        let fake_sh = "b".repeat(32);
        let fake_dir = td.path().join(DIR_STREAMS).join(&fake_sh);
        fs::create_dir(&fake_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let write_fake = |bytes: &[u8]| {
            let p = fake_dir.join("journal.ndjson");
            fs::write(&p, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            }
        };
        write_fake(&saved_journal);
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "stream_mismatch".into(),
            }
        );

        let crlf: Vec<u8> = saved_journal
            .iter()
            .flat_map(|&b| {
                if b == b'\n' {
                    vec![b'\r', b'\n']
                } else {
                    vec![b]
                }
            })
            .collect();
        write_fake(&crlf);
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "ingest".into(),
            }
        );

        let first_nl = saved_journal.iter().position(|&b| b == b'\n').unwrap();
        write_fake(&saved_journal[..first_nl]);
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "ingest".into(),
            }
        );

        write_fake(b"");
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "empty".into(),
            }
        );

        // Line 1 exceeding 16 MiB (wire::MAX_LINE_BYTES) refused as local_limit.
        let mut oversize = vec![b'a'; crate::wire::MAX_LINE_BYTES + 2];
        *oversize.last_mut().unwrap() = b'\n';
        write_fake(&oversize);
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert_eq!(
            err,
            Error::JournalInvalid {
                reason: "local_limit".into(),
            }
        );

        // Directory marker file at SEALED refused as StoreInvalid on Unix and Windows.
        let sealed_dir = fake_dir.join("SEALED");
        fs::create_dir(&sealed_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sealed_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &fake_sh);
        assert!(matches!(err, Error::StoreInvalid(_)));
        fs::remove_dir(&sealed_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sealed_path = fake_dir.join("SEALED");
            fs::write(&sealed_path, b"x\n").unwrap();
            fs::set_permissions(&sealed_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = rw.list_streams().unwrap_err();
            assert_sanitized(&err, td.path(), &fake_sh);
            assert!(matches!(err, Error::StoreInvalid(_)));
            fs::remove_file(&sealed_path).unwrap();
        }

        fs::remove_dir_all(&fake_dir).unwrap();
        let stray_name = "c".repeat(32);
        let stray_path = td.path().join(DIR_STREAMS).join(&stray_name);
        write_0600(&stray_path, b"stray");
        let err = rw.list_streams().unwrap_err();
        assert_sanitized(&err, td.path(), &stray_name);
        assert!(matches!(err, Error::StoreInvalid(_)));
    }

    #[test]
    fn list_streams_fail_closed_does_not_block_healthy_stream_open_by_id() {
        let (rw, td, clk) = open_body_store();
        let good = rw
            .open_stream("s.good", Mode::SingleRevision, None)
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let r1 = good
            .append(&Write {
                record: rec_json("s.good", "rec-1", 1, "ok-1", None),
                idempotency_key: "k-good-1".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r1.outcome, WriteOutcome::Appended);
        let r1_pin = r1.pin.clone().unwrap();
        rw.open_stream("s.bad", Mode::SingleRevision, None).unwrap();

        let bad_journal = td.path().join(stream_dir("s.bad")).join("journal.ndjson");
        let saved_bad = fs::read(&bad_journal).unwrap();

        // Case 1: corrupt journal on s.bad fails list_streams, while s.good opens/reads/writes by ID.
        write_0600(&bad_journal, b"not-json\n");
        assert!(rw.list_streams().is_err());

        let ro = open_read_only(
            td.path(),
            ReadOnlyOptions {
                clock: Some(clk.clone()),
                fs: test_fs(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(ro.list_streams().is_err());
        let ro_good = ro.open_existing_stream("s.good").unwrap();
        assert_eq!(ro_good.head("rec-1").unwrap().unwrap().pin, r1_pin);

        let rw_good = rw
            .open_existing_stream("s.good", Mode::SingleRevision, None)
            .unwrap();
        clk.advance(Duration::from_secs(1));
        let r2 = rw_good
            .append(&Write {
                record: rec_json("s.good", "rec-2", 1, "ok-2", None),
                idempotency_key: "k-good-2".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r2.outcome, WriteOutcome::Appended);
        let r2_pin = r2.pin.clone().unwrap();

        // Case 2: quarantine SEALED marker on s.bad fails list_streams with StreamSealed,
        // while s.good remains directly accessible by ID.
        write_0600(&bad_journal, &saved_bad);
        write_0600(
            &td.path().join(stream_dir("s.bad")).join("SEALED"),
            b"quarantine\n",
        );
        assert_eq!(rw.list_streams().unwrap_err(), Error::StreamSealed);
        assert_eq!(ro.list_streams().unwrap_err(), Error::StreamSealed);
        let ro_good2 = ro.open_existing_stream("s.good").unwrap();
        assert_eq!(ro_good2.head("rec-2").unwrap().unwrap().pin, r2_pin);
    }

    #[test]
    fn torn_tail_operator_recovery_procedure() {
        let incomplete_group_tail = format!(
            "{{\"v\":1,\"seq\":4,\"group\":4,\"group_size\":2,\"stream\":\"ops.recover\",\"type\":\"protected\",\"at\":\"2026-12-22T12:00:05.000000Z\",\"action\":\"tombstone\",\"scope\":\"revision\",\"target\":{{\"stream\":\"ops.recover\",\"record_id\":\"doc-1\",\"revision\":1,\"digest\":\"sha256:{z}\"}},\"reason\":\"operator_hold\",\"evidence\":{{\"ref\":\"ev-1\",\"digest\":\"sha256:{z}\"}},\"observed_at\":\"2026-12-22T12:00:05.000000Z\",\"provenance\":{{\"actor_kind\":\"process\",\"actor\":\"test\"}},\"idempotency_key\":\"k-hold-torn\"}}\n",
            z = "0".repeat(64)
        );
        let cases: [(&str, DamagedTailKind, &[u8]); 2] = [
            (
                "torn_line",
                DamagedTailKind::TornLine,
                br#"{"v":1,"seq":4,"group":4,"group_size":1,"stream":"ops.recover","type":"appended""#,
            ),
            (
                "incomplete_group",
                DamagedTailKind::IncompleteGroup,
                incomplete_group_tail.as_bytes(),
            ),
        ];

        fn rev_record(
            stream: &str,
            id: &str,
            rev: u64,
            prev: Option<&crate::Pin>,
            step: u64,
        ) -> Vec<u8> {
            let sup = match prev {
                None => String::new(),
                Some(p) => format!(
                    r#","supersedes":{{"revision":{},"digest":"{}"}}"#,
                    p.revision, p.digest
                ),
            };
            format!(
                r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev}{sup},"payload_contract":"contract: test/v1","payload":{{"step":{step}}},"provenance":{{"actor_kind":"process","actor":"ro-test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#
            )
            .into_bytes()
        }

        for (name, want_kind, tail_bytes) in cases {
            let (s, td, clk) = open_body_store();
            let st = s
                .open_stream("ops.recover", Mode::Revisioned, None)
                .unwrap();
            clk.advance(Duration::from_secs(1));
            let r1 = st
                .append(&Write {
                    record: rev_record("ops.recover", "doc-1", 1, None, 1),
                    idempotency_key: "k-rev1".into(),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(r1.outcome, WriteOutcome::Appended);
            let p1 = r1.pin.clone().unwrap();
            clk.advance(Duration::from_secs(1));
            let r2_time = clk.now();
            let r2 = st
                .append(&Write {
                    record: rev_record("ops.recover", "doc-1", 2, Some(&p1), 2),
                    idempotency_key: "k-rev2".into(),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(r2.outcome, WriteOutcome::Revised);
            let p2 = r2.pin.clone().unwrap();
            // Step 1: Quiesce writers.
            s.close().unwrap();

            // Step 2: Derive <stream-hash> independently (first 16 bytes of SHA-256 -> 32 lowercase hex chars).
            let digest = sha2::Sha256::digest(b"ops.recover");
            let doc_hash: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(doc_hash, stream_hash("ops.recover"), "{name}");

            let jpath = td
                .path()
                .join("streams")
                .join(&doc_hash)
                .join("journal.ndjson");
            let good_bytes = fs::read(&jpath).unwrap();
            let mut damaged_bytes = good_bytes.clone();
            damaged_bytes.extend_from_slice(tail_bytes);
            write_0600(&jpath, &damaged_bytes);

            let s_dmg = open_existing(
                td.path(),
                OpenOptions {
                    clock: Some(clk.clone()),
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap();
            let err = s_dmg
                .open_existing_stream("ops.recover", Mode::Revisioned, None)
                .unwrap_err();
            s_dmg.close().unwrap();
            let (kind, last_cut_seq, last_cut_offset, damaged_count) = match err {
                Error::DamagedTail {
                    kind,
                    last_cut_seq,
                    last_cut_offset,
                    damaged_bytes_count,
                } => (kind, last_cut_seq, last_cut_offset, damaged_bytes_count),
                other => panic!("{name}: want DamagedTail, got {other:?}"),
            };
            assert_eq!(kind, want_kind, "{name}");
            assert_eq!(last_cut_seq, 3, "{name}");
            assert_eq!(last_cut_offset, good_bytes.len() as i64, "{name}");
            assert_eq!(damaged_count, tail_bytes.len() as i64, "{name}");

            // Verify seq=1 header names stream_opened + "ops.recover" and size matches offset + damaged.
            let raw_disk = fs::read(&jpath).unwrap();
            assert_eq!(
                raw_disk.len() as i64,
                last_cut_offset + damaged_count,
                "{name}"
            );
            let first_nl = raw_disk.iter().position(|&b| b == b'\n').unwrap();
            let first_line = std::str::from_utf8(&raw_disk[..first_nl]).unwrap();
            assert!(
                first_line.contains(r#""type":"stream_opened""#)
                    && first_line.contains(r#""stream":"ops.recover""#),
                "{name}: unexpected header {first_line}"
            );

            // Step 3: Preserve evidence outside the store directory.
            let quarantine_dir = TempStoreDir::new();
            let quarantine = quarantine_dir.path().join("quarantine-journal.ndjson");
            fs::write(&quarantine, &raw_disk).unwrap();
            assert_eq!(fs::read(&quarantine).unwrap(), damaged_bytes, "{name}");

            // Step 4: Truncate journal.ndjson to exact last_cut_offset and fsync file + stream dir.
            let jf = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&jpath)
                .unwrap();
            jf.set_len(last_cut_offset as u64).unwrap();
            jf.sync_all().unwrap();
            drop(jf);
            #[cfg(unix)]
            {
                let df = fs::File::open(jpath.parent().unwrap()).unwrap();
                df.sync_all().unwrap();
            }

            // Step 5: Reopen through a writable Store; derived indexes rebuild automatically.
            let s_rec = open_existing(
                td.path(),
                OpenOptions {
                    clock: Some(clk.clone()),
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap();
            let st_rec = s_rec
                .open_existing_stream("ops.recover", Mode::Revisioned, None)
                .unwrap();
            assert_eq!(st_rec.head("doc-1").unwrap().unwrap().pin, p2, "{name}");
            assert_eq!(st_rec.revisions("doc-1").unwrap().len(), 2, "{name}");

            // Step 6: Reconcile committed prior key ("found") and interrupted key ("unknown"),
            // then append a new revision cleanly.
            let rec_found = st_rec.reconcile("k-rev2", r2_time).unwrap();
            assert_eq!(rec_found.result, "found", "{name}");
            clk.advance(Duration::from_secs(1));
            let rec_lost = st_rec.reconcile("k-interrupted", clk.now()).unwrap();
            assert_eq!(rec_lost.result, "unknown", "{name}");

            clk.advance(Duration::from_secs(1));
            let r3 = st_rec
                .append(&Write {
                    record: rev_record("ops.recover", "doc-1", 3, Some(&p2), 3),
                    idempotency_key: "k-rev3".into(),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(r3.outcome, WriteOutcome::Revised, "{name}");
            let p3 = r3.pin.clone().unwrap();

            // Read-only open also works cleanly on the recovered store.
            let ro = open_read_only(
                td.path(),
                ReadOnlyOptions {
                    clock: Some(clk.clone()),
                    fs: test_fs(),
                    ..Default::default()
                },
            )
            .unwrap();
            let ro_st = ro.open_existing_stream("ops.recover").unwrap();
            assert_eq!(ro_st.head("doc-1").unwrap().unwrap().pin, p3, "{name}");
            ro.close().unwrap();
            s_rec.close().unwrap();
        }
    }
}
