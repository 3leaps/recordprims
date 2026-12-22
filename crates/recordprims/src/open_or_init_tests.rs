// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for `open_or_init` (parent-confined single-leaf creation,
//! `LOCK_EX`-first `STORE` check, incomplete-init vs foreign-directory
//! refusals, option-mismatch assertions, concurrency, Unix, and native
//! Windows DACL/junction checks).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use crate::{
    init, is_indeterminate, open, open_existing, open_or_init, open_read_only, parse_instant,
    BodyRef, Clock, ErrorCode, FileLock, FsOptions, InitOptions, Instant, IoClass, Mode,
    OpenOptions, OpenOrInitOptions, ReadOnlyOptions, Write, WriteOutcome,
    STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH, STORE_INVALID_DIR_NOT_EMPTY,
    STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH, STORE_INVALID_INCOMPLETE_INIT,
};

fn test_record_with_body(stream: &str, id: &str, body: &BodyRef) -> Vec<u8> {
    format!(
        r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":1,"payload_contract":"contract: test/v1","provenance":{{"actor_kind":"process","actor":"ooi-test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}},"body":{{"digest":"{}","length":{},"media_type":"{}"}}}}"#,
        body.digest, body.length, body.media_type
    )
    .into_bytes()
}

struct FixedClock(Instant);

impl Clock for FixedClock {
    fn now(&self) -> Instant {
        self.0
    }
}

fn test_fso() -> FsOptions {
    FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    }
}

fn temp_base(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("recordprims-ooi-{label}-{pid}-{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).expect("create temp base");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod base");
    }
    dir
}

fn make_empty_owner_dir(base: &std::path::Path, name: &str) -> PathBuf {
    let p = base.join(name);
    fs::create_dir(&p).expect("create empty dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    p
}

#[test]
fn open_or_init_creates_leaf_and_reopens_idempotently() {
    let base = temp_base("create-reopen");
    let leaf = base.join("store");

    let clk = Arc::new(FixedClock(
        parse_instant("2026-12-22T12:00:00.000000Z").unwrap(),
    ));
    let opts = OpenOrInitOptions {
        clock: Some(clk),
        idempotency_window: Some(Duration::from_secs(48 * 3600)),
        body_removal_stream: "custom-bodies".to_owned(),
        fs: test_fso(),
        ..Default::default()
    };

    let s1 = open_or_init(&leaf, opts.clone()).expect("first open_or_init");
    assert!(s1.initialized_by_open());
    let store_id = s1.store_id().to_owned();
    assert_eq!(s1.idempotency_window(), Duration::from_secs(48 * 3600));
    assert_eq!(s1.profile().runtime.body_removal_stream, "custom-bodies");

    // Child stream + body writes succeed inside the newly created leaf.
    let (body_ref, lease) = s1
        .put_body(&b"hello-rust-open-or-init"[..], "text/plain")
        .expect("put_body");
    let st = s1
        .open_stream("s.ooi", Mode::Revisioned, None)
        .expect("open_stream");
    let rec = st
        .append(&Write {
            idempotency_key: "k-ooi-1".to_owned(),
            record: test_record_with_body("s.ooi", "r1", &body_ref),
            lease: Some(lease),
            imported_from: None,
        })
        .expect("append");
    assert_eq!(rec.outcome, WriteOutcome::Appended);
    s1.close().expect("close s1");

    // Reopen with unset creation options -> accepts persisted values, initialized_by_open() == false.
    let s2 = open_or_init(
        &leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("second open_or_init");
    assert!(!s2.initialized_by_open());
    assert_eq!(s2.store_id(), store_id);
    assert_eq!(s2.idempotency_window(), Duration::from_secs(48 * 3600));
    assert_eq!(s2.profile().runtime.body_removal_stream, "custom-bodies");
    s2.close().expect("close s2");

    // Reopen with identical explicit options -> succeeds idempotently.
    let s3 = open_or_init(&leaf, opts).expect("third open_or_init");
    assert!(!s3.initialized_by_open());
    assert_eq!(s3.store_id(), store_id);
    s3.close().expect("close s3");

    // open and open_existing always report initialized_by_open() == false.
    let s4 = open(
        &leaf,
        OpenOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("open");
    assert!(!s4.initialized_by_open());
    s4.close().expect("close s4");

    let s5 = open_existing(
        &leaf,
        OpenOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("open_existing");
    assert!(!s5.initialized_by_open());
    s5.close().expect("close s5");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn open_or_init_option_mismatch_and_phase0_validation() {
    let base = temp_base("mismatch-phase0");
    let leaf = base.join("store");

    // Phase 0 validation fails fast with Schema before touching disk.
    let sub_ms = open_or_init(
        &leaf,
        OpenOrInitOptions {
            idempotency_window: Some(Duration::from_micros(500)),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(sub_ms.code(), ErrorCode::Schema);
    assert!(!is_indeterminate(&sub_ms));
    assert!(!leaf.exists());

    let bad_stream = open_or_init(
        &leaf,
        OpenOrInitOptions {
            body_removal_stream: "../evil".to_owned(),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(bad_stream.code(), ErrorCode::Schema);
    assert!(!leaf.exists());

    // Create store with explicit creation options.
    let s = open_or_init(
        &leaf,
        OpenOrInitOptions {
            idempotency_window: Some(Duration::from_secs(24 * 3600)),
            body_removal_stream: "bodies.custom".to_owned(),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("create");
    s.close().expect("close");

    // Mismatched window: exact reason string preserved, predicate true.
    let err_w = open_or_init(
        &leaf,
        OpenOrInitOptions {
            idempotency_window: Some(Duration::from_secs(12 * 3600)),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_w.code(), ErrorCode::StoreInvalid);
    assert!(err_w.is_option_mismatch());
    assert!(!err_w.is_incomplete_init());
    assert!(!err_w.is_directory_not_empty());
    assert_eq!(
        err_w.store_invalid_reason(),
        Some(STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH)
    );
    assert_eq!(
        err_w.to_string(),
        "recordprims: invalid store: idempotency window mismatch"
    );
    assert!(!is_indeterminate(&err_w));

    // Mismatched body_removal_stream: exact reason string preserved, predicate true.
    let err_b = open_or_init(
        &leaf,
        OpenOrInitOptions {
            body_removal_stream: "bodies".to_owned(),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_b.code(), ErrorCode::StoreInvalid);
    assert!(err_b.is_option_mismatch());
    assert!(!err_b.is_incomplete_init());
    assert!(!err_b.is_directory_not_empty());
    assert_eq!(
        err_b.store_invalid_reason(),
        Some(STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH)
    );
    assert_eq!(
        err_b.to_string(),
        "recordprims: invalid store: body_removal_stream mismatch"
    );
    assert!(!is_indeterminate(&err_b));

    // Both options mismatched: idempotency window is reported first.
    let err_both = open_or_init(
        &leaf,
        OpenOrInitOptions {
            idempotency_window: Some(Duration::from_secs(12 * 3600)),
            body_removal_stream: "bodies".to_owned(),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err_both.is_option_mismatch());
    assert_eq!(
        err_both.store_invalid_reason(),
        Some(STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH)
    );

    // Matching millisecond quantization succeeds.
    let s2 = open_or_init(
        &leaf,
        OpenOrInitOptions {
            idempotency_window: Some(Duration::from_secs(24 * 3600) + Duration::from_micros(500)),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("quantized match");
    assert!(!s2.initialized_by_open());
    s2.close().expect("close");

    // Store damage (profile digest mismatch) must remain StoreInvalid and NOT match is_option_mismatch.
    let prof_path = leaf.join("profile.json");
    let raw_prof = fs::read_to_string(&prof_path).expect("read profile");
    let tampered = raw_prof.replacen("bodies.custom", "bodies.tamper", 1);
    assert_ne!(tampered, raw_prof);
    fs::write(&prof_path, tampered).expect("write tampered profile");
    let err_prof = open_or_init(
        &leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_prof.code(), ErrorCode::StoreInvalid);
    assert!(!err_prof.is_option_mismatch());
    assert!(!is_indeterminate(&err_prof));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn open_or_init_missing_parent_and_not_found_exclusivity() {
    let base = temp_base("missing-parent");
    let missing_parent = base.join("no-such-parent");
    let err = open_or_init(
        missing_parent.join("store"),
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Io);
    assert_eq!(err.io_error(), Some(("open", IoClass::NotFound)));
    assert!(!is_indeterminate(&err));
    assert!(!missing_parent.exists());

    // Bad lexical paths never return not_found.
    let bad_paths = vec![
        PathBuf::from(""),
        PathBuf::from("."),
        PathBuf::from(".."),
        base.join("sub").join(".."),
        base.join("sub").join("..").join("leaf"),
    ];
    for p in bad_paths {
        let e = open_or_init(
            &p,
            OpenOrInitOptions {
                fs: test_fso(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(e.code(), ErrorCode::StoreInvalid, "path={p:?} err={e:?}");
        assert_ne!(e.io_error(), Some(("open", IoClass::NotFound)));
    }

    // Corrupt store missing profile.json -> StoreInvalid, never not_found.
    let corrupt = make_empty_owner_dir(&base, "corrupt");
    fs::write(
        corrupt.join("STORE"),
        br#"{"format":"recordprims-fs/v2","store_id":"0123456789abcdef0123456789abcdef","key_generation":1,"created_at":"2026-12-22T00:00:00.000000Z","idempotency_window_ms":60000}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(corrupt.join("STORE"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let ce = open_or_init(
        &corrupt,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(ce.code(), ErrorCode::StoreInvalid);
    assert_ne!(ce.io_error(), Some(("open", IoClass::NotFound)));

    // File parent -> StoreInvalid, never not_found.
    let fparent = base.join("not-a-dir");
    fs::write(&fparent, b"x").unwrap();
    let fe = open_or_init(
        fparent.join("leaf"),
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(fe.code(), ErrorCode::StoreInvalid);
    assert_ne!(fe.io_error(), Some(("open", IoClass::NotFound)));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn open_or_init_invariant_a_and_lock_only_cases() {
    let base = temp_base("inv-a");

    let artifacts = [
        ("attempt.key", false),
        ("diag.key", false),
        ("profile.json", false),
        ("streams", true),
        ("bodies", true),
    ];
    for with_lock in [false, true] {
        for (name, is_dir) in artifacts {
            let dir = make_empty_owner_dir(&base, &format!("inc-{name}-{with_lock}"));
            if is_dir {
                fs::create_dir(dir.join(name)).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o700)).unwrap();
                }
            } else {
                fs::write(dir.join(name), b"partial").unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            if with_lock {
                fs::write(dir.join("lock"), b"").unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(dir.join("lock"), fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
            }
            let err = open_or_init(
                &dir,
                OpenOrInitOptions {
                    fs: test_fso(),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::StoreInvalid);
            assert!(err.is_incomplete_init(), "err={err:?}");
            assert!(!err.is_directory_not_empty());
            assert_eq!(
                err.store_invalid_reason(),
                Some(STORE_INVALID_INCOMPLETE_INIT)
            );
            assert!(!is_indeterminate(&err));
            if !with_lock {
                assert!(!dir.join("lock").exists(), "stray lock created");
            }
            assert!(!dir.join("STORE").exists());
        }
    }

    // Foreign non-empty dir -> directory_not_empty, zero stray lock.
    let foreign = make_empty_owner_dir(&base, "foreign");
    fs::write(foreign.join("notes.txt"), b"keep").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(foreign.join("notes.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let ferr = open_or_init(
        &foreign,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(ferr.code(), ErrorCode::StoreInvalid);
    assert!(ferr.is_directory_not_empty());
    assert!(!ferr.is_incomplete_init());
    assert_eq!(
        ferr.store_invalid_reason(),
        Some(STORE_INVALID_DIR_NOT_EMPTY)
    );
    assert!(!foreign.join("lock").exists());

    // Empty 0-byte lock-only dir initializes cleanly.
    let empty_lock = make_empty_owner_dir(&base, "empty-lock");
    fs::write(empty_lock.join("lock"), b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(empty_lock.join("lock"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let s = open_or_init(
        &empty_lock,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("empty lock-only initializes");
    assert!(s.initialized_by_open());
    s.close().expect("close");

    // Non-empty lock-only dir refuses as directory_not_empty and preserves content.
    let nonempty_lock = make_empty_owner_dir(&base, "nonempty-lock");
    fs::write(nonempty_lock.join("lock"), b"pid=42\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            nonempty_lock.join("lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let nerr = open_or_init(
        &nonempty_lock,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(nerr.is_directory_not_empty());
    assert_eq!(fs::read(nonempty_lock.join("lock")).unwrap(), b"pid=42\n");

    // Legacy pre-0.1.3 store lacking lock opens cleanly with initialized_by_open() == false.
    let legacy = make_empty_owner_dir(&base, "legacy");
    init(
        &legacy,
        InitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("init legacy");
    fs::remove_file(legacy.join("lock")).expect("remove lock");
    let ls = open_or_init(
        &legacy,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("open legacy");
    assert!(!ls.initialized_by_open());
    ls.close().expect("close");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn open_or_init_concurrent_race_and_partial_artifact_contention() {
    let base = temp_base("race");
    let leaf = base.join("race-store");
    const N: usize = 8;
    let barrier = Arc::new(Barrier::new(N));
    let init_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(N);
    for _ in 0..N {
        let b = barrier.clone();
        let ic = init_count.clone();
        let l = leaf.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let s = open_or_init(
                &l,
                OpenOrInitOptions {
                    lock_timeout: Duration::from_secs(5),
                    fs: test_fso(),
                    ..Default::default()
                },
            )
            .expect("concurrent open_or_init");
            if s.initialized_by_open() {
                ic.fetch_add(1, Ordering::SeqCst);
            }
            let id = s.store_id().to_owned();
            s.close().expect("close");
            id
        }));
    }
    let ids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(init_count.load(Ordering::SeqCst), 1);
    for id in &ids[1..] {
        assert_eq!(id, &ids[0]);
    }

    // Partial-artifact contention under LOCK_EX returns Locked, not false IncompleteInit.
    let dir = make_empty_owner_dir(&base, "contended-partial");
    let lock_path = dir.join("lock");
    fs::write(&lock_path, b"").unwrap();
    fs::write(dir.join("attempt.key"), [0x42u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(dir.join("attempt.key"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let lf = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    let guard = FileLock::acquire(&lf, Duration::ZERO).expect("hold external lock");
    let err = open_or_init(
        &dir,
        OpenOrInitOptions {
            lock_timeout: Duration::ZERO,
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Locked);
    assert!(!is_indeterminate(&err));
    guard.release().expect("release lock");
    drop(lf);

    let post = open_or_init(
        &dir,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(post.is_incomplete_init());

    // OpenReadOnly works cleanly right after OpenOrInit.
    let ro = open_read_only(
        &leaf,
        ReadOnlyOptions {
            lock_timeout: Duration::from_secs(5),
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("open_read_only");
    assert_eq!(ro.store_id(), ids[0]);
    ro.close().expect("close ro");

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn open_or_init_unix_parent_and_leaf_hardening() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = temp_base("unix-hardening");

    // 1. Permissive 0755 parent -> 0700 leaf created.
    let parent = base.join("parent-0755");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let leaf = parent.join("store");
    let s = open_or_init(
        &leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("create under 0755 parent");
    assert!(s.initialized_by_open());
    s.close().unwrap();
    let mode = fs::symlink_metadata(&leaf).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);

    // 2. Symlink parent (direct, single /., repeated /./.) refused with "parent is a symlink" and zero path leak.
    let sym_parent = base.join("sym-parent");
    symlink(&parent, &sym_parent).unwrap();
    for candidate in [
        sym_parent.join("new-leaf"),
        PathBuf::from(format!("{}/./new-leaf", sym_parent.display())),
        PathBuf::from(format!("{}/././new-leaf", sym_parent.display())),
    ] {
        let sperr = open_or_init(
            &candidate,
            OpenOrInitOptions {
                fs: test_fso(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(sperr.code(), ErrorCode::StoreInvalid, "cand={candidate:?}");
        assert_eq!(sperr.store_invalid_reason(), Some("parent is a symlink"));
        assert!(!parent.join("new-leaf").exists());
    }

    // 2b. Read-only (0400) lock file fails lock open with determinate Io { op: "lock", class: Permission }.
    let ro_lock_dir = make_empty_owner_dir(&base, "ro-lock");
    init(
        &ro_lock_dir,
        InitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap();
    fs::set_permissions(ro_lock_dir.join("lock"), fs::Permissions::from_mode(0o400)).unwrap();
    let lperr = open_or_init(
        &ro_lock_dir,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    let _ = fs::set_permissions(ro_lock_dir.join("lock"), fs::Permissions::from_mode(0o600));
    assert_eq!(lperr.code(), ErrorCode::Io);
    assert_eq!(lperr.io_error(), Some(("lock", IoClass::Permission)));
    assert!(!is_indeterminate(&lperr));

    // 2c. Unreadable (0000) parent fails with determinate Io { op: "open", class: Permission }.
    if rustix::process::geteuid().as_raw() != 0 {
        let noperm_parent = base.join("parent-0000");
        fs::create_dir(&noperm_parent).unwrap();
        fs::set_permissions(&noperm_parent, fs::Permissions::from_mode(0o000)).unwrap();
        let pperr = open_or_init(
            noperm_parent.join("leaf"),
            OpenOrInitOptions {
                fs: test_fso(),
                ..Default::default()
            },
        )
        .unwrap_err();
        let _ = fs::set_permissions(&noperm_parent, fs::Permissions::from_mode(0o700));
        assert_eq!(pperr.code(), ErrorCode::Io);
        assert_eq!(pperr.io_error(), Some(("open", IoClass::Permission)));
        assert!(!is_indeterminate(&pperr));
    }

    // 3. Pre-existing permissive 0755 leaf refused without chmod.
    let perm_leaf = base.join("perm-leaf");
    fs::create_dir(&perm_leaf).unwrap();
    fs::set_permissions(&perm_leaf, fs::Permissions::from_mode(0o755)).unwrap();
    let perr = open_or_init(
        &perm_leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(perr.code(), ErrorCode::StoreInvalid);
    let after_mode = fs::symlink_metadata(&perm_leaf)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(after_mode, 0o755);

    // 4. Pre-existing symlink leaf refused.
    let target = make_empty_owner_dir(&base, "target-0700");
    let sym_leaf = base.join("sym-leaf");
    symlink(&target, &sym_leaf).unwrap();
    let slerr = open_or_init(
        &sym_leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(slerr.code(), ErrorCode::StoreInvalid);

    // 5. Non-UTF-8 foreign filename -> directory_not_empty (no InvalidData).
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let nonutf8_dir = make_empty_owner_dir(&base, "nonutf8");
    let bad_path = nonutf8_dir.join(OsStr::from_bytes(&[0xff, 0xfe, b'x']));
    if fs::write(&bad_path, b"foreign").is_ok() {
        let nuerr = open_or_init(
            &nonutf8_dir,
            OpenOrInitOptions {
                fs: test_fso(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(nuerr.is_directory_not_empty(), "got {nuerr:?}");
        assert!(!nonutf8_dir.join("lock").exists());
    }

    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn open_or_init_windows_permissive_parent_and_junctions() {
    use std::process::Command;

    let base = temp_base("win-hardening");

    // 1. Create under a permissive parent granting Everyone (OI)(CI)R ->
    //    newly created leaf has a protected owner-only DACL and child writes succeed.
    let parent = base.join("permissive-parent");
    fs::create_dir(&parent).unwrap();
    let grant = Command::new("icacls")
        .arg(&parent)
        .args(["/grant", "*S-1-1-0:(OI)(CI)(RX)"])
        .output()
        .expect("icacls grant parent");
    assert!(
        grant.status.success(),
        "icacls grant failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );

    let leaf = parent.join("store");
    let s = open_or_init(
        &leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .expect("open_or_init under permissive Windows parent");
    assert!(s.initialized_by_open());
    let (body_ref, lease) = s.put_body(&b"win-rust-body"[..], "text/plain").unwrap();
    let st = s.open_stream("s.win", Mode::Revisioned, None).unwrap();
    let rec = st
        .append(&Write {
            idempotency_key: "k-win-rs-1".to_owned(),
            record: test_record_with_body("s.win", "r1", &body_ref),
            lease: Some(lease),
            imported_from: None,
        })
        .unwrap();
    assert_eq!(rec.outcome, WriteOutcome::Appended);
    s.close().unwrap();

    // 2. Pre-existing permissive leaf is refused without changing its DACL.
    let perm_leaf = base.join("existing-permissive");
    fs::create_dir(&perm_leaf).unwrap();
    let grant_leaf = Command::new("icacls")
        .arg(&perm_leaf)
        .args(["/grant", "*S-1-1-0:(RX)"])
        .output()
        .expect("icacls grant leaf");
    assert!(grant_leaf.status.success());
    let before_acl = String::from_utf8_lossy(
        &Command::new("icacls")
            .arg(&perm_leaf)
            .output()
            .expect("icacls read before")
            .stdout,
    )
    .into_owned();
    let perr = open_or_init(
        &perm_leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(perr.code(), ErrorCode::StoreInvalid);
    assert!(!is_indeterminate(&perr));
    let after_acl = String::from_utf8_lossy(
        &Command::new("icacls")
            .arg(&perm_leaf)
            .output()
            .expect("icacls read after")
            .stdout,
    )
    .into_owned();
    assert_eq!(before_acl, after_acl, "DACL changed on refused leaf");

    // 3. NTFS junction parent and junction leaf are both refused.
    let real_dir = base.join("real-dir");
    fs::create_dir(&real_dir).unwrap();
    let j_parent = base.join("junc-parent");
    let mk_jp = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&j_parent)
        .arg(&real_dir)
        .output()
        .expect("mklink /J parent");
    assert!(mk_jp.status.success());
    for candidate in [
        j_parent.join("leaf"),
        PathBuf::from(format!(r"{}\.\leaf", j_parent.display())),
        PathBuf::from(format!(r"{}\.\.\leaf", j_parent.display())),
    ] {
        let jperr = open_or_init(
            &candidate,
            OpenOrInitOptions {
                fs: test_fso(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(jperr.code(), ErrorCode::StoreInvalid, "cand={candidate:?}");
        assert_eq!(jperr.store_invalid_reason(), Some("parent is a symlink"));
        assert!(!real_dir.join("leaf").exists());
    }

    let j_leaf = base.join("junc-leaf");
    let mk_jl = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&j_leaf)
        .arg(&real_dir)
        .output()
        .expect("mklink /J leaf");
    assert!(mk_jl.status.success());
    let jlerr = open_or_init(
        &j_leaf,
        OpenOrInitOptions {
            fs: test_fso(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(jlerr.code(), ErrorCode::StoreInvalid);

    let _ = fs::remove_dir_all(&base);
}
