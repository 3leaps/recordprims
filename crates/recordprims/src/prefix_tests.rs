// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for stream prefix inspection, `"v": 1` JSON helpers, reclaimed-stream
//! verification, zero-mutation read-only guarantees, and the five vendored
//! `durable-record/v1` `seal-*` negative controls.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::canon;
use crate::store::{stream_dir, stream_journal_file};
use crate::wire::{self, Kind, MAX_SAFE_INTEGER};
use crate::{
    open_existing, open_or_init, open_read_only, open_snapshot, parse_instant, Authorization,
    Clock, CompactedRecord, CompactionOutcome, CompactionRequest, Error, ErrorCode, FileLock,
    FrameHeader, FrameReader, FsOptions, Instant, Mode, OpenOptions, OpenOrInitOptions,
    PrefixBasis, PrefixOutcome, ProtectionRequest, Provenance, ReadOnlyOptions, ReclaimOutcome,
    ReleaseSink, RetireOutcome, RetireReason, SealOutcome, SealStreamRequest, SnapshotOptions,
    StreamPrefix, UseClosure, UsePurpose, UseRequest, Write, WriteOutcome,
};

static PREFIX_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn test_fs_opts() -> FsOptions {
    FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    }
}

fn fresh_parent_dir(tag: &str) -> PathBuf {
    let idx = PREFIX_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "recordprims-prefix-{tag}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp parent");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 0700 parent");
    }
    p
}

struct StepClock(std::sync::Mutex<Instant>);

impl StepClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(
            parse_instant("2026-10-25T12:00:00.000000Z").expect("valid instant"),
        )))
    }

    fn advance_sec(&self) {
        let mut g = self.0.lock().unwrap();
        *g = Instant::from_unix_micros(g.as_unix_micros() + 1_000_000).expect("advance");
    }
}

impl Clock for StepClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }
}

fn make_record(
    stream: &str,
    id: &str,
    rev: u64,
    sup: Option<&crate::Pin>,
    val: &str,
    body: Option<&crate::BodyRef>,
) -> Vec<u8> {
    let sup_part = if let Some(s) = sup {
        format!(
            r#","supersedes":{{"revision":{},"digest":"{}"}}"#,
            s.revision, s.digest
        )
    } else {
        String::new()
    };
    let content_part = if let Some(b) = body {
        format!(
            r#","body":{{"digest":"{}","length":{},"media_type":"{}"}}"#,
            b.digest, b.length, b.media_type
        )
    } else {
        format!(r#","payload":{{"v":"{val}"}}"#)
    };
    format!(
        r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev},"payload_contract":"contract: test/v1","provenance":{{"actor_kind":"process","actor":"prefix-test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}{sup_part}{content_part}}}"#
    )
    .into_bytes()
}

fn make_hold_request(stream: &str, pin: &crate::Pin, key: &str) -> Vec<u8> {
    let dig = "a".repeat(64);
    format!(
        r#"{{"v":1,"stream":"{stream}","idempotency_key":"{key}","action":"tombstone","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"scope":"record","reason":"security_hold","evidence":{{"ref":"auth:1","digest":"sha256:{dig}"}},"observed_at":"2026-10-20T00:00:00.000000Z","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        pin.stream, pin.record_id, pin.revision, pin.digest
    )
    .into_bytes()
}

fn snapshot_tree_hashes(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(format!("{rel}/"), "dir".to_owned());
                walk(base, &p, out);
            } else {
                let bytes = fs::read(&p).expect("read file");
                let sum = Sha256::digest(&bytes);
                let mut hex = String::with_capacity(64);
                for b in sum {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                out.insert(rel, hex);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn stream_prefix_json_strict_validation_and_round_trip() {
    let valid_dig = format!("sha256:{}", "a".repeat(64));
    let store_id = "b".repeat(32);
    let p = StreamPrefix {
        store: store_id.clone(),
        capability: "contract: durable-record/v1".to_owned(),
        stream: "orders.v1".to_owned(),
        cut_seq: 42,
        cut_digest: valid_dig.clone(),
    };
    let raw = p.to_json_bytes().expect("to_json_bytes");
    let want = format!(
        r#"{{"capability":"contract: durable-record/v1","cut_digest":"{valid_dig}","cut_seq":42,"store":"{store_id}","stream":"orders.v1","v":1}}"#
    );
    assert_eq!(std::str::from_utf8(&raw).unwrap(), want);
    let parsed = StreamPrefix::from_json_bytes(&raw).expect("from_json_bytes");
    assert_eq!(parsed, p);

    let bad_cases = vec![
        String::new(),
        "[]".to_owned(),
        format!(
            r#"{{"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":2,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1.0,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1e0,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}","extra":1}}"#
        ),
        format!(
            r#"{{"v":1,"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","cut_seq":1,"cut_seq":2,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":null,"capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!("{want} {{}}"),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":0,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":-1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1.0,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":9007199254740992,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"sha256:{}"}}"#,
            "A".repeat(64)
        ),
        format!(
            r#"{{"v":1,"store":"../bad","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!(
            r#"{{"v":1,"store":"{store_id}","capability":"contract: durable-record/v1","stream":"BAD_UPPER","cut_seq":1,"cut_digest":"{valid_dig}"}}"#
        ),
        format!("{want}{}", " ".repeat(5000)),
    ];

    for bad in bad_cases {
        let err = StreamPrefix::from_json_bytes(bad.as_bytes()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Schema, "case: {bad}");
    }
}

#[test]
fn stream_prefix_all_four_handles_and_zero_mutation() {
    let parent = fresh_parent_dir("matrix");
    let dir = parent.join("store");
    let clk = StepClock::new();
    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: test_fs_opts(),
            ..OpenOrInitOptions::default()
        },
    )
    .expect("open_or_init");

    let st = store
        .open_stream("events", Mode::Revisioned, None)
        .expect("open_stream");
    let p1 = st.current_prefix().expect("p1");
    assert_eq!(p1.cut_seq, 1);
    assert_eq!(p1.store, store.store_id());
    assert_eq!(p1.capability, "contract: durable-record/v1");
    assert_eq!(p1.stream, "events");

    let (bref, lease) = store
        .put_body(Cursor::new(b"external-body".as_slice()), "text/plain")
        .expect("put_body");
    clk.advance_sec();
    let rz = st
        .append(&Write {
            record: make_record("events", "rec-z", 1, None, "", Some(&bref)),
            idempotency_key: "k-z-1".to_owned(),
            lease: Some(lease),
            imported_from: None,
        })
        .expect("append z");
    assert_eq!(rz.outcome, WriteOutcome::Appended);

    clk.advance_sec();
    let ra = st
        .append(&Write {
            record: make_record("events", "rec-a", 1, None, "alpha", None),
            idempotency_key: "k-a-1".to_owned(),
            lease: None,
            imported_from: None,
        })
        .expect("append a");
    assert_eq!(ra.outcome, WriteOutcome::Appended);
    let p3 = st.current_prefix().expect("p3");
    assert_eq!(p3.cut_seq, 3);

    clk.advance_sec();
    let pr = st
        .protect(&ProtectionRequest {
            raw: make_hold_request("events", rz.pin.as_ref().unwrap(), "hold-z-1"),
        })
        .expect("protect");
    assert_eq!(pr.outcome, "tombstoned");
    let p4 = st.current_prefix().expect("p4");
    assert_eq!(p4.cut_seq, 4);
    assert_ne!(p4.cut_digest, p3.cut_digest);

    clk.advance_sec();
    let ret = st
        .retire("rec-a", RetireReason::Operator, Some("ret-a-1"))
        .expect("retire");
    assert_eq!(ret.outcome, RetireOutcome::Retired);

    // OwnedStream (2nd Rust handle type)
    let owned_st = store
        .open_existing_stream_owned("events", Mode::Revisioned, None)
        .expect("open_existing_stream_owned");
    let p5 = owned_st.current_prefix().expect("p5");
    assert_eq!(p5.cut_seq, 5);
    assert_ne!(p5.cut_digest, p4.cut_digest);

    // Remove indexes and external bodies to prove zero index writes and body/hold independence.
    let sdir = dir.join(stream_dir("events"));
    let _ = fs::remove_file(sdir.join("heads.idx"));
    let _ = fs::remove_file(sdir.join("records.idx"));
    let _ = fs::remove_dir_all(dir.join("bodies"));

    let before = snapshot_tree_hashes(&dir);

    let check = |label: &str,
                 cur_fn: &dyn Fn() -> Result<StreamPrefix, Error>,
                 ver_fn: &dyn Fn(&StreamPrefix) -> Result<crate::PrefixVerification, Error>,
                 is_store_level: bool| {
        assert_eq!(cur_fn().expect(label), p5);
        let v_exact = ver_fn(&p5).expect(label);
        assert_eq!(v_exact.outcome, PrefixOutcome::Exact);
        assert_eq!(v_exact.outcome.as_str(), "exact");
        assert_eq!(v_exact.basis, PrefixBasis::Recomputed);
        assert_eq!(v_exact.basis.as_str(), "recomputed");
        assert_eq!(v_exact.observed.as_ref(), Some(&p5));
        assert_eq!(v_exact.sealed_final, None);

        for old_p in [&p1, &p3, &p4] {
            let v_ext = ver_fn(old_p).expect(label);
            assert_eq!(v_ext.outcome, PrefixOutcome::Extended);
            assert_eq!(v_ext.observed.as_ref(), Some(&p5));
        }

        let mut wrong_dig = p3.clone();
        wrong_dig.cut_digest = format!("sha256:{}", "f".repeat(64));
        let v_mis = ver_fn(&wrong_dig).expect(label);
        assert_eq!(v_mis.outcome, PrefixOutcome::DigestMismatch);
        assert_eq!(v_mis.observed.as_ref(), Some(&p5));

        let mut beyond = p5.clone();
        beyond.cut_seq = 6;
        let v_bey = ver_fn(&beyond).expect(label);
        assert_eq!(v_bey.outcome, PrefixOutcome::BeyondTip);
        assert_eq!(v_bey.observed.as_ref(), Some(&p5));

        let mut wrong_store = p5.clone();
        wrong_store.store = "0".repeat(32);
        let v_ws = ver_fn(&wrong_store).expect(label);
        assert_eq!(v_ws.outcome, PrefixOutcome::IdentityMismatch);
        assert_eq!(v_ws.observed, None);
        assert_eq!(v_ws.sealed_final, None);

        let mut wrong_cap = p5.clone();
        wrong_cap.capability = "contract: durable-record/v0".to_owned();
        let v_wc = ver_fn(&wrong_cap).expect(label);
        assert_eq!(v_wc.outcome, PrefixOutcome::IdentityMismatch);
        assert_eq!(v_wc.observed, None);

        let mut wrong_stream = p5.clone();
        wrong_stream.stream = "missing-stream".to_owned();
        if is_store_level {
            assert_eq!(
                ver_fn(&wrong_stream).unwrap_err().code(),
                ErrorCode::StreamNotFound
            );
        } else {
            let v_wstr = ver_fn(&wrong_stream).expect(label);
            assert_eq!(v_wstr.outcome, PrefixOutcome::IdentityMismatch);
            assert_eq!(v_wstr.observed, None);
        }

        let mut bad_zero = p5.clone();
        bad_zero.cut_seq = 0;
        assert_eq!(ver_fn(&bad_zero).unwrap_err().code(), ErrorCode::Schema);
    };

    check(
        "Stream",
        &|| st.current_prefix(),
        &|e| st.verify_prefix(e),
        false,
    );
    check(
        "OwnedStream",
        &|| owned_st.current_prefix(),
        &|e| owned_st.verify_prefix(e),
        false,
    );
    check(
        "Store::verify_stream_prefix",
        &|| st.current_prefix(),
        &|e| store.verify_stream_prefix(e),
        true,
    );

    let ro_store = open_read_only(
        &dir,
        ReadOnlyOptions {
            fs: test_fs_opts(),
            ..ReadOnlyOptions::default()
        },
    )
    .expect("open_read_only");
    let ro_stream = ro_store.open_existing_stream("events").expect("ro_stream");
    let owned_ro_stream = ro_store
        .open_existing_stream_owned("events")
        .expect("owned_ro_stream");

    check(
        "ReadOnlyStream",
        &|| ro_stream.current_prefix(),
        &|e| ro_stream.verify_prefix(e),
        false,
    );
    check(
        "OwnedReadOnlyStream",
        &|| owned_ro_stream.current_prefix(),
        &|e| owned_ro_stream.verify_prefix(e),
        false,
    );
    check(
        "ReadOnlyStore::verify_stream_prefix",
        &|| ro_stream.current_prefix(),
        &|e| ro_store.verify_stream_prefix(e),
        true,
    );

    let snap_store = open_snapshot(
        &dir,
        SnapshotOptions {
            fs: test_fs_opts(),
            ..SnapshotOptions::default()
        },
    )
    .expect("open_snapshot");
    let snap_stream = snap_store
        .open_existing_stream("events")
        .expect("snap_stream");
    check(
        "SnapshotStream",
        &|| snap_stream.current_prefix(),
        &|e| snap_stream.verify_prefix(e),
        false,
    );

    // Designated body-removal stream refused with Error::Schema.
    let mut body_pref = p5.clone();
    body_pref.stream = store.profile().runtime.body_removal_stream;
    assert_eq!(
        store.verify_stream_prefix(&body_pref).unwrap_err().code(),
        ErrorCode::Schema
    );
    assert_eq!(
        ro_store
            .verify_stream_prefix(&body_pref)
            .unwrap_err()
            .code(),
        ErrorCode::Schema
    );

    let after = snapshot_tree_hashes(&dir);
    assert_eq!(before, after, "prefix inspection mutated store files");

    let _ = ro_store.close();
    let _ = snap_store.close();
    let _ = store.close();
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn verify_prefix_mid_group_damaged_tail_reclaimed_and_errors() {
    let parent = fresh_parent_dir("reclaimed");
    let dir = parent.join("store");
    let clk = StepClock::new();
    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: test_fs_opts(),
            ..OpenOrInitOptions::default()
        },
    )
    .expect("open_or_init");

    // 1. Mid-group and damaged-tail fail-closed checks.
    let grouped = store
        .open_stream("grouped", Mode::Revisioned, None)
        .expect("grouped");
    let p1 = grouped.current_prefix().expect("p1");
    let jpath = dir.join(stream_journal_file("grouped"));
    let orig = fs::read_to_string(&jpath).expect("read journal");
    let r1 = make_record("grouped", "r1", 1, None, "one", None);
    let r2 = make_record("grouped", "r2", 1, None, "two", None);
    let d1 = canon::digest(&r1).unwrap();
    let d2 = canon::digest(&r2).unwrap();
    let e2 = format!(
        r#"{{"at":"2026-10-25T12:00:01.000000Z","digest":"{d1}","group":2,"group_size":2,"idempotency_key":"g-1","record":{},"seq":2,"stream":"grouped","type":"appended","v":1}}"#,
        std::str::from_utf8(&r1).unwrap()
    );
    let e3 = format!(
        r#"{{"at":"2026-10-25T12:00:01.000000Z","digest":"{d2}","group":2,"group_size":2,"idempotency_key":"g-2","record":{},"seq":3,"stream":"grouped","type":"appended","v":1}}"#,
        std::str::from_utf8(&r2).unwrap()
    );
    let mid_dig = canon::digest(format!("[{},{}]", orig.trim(), e2).as_bytes()).unwrap();
    fs::write(&jpath, format!("{orig}{e2}\n{e3}\n")).unwrap();

    let p3 = grouped.current_prefix().expect("p3");
    assert_eq!(p3.cut_seq, 3);
    let mid_exp = StreamPrefix {
        store: store.store_id().to_owned(),
        capability: "contract: durable-record/v1".to_owned(),
        stream: "grouped".to_owned(),
        cut_seq: 2,
        cut_digest: mid_dig.clone(),
    };
    let v_mid = grouped.verify_prefix(&mid_exp).expect("v_mid");
    assert_eq!(v_mid.outcome, PrefixOutcome::IncompleteGroup);
    assert_eq!(v_mid.observed.as_ref(), Some(&p3));

    // Damaged tail refuses both current_prefix and verify_prefix(p1) without salvaging seq=1.
    fs::write(&jpath, format!("{orig}{e2}\n")).unwrap();
    assert_eq!(
        grouped.current_prefix().unwrap_err().code(),
        ErrorCode::DamagedTail
    );
    assert_eq!(
        grouped.verify_prefix(&p1).unwrap_err().code(),
        ErrorCode::DamagedTail
    );
    assert_eq!(
        store.verify_stream_prefix(&p1).unwrap_err().code(),
        ErrorCode::DamagedTail
    );
    // Restore valid 3-entry grouped stream so we can ALSO seal & reclaim it (seq=2 is mid-group, not in HistoricalCuts!).
    fs::write(&jpath, format!("{orig}{e2}\n{e3}\n")).unwrap();

    // 2. Detached seal + compaction + reclamation (notice seq=1 is in HistoricalCuts, while seq=2 was mid-group and is NOT in HistoricalCuts -> ReclaimedUnavailable!).
    let reviewer = Provenance {
        actor_kind: "human".to_owned(),
        actor: "alice@example.com".to_owned(),
        tool: String::new(),
        model: String::new(),
        supervisor: String::new(),
    };
    let auth = Authorization {
        r#ref: "auth:1".to_owned(),
        digest: format!("sha256:{}", "1".repeat(64)),
    };
    clk.advance_sec();
    let seal_res = store
        .seal_stream(&SealStreamRequest {
            stream: "grouped".to_owned(),
            provenance: reviewer.clone(),
            authorization: auth.clone(),
            pending_obligations: Vec::new(),
        })
        .expect("seal_stream");
    assert_eq!(seal_res.outcome, SealOutcome::Sealed);

    // Detached-sealed stream with journal present verifies via Recomputed.
    let v_sealed_live = store.verify_stream_prefix(&p1).expect("sealed live");
    assert_eq!(v_sealed_live.outcome, PrefixOutcome::Extended);
    assert_eq!(v_sealed_live.basis, PrefixBasis::Recomputed);
    assert_eq!(v_sealed_live.observed.as_ref(), Some(&p3));

    clk.advance_sec();
    let comp = store
        .seal_and_compact_stream(&CompactionRequest {
            source_stream: "grouped".to_owned(),
            destination_stream: "dst-grouped".to_owned(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                source_pin: crate::Pin {
                    stream: "grouped".to_owned(),
                    record_id: "r1".to_owned(),
                    revision: 1,
                    digest: d1,
                },
                record: make_record("dst-grouped", "r1", 1, None, "one", None),
                idempotency_key: "imp-1".to_owned(),
            }],
            allow_drop_unretired: true,
            pending_obligations: Vec::new(),
            reviewer,
            authorization: auth,
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .expect("compact & reclaim");
    assert_eq!(comp.outcome, CompactionOutcome::Compacted);
    assert_eq!(
        comp.reclaimed.as_ref().unwrap().outcome,
        ReclaimOutcome::Reclaimed
    );

    // Stream handle refuses reclaimed stream with StreamSealed.
    assert_eq!(
        grouped.current_prefix().unwrap_err().code(),
        ErrorCode::StreamSealed
    );
    assert_eq!(
        grouped.verify_prefix(&p3).unwrap_err().code(),
        ErrorCode::StreamSealed
    );

    // Store::verify_stream_prefix & ReadOnlyStore::verify_stream_prefix verify recorded_seal:
    let ro = open_read_only(
        &dir,
        ReadOnlyOptions {
            fs: test_fs_opts(),
            ..ReadOnlyOptions::default()
        },
    )
    .expect("open_read_only");

    // Final sealed cut (seq=3) -> Exact, RecordedSeal, observed=None, sealed_final=Some(p3).
    let v_rec_exact = ro.verify_stream_prefix(&p3).expect("reclaimed exact");
    assert_eq!(v_rec_exact.outcome, PrefixOutcome::Exact);
    assert_eq!(v_rec_exact.basis, PrefixBasis::RecordedSeal);
    assert_eq!(v_rec_exact.observed, None);
    assert_eq!(v_rec_exact.sealed_final.as_ref(), Some(&p3));

    // Recorded historical complete cut (seq=1) -> Extended, RecordedSeal.
    let v_rec_ext = ro.verify_stream_prefix(&p1).expect("reclaimed extended");
    assert_eq!(v_rec_ext.outcome, PrefixOutcome::Extended);
    assert_eq!(v_rec_ext.basis, PrefixBasis::RecordedSeal);
    assert_eq!(v_rec_ext.observed, None);
    assert_eq!(v_rec_ext.sealed_final.as_ref(), Some(&p3));

    // Unrecorded earlier cut (seq=2 was mid-group, so not in HistoricalCuts!) -> ReclaimedUnavailable!
    let v_rec_unavail = ro
        .verify_stream_prefix(&mid_exp)
        .expect("reclaimed unavailable");
    assert_eq!(v_rec_unavail.outcome, PrefixOutcome::ReclaimedUnavailable);
    assert_eq!(v_rec_unavail.outcome.as_str(), "reclaimed_unavailable");
    assert_eq!(v_rec_unavail.basis, PrefixBasis::RecordedSeal);
    assert_eq!(v_rec_unavail.observed, None);
    assert_eq!(v_rec_unavail.sealed_final.as_ref(), Some(&p3));

    // Wrong digest at recorded cut -> DigestMismatch, RecordedSeal.
    let mut bad_rec_dig = p3.clone();
    bad_rec_dig.cut_digest = format!("sha256:{}", "e".repeat(64));
    let v_rec_mis = ro.verify_stream_prefix(&bad_rec_dig).unwrap();
    assert_eq!(v_rec_mis.outcome, PrefixOutcome::DigestMismatch);
    assert_eq!(v_rec_mis.basis, PrefixBasis::RecordedSeal);

    // Beyond sealed final -> BeyondTip, RecordedSeal.
    let mut beyond_rec = p3.clone();
    beyond_rec.cut_seq = 4;
    let v_rec_bey = ro.verify_stream_prefix(&beyond_rec).unwrap();
    assert_eq!(v_rec_bey.outcome, PrefixOutcome::BeyondTip);
    assert_eq!(v_rec_bey.basis, PrefixBasis::RecordedSeal);

    // Leftover journal.ndjson bytes never override reclaimed.json.
    fs::write(&jpath, b"corrupt leftover line").unwrap();
    let v_leftover = ro.verify_stream_prefix(&p3).unwrap();
    assert_eq!(v_leftover.outcome, PrefixOutcome::Exact);
    assert_eq!(v_leftover.basis, PrefixBasis::RecordedSeal);
    let _ = fs::remove_file(&jpath);

    // Continuation stream never silently rebases to predecessor.
    let dst = ro.open_existing_stream("dst-grouped").unwrap();
    let v_no_rebase = dst.verify_prefix(&p3).unwrap();
    assert_eq!(v_no_rebase.outcome, PrefixOutcome::IdentityMismatch);
    assert_eq!(v_no_rebase.observed, None);
    let p_dst = dst.current_prefix().unwrap();

    // Quarantine marker SEALED -> StreamSealed on both stream and store entry points.
    let quar = store
        .open_stream("quarantined", Mode::SingleRevision, None)
        .unwrap();
    let p_quar = quar.current_prefix().unwrap();
    let sealed_marker = dir.join(stream_dir("quarantined")).join("SEALED");
    fs::write(&sealed_marker, b"quarantined").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sealed_marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        quar.verify_prefix(&p_quar).unwrap_err().code(),
        ErrorCode::StreamSealed
    );
    assert_eq!(
        store.verify_stream_prefix(&p_quar).unwrap_err().code(),
        ErrorCode::StreamSealed
    );

    // Reentry inside ReleaseSink -> SinkReentered.
    struct ReentrySink<'a> {
        ro: &'a crate::ReadOnlyStore,
        dst: &'a crate::ReadOnlyStream<'a>,
        p_dst: &'a StreamPrefix,
    }
    impl ReleaseSink for ReentrySink<'_> {
        fn frame(
            &mut self,
            _header: &FrameHeader,
            _reader: &mut FrameReader<'_>,
        ) -> Result<(), Error> {
            assert_eq!(
                self.dst.current_prefix().unwrap_err().code(),
                ErrorCode::SinkReentered
            );
            assert_eq!(
                self.ro.verify_stream_prefix(self.p_dst).unwrap_err().code(),
                ErrorCode::SinkReentered
            );
            Ok(())
        }
    }
    let mut sink = ReentrySink {
        ro: &ro,
        dst: &dst,
        p_dst: &p_dst,
    };
    let _ = dst
        .release(
            &UseRequest {
                purpose: UsePurpose::Serve,
                selection: Vec::new(),
                closure: UseClosure::MetadataOnly,
            },
            Some(&mut sink),
        )
        .unwrap();

    // Lock contention -> Locked.
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("lock"))
        .unwrap();
    let ext_lock = FileLock::acquire(&lock_file, std::time::Duration::ZERO).unwrap();
    assert_eq!(dst.current_prefix().unwrap_err().code(), ErrorCode::Locked);
    drop(ext_lock);

    // Closed handle -> Closed.
    ro.close().unwrap();
    assert_eq!(dst.current_prefix().unwrap_err().code(), ErrorCode::Closed);
    assert_eq!(
        ro.verify_stream_prefix(&p_dst).unwrap_err().code(),
        ErrorCode::Closed
    );

    let _ = store.close();
    let _ = open_existing(
        &dir,
        OpenOptions {
            fs: test_fs_opts(),
            ..OpenOptions::default()
        },
    )
    .unwrap()
    .close();
    let _ = fs::remove_dir_all(&parent);
    let _ = MAX_SAFE_INTEGER;
}

#[test]
fn vendored_seal_prefix_negative_controls() {
    let Some(root) = crate::conformance::checkout_root() else {
        return;
    };
    let vectors_dir = root
        .join("contract")
        .join("crucible")
        .join("schemas")
        .join("durable-record")
        .join("v1")
        .join("vectors");

    let cases = [
        ("seal-golden-empty-manifest", PrefixOutcome::Exact, 2u64),
        ("seal-golden-holds-only", PrefixOutcome::Exact, 3u64),
        ("seal-cut-mid-group", PrefixOutcome::IncompleteGroup, 3u64),
        ("seal-cut-beyond-end", PrefixOutcome::BeyondTip, 2u64),
        (
            "seal-cut-digest-mismatch",
            PrefixOutcome::DigestMismatch,
            2u64,
        ),
    ];

    let parent = fresh_parent_dir("seal-controls");
    for (idx, (stem, want_outcome, want_obs)) in cases.iter().enumerate() {
        let raw_vec = fs::read(vectors_dir.join(format!("{stem}.json"))).expect(stem);
        let doc = wire::parse_json(&raw_vec).expect("parse vector");
        let steps = doc.get("steps").expect("steps");
        let vs = steps.elems[0].get("verify_seal").expect("verify_seal");
        let seal = vs.get("seal").expect("seal");
        let journal = vs.get("journal").expect("journal");
        assert_eq!(journal.kind, Kind::Array);

        let store_dir = parent.join(format!("store-{idx}"));
        let st = open_or_init(
            &store_dir,
            OpenOrInitOptions {
                fs: test_fs_opts(),
                ..OpenOrInitOptions::default()
            },
        )
        .expect("open_or_init");
        let store_id = st.store_id().to_owned();
        st.close().unwrap();

        let stream_name = &seal.get("stream").unwrap().str_val;
        let mut ndjson = Vec::new();
        for entry in &journal.elems {
            let line = canon::canonicalize(&wire::encode(entry)).expect("jcs");
            ndjson.extend_from_slice(&line);
            ndjson.push(b'\n');
        }
        let sdir = store_dir.join(stream_dir(stream_name));
        fs::create_dir_all(&sdir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sdir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let jfile = sdir.join("journal.ndjson");
        fs::write(&jfile, &ndjson).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&jfile, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let ro = open_snapshot(
            &store_dir,
            SnapshotOptions {
                fs: test_fs_opts(),
                ..SnapshotOptions::default()
            },
        )
        .expect("open_snapshot");
        let ro_stream = ro.open_existing_stream(stream_name).expect("open_stream");

        let unmodified = StreamPrefix {
            store: seal.get("store").unwrap().str_val.clone(),
            capability: seal.get("capability").unwrap().str_val.clone(),
            stream: stream_name.clone(),
            cut_seq: seal.get("cut_seq").unwrap().token.parse::<u64>().unwrap(),
            cut_digest: seal.get("cut_digest").unwrap().str_val.clone(),
        };
        let v_id = ro_stream.verify_prefix(&unmodified).unwrap();
        assert_eq!(v_id.outcome, PrefixOutcome::IdentityMismatch);
        assert_eq!(v_id.observed, None);

        let mut expected = unmodified;
        expected.store = store_id;
        let v_got = ro_stream.verify_prefix(&expected).expect(stem);
        assert_eq!(v_got.outcome, *want_outcome, "{stem}");
        assert_eq!(v_got.basis, PrefixBasis::Recomputed, "{stem}");
        assert_eq!(
            v_got.observed.as_ref().map(|o| o.cut_seq),
            Some(*want_obs),
            "{stem}"
        );

        let v_store = ro.verify_stream_prefix(&expected).expect(stem);
        assert_eq!(v_store, v_got, "{stem}");
        ro.close().unwrap();
    }
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn writable_prefix_missing_lock_zero_mutation_and_exclusive_contention() {
    let parent = fresh_parent_dir("missing-lock");
    let dir = parent.join("store");
    let clk = StepClock::new();
    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk),
            fs: test_fs_opts(),
            ..OpenOrInitOptions::default()
        },
    )
    .expect("open_or_init");

    let st = store
        .open_stream("lock.check", Mode::SingleRevision, None)
        .expect("open_stream");
    let owned = store
        .open_existing_stream_owned("lock.check", Mode::SingleRevision, None)
        .expect("open_existing_stream_owned");
    let p = st.current_prefix().expect("current_prefix");

    // 1. Holding a shared OS lock externally blocks writable prefix calls with
    // Error::Locked (proving writable prefix calls still acquire LOCK_EX).
    let lock_path = dir.join("lock");
    let lf = fs::OpenOptions::new().read(true).open(&lock_path).unwrap();
    let shared_guard = FileLock::acquire_shared(&lf, std::time::Duration::ZERO).unwrap();
    assert_eq!(st.current_prefix().unwrap_err(), Error::Locked);
    assert_eq!(st.verify_prefix(&p).unwrap_err(), Error::Locked);
    assert_eq!(owned.current_prefix().unwrap_err(), Error::Locked);
    assert_eq!(owned.verify_prefix(&p).unwrap_err(), Error::Locked);
    assert_eq!(store.verify_stream_prefix(&p).unwrap_err(), Error::Locked);
    drop(shared_guard);
    drop(lf);

    // 2. Removing lock while quiescent must NOT recreate lock on any writable
    // prefix call and must return determinate Error::Io { op: "lock", class: IoClass::NotFound }.
    fs::remove_file(&lock_path).unwrap();
    let before = snapshot_tree_hashes(&dir);
    let want_err = Error::Io {
        op: "lock",
        class: crate::error::IoClass::NotFound,
        indeterminate: false,
    };

    for (label, got) in [
        ("Stream::current_prefix", st.current_prefix().unwrap_err()),
        ("Stream::verify_prefix", st.verify_prefix(&p).unwrap_err()),
        (
            "OwnedStream::current_prefix",
            owned.current_prefix().unwrap_err(),
        ),
        (
            "OwnedStream::verify_prefix",
            owned.verify_prefix(&p).unwrap_err(),
        ),
        (
            "Store::verify_stream_prefix",
            store.verify_stream_prefix(&p).unwrap_err(),
        ),
        (
            "Store::verify_stream_prefix(absent)",
            store
                .verify_stream_prefix(&StreamPrefix {
                    stream: "absent.stream".to_owned(),
                    ..p.clone()
                })
                .unwrap_err(),
        ),
    ] {
        assert_eq!(got, want_err, "{label}");
        assert!(!lock_path.exists(), "{label} recreated missing lock file");
        assert_eq!(snapshot_tree_hashes(&dir), before, "{label} mutated store");
    }

    drop(owned);
    drop(st);
    store.close().unwrap();
    let _ = fs::remove_dir_all(&parent);
}
