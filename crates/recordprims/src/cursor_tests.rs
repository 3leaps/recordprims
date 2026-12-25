// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests for `read_page`, `PageEntryKind` total 12-kind schema coverage,
//! budget defaults/ceilings, atomic group boundaries, zero-mutation read-only
//! guarantees, and error classifications (`cursor_test.go` parity).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions as StdOpenOptions};
use std::io::{Cursor, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use crate::canon;
use crate::store::{stream_dir, stream_journal_file};
use crate::wire::{self, Kind};
use crate::{
    open_existing, open_or_init, open_read_only, open_snapshot, parse_instant, Authorization,
    Clock, CompactedRecord, CompactionOutcome, CompactionRequest, DamagedTailKind, Error,
    ErrorCode, FileLock, FrameHeader, FrameReader, FsOptions, Instant, IoClass, Mode, OpenOptions,
    OpenOrInitOptions, PageEntryKind, PageLimits, Pin, PrefixBound, PrefixOutcome,
    ProtectionRequest, Provenance, ReadOnlyOptions, ReleaseOutcome, ReleaseSink, RetireOutcome,
    RetireReason, SnapshotOptions, UseClosure, UsePurpose, UseRequest, Write, WriteOutcome,
    DEFAULT_PAGE_MAX_BYTES, DEFAULT_PAGE_MAX_ENTRIES, DEFAULT_PAGE_MAX_GROUPS,
    MAX_PAGE_BYTES_CEILING, MAX_PAGE_ENTRIES_CEILING, MAX_PAGE_GROUPS_CEILING,
};

static CURSOR_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn test_fs_opts() -> FsOptions {
    FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    }
}

fn fresh_parent_dir(tag: &str) -> PathBuf {
    let idx = CURSOR_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "recordprims-cursor-{tag}-{}-{idx}",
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
            parse_instant("2026-12-24T10:00:00.000000Z").expect("valid instant"),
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
    sup: Option<&Pin>,
    payload_json: &str,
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
            r#","body":{{"digest":"{}","length":{},"media_type":"application/octet-stream"}}"#,
            b.digest, b.length
        )
    } else {
        format!(r#","payload":{payload_json}"#)
    };
    format!(
        r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev}{sup_part},"payload_contract":"contract: example/v1","provenance":{{"actor_kind":"process","actor":"cursor-test"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}{content_part}}}"#
    )
    .into_bytes()
}

fn make_protect(
    stream: &str,
    action: &str,
    target: &Pin,
    restores: Option<u64>,
    key: &str,
    observed_at: &str,
) -> Vec<u8> {
    let (reason, restores_part) = if action == "restore" {
        (
            "hold_released",
            format!(r#","restores":{}"#, restores.expect("restore seq")),
        )
    } else {
        ("security_hold", String::new())
    };
    let dig = "1".repeat(64);
    format!(
        r#"{{"v":1,"stream":"{stream}","idempotency_key":"{key}","action":"{action}","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"scope":"record"{restores_part},"reason":"{reason}","evidence":{{"ref":"ticket-cursor-1","digest":"sha256:{dig}"}},"observed_at":"{observed_at}","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        target.stream, target.record_id, target.revision, target.digest
    )
    .into_bytes()
}

fn snapshot_tree_hashes(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|r| r.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let ft = ent.file_type().expect("file_type");
            if ft.is_dir() {
                out.insert(format!("{rel}/"), "dir".to_owned());
                walk(base, &p, out);
            } else {
                let bytes = fs::read(&p).expect("read file");
                let mut h = Sha256::new();
                h.update(&bytes);
                let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                out.insert(rel, hex);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn copy_store_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o700)).expect("chmod 0700 dst");
    }
    for ent in fs::read_dir(src).expect("read_dir src") {
        let ent = ent.expect("entry");
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        if ent.file_type().expect("ft").is_dir() {
            copy_store_tree(&sp, &dp);
        } else {
            fs::copy(&sp, &dp).expect("copy file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dp, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
            }
        }
    }
}

#[test]
fn page_entry_kind_covers_vendored_schema() {
    let embedded_raw = include_str!("../schemas/v1/journal-entry.schema.json");
    if std::env::var_os("RECORDPRIMS_CHECKOUT_TESTS").is_some() {
        let vendored_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contract/crucible/schemas/durable-record/v1/journal-entry.schema.json");
        let vendored_raw = fs::read_to_string(&vendored_path).expect("read vendored schema");
        assert_eq!(
            embedded_raw, vendored_raw,
            "embedded v1/journal-entry.schema.json differs from vendored contract"
        );
    }

    let doc = wire::parse_json(embedded_raw.as_bytes()).expect("parse journal-entry schema");
    let enum_node = doc
        .get("properties")
        .and_then(|p| p.get("type"))
        .and_then(|t| t.get("enum"))
        .expect("properties.type.enum in journal-entry schema");
    assert_eq!(enum_node.kind, Kind::Array);
    assert_eq!(enum_node.elems.len(), 12);
    assert_eq!(PageEntryKind::ALL.len(), enum_node.elems.len());

    let mut seen = HashSet::new();
    for el in &enum_node.elems {
        assert_eq!(el.kind, Kind::String);
        let parsed = PageEntryKind::parse(&el.str_val)
            .unwrap_or_else(|e| panic!("unmapped schema type {:?}: {e}", el.str_val));
        assert_eq!(parsed.as_str(), el.str_val);
        assert_eq!(parsed.to_string(), el.str_val);
        seen.insert(parsed);
    }
    for kind in PageEntryKind::ALL {
        assert!(seen.contains(&kind), "extra unmapped kind {kind:?}");
    }

    for bad in [
        "",
        "unknown_kind",
        "APPENDED",
        "protection_applied",
        "body_lifecycle",
    ] {
        let err = PageEntryKind::parse(bad).expect_err("unknown kind must fail closed");
        assert_eq!(err.code(), ErrorCode::JournalInvalid);
        assert!(!err.is_indeterminate());
    }
}

#[test]
fn scenario1_journal_order_control_entries_and_handle_symmetry() {
    let parent = fresh_parent_dir("scen1");
    let dir = parent.join("store");
    let clk = StepClock::new();
    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_or_init");

    let st = store
        .open_stream("ledger.v1", Mode::Revisioned, None)
        .expect("open_stream");

    let obs_at = "2026-12-24T10:00:00.000000Z";
    // Reverse lexical IDs ("rec-z" then "rec-a") at equal timestamp.
    let rz1 = st
        .append(&Write {
            record: make_record("ledger.v1", "rec-z", 1, None, r#"{"secret":"z1"}"#, None),
            idempotency_key: "key-z1".to_owned(),
            ..Default::default()
        })
        .expect("append z1");
    assert_eq!(rz1.outcome, WriteOutcome::Appended);
    let pin_z1 = rz1.pin.clone().expect("pin z1");

    let ra1 = st
        .append(&Write {
            record: make_record("ledger.v1", "rec-a", 1, None, r#"{"secret":"a1"}"#, None),
            idempotency_key: "key-a1".to_owned(),
            ..Default::default()
        })
        .expect("append a1");
    assert_eq!(ra1.outcome, WriteOutcome::Appended);
    let pin_a1 = ra1.pin.clone().expect("pin a1");

    let rz2 = st
        .append(&Write {
            record: make_record(
                "ledger.v1",
                "rec-z",
                2,
                Some(&pin_z1),
                r#"{"secret":"z2"}"#,
                None,
            ),
            idempotency_key: "key-z2".to_owned(),
            ..Default::default()
        })
        .expect("append z2");
    assert_eq!(rz2.outcome, WriteOutcome::Revised);
    let pin_z2 = rz2.pin.clone().expect("pin z2");

    // seq=5: deduplicated (idempotent replay of key-a1 with identical record)
    let ra1_dup = st
        .append(&Write {
            record: make_record("ledger.v1", "rec-a", 1, None, r#"{"secret":"a1"}"#, None),
            idempotency_key: "key-a1".to_owned(),
            ..Default::default()
        })
        .expect("append a1 dup");
    assert_eq!(ra1_dup.outcome, WriteOutcome::Appended);
    assert_eq!(ra1_dup.pin.as_ref(), Some(&pin_a1));

    // seq=6: conflicted
    let r_conf = st
        .append(&Write {
            record: make_record(
                "ledger.v1",
                "rec-z",
                2,
                Some(&pin_z1),
                r#"{"secret":"stale"}"#,
                None,
            ),
            idempotency_key: "key-conflict".to_owned(),
            ..Default::default()
        })
        .expect("append conflict");
    assert_eq!(r_conf.outcome, WriteOutcome::RevisionConflict);

    // seq=7: tombstoned
    let p_hold = st
        .protect(&ProtectionRequest {
            raw: make_protect("ledger.v1", "tombstone", &pin_a1, None, "hold-a1", obs_at),
        })
        .expect("protect hold");
    assert_eq!(p_hold.outcome, "tombstoned");
    let hold_seq = p_hold.seq.expect("hold seq");

    // seq=8: untombstoned
    let p_rest = st
        .protect(&ProtectionRequest {
            raw: make_protect(
                "ledger.v1",
                "restore",
                &pin_a1,
                Some(hold_seq),
                "restore-a1",
                obs_at,
            ),
        })
        .expect("protect restore");
    assert_eq!(p_rest.outcome, "untombstoned");

    // seq=9: retired
    let ret = st
        .retire("rec-a", RetireReason::Superseded, Some("retire-a"))
        .expect("retire");
    assert_eq!(ret.outcome, RetireOutcome::Retired);

    let tip = st.current_prefix().expect("tip");
    assert_eq!(tip.cut_seq, 9);

    // Verify symmetry across all four stream handle types:
    // Stream<'_>, OwnedStream, ReadOnlyStream<'_>, OwnedReadOnlyStream.
    let page_borrowed = st
        .read_page(None, None, PageLimits::default())
        .expect("Stream::read_page");
    let owned_st = store
        .open_existing_stream_owned("ledger.v1", Mode::Revisioned, None)
        .expect("OwnedStream");
    let page_owned = owned_st
        .read_page(None, None, PageLimits::default())
        .expect("OwnedStream::read_page");
    store.close().expect("close writable store");

    let ro = open_read_only(
        &dir,
        ReadOnlyOptions {
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_read_only");
    let ro_st = ro.open_existing_stream("ledger.v1").expect("ro stream");
    let page_ro = ro_st
        .read_page(None, None, PageLimits::default())
        .expect("ReadOnlyStream::read_page");
    let ro_owned = ro
        .open_existing_stream_owned("ledger.v1")
        .expect("ro owned stream");
    let page_ro_owned = ro_owned
        .read_page(None, None, PageLimits::default())
        .expect("OwnedReadOnlyStream::read_page");

    assert_eq!(page_borrowed, page_owned);
    assert_eq!(page_borrowed, page_ro);
    assert_eq!(page_borrowed, page_ro_owned);

    assert!(page_ro.at_bound);
    assert_eq!(page_ro.through, tip);
    assert_eq!(page_ro.next_after, tip);
    assert_eq!(
        page_ro.applied_limits,
        PageLimits::new()
            .with_max_groups(DEFAULT_PAGE_MAX_GROUPS)
            .with_max_entries(DEFAULT_PAGE_MAX_ENTRIES)
            .with_max_bytes(DEFAULT_PAGE_MAX_BYTES)
    );
    assert_eq!(page_ro.groups.len(), 9);

    let want_kinds = [
        PageEntryKind::StreamOpened,
        PageEntryKind::Appended,
        PageEntryKind::Appended,
        PageEntryKind::Revised,
        PageEntryKind::Deduplicated,
        PageEntryKind::Conflicted,
        PageEntryKind::Tombstoned,
        PageEntryKind::Untombstoned,
        PageEntryKind::Retired,
    ];
    for (idx, g) in page_ro.groups.iter().enumerate() {
        let seq = (idx + 1) as u64;
        assert_eq!(g.group_seq, seq);
        assert_eq!(g.group_size, 1);
        assert_eq!(g.end_seq, seq);
        assert!(g.canonical_bytes > 0);
        assert_eq!(g.entries.len(), 1);
        let e = &g.entries[0];
        assert_eq!(e.seq, seq);
        assert_eq!(e.kind, want_kinds[idx]);
        assert_eq!(e.at, obs_at);
        match seq {
            2 => assert_eq!(e.pin.as_ref(), Some(&pin_z1)),
            3 => assert_eq!(e.pin.as_ref(), Some(&pin_a1)),
            4 => assert_eq!(e.pin.as_ref(), Some(&pin_z2)),
            _ => assert!(e.pin.is_none(), "seq {seq} leaked pin {:?}", e.pin),
        }
    }

    // Existing Release order stays lexical by record_id ("rec-a" before "rec-z").
    struct PinCollector(Vec<Pin>);
    impl ReleaseSink for PinCollector {
        fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
            let mut sink = Vec::new();
            r.read_to_end(&mut sink).map_err(|_| Error::SinkError)?;
            self.0.push(h.pin.clone());
            Ok(())
        }
    }
    let mut collector = PinCollector(Vec::new());
    let rel = ro_st
        .release(
            &UseRequest {
                purpose: UsePurpose::Reuse,
                selection: Vec::new(),
                closure: UseClosure::MetadataOnly,
            },
            Some(&mut collector),
        )
        .expect("release");
    assert_eq!(rel.outcome, ReleaseOutcome::Released);
    assert_eq!(collector.0, vec![pin_a1, pin_z1, pin_z2]);
    ro.close().expect("ro close");
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn scenario2_group_atomicity_budgets_and_oversized_refusal() {
    let parent = fresh_parent_dir("scen2");
    let dir = parent.join("store");
    let clk = StepClock::new();
    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_or_init");

    let st = store
        .open_stream("groups.v1", Mode::Revisioned, None)
        .expect("open_stream");
    st.append(&Write {
        record: make_record("groups.v1", "item-1", 1, None, r#"{"n":1}"#, None),
        idempotency_key: "k-1".to_owned(),
        ..Default::default()
    })
    .expect("append 1");
    let p2 = st.current_prefix().expect("p2");
    assert_eq!(p2.cut_seq, 2);

    let obs_at = "2026-12-24T10:00:01.000000Z";
    let pad_x = "x".repeat(120);
    let pad_y = "y".repeat(120);
    let rec2 = make_record(
        "groups.v1",
        "item-2",
        1,
        None,
        &format!(r#"{{"n":2,"pad":"{pad_x}"}}"#),
        None,
    );
    let rec3 = make_record(
        "groups.v1",
        "item-3",
        1,
        None,
        &format!(r#"{{"n":3,"pad":"{pad_y}"}}"#),
        None,
    );
    let rec4 = make_record("groups.v1", "item-4", 1, None, r#"{"n":4}"#, None);
    let dig2 = canon::digest(&rec2).expect("dig2");
    let dig3 = canon::digest(&rec3).expect("dig3");
    let dig4 = canon::digest(&rec4).expect("dig4");
    let e3 = canon::canonicalize(
        format!(
            r#"{{"v":1,"seq":3,"group":3,"group_size":2,"stream":"groups.v1","type":"appended","at":"{obs_at}","record":{},"digest":"{dig2}","idempotency_key":"k-2"}}"#,
            String::from_utf8_lossy(&rec2)
        )
        .as_bytes(),
    )
    .expect("e3");
    let e4 = canon::canonicalize(
        format!(
            r#"{{"v":1,"seq":4,"group":3,"group_size":2,"stream":"groups.v1","type":"appended","at":"{obs_at}","record":{},"digest":"{dig3}","idempotency_key":"k-3"}}"#,
            String::from_utf8_lossy(&rec3)
        )
        .as_bytes(),
    )
    .expect("e4");
    let e5 = canon::canonicalize(
        format!(
            r#"{{"v":1,"seq":5,"group":5,"group_size":1,"stream":"groups.v1","type":"appended","at":"{obs_at}","record":{},"digest":"{dig4}","idempotency_key":"k-4"}}"#,
            String::from_utf8_lossy(&rec4)
        )
        .as_bytes(),
    )
    .expect("e5");
    let want_group3_bytes = (e3.len() + e4.len()) as u64;

    let jpath = dir.join(stream_journal_file("groups.v1"));
    {
        let mut jf = StdOpenOptions::new().append(true).open(&jpath).unwrap();
        for line in [&e3, &e4, &e5] {
            jf.write_all(line).unwrap();
            jf.write_all(b"\n").unwrap();
        }
    }

    let p5 = st.current_prefix().expect("p5");
    assert_eq!(p5.cut_seq, 5);

    // Independent per-field defaults.
    let pg_def = st
        .read_page(None, Some(&p5), PageLimits::new().with_max_groups(10))
        .expect("defaults");
    assert_eq!(
        pg_def.applied_limits,
        PageLimits::new()
            .with_max_groups(10)
            .with_max_entries(DEFAULT_PAGE_MAX_ENTRIES)
            .with_max_bytes(DEFAULT_PAGE_MAX_BYTES)
    );

    // Ceiling violations and after > through -> Error::Schema.
    for bad in [
        PageLimits::new().with_max_groups(MAX_PAGE_GROUPS_CEILING + 1),
        PageLimits::new().with_max_entries(MAX_PAGE_ENTRIES_CEILING + 1),
        PageLimits::new().with_max_bytes(MAX_PAGE_BYTES_CEILING + 1),
    ] {
        let err = st.read_page(None, None, bad).expect_err("ceiling");
        assert_eq!(err.code(), ErrorCode::Schema);
        assert!(!err.is_indeterminate());
    }
    let inv_err = st
        .read_page(Some(&p5), Some(&p2), PageLimits::default())
        .expect_err("after > through");
    assert_eq!(inv_err.code(), ErrorCode::Schema);

    // Group 3..4 spans page boundary under max_entries=3 -> stops cleanly at p2.
    let page1 = st
        .read_page(None, Some(&p5), PageLimits::new().with_max_entries(3))
        .expect("page1");
    assert!(!page1.at_bound);
    assert_eq!(page1.groups.len(), 2);
    assert_eq!(page1.next_after, p2);

    // Oversized first group after p2 -> PageLimitExceeded with zero advance.
    for tight in [
        PageLimits::new().with_max_entries(1),
        PageLimits::new().with_max_bytes(want_group3_bytes - 1),
    ] {
        let err = st
            .read_page(Some(&page1.next_after), Some(&p5), tight)
            .expect_err("oversized first group");
        assert_eq!(err.code(), ErrorCode::PageLimitExceeded);
        assert!(!err.is_indeterminate());
        let (gseq, gentries, gbytes, _) = err.page_limit_exceeded().expect("ple fields");
        assert_eq!((gseq, gentries, gbytes), (3, 2, want_group3_bytes));
    }

    // Retry with exact byte budget succeeds.
    let page2 = st
        .read_page(
            Some(&page1.next_after),
            Some(&p5),
            PageLimits::new().with_max_bytes(want_group3_bytes),
        )
        .expect("page2");
    assert!(!page2.at_bound);
    assert_eq!(page2.groups.len(), 1);
    assert_eq!(page2.groups[0].group_seq, 3);
    assert_eq!(page2.groups[0].group_size, 2);
    assert_eq!(page2.groups[0].end_seq, 4);
    assert_eq!(page2.groups[0].canonical_bytes, want_group3_bytes);
    assert_eq!(page2.next_after.cut_seq, 4);

    let page3 = st
        .read_page(
            Some(&page2.next_after),
            Some(&p5),
            PageLimits::new().with_max_groups(1),
        )
        .expect("page3");
    assert!(page3.at_bound);
    assert_eq!(page3.next_after, p5);

    // Mid-group cursor rejected with PrefixMismatch(IncompleteGroup).
    let mut mid = p2.clone();
    mid.cut_seq = 3;
    let err_after = st
        .read_page(Some(&mid), Some(&p5), PageLimits::default())
        .expect_err("mid after");
    assert_eq!(err_after.code(), ErrorCode::PrefixMismatch);
    let (b1, v1) = err_after.prefix_mismatch().expect("pm");
    assert_eq!(
        (b1, v1.outcome),
        (PrefixBound::After, PrefixOutcome::IncompleteGroup)
    );

    let err_through = st
        .read_page(None, Some(&mid), PageLimits::default())
        .expect_err("mid through");
    let (b2, v2) = err_through.prefix_mismatch().expect("pm");
    assert_eq!(
        (b2, v2.outcome),
        (PrefixBound::Through, PrefixOutcome::IncompleteGroup)
    );

    store.close().unwrap();
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn scenario3_4_5_6_divergent_locks_torn_tail_and_post_through_hold() {
    let parent = fresh_parent_dir("scen3456");
    let dir_a = parent.join("store-a");
    let dir_b = parent.join("store-b");
    let clk = StepClock::new();

    let store_a = open_or_init(
        &dir_a,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_or_init A");
    let st_a = store_a
        .open_stream("custody.v1", Mode::Revisioned, None)
        .expect("open_stream");

    let (bref, lease) = store_a
        .put_body(
            Cursor::new(b"body-bytes-rust".to_vec()),
            "application/octet-stream",
        )
        .expect("put_body");
    clk.advance_sec();
    let r1 = st_a
        .append(&Write {
            record: make_record("custody.v1", "doc-1", 1, None, "", Some(&bref)),
            idempotency_key: "k-1".to_owned(),
            lease: Some(lease),
            ..Default::default()
        })
        .expect("append doc-1");
    let pin1 = r1.pin.unwrap();
    let p_base = st_a.current_prefix().expect("p_base");

    // Copy to fork directory before appending seq=3.
    let dir_fork = parent.join("store-fork");
    copy_store_tree(&dir_a, &dir_fork);

    clk.advance_sec();
    let r2 = st_a
        .append(&Write {
            record: make_record("custody.v1", "doc-2", 1, None, r#"{"branch":"A"}"#, None),
            idempotency_key: "k-2".to_owned(),
            ..Default::default()
        })
        .expect("append doc-2");
    let pin2 = r2.pin.unwrap();
    let p_a3 = st_a.current_prefix().expect("p_a3");

    // Divergent seq=3 on fork -> DigestMismatch.
    let clk_fork = StepClock::new();
    clk_fork.advance_sec();
    clk_fork.advance_sec();
    clk_fork.advance_sec();
    let store_fork = open_existing(
        &dir_fork,
        OpenOptions {
            clock: Some(clk_fork),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open fork");
    let st_fork = store_fork
        .open_existing_stream("custody.v1", Mode::Revisioned, None)
        .expect("open fork stream");
    st_fork
        .append(&Write {
            record: make_record("custody.v1", "doc-2", 1, None, r#"{"branch":"FORK"}"#, None),
            idempotency_key: "kf-2".to_owned(),
            ..Default::default()
        })
        .expect("append fork");
    let div_err = st_fork
        .read_page(Some(&p_a3), None, PageLimits::default())
        .expect_err("divergent");
    let (b_div, v_div) = div_err.prefix_mismatch().expect("pm");
    assert_eq!(
        (b_div, v_div.outcome),
        (PrefixBound::After, PrefixOutcome::DigestMismatch)
    );
    store_fork.close().unwrap();

    // Wrong store -> IdentityMismatch with observed == None.
    let store_b = open_or_init(
        &dir_b,
        OpenOrInitOptions {
            clock: Some(StepClock::new()),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open B");
    let st_b = store_b
        .open_stream("custody.v1", Mode::Revisioned, None)
        .expect("st B");
    let id_err = st_b
        .read_page(Some(&p_base), None, PageLimits::default())
        .expect_err("wrong store");
    let (_, v_id) = id_err.prefix_mismatch().expect("pm");
    assert_eq!(v_id.outcome, PrefixOutcome::IdentityMismatch);
    assert!(v_id.observed.is_none());
    assert!(v_id.sealed_final.is_none());
    store_b.close().unwrap();

    // Post-Through hold blocks serving earlier pin2!
    let obs_at = "2026-12-24T10:00:00.000000Z";
    clk.advance_sec();
    let hold2 = st_a
        .protect(&ProtectionRequest {
            raw: make_protect("custody.v1", "tombstone", &pin2, None, "hold-2", obs_at),
        })
        .expect("hold doc-2");
    assert_eq!(hold2.outcome, "tombstoned");

    let pg_before_hold = st_a
        .read_page(None, Some(&p_a3), PageLimits::default())
        .expect("read_page fixed through");
    assert_eq!(
        pg_before_hold.groups[2].entries[0].pin.as_ref(),
        Some(&pin2)
    );

    let rel_held = st_a
        .release(
            &UseRequest {
                purpose: UsePurpose::Reuse,
                selection: vec![pin2.clone()],
                closure: UseClosure::MetadataOnly,
            },
            None,
        )
        .expect("release held");
    assert_eq!(rel_held.outcome, ReleaseOutcome::Refused);
    assert_eq!(rel_held.refusal_reason.as_deref(), Some("protected_use"));

    // Corrupt derived indexes on disk: OpenReadOnly and OpenSnapshot ignore them and leave bytes unchanged!
    let sdir = dir_a.join(stream_dir("custody.v1"));
    for idx_name in ["heads.idx", "records.idx", "keys.idx"] {
        fs::write(sdir.join(idx_name), b"corrupt-idx").unwrap();
    }
    let before_ro = snapshot_tree_hashes(&dir_a);
    let ro = open_read_only(
        &dir_a,
        ReadOnlyOptions {
            lock_timeout: Duration::ZERO,
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_read_only");
    let rst = ro.open_existing_stream("custody.v1").expect("rst");
    let ro_pg = rst
        .read_page(None, None, PageLimits::default())
        .expect("ro page");
    assert!(ro_pg.at_bound);
    assert_eq!(ro_pg.groups.len(), 4);
    assert_eq!(before_ro, snapshot_tree_hashes(&dir_a));

    // Repeat at bound -> empty Groups, AtBound=true, NextAfter==Through.
    let rep_pg = rst
        .read_page(
            Some(&ro_pg.next_after),
            Some(&ro_pg.through),
            PageLimits::default(),
        )
        .expect("repeat at bound");
    assert!(rep_pg.at_bound);
    assert!(rep_pg.groups.is_empty());
    assert_eq!(rep_pg.next_after, ro_pg.through);

    // Lock contention: shared lock blocks writable read_page, allows read-only read_page;
    // exclusive lock blocks read-only read_page.
    let lf = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir_a.join("lock"))
        .unwrap();
    let guard_ex = FileLock::acquire(&lf, Duration::ZERO).expect("acquire ex");
    let err_ro_locked = rst
        .read_page(None, None, PageLimits::default())
        .expect_err("ro locked");
    assert_eq!(err_ro_locked.code(), ErrorCode::Locked);
    drop(guard_ex);

    let guard_sh = FileLock::acquire_shared(&lf, Duration::ZERO).expect("acquire sh");
    let err_wr_locked = st_a
        .read_page(None, None, PageLimits::default())
        .expect_err("wr locked");
    assert_eq!(err_wr_locked.code(), ErrorCode::Locked);
    rst.read_page(None, None, PageLimits::new().with_max_groups(1))
        .expect("ro under shared lock");
    drop(guard_sh);
    drop(lf);

    // Snapshot copy without lock file -> zero mutation.
    let snap_dir = parent.join("snap");
    copy_store_tree(&dir_a, &snap_dir);
    let _ = fs::remove_file(snap_dir.join("lock"));
    let before_snap = snapshot_tree_hashes(&snap_dir);
    let snap = open_snapshot(
        &snap_dir,
        SnapshotOptions {
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .expect("open_snapshot");
    let sst = snap.open_existing_stream("custody.v1").expect("sst");
    let snap_pg = sst
        .read_page(None, None, PageLimits::default())
        .expect("snap page");
    assert_eq!(snap_pg, ro_pg);
    snap.close().unwrap();
    assert_eq!(before_snap, snapshot_tree_hashes(&snap_dir));

    // Torn tail (both torn_line and incomplete_group) refuses even when asking for earlier (None, p_base] range!
    let jpath = sdir.join("journal.ndjson");
    let orig_journal = fs::read(&jpath).unwrap();
    let mut torn = orig_journal.clone();
    torn.extend_from_slice(br#"{"v":1,"seq":5"#);
    fs::write(&jpath, &torn).unwrap();
    let torn_err = rst
        .read_page(None, Some(&p_base), PageLimits::new().with_max_groups(1))
        .expect_err("torn tail");
    assert!(matches!(
        torn_err,
        Error::DamagedTail {
            kind: DamagedTailKind::TornLine,
            ..
        }
    ));

    let inc_rec = make_record("custody.v1", "doc-inc", 1, None, r#"{"inc":1}"#, None);
    let inc_dig = canon::digest(&inc_rec).unwrap();
    let inc_line = canon::canonicalize(
        format!(
            r#"{{"v":1,"seq":5,"group":5,"group_size":2,"stream":"custody.v1","type":"appended","at":"2026-12-24T10:00:10.000000Z","record":{},"digest":"{inc_dig}","idempotency_key":"k-inc"}}"#,
            String::from_utf8_lossy(&inc_rec)
        )
        .as_bytes(),
    )
    .unwrap();
    let mut inc_journal = orig_journal.clone();
    inc_journal.extend_from_slice(&inc_line);
    inc_journal.push(b'\n');
    fs::write(&jpath, &inc_journal).unwrap();
    let inc_err = rst
        .read_page(None, Some(&p_base), PageLimits::new().with_max_groups(1))
        .expect_err("incomplete group tail");
    assert!(matches!(
        inc_err,
        Error::DamagedTail {
            kind: DamagedTailKind::IncompleteGroup,
            ..
        }
    ));

    // Restore journal, check SEALED quarantine marker refusal, then remove lock file ->
    // writable read_page must NOT recreate lock file!
    fs::write(&jpath, &orig_journal).unwrap();
    let sealed_marker = sdir.join("SEALED");
    fs::write(&sealed_marker, b"quarantine\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sealed_marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        st_a.read_page(None, None, PageLimits::default())
            .expect_err("quarantine writable")
            .code(),
        ErrorCode::StreamSealed
    );
    assert_eq!(
        rst.read_page(None, None, PageLimits::default())
            .expect_err("quarantine ro")
            .code(),
        ErrorCode::StreamSealed
    );
    fs::remove_file(&sealed_marker).unwrap();
    ro.close().unwrap();
    fs::remove_file(dir_a.join("lock")).unwrap();
    let before_nolock = snapshot_tree_hashes(&dir_a);
    let nolock_err = st_a
        .read_page(None, None, PageLimits::default())
        .expect_err("missing lock");
    assert_eq!(nolock_err.code(), ErrorCode::Io);
    assert_eq!(nolock_err.io_error(), Some(("lock", IoClass::NotFound)));
    assert!(!nolock_err.is_indeterminate());
    assert_eq!(before_nolock, snapshot_tree_hashes(&dir_a));

    // Missing external body: MetadataOnly works, FullContent refuses on body_closure.
    let _ = fs::remove_dir_all(dir_a.join("bodies"));
    let snap2_dir = parent.join("snap-nobody");
    copy_store_tree(&dir_a, &snap2_dir);
    let snap2 = open_snapshot(
        &snap2_dir,
        SnapshotOptions {
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .unwrap();
    let sst2 = snap2.open_existing_stream("custody.v1").unwrap();
    assert!(sst2.read_page(None, None, PageLimits::default()).is_ok());
    let rel_body_missing = sst2
        .release(
            &UseRequest {
                purpose: UsePurpose::Serve,
                selection: vec![pin1],
                closure: UseClosure::FullContent,
            },
            None,
        )
        .unwrap();
    assert_eq!(rel_body_missing.outcome, ReleaseOutcome::Refused);
    assert_eq!(
        rel_body_missing.refusal_reason.as_deref(),
        Some("body_closure")
    );
    snap2.close().unwrap();

    // Continuation + reclamation check on a clean store.
    let dir_c = parent.join("store-c");
    let clk_c = StepClock::new();
    let store_c = open_or_init(
        &dir_c,
        OpenOrInitOptions {
            clock: Some(clk_c.clone()),
            fs: test_fs_opts(),
            ..Default::default()
        },
    )
    .unwrap();
    let st_src = store_c
        .open_stream("src.v1", Mode::Revisioned, None)
        .unwrap();
    clk_c.advance_sec();
    let rc1 = st_src
        .append(&Write {
            record: make_record("src.v1", "r1", 1, None, r#"{"x":1}"#, None),
            idempotency_key: "kc-1".to_owned(),
            ..Default::default()
        })
        .unwrap();
    let p_src = st_src.current_prefix().unwrap();
    clk_c.advance_sec();
    let comp = store_c
        .seal_and_compact_stream(&CompactionRequest {
            source_stream: "src.v1".to_owned(),
            destination_stream: "dst.v1".to_owned(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                source_pin: rc1.pin.unwrap(),
                record: make_record("dst.v1", "r1", 1, None, r#"{"x":1}"#, None),
                idempotency_key: "imp-1".to_owned(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: Provenance {
                actor_kind: "human".to_owned(),
                actor: "ops".to_owned(),
                ..Default::default()
            },
            authorization: Authorization {
                r#ref: "auth:1".to_owned(),
                digest: format!("sha256:{}", "2".repeat(64)),
            },
            note: String::new(),
            reclaim_predecessor: true,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap();
    assert_eq!(comp.outcome, CompactionOutcome::Compacted);
    assert_eq!(
        st_src
            .read_page(None, None, PageLimits::default())
            .expect_err("reclaimed")
            .code(),
        ErrorCode::StreamSealed
    );
    let st_dst = store_c
        .open_existing_stream("dst.v1", Mode::Revisioned, comp.continues)
        .unwrap();
    let rebase_err = st_dst
        .read_page(Some(&p_src), None, PageLimits::default())
        .expect_err("no rebase");
    assert_eq!(
        rebase_err.prefix_mismatch().unwrap().1.outcome,
        PrefixOutcome::IdentityMismatch
    );
    let dst_pg = st_dst.read_page(None, None, PageLimits::default()).unwrap();
    assert_eq!(dst_pg.groups.len(), 3);
    assert_eq!(
        dst_pg.groups[2].entries[0].kind,
        PageEntryKind::RestrictionsReviewed
    );
    assert!(dst_pg.groups[2].entries[0].pin.is_none());

    store_c.close().unwrap();
    store_a.close().unwrap();
    let _ = fs::remove_dir_all(&parent);
}
