// SPDX-License-Identifier: MIT OR Apache-2.0

//! External-consumer verification for the `0.4.0` Rust `#[non_exhaustive]`
//! sweep:
//! 1. Verifies every library-constructed output struct can be destructured
//!    with `..` and every output enum matched with a `_` wildcard arm from an
//!    external crate.
//! 2. Verifies every caller-constructed coordinate, option, and request struct
//!    can still be constructed via plain struct literal (without `Default`) and
//!    every caller-input enum matched exhaustively without a `_` arm.
//! 3. Walks `crates/recordprims/src/*.rs` to ensure every public struct and
//!    enum adheres to the input-vs-output `#[non_exhaustive]` classification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use recordprims::{
    open_or_init, open_read_only, parse_instant, AncestorSealRef, Authorization, BodyRef,
    CompactedRecord, CompactionOutcome, CompactionRequest, CompactionResult, ContinuationState,
    Continues, DamagedTailKind, Error, FrameHeader, FrameKind, FrameReader, FsOptions, HeadInfo,
    ImportedPinMapping, InitOptions, Mode, OpenOptions, OpenOrInitOptions, Page, PageEntry,
    PageEntryKind, PageGroup, PageLimits, Pin, PrefixBasis, PrefixBound, PrefixOutcome,
    PrefixVerification, Profile, ProfileBuild, ProfileDeletion, ProfileRuntime, ProtectionReceipt,
    ProtectionRequest, Provenance, PublicationLease, ReadOnlyOptions, Receipt, ReclaimOutcome,
    ReclaimRequest, ReclaimResult, Reconciliation, ReleaseOutcome, ReleaseResult, ReleaseSink,
    RemoveBodyOutcome, RemoveBodyReason, RemoveBodyRequest, RemoveBodyResult, RestrictionReview,
    RestrictionReviewOutcome, RestrictionReviewResult, RetireOutcome, RetireReason, RetireResult,
    RevisionView, SealOutcome, SealStreamRequest, SealStreamResult, SealTrustProfile, ServedRead,
    ServedReadOutcome, SnapshotOptions, SourcePin, StoreStorageUsage, StreamInfo, StreamPrefix,
    StreamSeal, StreamStorageUsage, SystemClock, UseClosure, UsePurpose, UseRequest, Write,
    WriteOutcome,
};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn fresh_dir(tag: &str) -> PathBuf {
    let idx = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "recordprims-nonexhaustive-{tag}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    p
}

struct HeaderCheckSink {
    kinds: Vec<&'static str>,
}

impl ReleaseSink for HeaderCheckSink {
    fn frame(&mut self, header: &FrameHeader, reader: &mut FrameReader<'_>) -> Result<(), Error> {
        let FrameHeader {
            index,
            pin,
            kind,
            length,
            digest,
            ..
        } = header;
        assert!(!pin.record_id.is_empty());
        assert!(!digest.is_empty());
        let label = match *kind {
            FrameKind::Record => "record",
            FrameKind::Body => "body",
            _ => "other",
        };
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).map_err(|_| Error::SinkError)?;
        assert_eq!(buf.len() as u64, *length);
        assert_eq!(self.kinds.len(), *index);
        self.kinds.push(label);
        Ok(())
    }
}

#[allow(dead_code)]
fn verify_caller_constructed_types_stay_exhaustive() {
    let fso = FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    };
    let clock: Arc<dyn recordprims::Clock> = Arc::new(SystemClock);
    let _init_opts = InitOptions {
        idempotency_window: Some(Duration::from_secs(60)),
        body_removal_stream: String::new(),
        clock: Some(clock.clone()),
        fs: fso,
    };
    let _open_opts = OpenOptions {
        lock_timeout: Duration::from_secs(1),
        clock: Some(clock.clone()),
        pending_body_ttl: Duration::from_secs(60),
        fs: fso,
    };
    let _ooi_opts = OpenOrInitOptions {
        lock_timeout: Duration::from_secs(1),
        clock: Some(clock.clone()),
        pending_body_ttl: Duration::from_secs(60),
        fs: fso,
        idempotency_window: None,
        body_removal_stream: String::new(),
    };
    let _ro_opts = ReadOnlyOptions {
        lock_timeout: Duration::from_secs(1),
        clock: Some(clock.clone()),
        fs: fso,
    };
    let _snap_opts = SnapshotOptions {
        clock: Some(clock),
        fs: fso,
    };

    let pin = Pin {
        stream: "s1".to_owned(),
        record_id: "r1".to_owned(),
        revision: 1,
        digest: format!("sha256:{}", "a".repeat(64)),
    };
    let _prefix = StreamPrefix {
        store: "0".repeat(32),
        capability: "contract: durable-record/v1".to_owned(),
        stream: "s1".to_owned(),
        cut_seq: 1,
        cut_digest: format!("sha256:{}", "b".repeat(64)),
    };
    let _cont = Continues {
        capability: "contract: durable-record/v1".to_owned(),
        stream: "s0".to_owned(),
        cut_seq: 1,
        cut_digest: format!("sha256:{}", "c".repeat(64)),
    };
    let src_pin = SourcePin {
        capability: "contract: durable-record/v1".to_owned(),
        pin: pin.clone(),
    };
    let lease = PublicationLease {
        id: "1".repeat(32),
        digest: format!("sha256:{}", "d".repeat(64)),
        expires_at: parse_instant("2026-12-25T00:00:00.000000Z").unwrap(),
    };
    let prov = Provenance {
        actor_kind: "human".to_owned(),
        actor: "op".to_owned(),
        supervisor: String::new(),
        model: String::new(),
        tool: String::new(),
    };
    let auth = Authorization {
        r#ref: "auth-1".to_owned(),
        digest: format!("sha256:{}", "e".repeat(64)),
    };
    let _write = Write {
        record: Vec::new(),
        idempotency_key: "k1".to_owned(),
        lease: Some(lease),
        imported_from: Some(src_pin),
    };
    let _prot = ProtectionRequest { raw: Vec::new() };
    let _use_req = UseRequest {
        purpose: UsePurpose::Serve,
        selection: vec![pin.clone()],
        closure: UseClosure::FullContent,
    };
    let _rm_req = RemoveBodyRequest {
        digest: format!("sha256:{}", "d".repeat(64)),
        length: 0,
        complete_incarnation: None,
        reason: RemoveBodyReason::Operator,
        provenance: prov.clone(),
        authorization: Some(auth.clone()),
    };
    let _rev_req = RestrictionReview {
        source_cut_seq: 1,
        source_cut_digest: format!("sha256:{}", "c".repeat(64)),
        source_state_digest: format!("sha256:{}", "f".repeat(64)),
        destination_cut_seq: 1,
        destination_applied_state_digest: format!("sha256:{}", "f".repeat(64)),
        reviewer: prov.clone(),
        authorization: auth.clone(),
        note: String::new(),
    };
    let _seal_req = SealStreamRequest {
        stream: "s1".to_owned(),
        provenance: prov.clone(),
        authorization: auth.clone(),
        pending_obligations: Vec::new(),
    };
    let comp_rec = CompactedRecord {
        record: Vec::new(),
        source_pin: pin,
        idempotency_key: "k-imp".to_owned(),
    };
    let _comp_req = CompactionRequest {
        source_stream: "s1".to_owned(),
        destination_stream: "s2".to_owned(),
        mode: Mode::Revisioned,
        records: vec![comp_rec],
        allow_drop_unretired: false,
        pending_obligations: Vec::new(),
        reviewer: prov,
        authorization: auth,
        note: String::new(),
        reclaim_predecessor: false,
        archive_dir: String::new(),
        fault_hook: None,
    };
    let _reclaim_req = ReclaimRequest {
        predecessor_stream: "s1".to_owned(),
        successor_stream: "s2".to_owned(),
        archive_dir: String::new(),
        pending_obligations: Vec::new(),
    };

    // Caller-input enums remain exhaustively matchable without `_`.
    for m in [Mode::SingleRevision, Mode::Revisioned] {
        let _ = match m {
            Mode::SingleRevision => 1,
            Mode::Revisioned => 2,
        };
    }
    for r in [
        RemoveBodyReason::Retention,
        RemoveBodyReason::Operator,
        RemoveBodyReason::RightsRestricted,
    ] {
        let _ = match r {
            RemoveBodyReason::Retention => 1,
            RemoveBodyReason::Operator => 2,
            RemoveBodyReason::RightsRestricted => 3,
        };
    }
    for r in [
        RetireReason::Superseded,
        RetireReason::Withdrawn,
        RetireReason::Retention,
        RetireReason::Operator,
    ] {
        let _ = match r {
            RetireReason::Superseded => 1,
            RetireReason::Withdrawn => 2,
            RetireReason::Retention => 3,
            RetireReason::Operator => 4,
        };
    }
    for p in [UsePurpose::Serve, UsePurpose::Export, UsePurpose::Reuse] {
        let _ = match p {
            UsePurpose::Serve => 1,
            UsePurpose::Export => 2,
            UsePurpose::Reuse => 3,
        };
    }
    for c in [UseClosure::FullContent, UseClosure::MetadataOnly] {
        let _ = match c {
            UseClosure::FullContent => 1,
            UseClosure::MetadataOnly => 2,
        };
    }

    // Wildcard match verification for DamagedTailKind, PrefixBound, PrefixBasis, PrefixOutcome.
    let dt = DamagedTailKind::TornLine;
    let _ = match dt {
        DamagedTailKind::TornLine => "torn",
        DamagedTailKind::IncompleteGroup => "group",
        _ => "other",
    };
    let pb = PrefixBound::After;
    let _ = match pb {
        PrefixBound::After => "after",
        PrefixBound::Through => "through",
        _ => "other",
    };
}

#[test]
fn external_consumer_non_exhaustive_destructuring_and_wildcard_matches() {
    verify_caller_constructed_types_stay_exhaustive();

    let parent = fresh_dir("sweep");
    let dir = parent.join("store");
    let fso = FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    };

    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            fs: fso,
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Profile, ProfileBuild, ProfileRuntime, ProfileDeletion
    let Profile {
        capabilities,
        build: ProfileBuild { name, .. },
        runtime:
            ProfileRuntime {
                stratum,
                deletion: ProfileDeletion { live_head, .. },
                ..
            },
        ..
    } = store.profile();
    assert!(!capabilities.is_empty());
    assert_eq!(name, "recordprims");
    assert_eq!(stratum, "journal-files");
    assert_eq!(live_head, "supported");

    // 2. BodyRef, RemoveBodyResult, RemoveBodyOutcome
    let (body_ref, lease) = store
        .put_body(Cursor::new(b"{\"hello\":true}"), "application/json")
        .unwrap();
    let BodyRef {
        digest: body_digest,
        length: body_len,
        media_type,
        ..
    } = body_ref;
    assert_eq!(media_type, "application/json");

    let prov = Provenance {
        actor_kind: "human".to_owned(),
        actor: "auditor".to_owned(),
        ..Default::default()
    };
    let auth = Authorization {
        r#ref: "ticket-1".to_owned(),
        digest: format!("sha256:{}", "1".repeat(64)),
    };

    let RemoveBodyResult {
        outcome: rm_outcome,
        ..
    } = store
        .remove_body(&RemoveBodyRequest {
            digest: body_digest.clone(),
            length: body_len,
            complete_incarnation: None,
            reason: RemoveBodyReason::Operator,
            provenance: prov.clone(),
            authorization: Some(auth.clone()),
        })
        .unwrap();
    let rm_tag = match rm_outcome {
        RemoveBodyOutcome::Pending => "pending",
        RemoveBodyOutcome::Removed => "removed",
        _ => "other",
    };
    assert_eq!(rm_tag, "pending");

    // 3. Receipt, HeadInfo, RevisionView, Reconciliation, ReleaseResult, ReleaseOutcome,
    //    FrameHeader, FrameKind, ServedRead, ServedReadOutcome, ProtectionReceipt, RetireResult
    let s1 = store.open_stream("s.1", Mode::Revisioned, None).unwrap();
    let rec1 = format!(
        r#"{{"v":1,"stream":"s.1","record_id":"r-1","revision":1,"payload_contract":"contract: demo/v1","body":{{"digest":"{body_digest}","length":{body_len},"media_type":"application/json"}},"provenance":{{"actor_kind":"process","actor":"demo"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#
    );
    let Receipt {
        outcome: wr_outcome,
        pin: Some(pin1),
        ..
    } = s1
        .append(&Write {
            record: rec1.into_bytes(),
            idempotency_key: "k-r1".to_owned(),
            lease: Some(lease),
            ..Default::default()
        })
        .unwrap()
    else {
        panic!("expected appended pin");
    };
    assert!(matches!(wr_outcome, WriteOutcome::Appended));

    let rec2 = r#"{"v":1,"stream":"s.1","record_id":"r-2","revision":1,"payload_contract":"contract: demo/v1","provenance":{"actor_kind":"process","actor":"demo"},"classification":{"retention":"standard","sensitivity":"0-public"},"payload":{"n":2}}"#;
    let pin2 = s1
        .append(&Write {
            record: rec2.as_bytes().to_vec(),
            idempotency_key: "k-r2".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();

    let HeadInfo {
        pin: head_pin,
        retired: head_retired,
        ..
    } = s1.head("r-1").unwrap().unwrap();
    assert_eq!(head_pin, pin1);
    assert!(!head_retired);

    let revs = s1.revisions("r-1").unwrap();
    let RevisionView {
        pin: rev_pin,
        has_body,
        ..
    } = &revs[0];
    assert_eq!(rev_pin, &pin1);
    assert!(*has_body);

    let Reconciliation {
        result: recon_res, ..
    } = s1
        .reconcile("k-r1", SystemClock.now_instant_or_parse())
        .unwrap_or_else(|_| {
            s1.reconcile(
                "k-r1",
                parse_instant("2026-12-25T18:00:00.000000Z").unwrap(),
            )
            .unwrap()
        });
    assert!(!recon_res.is_empty());

    let mut sink = HeaderCheckSink { kinds: Vec::new() };
    let ReleaseResult {
        outcome: rel_outcome,
        frames_completed,
        ..
    } = s1
        .release(
            &UseRequest {
                purpose: UsePurpose::Serve,
                selection: vec![pin1.clone()],
                closure: UseClosure::FullContent,
            },
            Some(&mut sink),
        )
        .unwrap();
    let rel_str = match rel_outcome {
        ReleaseOutcome::Released => "released",
        ReleaseOutcome::Refused => "refused",
        _ => "other",
    };
    assert_eq!(rel_str, "released");
    assert_eq!(frames_completed, 2);
    assert_eq!(sink.kinds, vec!["record", "body"]);

    let mut served_sink = HeaderCheckSink { kinds: Vec::new() };
    let ServedRead {
        outcome: served_outcome,
        delivery,
        ..
    } = s1
        .read_served(&pin1, UseClosure::MetadataOnly, Some(&mut served_sink))
        .unwrap();
    let served_str = match served_outcome {
        ServedReadOutcome::Served => "served",
        ServedReadOutcome::NotServed => "not_served",
        ServedReadOutcome::Refused => "refused",
        _ => "other",
    };
    assert_eq!(served_str, "served");
    assert_eq!(delivery, Some(ReleaseOutcome::Released));

    // Hold and immediately restore r-2 so compaction remains eligible later.
    let hold_req = format!(
        r#"{{"v":1,"stream":"s.1","idempotency_key":"hold-r2","action":"tombstone","target":{{"stream":"s.1","record_id":"r-2","revision":{},"digest":"{}"}},"scope":"record","reason":"security_hold","evidence":{{"ref":"ev-1","digest":"sha256:{}"}},"observed_at":"2026-12-25T00:00:00.000000Z","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        pin2.revision,
        pin2.digest,
        "2".repeat(64)
    );
    let ProtectionReceipt {
        outcome: hold_out,
        seq: Some(hold_seq),
        ..
    } = s1
        .protect(&ProtectionRequest {
            raw: hold_req.into_bytes(),
        })
        .unwrap()
    else {
        panic!("expected tombstoned seq");
    };
    assert_eq!(hold_out, "tombstoned");

    let restore_req = format!(
        r#"{{"v":1,"stream":"s.1","idempotency_key":"rest-r2","action":"restore","target":{{"stream":"s.1","record_id":"r-2","revision":{},"digest":"{}"}},"scope":"record","restores":{hold_seq},"reason":"hold_released","evidence":{{"ref":"ev-2","digest":"sha256:{}"}},"observed_at":"2026-12-25T00:00:01.000000Z","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        pin2.revision,
        pin2.digest,
        "3".repeat(64)
    );
    let ProtectionReceipt {
        outcome: rest_out, ..
    } = s1
        .protect(&ProtectionRequest {
            raw: restore_req.into_bytes(),
        })
        .unwrap();
    assert_eq!(rest_out, "untombstoned");

    let RetireResult {
        outcome: ret_outcome,
        ..
    } = s1
        .retire("r-2", RetireReason::Retention, Some("ret-r2"))
        .unwrap();
    match ret_outcome {
        RetireOutcome::Retired => {}
        other => panic!("expected Retired, got {other:?}"),
    }

    // 4. StreamPrefix, PrefixVerification, Page, PageGroup, PageEntry, PageEntryKind
    let pfx = s1.current_prefix().unwrap();
    let PrefixVerification {
        outcome: pfx_outcome,
        basis: pfx_basis,
        ..
    } = s1.verify_prefix(&pfx).unwrap();
    match pfx_outcome {
        PrefixOutcome::Exact => {}
        other => panic!("expected Exact, got {other:?}"),
    }
    match pfx_basis {
        PrefixBasis::Recomputed => {}
        other => panic!("expected Recomputed, got {other:?}"),
    }

    let Page {
        groups,
        applied_limits: PageLimits { max_groups, .. },
        ..
    } = s1.read_page(None, None, PageLimits::default()).unwrap();
    assert_eq!(max_groups, 64);
    let PageGroup { entries, .. } = &groups[0];
    let PageEntry { kind: e0_kind, .. } = &entries[0];
    match e0_kind {
        PageEntryKind::StreamOpened => {}
        other => panic!("expected StreamOpened, got {other:?}"),
    }

    // 5. Compaction, Seal, ContinuationState, RestrictionReviewResult, ReclaimResult,
    //    StreamStorageUsage, StoreStorageUsage, StreamInfo
    let rec1_s2 = format!(
        r#"{{"v":1,"stream":"s.2","record_id":"r-1","revision":1,"payload_contract":"contract: demo/v1","body":{{"digest":"{body_digest}","length":{body_len},"media_type":"application/json"}},"provenance":{{"actor_kind":"process","actor":"demo"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#
    );
    let CompactionResult {
        outcome: comp_out,
        seal: Some(seal1),
        continues: comp_continues,
        imported_pins,
        ..
    } = store
        .seal_and_compact_stream(&CompactionRequest {
            source_stream: "s.1".to_owned(),
            destination_stream: "s.2".to_owned(),
            mode: Mode::Revisioned,
            records: vec![CompactedRecord {
                record: rec1_s2.into_bytes(),
                source_pin: pin1.clone(),
                idempotency_key: "imp-r1".to_owned(),
            }],
            allow_drop_unretired: false,
            pending_obligations: Vec::new(),
            reviewer: prov.clone(),
            authorization: auth.clone(),
            note: "compact s.1 -> s.2".to_owned(),
            reclaim_predecessor: false,
            archive_dir: String::new(),
            fault_hook: None,
        })
        .unwrap()
    else {
        panic!("expected compacted with seal");
    };
    match comp_out {
        CompactionOutcome::Compacted => {}
        other => panic!("expected Compacted, got {other:?}"),
    }
    let ImportedPinMapping {
        source_pin: mapped_src,
        destination_pin: mapped_dst,
        ..
    } = &imported_pins[0];
    assert_eq!(mapped_src, &pin1);

    let StreamSeal {
        stream: sealed_id,
        trust_profile: SealTrustProfile { id: tp_id, .. },
        ..
    } = &seal1;
    assert_eq!(sealed_id, "s.1");
    assert_eq!(tp_id, "recordprims-fs");

    let s2 = store
        .open_existing_stream("s.2", Mode::Revisioned, comp_continues)
        .unwrap();
    let ContinuationState {
        is_continuation,
        source_state_digest: Some(src_state_dig),
        destination_applied_state_digest,
        destination_cut_seq,
        ..
    } = s2.continuation_state().unwrap()
    else {
        panic!("expected continuation state");
    };
    assert!(is_continuation);

    let RestrictionReviewResult {
        outcome: rev_out, ..
    } = s2
        .establish_restrictions(&RestrictionReview {
            source_cut_seq: seal1.cut_seq,
            source_cut_digest: seal1.cut_digest.clone(),
            source_state_digest: src_state_dig,
            destination_cut_seq,
            destination_applied_state_digest,
            reviewer: prov.clone(),
            authorization: auth.clone(),
            note: "re-verify".to_owned(),
        })
        .unwrap();
    match rev_out {
        RestrictionReviewOutcome::AlreadyCompleted | RestrictionReviewOutcome::Completed => {}
        other => panic!("expected Completed or AlreadyCompleted, got {other:?}"),
    }

    let StreamStorageUsage {
        stream: usage_stream,
        ..
    } = s2.storage_usage().unwrap();
    assert_eq!(usage_stream, "s.2");
    drop(s2);

    let ReclaimResult {
        outcome: recl_out,
        predecessor_stream,
        ..
    } = store
        .reclaim_sealed_ancestor(&ReclaimRequest {
            predecessor_stream: "s.1".to_owned(),
            successor_stream: "s.2".to_owned(),
            archive_dir: String::new(),
            pending_obligations: Vec::new(),
        })
        .unwrap();
    match recl_out {
        ReclaimOutcome::Reclaimed => {}
        other => panic!("expected Reclaimed, got {other:?}"),
    }
    assert_eq!(predecessor_stream, "s.1");

    // Seal s.2 so StreamSeal carries a non-empty AncestorSealRef slice!
    let SealStreamResult {
        outcome: s2_seal_out,
        seal: Some(seal2),
        ..
    } = store
        .seal_stream(&SealStreamRequest {
            stream: "s.2".to_owned(),
            provenance: prov,
            authorization: auth,
            pending_obligations: Vec::new(),
        })
        .unwrap()
    else {
        panic!("expected s.2 sealed");
    };
    match s2_seal_out {
        SealOutcome::Sealed => {}
        other => panic!("expected Sealed, got {other:?}"),
    }
    let AncestorSealRef {
        stream: anc_stream, ..
    } = &seal2.ancestor_seals[0];
    assert_eq!(anc_stream, "s.1");
    assert_eq!(mapped_dst.stream, "s.2");

    let StoreStorageUsage { streams, .. } = store.storage_usage().unwrap();
    assert!(!streams.is_empty());

    let ro = open_read_only(
        &dir,
        ReadOnlyOptions {
            fs: fso,
            ..Default::default()
        },
    )
    .unwrap();
    let listed = ro.list_streams().unwrap();
    let StreamInfo { id: first_id, .. } = &listed[0];
    assert!(!first_id.is_empty());

    ro.close().unwrap();
    store.close().unwrap();
    let _ = fs::remove_dir_all(&parent);
}

trait ClockNowExt {
    fn now_instant_or_parse(&self) -> recordprims::Instant;
}

impl ClockNowExt for SystemClock {
    fn now_instant_or_parse(&self) -> recordprims::Instant {
        recordprims::Clock::now(self)
    }
}

#[test]
fn exported_rust_types_match_non_exhaustive_classification() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let expected_non_exhaustive: BTreeSet<&str> = [
        // Output structs (27 swept + 4 new 0.4.0 output structs + PageLimits)
        "AncestorSealRef",
        "BodyRef",
        "CompactionResult",
        "ContinuationState",
        "FrameHeader",
        "HeadInfo",
        "ImportedPinMapping",
        "Page",
        "PageEntry",
        "PageGroup",
        "PageLimits",
        "PrefixVerification",
        "Profile",
        "ProfileBuild",
        "ProfileDeletion",
        "ProfileRuntime",
        "ProtectionReceipt",
        "Receipt",
        "ReclaimResult",
        "Reconciliation",
        "ReleaseResult",
        "RemoveBodyResult",
        "RestrictionReviewResult",
        "RetireResult",
        "RevisionView",
        "SealStreamResult",
        "SealTrustProfile",
        "ServedRead",
        "StoreStorageUsage",
        "StreamInfo",
        "StreamSeal",
        "StreamStorageUsage",
        // Output & error enums (13 existing + 5 swept + 4 new 0.4.0)
        "CompactionFaultPhase",
        "CompactionOutcome",
        "CompactionRefusalReason",
        "DamagedTailKind",
        "Error",
        "ErrorCode",
        "FrameKind",
        "IoClass",
        "PageEntryKind",
        "PrefixBasis",
        "PrefixBound",
        "PrefixOutcome",
        "ReclaimOutcome",
        "ReclaimRefusalReason",
        "ReleaseOutcome",
        "RemoveBodyOutcome",
        "RestrictionReviewOutcome",
        "RetireOutcome",
        "SealOutcome",
        "SealRefusalReason",
        "ServedReadOutcome",
        "WriteOutcome",
    ]
    .into_iter()
    .collect();

    let expected_exhaustive: BTreeSet<&str> = [
        // Opaque handles / readers / instants (private fields) & caller-constructed inputs
        "Authorization",
        "CompactedRecord",
        "CompactionRequest",
        "Continues",
        "FrameReader",
        "InitOptions",
        "Instant",
        "Mode",
        "OpenOptions",
        "OpenOrInitOptions",
        "Options", // re-exported as FsOptions
        "OwnedReadOnlyStream",
        "OwnedStream",
        "Pin",
        "ProtectionRequest",
        "Provenance",
        "PublicationLease",
        "ReadOnlyOptions",
        "ReadOnlyStore",
        "ReadOnlyStream",
        "ReclaimRequest",
        "RemoveBodyReason",
        "RemoveBodyRequest",
        "RestrictionReview",
        "RetireReason",
        "SealStreamRequest",
        "SnapshotOptions",
        "SourcePin",
        "Store",
        "Stream",
        "StreamPrefix",
        "SystemClock",
        "UseClosure",
        "UsePurpose",
        "UseRequest",
        "Write",
    ]
    .into_iter()
    .collect();

    // Hidden internal support modules (`#[doc(hidden)] pub mod wire`, `#[doc(hidden)] pub use lock::FileLock`)
    let ignored_files: BTreeSet<&str> = ["wire.rs", "lock.rs"].into_iter().collect();

    let mut observed: BTreeMap<String, bool> = BTreeMap::new();
    for entry in fs::read_dir(&src_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let fname = path.file_name().unwrap().to_str().unwrap();
        if ignored_files.contains(fname) {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let rest = if let Some(r) = trimmed.strip_prefix("pub struct ") {
                r
            } else if let Some(r) = trimmed.strip_prefix("pub enum ") {
                r
            } else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let mut has_non_exhaustive = false;
            let mut j = idx;
            while j > 0 {
                j -= 1;
                let prev = lines[j].trim();
                if prev.starts_with("#[") || prev.starts_with("///") || prev.is_empty() {
                    if prev == "#[non_exhaustive]" {
                        has_non_exhaustive = true;
                    }
                } else {
                    break;
                }
            }
            observed.insert(name, has_non_exhaustive);
        }
    }

    for (name, non_ex) in &observed {
        if *non_ex {
            assert!(
                expected_non_exhaustive.contains(name.as_str()),
                "type {name} carries #[non_exhaustive] but is not in expected_non_exhaustive"
            );
        } else {
            assert!(
                expected_exhaustive.contains(name.as_str()),
                "type {name} lacks #[non_exhaustive] and is not in expected_exhaustive"
            );
        }
    }
    for name in &expected_non_exhaustive {
        assert_eq!(
            observed.get(*name),
            Some(&true),
            "expected {name} to carry #[non_exhaustive]"
        );
    }
    for name in &expected_exhaustive {
        assert_eq!(
            observed.get(*name),
            Some(&false),
            "expected {name} to remain exhaustive"
        );
    }
}
