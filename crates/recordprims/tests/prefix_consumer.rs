// SPDX-License-Identifier: MIT OR Apache-2.0

//! External public-API consumer proof for `StreamPrefix`, `current_prefix`,
//! `verify_prefix`, and `verify_stream_prefix` (zero access to crate internals).

use std::fs;
use std::path::{Path, PathBuf};

use recordprims::{
    open_existing, open_or_init, open_snapshot, FsOptions, Mode, OpenOptions, OpenOrInitOptions,
    Pin, PrefixBasis, PrefixOutcome, ProtectionRequest, SnapshotOptions, StreamPrefix, Write,
    WriteOutcome, STREAM_PREFIX_VERSION,
};

fn copy_store_tree(src: &Path, dst: &Path) {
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
        if sp.is_dir() {
            copy_store_tree(&sp, &dp);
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

fn consumer_record(stream: &str, id: &str, rev: u64, sup: Option<&Pin>, val: &str) -> Vec<u8> {
    let sup_json = match sup {
        Some(s) => format!(
            r#","supersedes":{{"revision":{},"digest":"{}"}}"#,
            s.revision, s.digest
        ),
        None => String::new(),
    };
    format!(
        r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev},"payload_contract":"contract: consumer-proof/v1","provenance":{{"actor_kind":"process","actor":"publisher"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}{sup_json},"payload":{{"value":"{val}"}}}}"#
    )
    .into_bytes()
}

#[test]
fn public_consumer_publication_proof() {
    assert_eq!(STREAM_PREFIX_VERSION, 1);
    let fs_opts = FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    };
    let root: PathBuf =
        std::env::temp_dir().join(format!("recordprims-rs-consumer-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let live_dir = root.join("live");
    let store = open_or_init(
        &live_dir,
        OpenOrInitOptions {
            fs: fs_opts,
            ..OpenOrInitOptions::default()
        },
    )
    .unwrap();
    let st = store
        .open_stream("pub.ledger", Mode::Revisioned, None)
        .unwrap();

    let rz = st
        .append(&Write {
            record: consumer_record("pub.ledger", "rec-z", 1, None, "z1"),
            idempotency_key: "pub-z-1".to_owned(),
            lease: None,
            imported_from: None,
        })
        .unwrap();
    assert_eq!(rz.outcome, WriteOutcome::Appended);

    let ra = st
        .append(&Write {
            record: consumer_record("pub.ledger", "rec-a", 1, None, "a1"),
            idempotency_key: "pub-a-1".to_owned(),
            lease: None,
            imported_from: None,
        })
        .unwrap();
    assert_eq!(ra.outcome, WriteOutcome::Appended);

    let prefix_n = st.current_prefix().unwrap();
    let json_n = prefix_n.to_json_bytes().unwrap();
    let parsed_n = StreamPrefix::from_json_bytes(&json_n).unwrap();
    assert_eq!(parsed_n, prefix_n);

    store.close().unwrap();
    let copy_n = root.join("copy-n");
    copy_store_tree(&live_dir, &copy_n);

    // Reopen live store, append revision + protection hold, capture M.
    let store = open_existing(
        &live_dir,
        OpenOptions {
            fs: fs_opts,
            ..OpenOptions::default()
        },
    )
    .unwrap();
    let st = store
        .open_existing_stream("pub.ledger", Mode::Revisioned, None)
        .unwrap();
    let rz2 = st
        .append(&Write {
            record: consumer_record("pub.ledger", "rec-z", 2, rz.pin.as_ref(), "z2"),
            idempotency_key: "pub-z-2".to_owned(),
            lease: None,
            imported_from: None,
        })
        .unwrap();
    assert_eq!(rz2.outcome, WriteOutcome::Revised);

    let pa = ra.pin.as_ref().unwrap();
    let hold_req = format!(
        r#"{{"v":1,"stream":"pub.ledger","idempotency_key":"hold-a-1","action":"tombstone","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"scope":"record","reason":"security_hold","evidence":{{"ref":"ticket:1","digest":"sha256:{}"}},"observed_at":"2026-10-20T00:00:00.000000Z","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        pa.stream,
        pa.record_id,
        pa.revision,
        pa.digest,
        "1".repeat(64)
    );
    let pr = st
        .protect(&ProtectionRequest {
            raw: hold_req.into_bytes(),
        })
        .unwrap();
    assert_eq!(pr.outcome, "tombstoned");

    let prefix_m = st.current_prefix().unwrap();
    assert!(prefix_m.cut_seq > prefix_n.cut_seq);
    store.close().unwrap();

    let copy_m = root.join("copy-m");
    copy_store_tree(&live_dir, &copy_m);

    // Verify N (Extended) and M (Exact) against M-era snapshot copy.
    let snap_m = open_snapshot(
        &copy_m,
        SnapshotOptions {
            fs: fs_opts,
            ..SnapshotOptions::default()
        },
    )
    .unwrap();
    let ro_m = snap_m.open_existing_stream("pub.ledger").unwrap();

    let v_n = ro_m.verify_prefix(&parsed_n).unwrap();
    assert_eq!(v_n.outcome, PrefixOutcome::Extended);
    assert_eq!(v_n.basis, PrefixBasis::Recomputed);
    assert_eq!(v_n.observed.as_ref(), Some(&prefix_m));

    let v_m = ro_m.verify_prefix(&prefix_m).unwrap();
    assert_eq!(v_m.outcome, PrefixOutcome::Exact);
    assert_eq!(v_m.observed.as_ref(), Some(&prefix_m));

    // Caller can construct StreamPrefix directly (5 public fields, not #[non_exhaustive]).
    let bad_dig = StreamPrefix {
        store: parsed_n.store.clone(),
        capability: parsed_n.capability.clone(),
        stream: parsed_n.stream.clone(),
        cut_seq: parsed_n.cut_seq,
        cut_digest: format!("sha256:{}", "c".repeat(64)),
    };
    assert_eq!(
        ro_m.verify_prefix(&bad_dig).unwrap().outcome,
        PrefixOutcome::DigestMismatch
    );

    let other_store = open_or_init(
        root.join("other"),
        OpenOrInitOptions {
            fs: fs_opts,
            ..OpenOrInitOptions::default()
        },
    )
    .unwrap();
    let v_other = other_store.verify_stream_prefix(&prefix_m).unwrap();
    assert_eq!(v_other.outcome, PrefixOutcome::IdentityMismatch);
    assert_eq!(v_other.observed, None);
    other_store.close().unwrap();

    // Presenting earlier N-era snapshot copy for M -> BeyondTip with observed=N.
    let snap_n = open_snapshot(
        &copy_n,
        SnapshotOptions {
            fs: fs_opts,
            ..SnapshotOptions::default()
        },
    )
    .unwrap();
    let v_short = snap_n.verify_stream_prefix(&prefix_m).unwrap();
    assert_eq!(v_short.outcome, PrefixOutcome::BeyondTip);
    assert_eq!(v_short.observed.as_ref(), Some(&prefix_n));

    snap_n.close().unwrap();
    snap_m.close().unwrap();
    let _ = fs::remove_dir_all(&root);
}
