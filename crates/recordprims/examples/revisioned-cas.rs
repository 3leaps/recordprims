// SPDX-License-Identifier: MIT OR Apache-2.0

//! Idiomatic Rust example showing:
//! - single-step store lifecycle (`open_or_init` + `initialized_by_open`),
//! - per-operation locking across two open `Store` handles,
//! - reading a record and its JSON body through `read_served` with complete
//!   delivery verification,
//! - compare-and-swap (CAS) revision appends handling `WriteOutcome::RevisionConflict`,
//! - read-only inspection (`open_read_only` + `list_streams`) without holding
//!   an exclusive lock.
//!
//! Run with: `cargo run --example revisioned-cas`

use std::env;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::PathBuf;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use recordprims::{
    open_or_init, open_read_only, Error, FrameHeader, FrameKind, FrameReader, FsOptions, Mode,
    OpenOrInitOptions, Pin, ReadOnlyOptions, ReleaseOutcome, ReleaseSink, ServedReadOutcome,
    Stream, UseClosure, Write, WriteOutcome,
};

/// Collects the record frame and optional external body frame delivered by
/// `Stream::read_served`.
#[derive(Default)]
struct MemorySink {
    record_bytes: Vec<u8>,
    body_bytes: Option<Vec<u8>>,
}

impl ReleaseSink for MemorySink {
    fn frame(&mut self, header: &FrameHeader, reader: &mut FrameReader<'_>) -> Result<(), Error> {
        let mut buf = Vec::with_capacity(usize::try_from(header.length).unwrap_or(0));
        reader.read_to_end(&mut buf).map_err(|_| Error::SinkError)?;
        match header.kind {
            FrameKind::Record => self.record_bytes = buf,
            FrameKind::Body => self.body_bytes = Some(buf),
            _ => return Err(Error::SinkError),
        }
        Ok(())
    }
}

/// Reads the current head of `record_id` through the serving path and verifies
/// complete delivery of both the record frame and its external body (when present).
fn read_current_json_body(
    stream: &Stream<'_>,
    record_id: &str,
) -> Result<Option<(Pin, Vec<u8>)>, Error> {
    let Some(head) = stream.head(record_id)? else {
        return Ok(None);
    };
    let mut sink = MemorySink::default();
    let served = stream.read_served(&head.pin, UseClosure::FullContent, Some(&mut sink))?;

    match served.outcome {
        ServedReadOutcome::Served => {
            if served.delivery != Some(ReleaseOutcome::Released)
                || served.frames_completed != served.frames
            {
                return Err(Error::SinkError);
            }
            let bytes = sink.body_bytes.unwrap_or(sink.record_bytes);
            Ok(Some((head.pin, bytes)))
        }
        ServedReadOutcome::NotServed | ServedReadOutcome::Refused => Ok(None),
        _ => Err(Error::SinkError),
    }
}

/// Builds a `durable-record/v1` record JSON referencing an external JSON body.
fn build_record_json(
    stream_id: &str,
    record_id: &str,
    prev: Option<&Pin>,
    body_digest: &str,
    body_len: i64,
) -> Vec<u8> {
    let (revision, supersedes) = match prev {
        None => (1, String::new()),
        Some(p) => (
            p.revision + 1,
            format!(
                r#","supersedes":{{"revision":{},"digest":"{}"}}"#,
                p.revision, p.digest
            ),
        ),
    };
    format!(
        r#"{{"v":1,"stream":"{stream_id}","record_id":"{record_id}","revision":{revision}{supersedes},"payload_contract":"contract: example-review/v0","body":{{"digest":"{body_digest}","length":{body_len},"media_type":"application/json"}},"provenance":{{"actor_kind":"process","actor":"revisioned-cas-example"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#
    )
    .into_bytes()
}

/// Appends a new revision with an external JSON body, optionally superseding `prev`.
fn save_snapshot(
    store: &recordprims::Store,
    stream: &Stream<'_>,
    record_id: &str,
    prev: Option<&Pin>,
    body_json: &[u8],
    idempotency_key: &str,
) -> Result<recordprims::Receipt, Error> {
    let (body_ref, lease) = store.put_body(Cursor::new(body_json), "application/json")?;
    let record = build_record_json(
        stream.id(),
        record_id,
        prev,
        &body_ref.digest,
        body_ref.length,
    );
    stream.append(&Write {
        record,
        idempotency_key: idempotency_key.to_owned(),
        lease: Some(lease),
        ..Write::default()
    })
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_store_dir() -> io::Result<(TempDirGuard, PathBuf)> {
    let base = env::temp_dir();
    let pid = process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0u32..100 {
        let parent = base.join(format!("recordprims-example-{pid}-{nanos}-{attempt}"));
        match fs::create_dir(&parent) {
            Ok(()) => {
                let store_dir = parent.join("store");
                return Ok((TempDirGuard(parent), store_dir));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique temporary example directory",
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Declared first so handles declared later are dropped before the guard
    // removes the temporary directory on both success and error paths.
    let (_cleanup, store_dir) = temp_store_dir()?;

    // 1. Single-step lifecycle: open_or_init creates the leaf directory and
    //    initializes the store if absent, or opens the existing store.
    //    allow_tmpfs is enabled here only because this example uses a
    //    throwaway temp directory; production stores belong on durable local
    //    filesystems with default FsOptions.
    let open_opts = OpenOrInitOptions {
        fs: FsOptions {
            allow_tmpfs: true,
            ..FsOptions::default()
        },
        ..OpenOrInitOptions::default()
    };
    let handle_a = open_or_init(&store_dir, open_opts.clone())?;
    println!(
        "handle_a opened store {} (initialized_by_open={})",
        handle_a.store_id(),
        handle_a.initialized_by_open()
    );

    // 2. Store locking is per-operation, not held for the lifetime of Store.
    //    A second handle can open the same store concurrently; operations
    //    serialize on the store lock and detect stale predecessors via CAS.
    let handle_b = open_or_init(&store_dir, open_opts)?;
    println!(
        "handle_b opened store {} (initialized_by_open={})",
        handle_b.store_id(),
        handle_b.initialized_by_open()
    );

    let stream_a = handle_a.open_stream("reviews", Mode::Revisioned, None)?;
    let stream_b = handle_b.open_stream("reviews", Mode::Revisioned, None)?;

    // 3. Seed revision 1 with an external JSON body.
    let v1_body = br#"{"document":"session-01","status":"draft","notes":1}"#;
    let r1 = save_snapshot(&handle_a, &stream_a, "session-01", None, v1_body, "save-v1")?;
    assert_eq!(r1.outcome, WriteOutcome::Appended);
    println!("seeded rev 1: {:?}", r1.pin);

    // 4. Both handles read the same current head through read_served.
    let (pin_a, body_a) =
        read_current_json_body(&stream_a, "session-01")?.expect("seeded record should be served");
    let (pin_b, body_b) =
        read_current_json_body(&stream_b, "session-01")?.expect("seeded record should be served");
    assert_eq!(pin_a, pin_b);
    assert_eq!(body_a, v1_body);
    assert_eq!(body_b, v1_body);

    // 5. Handle A saves revision 2 against pin_a -> succeeds.
    let v2_body = br#"{"document":"session-01","status":"in_review","notes":2}"#;
    let r2_a = save_snapshot(
        &handle_a,
        &stream_a,
        "session-01",
        Some(&pin_a),
        v2_body,
        "save-a-v2",
    )?;
    assert_eq!(r2_a.outcome, WriteOutcome::Revised);
    println!("handle_a won rev 2: {:?}", r2_a.pin);

    // 6. Handle B tries to save against stale pin_b -> RevisionConflict with
    //    the authoritative current head pin.
    let stale_b_body = br#"{"document":"session-01","status":"approved","notes":2}"#;
    let r2_b = save_snapshot(
        &handle_b,
        &stream_b,
        "session-01",
        Some(&pin_b),
        stale_b_body,
        "save-b-stale",
    )?;
    assert_eq!(r2_b.outcome, WriteOutcome::RevisionConflict);
    println!(
        "handle_b got expected RevisionConflict; current head is {:?}",
        r2_b.current
    );

    // 7. Handle B reloads through read_served and retries against the new head.
    let (latest_pin, latest_body) =
        read_current_json_body(&stream_b, "session-01")?.expect("rev 2 should be served");
    assert_eq!(latest_body, v2_body);
    let merged_v3 = br#"{"document":"session-01","status":"approved","notes":3}"#;
    let r3_b = save_snapshot(
        &handle_b,
        &stream_b,
        "session-01",
        Some(&latest_pin),
        merged_v3,
        "save-b-merged-v3",
    )?;
    assert_eq!(r3_b.outcome, WriteOutcome::Revised);
    println!("handle_b merged and saved rev 3: {:?}", r3_b.pin);

    // 8. Inspect without acquiring an exclusive lock via open_read_only.
    let ro = open_read_only(
        &store_dir,
        ReadOnlyOptions {
            fs: FsOptions {
                allow_tmpfs: true,
                ..FsOptions::default()
            },
            ..ReadOnlyOptions::default()
        },
    )?;
    let streams = ro.list_streams()?;
    println!("read-only stream discovery: {streams:?}");
    ro.close()?;
    drop(ro);

    handle_b.close()?;
    handle_a.close()?;
    drop(handle_b);
    drop(handle_a);
    Ok(())
}
