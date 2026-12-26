// SPDX-License-Identifier: MIT OR Apache-2.0

//! Language-neutral JSON-lines conformance and differential driver for the
//! Rust `recordprims` crate, matching `internal/difftool` in the Go tree.

use std::collections::HashMap;
use std::fs::{self, OpenOptions as FsOpenOptions};
use std::io::{self, BufRead, Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use recordprims::wire::{self, Kind, Member, Node};
use recordprims::{
    format_instant, init, is_indeterminate, normalize_producer_instant, open, open_existing,
    open_or_init, open_read_only, open_snapshot, parse_instant, Authorization, Clock,
    CompactedRecord, CompactionRequest, Continues, Error, FileLock, FrameHeader, FrameKind,
    FrameReader, FsOptions, InitOptions, Instant, IoClass, Mode, OpenOptions, OpenOrInitOptions,
    OwnedReadOnlyStream, OwnedStream, Page, PageLimits, Pin, ProtectionRequest, Provenance,
    ReadOnlyOptions, ReadOnlyStore, Receipt, ReclaimRequest, ReclaimResult, ReleaseOutcome,
    ReleaseSink, RemoveBodyReason, RemoveBodyRequest, RestrictionReview, RetireReason,
    SealStreamRequest, ServedReadOutcome, SnapshotOptions, SourcePin, Store, StoreStorageUsage,
    StreamInfo, StreamPrefix, StreamSeal, StreamStorageUsage, UseClosure, UsePurpose, UseRequest,
    Write as RecordWrite,
};

struct StepClock {
    now_us: AtomicI64,
}

impl StepClock {
    fn new(t: Instant) -> Self {
        Self {
            now_us: AtomicI64::new(t.as_unix_micros()),
        }
    }

    fn set(&self, t: Instant) {
        self.now_us.store(t.as_unix_micros(), Ordering::SeqCst);
    }
}

impl Clock for StepClock {
    fn now(&self) -> Instant {
        Instant::from_unix_micros(self.now_us.load(Ordering::SeqCst)).expect("valid instant")
    }
}

struct HandleEntry {
    store: Store,
    clock: Arc<StepClock>,
    streams: HashMap<String, OwnedStream>,
}

struct RoHandleEntry {
    store: ReadOnlyStore,
    streams: HashMap<String, OwnedReadOnlyStream>,
}

fn opt_str(node: &Node, key: &str) -> Option<String> {
    node.get(key)
        .filter(|n| n.kind == Kind::String)
        .map(|n| n.str_val.clone())
}

fn opt_i64(node: &Node, key: &str) -> Option<i64> {
    node.get(key)
        .filter(|n| n.kind == Kind::Number)
        .and_then(|n| n.token.parse::<i64>().ok())
}

fn opt_u64(node: &Node, key: &str) -> Option<u64> {
    node.get(key)
        .filter(|n| n.kind == Kind::Number)
        .and_then(|n| n.token.parse::<u64>().ok())
}

fn opt_u32(node: &Node, key: &str) -> Option<u32> {
    node.get(key)
        .filter(|n| n.kind == Kind::Number)
        .and_then(|n| n.token.parse::<u32>().ok())
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn decode_step_bytes(st: &Node) -> Result<Vec<u8>, String> {
    if let Some(h) = opt_str(st, "data_hex") {
        if !h.is_empty() {
            return decode_hex(&h);
        }
    }
    Ok(opt_str(st, "data_utf8").unwrap_or_default().into_bytes())
}

fn resolve_dir(base: &Path, subdir: Option<&str>) -> PathBuf {
    match subdir.filter(|s| !s.is_empty()) {
        Some(sub) => {
            let mut p = base.to_path_buf();
            for part in sub.split('/') {
                if !part.is_empty() {
                    p.push(part);
                }
            }
            p
        }
        None => base.to_path_buf(),
    }
}

fn default_clock_time(at: Option<&str>) -> Result<Instant, Error> {
    match at.filter(|s| !s.is_empty()) {
        Some(s) => parse_instant(s),
        None => parse_instant("2026-10-25T12:00:00.000000Z"),
    }
}

fn classify_err(op: &str, err: &Error) -> Node {
    let ind = is_indeterminate(err);
    let mut cleanup_detail: Option<String> = None;
    let mut cur = err;
    while let Error::WithCleanupIo {
        primary,
        op: cop,
        class: cclass,
    } = cur
    {
        if cleanup_detail.is_none() {
            cleanup_detail = Some(format!("recordprims: io_error{{op={cop}, class={cclass}}}"));
        }
        cur = primary;
    }
    let mut owned_reason: Option<String> = None;
    let (code, reason, state) = match cur {
        Error::StoreInvalid(_) | Error::StoreInvalidAfterProgress(_) => {
            if cur.is_incomplete_init() {
                ("store_invalid", Some("incomplete_init"), None)
            } else if cur.is_directory_not_empty() {
                ("store_invalid", Some("directory_not_empty"), None)
            } else if cur.is_option_mismatch() {
                (
                    "store_invalid",
                    Some("option_mismatch"),
                    cur.store_invalid_reason(),
                )
            } else {
                ("store_invalid", None, None)
            }
        }
        Error::StoreNotFound => ("store_not_found", None, None),
        Error::StreamNotFound => ("stream_not_found", None, None),
        Error::Locked => ("locked", None, None),
        Error::Schema(_) => ("schema", None, None),
        Error::Unauthorized => ("unauthorized", None, None),
        Error::JournalInvalid { reason } => ("journal_invalid", Some(reason.as_str()), None),
        Error::BodyIncomplete { state } => ("body_incomplete", None, Some(state.as_str())),
        Error::CompactionIncomplete { phase, .. } => {
            ("compaction_incomplete", None, Some(phase.as_str()))
        }
        Error::ClockRegression => ("clock_regression", None, None),
        Error::StreamSealed => ("stream_sealed", None, None),
        Error::ContinuationUnsupported => ("continuation_unsupported", None, None),
        Error::StaleReview => ("stale_review", None, None),
        Error::StaleCut => ("stale_cut", None, None),
        Error::Closed => ("closed", None, None),
        Error::DamagedTail { .. } => ("damaged_tail", None, None),
        Error::PrefixMismatch {
            bound,
            verification,
        } => {
            owned_reason = Some(format!(
                "{}:{}",
                bound.as_str(),
                verification.outcome.as_str()
            ));
            ("prefix_mismatch", None, None)
        }
        Error::PageLimitExceeded {
            group_seq,
            group_entries,
            group_canonical_bytes,
            ..
        } => {
            owned_reason = Some(format!(
                "{group_seq}:{group_entries}:{group_canonical_bytes}"
            ));
            ("page_limit_exceeded", None, None)
        }
        Error::ReaderRevoked => ("reader_revoked", None, None),
        Error::SinkReentered => ("sink_reentered", None, None),
        Error::Io { .. } | Error::WithCleanupIo { .. } => ("io_error", None, None),
        _ => ("other", None, None),
    };
    let reason = reason.or(owned_reason.as_deref());
    let mut fields = vec![
        Member {
            name: "op".to_owned(),
            value: Node::string(op),
        },
        Member {
            name: "ok".to_owned(),
            value: Node::boolean(false),
        },
        Member {
            name: "error_code".to_owned(),
            value: Node::string(code),
        },
    ];
    if let Some(r) = reason {
        if !r.is_empty() {
            fields.push(Member {
                name: "reason".to_owned(),
                value: Node::string(r),
            });
        }
    }
    if let Some(s) = state {
        if !s.is_empty() {
            fields.push(Member {
                name: "state".to_owned(),
                value: Node::string(s),
            });
        }
    }
    if let Some(d) = cleanup_detail {
        fields.push(Member {
            name: "detail".to_owned(),
            value: Node::string(d),
        });
    }
    fields.push(Member {
        name: "indeterminate".to_owned(),
        value: Node::boolean(ind),
    });
    Node::object(fields)
}

fn ok_node(op: &str, extra: Vec<Member>) -> Node {
    let mut fields = vec![
        Member {
            name: "op".to_owned(),
            value: Node::string(op),
        },
        Member {
            name: "ok".to_owned(),
            value: Node::boolean(true),
        },
    ];
    fields.extend(extra);
    Node::object(fields)
}

fn create_temp_store_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for attempt in 0u64..10_000 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cand = base.join(format!("recordprims-rust-driver-{pid}-{nanos}-{attempt}"));
        match fs::create_dir(&cand) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&cand, fs::Permissions::from_mode(0o700))
                        .map_err(|e| e.to_string())?;
                }
                return Ok(cand);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not allocate temp store dir".to_owned())
}

fn set_mode_if_unix(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn mkdir_all_0700(base: &Path, target: &Path) -> Result<(), String> {
    let rel = target.strip_prefix(base).unwrap_or(target);
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if !cur.exists() {
            fs::create_dir(&cur).map_err(|e| e.to_string())?;
            set_mode_if_unix(&cur, 0o700)?;
        }
    }
    Ok(())
}

fn run_scenario(sc: &Node) -> Result<Node, String> {
    let id = opt_str(sc, "id").unwrap_or_default();
    let given_dir = opt_str(sc, "store_dir").filter(|s| !s.is_empty());
    let (store_dir, cleanup) = match given_dir {
        Some(d) => (PathBuf::from(d), false),
        None => (create_temp_store_dir()?, true),
    };

    let steps = sc
        .get("steps")
        .filter(|n| n.kind == Kind::Array)
        .map(|n| n.elems.as_slice())
        .unwrap_or(&[]);

    let mut handles: HashMap<String, HandleEntry> = HashMap::new();
    let mut ro_handles: HashMap<String, RoHandleEntry> = HashMap::new();
    let mut results: Vec<Node> = Vec::with_capacity(steps.len());

    let fso = FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    };

    let run_res: Result<(), String> = (|| {
        for st in steps {
            let op = opt_str(st, "op").unwrap_or_default();
            let hname = opt_str(st, "handle")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".to_owned());

            match op.as_str() {
                "init" => {
                    let t0 = match default_clock_time(opt_str(st, "at").as_deref()) {
                        Ok(t) => t,
                        Err(e) => {
                            results.push(classify_err(&op, &e));
                            continue;
                        }
                    };
                    if let Some(ms) = opt_i64(st, "window_ms") {
                        if ms < 0 {
                            results.push(classify_err(
                                &op,
                                &Error::Schema("negative window_ms".to_owned()),
                            ));
                            continue;
                        }
                    }
                    let clk = Arc::new(StepClock::new(t0));
                    let opts = InitOptions {
                        idempotency_window: opt_i64(st, "window_ms")
                            .map(|ms| Duration::from_millis(ms as u64)),
                        body_removal_stream: opt_str(st, "body_removal_stream").unwrap_or_default(),
                        clock: Some(clk),
                        fs: fso,
                    };
                    let target_dir = resolve_dir(&store_dir, opt_str(st, "subdir").as_deref());
                    match init(&target_dir, opts) {
                        Ok(()) => results.push(ok_node(&op, Vec::new())),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "open" | "open_existing" => {
                    let t0 = match default_clock_time(opt_str(st, "at").as_deref()) {
                        Ok(t) => t,
                        Err(e) => {
                            results.push(classify_err(&op, &e));
                            continue;
                        }
                    };
                    let clk = Arc::new(StepClock::new(t0));
                    let opts = OpenOptions {
                        clock: Some(clk.clone()),
                        pending_body_ttl: opt_i64(st, "pending_body_ttl_ms")
                            .map(|ms| Duration::from_millis(ms.max(0) as u64))
                            .unwrap_or(Duration::ZERO),
                        lock_timeout: opt_i64(st, "lock_timeout_ms")
                            .map(|ms| Duration::from_millis(ms.max(0) as u64))
                            .unwrap_or(Duration::ZERO),
                        fs: fso,
                    };
                    let target_dir = resolve_dir(&store_dir, opt_str(st, "subdir").as_deref());
                    let open_res = if op == "open_existing" {
                        open_existing(&target_dir, opts)
                    } else {
                        open(&target_dir, opts)
                    };
                    match open_res {
                        Ok(s) => {
                            if let Some(old) = handles.remove(&hname) {
                                let _ = old.store.close();
                            }
                            let prof = s.profile();
                            let out = ok_node(
                                &op,
                                vec![
                                    Member {
                                        name: "store_id_len".to_owned(),
                                        value: Node::int(s.store_id().len() as i64),
                                    },
                                    Member {
                                        name: "window_ms".to_owned(),
                                        value: Node::int(s.idempotency_window().as_millis() as i64),
                                    },
                                    Member {
                                        name: "stratum".to_owned(),
                                        value: Node::string(prof.runtime.stratum),
                                    },
                                    Member {
                                        name: "failure_model".to_owned(),
                                        value: Node::string(prof.runtime.failure_model),
                                    },
                                    Member {
                                        name: "commit_strategy".to_owned(),
                                        value: Node::string(prof.runtime.commit_strategy),
                                    },
                                    Member {
                                        name: "body_removal_stream".to_owned(),
                                        value: Node::string(prof.runtime.body_removal_stream),
                                    },
                                ],
                            );
                            handles.insert(
                                hname,
                                HandleEntry {
                                    store: s,
                                    clock: clk,
                                    streams: HashMap::new(),
                                },
                            );
                            results.push(out);
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "open_or_init" => {
                    let t0 = match default_clock_time(opt_str(st, "at").as_deref()) {
                        Ok(t) => t,
                        Err(e) => {
                            results.push(classify_err(&op, &e));
                            continue;
                        }
                    };
                    if let Some(ms) = opt_i64(st, "window_ms") {
                        if ms < 0 {
                            results.push(classify_err(
                                &op,
                                &Error::Schema("negative window_ms".to_owned()),
                            ));
                            continue;
                        }
                    }
                    let clk = Arc::new(StepClock::new(t0));
                    let opts = OpenOrInitOptions {
                        clock: Some(clk.clone()),
                        pending_body_ttl: opt_i64(st, "pending_body_ttl_ms")
                            .map(|ms| Duration::from_millis(ms.max(0) as u64))
                            .unwrap_or(Duration::ZERO),
                        lock_timeout: opt_i64(st, "lock_timeout_ms")
                            .map(|ms| Duration::from_millis(ms.max(0) as u64))
                            .unwrap_or(Duration::ZERO),
                        idempotency_window: opt_i64(st, "window_ms")
                            .map(|ms| Duration::from_millis(ms as u64)),
                        body_removal_stream: opt_str(st, "body_removal_stream").unwrap_or_default(),
                        fs: fso,
                    };
                    let target_dir = resolve_dir(&store_dir, opt_str(st, "subdir").as_deref());
                    match open_or_init(&target_dir, opts) {
                        Ok(s) => {
                            if let Some(old) = handles.remove(&hname) {
                                let _ = old.store.close();
                            }
                            let prof = s.profile();
                            let init_flag = s.initialized_by_open();
                            let out = ok_node(
                                &op,
                                vec![
                                    Member {
                                        name: "store_id_len".to_owned(),
                                        value: Node::int(s.store_id().len() as i64),
                                    },
                                    Member {
                                        name: "window_ms".to_owned(),
                                        value: Node::int(s.idempotency_window().as_millis() as i64),
                                    },
                                    Member {
                                        name: "stratum".to_owned(),
                                        value: Node::string(prof.runtime.stratum),
                                    },
                                    Member {
                                        name: "failure_model".to_owned(),
                                        value: Node::string(prof.runtime.failure_model),
                                    },
                                    Member {
                                        name: "commit_strategy".to_owned(),
                                        value: Node::string(prof.runtime.commit_strategy),
                                    },
                                    Member {
                                        name: "body_removal_stream".to_owned(),
                                        value: Node::string(prof.runtime.body_removal_stream),
                                    },
                                    Member {
                                        name: "data".to_owned(),
                                        value: Node::object(vec![Member {
                                            name: "initialized_by_open".to_owned(),
                                            value: Node::boolean(init_flag),
                                        }]),
                                    },
                                ],
                            );
                            handles.insert(
                                hname,
                                HandleEntry {
                                    store: s,
                                    clock: clk,
                                    streams: HashMap::new(),
                                },
                            );
                            results.push(out);
                        }
                        Err(e) => {
                            let mut err_node = classify_err(&op, &e);
                            if let Some((io_op, io_class)) = e.io_error() {
                                if e.code() == recordprims::ErrorCode::Io {
                                    let pos = err_node
                                        .fields
                                        .iter()
                                        .position(|m| m.name == "indeterminate")
                                        .unwrap_or(err_node.fields.len());
                                    err_node.fields.insert(
                                        pos,
                                        Member {
                                            name: "reason".to_owned(),
                                            value: Node::string(format!("{io_op}/{io_class}")),
                                        },
                                    );
                                }
                            }
                            results.push(err_node);
                        }
                    }
                }

                "close" => {
                    let he = handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    match he.store.close() {
                        Ok(()) => results.push(ok_node(&op, Vec::new())),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "open_read_only" | "open_snapshot" => {
                    let target_dir = resolve_dir(&store_dir, opt_str(st, "subdir").as_deref());
                    let clock: Option<Arc<dyn Clock>> = match opt_str(st, "at") {
                        Some(at) if !at.is_empty() => match parse_instant(&at) {
                            Ok(t) => Some(Arc::new(StepClock::new(t))),
                            Err(e) => {
                                results.push(classify_err(&op, &e));
                                continue;
                            }
                        },
                        _ => None,
                    };
                    let open_res = if op == "open_read_only" {
                        open_read_only(
                            &target_dir,
                            ReadOnlyOptions {
                                lock_timeout: opt_i64(st, "lock_timeout_ms")
                                    .map(|ms| Duration::from_millis(ms.max(0) as u64))
                                    .unwrap_or(Duration::ZERO),
                                clock,
                                fs: fso,
                            },
                        )
                    } else {
                        open_snapshot(&target_dir, SnapshotOptions { clock, fs: fso })
                    };
                    match open_res {
                        Ok(ro) => {
                            if let Some(old) = ro_handles.remove(&hname) {
                                let _ = old.store.close();
                            }
                            let prof = ro.profile();
                            let out = ok_node(
                                &op,
                                vec![
                                    Member {
                                        name: "store_id_len".to_owned(),
                                        value: Node::int(ro.store_id().len() as i64),
                                    },
                                    Member {
                                        name: "window_ms".to_owned(),
                                        value: Node::int(ro.idempotency_window().as_millis() as i64),
                                    },
                                    Member {
                                        name: "stratum".to_owned(),
                                        value: Node::string(prof.runtime.stratum),
                                    },
                                    Member {
                                        name: "failure_model".to_owned(),
                                        value: Node::string(prof.runtime.failure_model),
                                    },
                                    Member {
                                        name: "commit_strategy".to_owned(),
                                        value: Node::string(prof.runtime.commit_strategy),
                                    },
                                    Member {
                                        name: "body_removal_stream".to_owned(),
                                        value: Node::string(prof.runtime.body_removal_stream),
                                    },
                                ],
                            );
                            ro_handles.insert(
                                hname,
                                RoHandleEntry {
                                    store: ro,
                                    streams: HashMap::new(),
                                },
                            );
                            results.push(out);
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "ro_close" => {
                    let he = ro_handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown ro handle {hname:?}"))?;
                    match he.store.close() {
                        Ok(()) => results.push(ok_node(&op, Vec::new())),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "set_clock" => {
                    let he = handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    let at = opt_str(st, "at").unwrap_or_default();
                    match parse_instant(&at) {
                        Ok(t) => {
                            he.clock.set(t);
                            results.push(ok_node(&op, Vec::new()));
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "put_body" => {
                    let he = handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    let b = decode_step_bytes(st)?;
                    let media_type = opt_str(st, "media_type").unwrap_or_default();
                    match he.store.put_body(Cursor::new(b), &media_type) {
                        Ok((bref, lease)) => {
                            let mut extra = vec![
                                Member {
                                    name: "digest".to_owned(),
                                    value: Node::string(bref.digest),
                                },
                                Member {
                                    name: "length".to_owned(),
                                    value: Node::int(bref.length),
                                },
                            ];
                            if !bref.media_type.is_empty() {
                                extra.push(Member {
                                    name: "media_type".to_owned(),
                                    value: Node::string(bref.media_type),
                                });
                            }
                            extra.push(Member {
                                name: "lease_id_len".to_owned(),
                                value: Node::int(lease.id.len() as i64),
                            });
                            extra.push(Member {
                                name: "lease_digest".to_owned(),
                                value: Node::string(lease.digest),
                            });
                            extra.push(Member {
                                name: "lease_expires_at".to_owned(),
                                value: Node::string(format_instant(lease.expires_at)),
                            });
                            results.push(ok_node(&op, extra));
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "remove_body" => {
                    let he = handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    let prov = st
                        .get("provenance")
                        .filter(|n| n.kind == Kind::Object)
                        .map(|p| Provenance {
                            actor_kind: opt_str(p, "actor_kind").unwrap_or_default(),
                            actor: opt_str(p, "actor").unwrap_or_default(),
                            supervisor: opt_str(p, "supervisor").unwrap_or_default(),
                            model: opt_str(p, "model").unwrap_or_default(),
                            tool: opt_str(p, "tool").unwrap_or_default(),
                        })
                        .unwrap_or_default();
                    let auth = st
                        .get("authorization")
                        .filter(|n| n.kind == Kind::Object)
                        .map(|a| Authorization {
                            r#ref: opt_str(a, "ref").unwrap_or_default(),
                            digest: opt_str(a, "digest").unwrap_or_default(),
                        });
                    let reason_str = opt_str(st, "reason").unwrap_or_default();
                    let Some(reason) = RemoveBodyReason::from_wire(&reason_str) else {
                        results.push(classify_err(
                            &op,
                            &Error::Schema("removal reason".to_owned()),
                        ));
                        continue;
                    };
                    let req = RemoveBodyRequest {
                        digest: opt_str(st, "digest").unwrap_or_default(),
                        length: opt_i64(st, "length").unwrap_or(0),
                        complete_incarnation: opt_u64(st, "complete_incarnation"),
                        reason,
                        provenance: prov,
                        authorization: auth,
                    };
                    match he.store.remove_body(&req) {
                        Ok(res) => {
                            results.push(ok_node(
                                &op,
                                vec![Member {
                                    name: "outcome".to_owned(),
                                    value: Node::string(res.outcome.as_str()),
                                }],
                            ));
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "normalize_producer_instant" => {
                    let inp = opt_str(st, "input").unwrap_or_default();
                    match normalize_producer_instant(&inp) {
                        Ok(out) => results.push(ok_node(
                            &op,
                            vec![Member {
                                name: "formatted".to_owned(),
                                value: Node::string(out),
                            }],
                        )),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }
                "parse_instant" => {
                    let inp = opt_str(st, "input").unwrap_or_default();
                    match parse_instant(&inp) {
                        Ok(ts) => {
                            results.push(ok_node(
                                &op,
                                vec![Member {
                                    name: "formatted".to_owned(),
                                    value: Node::string(format_instant(ts)),
                                }],
                            ));
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "parse_stream_prefix_json" => {
                    let inp = opt_str(st, "input").unwrap_or_default();
                    match StreamPrefix::from_json_bytes(inp.as_bytes())
                        .and_then(|p| p.to_json_bytes())
                    {
                        Ok(canon_bytes) => {
                            let formatted = String::from_utf8(canon_bytes).unwrap_or_default();
                            results.push(ok_node(
                                &op,
                                vec![Member {
                                    name: "formatted".to_owned(),
                                    value: Node::string(formatted),
                                }],
                            ));
                        }
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "fs_write" => {
                    let b = decode_step_bytes(st)?;
                    let mode = opt_u32(st, "mode").unwrap_or(0o600);
                    let rel = opt_str(st, "rel").unwrap_or_default();
                    let p = resolve_dir(&store_dir, Some(&rel));
                    if let Some(parent) = p.parent() {
                        mkdir_all_0700(&store_dir, parent)?;
                    }
                    fs::write(&p, &b).map_err(|e| e.to_string())?;
                    set_mode_if_unix(&p, mode)?;
                    results.push(ok_node(&op, Vec::new()));
                }

                "fs_remove" => {
                    let rel = opt_str(st, "rel").unwrap_or_default();
                    let p = resolve_dir(&store_dir, Some(&rel));
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(&p);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                    results.push(ok_node(&op, Vec::new()));
                }

                "fs_mkdir" => {
                    let rel = opt_str(st, "rel").unwrap_or_default();
                    let p = resolve_dir(&store_dir, Some(&rel));
                    mkdir_all_0700(&store_dir, &p)?;
                    set_mode_if_unix(&p, 0o700)?;
                    results.push(ok_node(&op, Vec::new()));
                }

                "hold_lock_and_put" => {
                    let he = handles
                        .get(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    let lock_path = store_dir.join("lock");
                    let lf = FsOpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(&lock_path)
                        .map_err(|e| e.to_string())?;
                    let _ = set_mode_if_unix(&lock_path, 0o600);
                    let guard = FileLock::acquire(&lf, Duration::ZERO)
                        .map_err(|_| "failed to acquire external lock".to_owned())?;
                    let b = decode_step_bytes(st)?;
                    let media_type = opt_str(st, "media_type").unwrap_or_default();
                    let put_res = he.store.put_body(Cursor::new(b), &media_type);
                    let _ = guard.release();
                    drop(lf);
                    match put_res {
                        Ok(_) => results.push(ok_node(&op, Vec::new())),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "probe_cleanup_err" => {
                    let err = Error::WithCleanupIo {
                        primary: Box::new(Error::Schema("simulated failure".to_owned())),
                        op: "unlink",
                        class: IoClass::Permission,
                    };
                    results.push(classify_err(&op, &err));
                }

                "open_stream"
                | "open_existing_stream"
                | "append"
                | "retire"
                | "protect"
                | "head"
                | "revisions"
                | "reconcile"
                | "release"
                | "read_served"
                | "continuation_state"
                | "establish_restrictions"
                | "resolve_source_pin"
                | "stream_storage_usage"
                | "current_prefix"
                | "verify_prefix"
                | "verify_stream_prefix"
                | "read_page"
                | "seal_stream"
                | "verify_stream_seal"
                | "seal_and_compact_stream"
                | "reclaim_sealed_ancestor"
                | "store_storage_usage"
                | "list_streams" => {
                    let he = handles
                        .get_mut(&hname)
                        .ok_or_else(|| format!("unknown handle {hname:?}"))?;
                    match run_stream_op(&store_dir, he, &op, st) {
                        Ok(data) => results.push(ok_node(
                            &op,
                            vec![Member {
                                name: "data".to_owned(),
                                value: data,
                            }],
                        )),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                "ro_list_streams"
                | "ro_verify_stream_seal"
                | "ro_verify_stream_prefix"
                | "ro_store_storage_usage"
                | "ro_open_existing_stream"
                | "ro_head"
                | "ro_revisions"
                | "ro_release"
                | "ro_read_served"
                | "ro_continuation_state"
                | "ro_resolve_source_pin"
                | "ro_stream_storage_usage"
                | "ro_current_prefix"
                | "ro_verify_prefix"
                | "ro_read_page" => {
                    let he = ro_handles
                        .get_mut(&hname)
                        .ok_or_else(|| format!("unknown ro handle {hname:?}"))?;
                    match run_ro_op(he, &op, st) {
                        Ok(data) => results.push(ok_node(
                            &op,
                            vec![Member {
                                name: "data".to_owned(),
                                value: data,
                            }],
                        )),
                        Err(e) => results.push(classify_err(&op, &e)),
                    }
                }

                other => return Err(format!("unsupported op {other:?}")),
            }
        }
        Ok(())
    })();

    for (_, h) in handles {
        let _ = h.store.close();
    }
    for (_, h) in ro_handles {
        let _ = h.store.close();
    }
    if cleanup {
        let _ = fs::remove_dir_all(&store_dir);
    }

    run_res?;

    Ok(Node::object(vec![
        Member {
            name: "id".to_owned(),
            value: Node::string(id),
        },
        Member {
            name: "results".to_owned(),
            value: Node::array(results),
        },
    ]))
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("recordprims-driver: read stdin: {e}");
                std::process::exit(1);
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let sc = match wire::parse_json(trimmed.as_bytes()) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("recordprims-driver: parse scenario: {e}");
                std::process::exit(1);
            }
        };
        let out = match run_scenario(&sc) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("recordprims-driver: run scenario: {e}");
                std::process::exit(1);
            }
        };
        let mut encoded = wire::encode(&out);
        encoded.push(b'\n');
        if let Err(e) = stdout.write_all(&encoded).and_then(|()| stdout.flush()) {
            eprintln!("recordprims-driver: write stdout: {e}");
            std::process::exit(1);
        }
    }
}

/// An object with members sorted by name, as RFC 8785 JCS orders them, so
/// the driver's output matches the Go driver's canonical data.
/// A pin object from a scenario step.
fn pin_of(n: &Node) -> Pin {
    Pin {
        stream: opt_str(n, "stream").unwrap_or_default(),
        record_id: opt_str(n, "record_id").unwrap_or_default(),
        revision: n
            .get("revision")
            .and_then(|v| v.token.parse().ok())
            .unwrap_or(0),
        digest: opt_str(n, "digest").unwrap_or_default(),
    }
}

/// Parses a JSON document returned by the library into sorted driver data.
fn raw_data(raw: &[u8]) -> Result<Node, Error> {
    let n = wire::parse_json(raw).map_err(|e| Error::Schema(e.to_string()))?;
    Ok(sorted(n))
}

fn obj(mut fields: Vec<(&str, Node)>) -> Node {
    fields.sort_by(|a, b| a.0.cmp(b.0));
    Node::object(
        fields
            .into_iter()
            .map(|(k, v)| Member {
                name: k.to_owned(),
                value: v,
            })
            .collect(),
    )
}

fn pin_data(p: &Pin) -> Node {
    obj(vec![
        ("stream", Node::string(&p.stream)),
        ("record_id", Node::string(&p.record_id)),
        ("revision", Node::uint(p.revision)),
        ("digest", Node::string(&p.digest)),
    ])
}

fn receipt_data(r: &Receipt) -> Node {
    let mut f = vec![
        ("v", Node::int(1)),
        ("kind", Node::string("receipt")),
        ("stream", Node::string(&r.stream)),
        ("idempotency_key", Node::string(&r.idempotency_key)),
        ("outcome", Node::string(r.outcome.as_str())),
    ];
    if let Some(seq) = r.seq.filter(|s| *s != 0) {
        f.push(("seq", Node::uint(seq)));
    }
    if let Some(p) = &r.pin {
        f.push(("pin", pin_data(p)));
    }
    if let Some(b) = r.body_status.as_deref().filter(|b| !b.is_empty()) {
        f.push(("body_status", Node::string(b)));
    }
    if let Some(fm) = r.failure_model.as_deref().filter(|b| !b.is_empty()) {
        f.push(("failure_model", Node::string(fm)));
    }
    if let Some(p) = &r.current {
        f.push(("current", pin_data(p)));
    }
    obj(f)
}

/// Re-sorts every object in `n` by member name.
fn sorted(n: Node) -> Node {
    match n.kind {
        Kind::Object => {
            let mut fields: Vec<Member> = n
                .fields
                .into_iter()
                .map(|m| Member {
                    name: m.name,
                    value: sorted(m.value),
                })
                .collect();
            fields.sort_by(|a, b| a.name.cmp(&b.name));
            Node::object(fields)
        }
        Kind::Array => Node::array(n.elems.into_iter().map(sorted).collect()),
        _ => n,
    }
}

struct CollectSink {
    frames: Vec<Node>,
}

impl ReleaseSink for CollectSink {
    fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
        let mut b = Vec::new();
        io::Read::read_to_end(r, &mut b).map_err(|_| Error::SinkError)?;
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        self.frames.push(obj(vec![
            ("index", Node::uint(h.index as u64)),
            (
                "kind",
                Node::string(match h.kind {
                    FrameKind::Record => "record",
                    FrameKind::Body => "body",
                    other => panic!("unexpected frame kind: {other:?}"),
                }),
            ),
            ("length", Node::uint(h.length)),
            ("digest", Node::string(&h.digest)),
            ("pin", pin_data(&h.pin)),
            ("bytes_hex", Node::string(hex)),
        ]));
        Ok(())
    }
}

fn opt_bool(node: &Node, key: &str) -> bool {
    node.get(key)
        .is_some_and(|b| b.kind == Kind::Bool && b.bool_val)
}

fn opt_str_vec(node: &Node, key: &str) -> Vec<String> {
    node.get(key)
        .filter(|n| n.kind == Kind::Array)
        .map(|a| {
            a.elems
                .iter()
                .filter(|e| e.kind == Kind::String)
                .map(|e| e.str_val.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn prov_of(node: &Node) -> Provenance {
    node.get("provenance")
        .filter(|n| n.kind == Kind::Object)
        .map(|p| Provenance {
            actor_kind: opt_str(p, "actor_kind").unwrap_or_default(),
            actor: opt_str(p, "actor").unwrap_or_default(),
            supervisor: opt_str(p, "supervisor").unwrap_or_default(),
            model: opt_str(p, "model").unwrap_or_default(),
            tool: opt_str(p, "tool").unwrap_or_default(),
        })
        .unwrap_or_default()
}

fn auth_of(node: &Node) -> Authorization {
    node.get("authorization")
        .filter(|n| n.kind == Kind::Object)
        .map(|a| Authorization {
            r#ref: opt_str(a, "ref").unwrap_or_default(),
            digest: opt_str(a, "digest").unwrap_or_default(),
        })
        .unwrap_or_default()
}

fn source_pin_data(sp: &SourcePin) -> Node {
    obj(vec![
        ("capability", Node::string(&sp.capability)),
        ("pin", pin_data(&sp.pin)),
    ])
}

fn continues_data(c: &Continues) -> Node {
    obj(vec![
        ("capability", Node::string(&c.capability)),
        ("stream", Node::string(&c.stream)),
        ("cut_seq", Node::uint(c.cut_seq)),
        ("cut_digest", Node::string(&c.cut_digest)),
    ])
}

fn prov_data(p: &Provenance) -> Node {
    let mut f = vec![
        ("actor_kind", Node::string(&p.actor_kind)),
        ("actor", Node::string(&p.actor)),
    ];
    if !p.supervisor.is_empty() {
        f.push(("supervisor", Node::string(&p.supervisor)));
    }
    if !p.model.is_empty() {
        f.push(("model", Node::string(&p.model)));
    }
    if !p.tool.is_empty() {
        f.push(("tool", Node::string(&p.tool)));
    }
    obj(f)
}

fn seal_data(s: &StreamSeal) -> Node {
    let anc: Vec<Node> = s
        .ancestor_seals
        .iter()
        .map(|a| {
            obj(vec![
                ("store", Node::string(&a.store)),
                ("capability", Node::string(&a.capability)),
                ("stream", Node::string(&a.stream)),
                ("cut_seq", Node::uint(a.cut_seq)),
                ("seal_digest", Node::string(&a.seal_digest)),
            ])
        })
        .collect();
    obj(vec![
        ("v", Node::int(s.v)),
        ("store", Node::string(&s.store)),
        ("capability", Node::string(&s.capability)),
        ("stream", Node::string(&s.stream)),
        ("cut_seq", Node::uint(s.cut_seq)),
        ("cut_digest", Node::string(&s.cut_digest)),
        (
            "effective_restriction_manifest_digest",
            Node::string(&s.effective_restriction_manifest_digest),
        ),
        ("ancestor_seals", Node::array(anc)),
        (
            "trust_profile",
            obj(vec![
                ("id", Node::string(&s.trust_profile.id)),
                ("version", Node::string(&s.trust_profile.version)),
            ]),
        ),
        ("sealed_at", Node::string(&s.sealed_at)),
        ("provenance", prov_data(&s.provenance)),
        (
            "authorization",
            obj(vec![
                ("ref", Node::string(&s.authorization.r#ref)),
                ("digest", Node::string(&s.authorization.digest)),
            ]),
        ),
        ("seal_digest", Node::string(&s.seal_digest)),
    ])
}

fn reclaim_data(r: &ReclaimResult) -> Node {
    let mut f = vec![
        ("outcome", Node::string(r.outcome.as_str())),
        ("predecessor_stream", Node::string(&r.predecessor_stream)),
        ("successor_stream", Node::string(&r.successor_stream)),
        (
            "reclaimed_journal_bytes",
            Node::int(r.reclaimed_journal_bytes),
        ),
        ("reclaimed_index_bytes", Node::int(r.reclaimed_index_bytes)),
    ];
    if let Some(reason) = r.refusal_reason {
        f.push(("refusal_reason", Node::string(reason.as_str())));
    }
    if let Some(sd) = &r.seal_digest {
        f.push(("seal_digest", Node::string(sd)));
    }
    if let Some(p) = &r.archived_journal_path {
        if let Some(name) = Path::new(p).file_name().and_then(|n| n.to_str()) {
            f.push(("archived_journal_name", Node::string(name)));
        }
    }
    if let Some(p) = &r.archived_seal_path {
        if let Some(name) = Path::new(p).file_name().and_then(|n| n.to_str()) {
            f.push(("archived_seal_name", Node::string(name)));
        }
    }
    obj(f)
}

fn stream_usage_data(u: &StreamStorageUsage) -> Node {
    obj(vec![
        ("stream", Node::string(&u.stream)),
        ("sealed", Node::boolean(u.sealed)),
        ("reclaimed", Node::boolean(u.reclaimed)),
        ("logical_journal_bytes", Node::int(u.logical_journal_bytes)),
        ("derived_index_bytes", Node::int(u.derived_index_bytes)),
        ("seal_metadata_bytes", Node::int(u.seal_metadata_bytes)),
        ("temp_rewrite_bytes", Node::int(u.temp_rewrite_bytes)),
        (
            "max_single_index_rewrite_bytes",
            Node::int(u.max_single_index_rewrite_bytes),
        ),
        (
            "physical_allocated_bytes",
            Node::int(u.physical_allocated_bytes),
        ),
    ])
}

fn run_stream_op(
    store_dir: &Path,
    he: &mut HandleEntry,
    op: &str,
    st: &Node,
) -> Result<Node, Error> {
    match op {
        "seal_stream" => {
            let res = he.store.seal_stream(&SealStreamRequest {
                stream: opt_str(st, "stream").unwrap_or_default(),
                provenance: prov_of(st),
                authorization: auth_of(st),
                pending_obligations: opt_str_vec(st, "pending_obligations"),
            })?;
            let mut f = vec![("outcome", Node::string(res.outcome.as_str()))];
            if let Some(r) = res.refusal_reason {
                f.push(("refusal_reason", Node::string(r.as_str())));
            }
            if let Some(s) = &res.seal {
                f.push(("seal", seal_data(s)));
            }
            return Ok(obj(f));
        }
        "verify_stream_seal" => {
            let sid = opt_str(st, "stream").unwrap_or_default();
            return Ok(match he.store.verify_stream_seal(&sid)? {
                None => obj(vec![("found", Node::boolean(false))]),
                Some(s) => obj(vec![
                    ("found", Node::boolean(true)),
                    ("seal", seal_data(&s)),
                ]),
            });
        }
        "verify_stream_prefix" => {
            let exp = prefix_from_step(st)?;
            let v = he.store.verify_stream_prefix(&exp)?;
            return Ok(prefix_verification_data(&v));
        }
        "list_streams" => {
            return Ok(stream_info_list_data(&he.store.list_streams()?));
        }
        "seal_and_compact_stream" => {
            let mode = match opt_str(st, "stream_mode").as_deref() {
                Some("single_revision") => Mode::SingleRevision,
                Some("revisioned") => Mode::Revisioned,
                _ => return Err(Error::Schema("invalid stream mode".to_owned())),
            };
            let mut records = Vec::new();
            if let Some(arr) = st.get("records").filter(|n| n.kind == Kind::Array) {
                for el in &arr.elems {
                    let rec = el.get("record").map(wire::encode).unwrap_or_default();
                    let sp = el.get("source_pin").map(pin_of).unwrap_or(Pin {
                        stream: String::new(),
                        record_id: String::new(),
                        revision: 0,
                        digest: String::new(),
                    });
                    records.push(CompactedRecord {
                        record: rec,
                        source_pin: sp,
                        idempotency_key: opt_str(el, "idempotency_key").unwrap_or_default(),
                    });
                }
            }
            let archive_dir = opt_str(st, "archive_subdir")
                .filter(|s| !s.is_empty())
                .map(|sub| {
                    resolve_dir(store_dir, Some(&sub))
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
            let res = he.store.seal_and_compact_stream(&CompactionRequest {
                source_stream: opt_str(st, "source_stream").unwrap_or_default(),
                destination_stream: opt_str(st, "destination_stream").unwrap_or_default(),
                mode,
                records,
                allow_drop_unretired: opt_bool(st, "allow_drop_unretired"),
                pending_obligations: opt_str_vec(st, "pending_obligations"),
                reviewer: prov_of(st),
                authorization: auth_of(st),
                note: opt_str(st, "note").unwrap_or_default(),
                reclaim_predecessor: opt_bool(st, "reclaim_predecessor"),
                archive_dir,
                fault_hook: None,
            })?;
            let mut f = vec![("outcome", Node::string(res.outcome.as_str()))];
            if let Some(r) = res.refusal_reason {
                f.push(("refusal_reason", Node::string(r.as_str())));
            }
            if let Some(s) = &res.seal {
                f.push(("seal", seal_data(s)));
            }
            if let Some(c) = &res.continues {
                f.push(("continues", continues_data(c)));
            }
            if !res.imported_pins.is_empty() {
                let imps: Vec<Node> = res
                    .imported_pins
                    .iter()
                    .map(|m| {
                        obj(vec![
                            ("source_pin", pin_data(&m.source_pin)),
                            ("destination_pin", pin_data(&m.destination_pin)),
                        ])
                    })
                    .collect();
                f.push(("imported_pins", Node::array(imps)));
            }
            if let Some(seq) = res.review_seq.filter(|&v| v != 0) {
                f.push(("review_seq", Node::uint(seq)));
            }
            if let Some(rec) = &res.reclaimed {
                f.push(("reclaimed", reclaim_data(rec)));
            }
            return Ok(obj(f));
        }
        "reclaim_sealed_ancestor" => {
            let archive_dir = opt_str(st, "archive_subdir")
                .filter(|s| !s.is_empty())
                .map(|sub| {
                    resolve_dir(store_dir, Some(&sub))
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
            let res = he.store.reclaim_sealed_ancestor(&ReclaimRequest {
                predecessor_stream: opt_str(st, "predecessor_stream").unwrap_or_default(),
                successor_stream: opt_str(st, "successor_stream").unwrap_or_default(),
                archive_dir,
                pending_obligations: opt_str_vec(st, "pending_obligations"),
            })?;
            return Ok(reclaim_data(&res));
        }
        "store_storage_usage" => {
            let u = he.store.storage_usage()?;
            let streams: Vec<Node> = u.streams.iter().map(stream_usage_data).collect();
            return Ok(obj(vec![
                ("logical_journal_bytes", Node::int(u.logical_journal_bytes)),
                (
                    "active_logical_journal_bytes",
                    Node::int(u.active_logical_journal_bytes),
                ),
                (
                    "sealed_logical_journal_bytes",
                    Node::int(u.sealed_logical_journal_bytes),
                ),
                ("derived_index_bytes", Node::int(u.derived_index_bytes)),
                ("seal_metadata_bytes", Node::int(u.seal_metadata_bytes)),
                ("body_bytes", Node::int(u.body_bytes)),
                ("temp_rewrite_bytes", Node::int(u.temp_rewrite_bytes)),
                (
                    "max_single_index_rewrite_bytes",
                    Node::int(u.max_single_index_rewrite_bytes),
                ),
                (
                    "physical_allocated_bytes",
                    Node::int(u.physical_allocated_bytes),
                ),
                ("streams", Node::array(streams)),
            ]));
        }
        _ => {}
    }

    let stream = opt_str(st, "stream").unwrap_or_default();
    if op == "open_stream" || op == "open_existing_stream" {
        let mode = match opt_str(st, "stream_mode").as_deref() {
            Some("single_revision") => Mode::SingleRevision,
            Some("revisioned") => Mode::Revisioned,
            _ => return Err(Error::Schema("invalid stream mode".to_owned())),
        };
        let continues = st
            .get("continues")
            .filter(|n| n.kind == Kind::Object)
            .map(|c| Continues {
                capability: opt_str(c, "capability").unwrap_or_default(),
                stream: opt_str(c, "stream").unwrap_or_default(),
                cut_seq: opt_u64(c, "cut_seq").unwrap_or(0),
                cut_digest: opt_str(c, "cut_digest").unwrap_or_default(),
            });
        let s = if op == "open_existing_stream" {
            he.store
                .open_existing_stream_owned(&stream, mode, continues)?
        } else {
            he.store.open_stream_owned(&stream, mode, continues)?
        };
        let out = obj(vec![
            ("id", Node::string(s.id())),
            ("mode", Node::string(s.mode().as_str())),
        ]);
        he.streams.insert(stream, s);
        return Ok(out);
    }
    let Some(s) = he.streams.get(&stream) else {
        return Err(Error::Schema(format!(
            "stream {stream:?} not opened in this scenario"
        )));
    };
    match op {
        "append" => {
            let record = st.get("record").map(wire::encode).unwrap_or_default();
            let imported_from = st
                .get("imported_from")
                .filter(|n| n.kind == Kind::Object)
                .map(|imp| SourcePin {
                    capability: opt_str(imp, "capability").unwrap_or_default(),
                    pin: imp.get("pin").map(pin_of).unwrap_or(Pin {
                        stream: String::new(),
                        record_id: String::new(),
                        revision: 0,
                        digest: String::new(),
                    }),
                });
            let w = RecordWrite {
                record,
                idempotency_key: opt_str(st, "key").unwrap_or_default(),
                imported_from,
                ..RecordWrite::default()
            };
            Ok(receipt_data(&s.append(&w)?))
        }
        "retire" => {
            let reason = match opt_str(st, "reason").as_deref() {
                Some("superseded") => RetireReason::Superseded,
                Some("withdrawn") => RetireReason::Withdrawn,
                Some("retention") => RetireReason::Retention,
                Some("operator") => RetireReason::Operator,
                _ => return Err(Error::Schema("invalid retire reason".to_owned())),
            };
            // `"key": ""` reaches the API as `Some("")`, as the Go driver
            // passes `WithRetireKey("")` under `retire_with_empty_key`.
            let key = opt_str(st, "key");
            let rid = opt_str(st, "record_id").unwrap_or_default();
            let r = s.retire(&rid, reason, key.as_deref())?;
            let mut f = vec![("outcome", Node::string(r.outcome.as_str()))];
            if let Some(seq) = r.seq {
                f.push(("seq", Node::uint(seq)));
            }
            if let Some(at) = &r.at {
                f.push(("at", Node::string(at)));
            }
            if let Some(raw) = &r.receipt {
                f.push(("receipt", raw_data(raw)?));
            }
            Ok(obj(f))
        }
        "protect" => {
            let raw = st.get("request").map(wire::encode).unwrap_or_default();
            let r = s.protect(&ProtectionRequest { raw })?;
            let mut f = vec![
                ("outcome", Node::string(&r.outcome)),
                ("receipt", raw_data(&r.raw)?),
            ];
            if let Some(seq) = r.seq {
                f.push(("seq", Node::uint(seq)));
            }
            if let Some(at) = &r.at {
                f.push(("at", Node::string(at)));
            }
            if let Some(reason) = &r.reason {
                f.push(("reason", Node::string(reason)));
            }
            Ok(obj(f))
        }
        "head" => {
            let rid = opt_str(st, "record_id").unwrap_or_default();
            Ok(match s.head(&rid)? {
                None => obj(vec![("found", Node::boolean(false))]),
                Some(h) => {
                    let mut f = vec![
                        ("found", Node::boolean(true)),
                        ("pin", pin_data(&h.pin)),
                        ("retired", Node::boolean(h.retired)),
                    ];
                    if let Some(imp) = &h.imported_from {
                        f.push(("imported_from", source_pin_data(imp)));
                    }
                    obj(f)
                }
            })
        }
        "revisions" => {
            let rid = opt_str(st, "record_id").unwrap_or_default();
            let revs = s
                .revisions(&rid)?
                .into_iter()
                .map(|rv| {
                    let mut f = vec![
                        ("pin", pin_data(&rv.pin)),
                        ("payload_contract", Node::string(&rv.payload_contract)),
                        ("has_body", Node::boolean(rv.has_body)),
                        ("retired", Node::boolean(rv.retired)),
                        ("at", Node::string(&rv.at)),
                    ];
                    if let Some(sup) = &rv.supersedes {
                        f.push(("supersedes", pin_data(sup)));
                    }
                    if let Some(imp) = &rv.imported_from {
                        f.push(("imported_from", source_pin_data(imp)));
                    }
                    obj(f)
                })
                .collect();
            Ok(obj(vec![("revisions", Node::array(revs))]))
        }
        "reconcile" => {
            let att = parse_instant(&opt_str(st, "attempted_at").unwrap_or_default())?;
            let r = s.reconcile(&opt_str(st, "key").unwrap_or_default(), att)?;
            let mut f = vec![
                ("v", Node::int(1)),
                ("kind", Node::string("reconciliation")),
                ("result", Node::string(&r.result)),
                ("stream", Node::string(&r.stream)),
                ("idempotency_key", Node::string(&r.idempotency_key)),
                ("attempted_at", Node::string(&r.attempted_at)),
            ];
            if let Some(reason) = &r.reason {
                f.push(("reason", Node::string(reason)));
            }
            if let Some(raw) = &r.receipt {
                let n = wire::parse_json(raw).map_err(|e| Error::Schema(e.to_string()))?;
                f.push(("receipt", sorted(n)));
            }
            Ok(obj(f))
        }
        "release" => {
            let purpose = match opt_str(st, "purpose").as_deref() {
                Some("serve") => UsePurpose::Serve,
                Some("export") => UsePurpose::Export,
                Some("reuse") => UsePurpose::Reuse,
                _ => return Err(Error::Schema("invalid release purpose".to_owned())),
            };
            let closure = match opt_str(st, "closure").as_deref() {
                None | Some("") | Some("full_content") => UseClosure::FullContent,
                Some("metadata_only") => UseClosure::MetadataOnly,
                _ => return Err(Error::Schema("invalid release closure".to_owned())),
            };
            let mut sink = CollectSink { frames: Vec::new() };
            let res = s.release(
                &UseRequest {
                    purpose,
                    selection: st
                        .get("selection")
                        .map(|a| a.elems.iter().map(pin_of).collect())
                        .unwrap_or_default(),
                    closure,
                },
                Some(&mut sink),
            )?;
            if let Some(e) = res.sink_error {
                return Err(e);
            }
            let mut f = vec![
                (
                    "outcome",
                    Node::string(match res.outcome {
                        ReleaseOutcome::Released => "released",
                        ReleaseOutcome::Partial => "released_partial",
                        ReleaseOutcome::Uncertain => "released_uncertain",
                        ReleaseOutcome::Refused => "refused",
                        other => panic!("unexpected release outcome: {other:?}"),
                    }),
                ),
                ("cut", Node::uint(res.cut)),
                (
                    "selection",
                    Node::array(res.selection.iter().map(pin_data).collect()),
                ),
                (
                    "omitted",
                    Node::array(res.omitted.iter().map(pin_data).collect()),
                ),
                ("frames_completed", Node::uint(res.frames_completed as u64)),
                ("frames", Node::array(sink.frames)),
            ];
            if let Some(r) = &res.refusal_reason {
                f.push(("refusal_reason", Node::string(r)));
            }
            Ok(obj(f))
        }
        "read_served" => {
            let closure = match opt_str(st, "closure").as_deref() {
                None | Some("") | Some("full_content") => UseClosure::FullContent,
                Some("metadata_only") => UseClosure::MetadataOnly,
                _ => return Err(Error::Schema("invalid release closure".to_owned())),
            };
            let pin = st.get("pin").map(pin_of).unwrap_or(Pin {
                stream: String::new(),
                record_id: String::new(),
                revision: 0,
                digest: String::new(),
            });
            let no_sink = st
                .get("no_sink")
                .is_some_and(|b| b.kind == Kind::Bool && b.bool_val);
            let mut sink = CollectSink { frames: Vec::new() };
            let res = if no_sink {
                s.read_served(&pin, closure, None)?
            } else {
                s.read_served(&pin, closure, Some(&mut sink))?
            };
            if let Some(e) = res.sink_error {
                return Err(e);
            }
            let mut f = vec![
                (
                    "outcome",
                    Node::string(match res.outcome {
                        ServedReadOutcome::Served => "served",
                        ServedReadOutcome::NotServed => "not_served",
                        ServedReadOutcome::Refused => "refused",
                        other => panic!("unexpected served read outcome: {other:?}"),
                    }),
                ),
                ("frame_count", Node::uint(res.frames as u64)),
                ("frames_completed", Node::uint(res.frames_completed as u64)),
                ("frames", Node::array(sink.frames)),
            ];
            if let Some(r) = &res.reason {
                f.push(("reason", Node::string(r)));
            }
            if let Some(c) = res.cut {
                f.push(("cut", Node::uint(c)));
            }
            if let Some(d) = res.delivery {
                f.push((
                    "delivery",
                    Node::string(match d {
                        ReleaseOutcome::Released => "released",
                        ReleaseOutcome::Partial => "released_partial",
                        ReleaseOutcome::Uncertain => "released_uncertain",
                        ReleaseOutcome::Refused => "refused",
                        other => panic!("unexpected delivery outcome: {other:?}"),
                    }),
                ));
            }
            if let Some(i) = res.frame_in_flight {
                f.push(("frame_in_flight", Node::uint(i as u64)));
            }
            Ok(obj(f))
        }
        "continuation_state" => {
            let cs = s.continuation_state()?;
            let mut f = vec![
                ("is_continuation", Node::boolean(cs.is_continuation)),
                ("review_pending", Node::boolean(cs.review_pending)),
                (
                    "destination_applied_state_digest",
                    Node::string(&cs.destination_applied_state_digest),
                ),
                ("destination_cut_seq", Node::uint(cs.destination_cut_seq)),
                ("source_sealed", Node::boolean(cs.source_sealed)),
            ];
            if let Some(c) = &cs.continues {
                f.push(("continues", continues_data(c)));
            }
            if let Some(sd) = cs.source_state_digest.as_deref().filter(|v| !v.is_empty()) {
                f.push(("source_state_digest", Node::string(sd)));
            }
            if let Some(sd) = cs.source_seal_digest.as_deref().filter(|v| !v.is_empty()) {
                f.push(("source_seal_digest", Node::string(sd)));
            }
            if let Some(seq) = cs.last_review_seq.filter(|&v| v != 0) {
                f.push(("last_review_seq", Node::uint(seq)));
            }
            if let Some(at) = cs.last_review_at.as_deref().filter(|v| !v.is_empty()) {
                f.push(("last_review_at", Node::string(at)));
            }
            Ok(obj(f))
        }
        "establish_restrictions" => {
            let res = s.establish_restrictions(&RestrictionReview {
                source_cut_seq: opt_u64(st, "source_cut_seq").unwrap_or(0),
                source_cut_digest: opt_str(st, "source_cut_digest").unwrap_or_default(),
                source_state_digest: opt_str(st, "source_state_digest").unwrap_or_default(),
                destination_cut_seq: opt_u64(st, "destination_cut_seq").unwrap_or(0),
                destination_applied_state_digest: opt_str(st, "destination_applied_state_digest")
                    .unwrap_or_default(),
                reviewer: prov_of(st),
                authorization: auth_of(st),
                note: opt_str(st, "note").unwrap_or_default(),
            })?;
            Ok(obj(vec![
                ("outcome", Node::string(res.outcome.as_str())),
                ("seq", Node::uint(res.seq)),
                ("at", Node::string(&res.at)),
            ]))
        }
        "resolve_source_pin" => {
            let pin = st.get("pin").map(pin_of).unwrap_or(Pin {
                stream: String::new(),
                record_id: String::new(),
                revision: 0,
                digest: String::new(),
            });
            Ok(match s.resolve_source_pin(&pin)? {
                None => obj(vec![("found", Node::boolean(false))]),
                Some(p) => obj(vec![("found", Node::boolean(true)), ("pin", pin_data(&p))]),
            })
        }
        "stream_storage_usage" => Ok(stream_usage_data(&s.storage_usage()?)),
        "current_prefix" => {
            let p = s.current_prefix()?;
            let j = String::from_utf8(p.to_json_bytes()?).unwrap_or_default();
            Ok(obj(vec![
                ("prefix", prefix_data(&p)),
                ("prefix_json", Node::string(j)),
            ]))
        }
        "verify_prefix" => {
            let exp = prefix_from_step(st)?;
            let v = s.verify_prefix(&exp)?;
            Ok(prefix_verification_data(&v))
        }
        "read_page" => {
            let (after, through, lim) = read_page_args_from_step(st)?;
            let pg = s.read_page(after.as_ref(), through.as_ref(), lim)?;
            page_data(&pg)
        }
        other => Err(Error::Schema(format!("unsupported stream op {other:?}"))),
    }
}

fn optional_prefix_from_step(
    st: &Node,
    obj_key: &str,
    json_key: &str,
) -> Result<Option<StreamPrefix>, Error> {
    if let Some(pj) = opt_str(st, json_key).filter(|s| !s.is_empty()) {
        return StreamPrefix::from_json_bytes(pj.as_bytes()).map(Some);
    }
    if let Some(pn) = st.get(obj_key).filter(|n| n.kind == Kind::Object) {
        return Ok(Some(StreamPrefix {
            store: opt_str(pn, "store").unwrap_or_default(),
            capability: opt_str(pn, "capability").unwrap_or_default(),
            stream: opt_str(pn, "stream").unwrap_or_default(),
            cut_seq: opt_u64(pn, "cut_seq").unwrap_or(0),
            cut_digest: opt_str(pn, "cut_digest").unwrap_or_default(),
        }));
    }
    Ok(None)
}

fn read_page_args_from_step(
    st: &Node,
) -> Result<(Option<StreamPrefix>, Option<StreamPrefix>, PageLimits), Error> {
    let after = optional_prefix_from_step(st, "after_prefix", "after_prefix_json")?;
    let through = optional_prefix_from_step(st, "through_prefix", "through_prefix_json")?;
    let lim = PageLimits::new()
        .with_max_groups(opt_u64(st, "max_groups").unwrap_or(0))
        .with_max_entries(opt_u64(st, "max_entries").unwrap_or(0))
        .with_max_bytes(opt_u64(st, "max_bytes").unwrap_or(0));
    Ok((after, through, lim))
}

fn page_data(pg: &Page) -> Result<Node, Error> {
    let t_json = String::from_utf8(pg.through.to_json_bytes()?).unwrap_or_default();
    let n_json = String::from_utf8(pg.next_after.to_json_bytes()?).unwrap_or_default();
    let groups: Vec<Node> = pg
        .groups
        .iter()
        .map(|g| {
            let entries: Vec<Node> = g
                .entries
                .iter()
                .map(|e| {
                    let mut ef = vec![
                        ("seq", Node::uint(e.seq)),
                        ("kind", Node::string(e.kind.as_str())),
                        ("at", Node::string(&e.at)),
                    ];
                    if let Some(p) = &e.pin {
                        ef.push(("pin", pin_data(p)));
                    }
                    obj(ef)
                })
                .collect();
            obj(vec![
                ("group_seq", Node::uint(g.group_seq)),
                ("group_size", Node::uint(g.group_size)),
                ("end_seq", Node::uint(g.end_seq)),
                ("canonical_bytes", Node::uint(g.canonical_bytes)),
                ("entries", Node::array(entries)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("through", prefix_data(&pg.through)),
        ("through_json", Node::string(t_json)),
        ("next_after", prefix_data(&pg.next_after)),
        ("next_after_json", Node::string(n_json)),
        ("at_bound", Node::boolean(pg.at_bound)),
        (
            "applied_limits",
            obj(vec![
                ("max_groups", Node::uint(pg.applied_limits.max_groups)),
                ("max_entries", Node::uint(pg.applied_limits.max_entries)),
                ("max_bytes", Node::uint(pg.applied_limits.max_bytes)),
            ]),
        ),
        ("groups", Node::array(groups)),
    ]))
}

fn prefix_from_step(st: &Node) -> Result<StreamPrefix, Error> {
    if let Some(pj) = opt_str(st, "prefix_json").filter(|s| !s.is_empty()) {
        return StreamPrefix::from_json_bytes(pj.as_bytes());
    }
    if let Some(pn) = st.get("prefix").filter(|n| n.kind == Kind::Object) {
        return Ok(StreamPrefix {
            store: opt_str(pn, "store").unwrap_or_default(),
            capability: opt_str(pn, "capability").unwrap_or_default(),
            stream: opt_str(pn, "stream").unwrap_or_default(),
            cut_seq: opt_u64(pn, "cut_seq").unwrap_or(0),
            cut_digest: opt_str(pn, "cut_digest").unwrap_or_default(),
        });
    }
    Ok(StreamPrefix {
        store: String::new(),
        capability: String::new(),
        stream: String::new(),
        cut_seq: 0,
        cut_digest: String::new(),
    })
}

fn prefix_data(p: &StreamPrefix) -> Node {
    obj(vec![
        ("store", Node::string(&p.store)),
        ("capability", Node::string(&p.capability)),
        ("stream", Node::string(&p.stream)),
        ("cut_seq", Node::uint(p.cut_seq)),
        ("cut_digest", Node::string(&p.cut_digest)),
    ])
}

fn prefix_verification_data(v: &recordprims::PrefixVerification) -> Node {
    let mut f = vec![
        ("outcome", Node::string(v.outcome.as_str())),
        ("basis", Node::string(v.basis.as_str())),
        ("expected", prefix_data(&v.expected)),
    ];
    if let Some(obs) = &v.observed {
        f.push(("observed", prefix_data(obs)));
    }
    if let Some(sf) = &v.sealed_final {
        f.push(("sealed_final", prefix_data(sf)));
    }
    obj(f)
}

fn store_usage_data(u: &StoreStorageUsage) -> Node {
    let streams: Vec<Node> = u.streams.iter().map(stream_usage_data).collect();
    obj(vec![
        ("logical_journal_bytes", Node::int(u.logical_journal_bytes)),
        (
            "active_logical_journal_bytes",
            Node::int(u.active_logical_journal_bytes),
        ),
        (
            "sealed_logical_journal_bytes",
            Node::int(u.sealed_logical_journal_bytes),
        ),
        ("derived_index_bytes", Node::int(u.derived_index_bytes)),
        ("seal_metadata_bytes", Node::int(u.seal_metadata_bytes)),
        ("body_bytes", Node::int(u.body_bytes)),
        ("temp_rewrite_bytes", Node::int(u.temp_rewrite_bytes)),
        (
            "max_single_index_rewrite_bytes",
            Node::int(u.max_single_index_rewrite_bytes),
        ),
        (
            "physical_allocated_bytes",
            Node::int(u.physical_allocated_bytes),
        ),
        ("streams", Node::array(streams)),
    ])
}

fn stream_info_list_data(items: &[StreamInfo]) -> Node {
    let arr: Vec<Node> = items
        .iter()
        .map(|it| {
            let mut f = vec![
                ("id", Node::string(&it.id)),
                ("sealed", Node::boolean(it.sealed)),
                ("reclaimed", Node::boolean(it.reclaimed)),
            ];
            if let Some(mode) = it.mode {
                f.push(("mode", Node::string(mode.as_str())));
            }
            if let Some(c) = &it.continues {
                f.push(("continues", continues_data(c)));
            }
            obj(f)
        })
        .collect();
    obj(vec![("streams", Node::array(arr))])
}

fn run_ro_op(he: &mut RoHandleEntry, op: &str, st: &Node) -> Result<Node, Error> {
    let stream_id = opt_str(st, "stream").unwrap_or_default();
    match op {
        "ro_list_streams" => Ok(stream_info_list_data(&he.store.list_streams()?)),
        "ro_verify_stream_seal" => Ok(match he.store.verify_stream_seal(&stream_id)? {
            None => obj(vec![("found", Node::boolean(false))]),
            Some(s) => obj(vec![
                ("found", Node::boolean(true)),
                ("seal", seal_data(&s)),
            ]),
        }),
        "ro_verify_stream_prefix" => {
            let exp = prefix_from_step(st)?;
            let v = he.store.verify_stream_prefix(&exp)?;
            Ok(prefix_verification_data(&v))
        }
        "ro_store_storage_usage" => Ok(store_usage_data(&he.store.storage_usage()?)),
        "ro_open_existing_stream" => {
            let s = he.store.open_existing_stream_owned(&stream_id)?;
            let out = obj(vec![
                ("id", Node::string(s.id())),
                ("mode", Node::string(s.mode().as_str())),
            ]);
            he.streams.insert(stream_id, s);
            Ok(out)
        }
        _ => {
            let s = he.streams.get(&stream_id).ok_or_else(|| {
                Error::Schema(format!(
                    "ro stream {stream_id:?} not opened in this scenario"
                ))
            })?;
            match op {
                "ro_head" => {
                    let rid = opt_str(st, "record_id").unwrap_or_default();
                    Ok(match s.head(&rid)? {
                        None => obj(vec![("found", Node::boolean(false))]),
                        Some(h) => {
                            let mut f = vec![
                                ("found", Node::boolean(true)),
                                ("pin", pin_data(&h.pin)),
                                ("retired", Node::boolean(h.retired)),
                            ];
                            if let Some(imp) = &h.imported_from {
                                f.push(("imported_from", source_pin_data(imp)));
                            }
                            obj(f)
                        }
                    })
                }
                "ro_revisions" => {
                    let rid = opt_str(st, "record_id").unwrap_or_default();
                    let revs: Vec<Node> = s
                        .revisions(&rid)?
                        .into_iter()
                        .map(|rv| {
                            let mut f = vec![
                                ("pin", pin_data(&rv.pin)),
                                ("payload_contract", Node::string(rv.payload_contract)),
                                ("has_body", Node::boolean(rv.has_body)),
                                ("retired", Node::boolean(rv.retired)),
                                ("at", Node::string(rv.at)),
                            ];
                            if let Some(sup) = &rv.supersedes {
                                f.push(("supersedes", pin_data(sup)));
                            }
                            if let Some(imp) = &rv.imported_from {
                                f.push(("imported_from", source_pin_data(imp)));
                            }
                            obj(f)
                        })
                        .collect();
                    Ok(obj(vec![("revisions", Node::array(revs))]))
                }
                "ro_release" => {
                    let purpose = match opt_str(st, "purpose").as_deref() {
                        Some("serve") => UsePurpose::Serve,
                        Some("export") => UsePurpose::Export,
                        Some("reuse") => UsePurpose::Reuse,
                        _ => return Err(Error::Schema("invalid release purpose".to_owned())),
                    };
                    let closure = match opt_str(st, "closure").as_deref() {
                        None | Some("") | Some("full_content") => UseClosure::FullContent,
                        Some("metadata_only") => UseClosure::MetadataOnly,
                        _ => return Err(Error::Schema("invalid release closure".to_owned())),
                    };
                    let mut sink = CollectSink { frames: Vec::new() };
                    let res = s.release(
                        &UseRequest {
                            purpose,
                            selection: st
                                .get("selection")
                                .map(|a| a.elems.iter().map(pin_of).collect())
                                .unwrap_or_default(),
                            closure,
                        },
                        Some(&mut sink),
                    )?;
                    if let Some(e) = res.sink_error {
                        return Err(e);
                    }
                    let mut f = vec![
                        (
                            "outcome",
                            Node::string(match res.outcome {
                                ReleaseOutcome::Released => "released",
                                ReleaseOutcome::Partial => "released_partial",
                                ReleaseOutcome::Uncertain => "released_uncertain",
                                ReleaseOutcome::Refused => "refused",
                                other => panic!("unexpected release outcome: {other:?}"),
                            }),
                        ),
                        ("cut", Node::uint(res.cut)),
                        (
                            "selection",
                            Node::array(res.selection.iter().map(pin_data).collect()),
                        ),
                        (
                            "omitted",
                            Node::array(res.omitted.iter().map(pin_data).collect()),
                        ),
                        ("frames_completed", Node::uint(res.frames_completed as u64)),
                        ("frames", Node::array(sink.frames)),
                    ];
                    if let Some(r) = &res.refusal_reason {
                        f.push(("refusal_reason", Node::string(r)));
                    }
                    Ok(obj(f))
                }
                "ro_read_served" => {
                    let closure = match opt_str(st, "closure").as_deref() {
                        None | Some("") | Some("full_content") => UseClosure::FullContent,
                        Some("metadata_only") => UseClosure::MetadataOnly,
                        _ => return Err(Error::Schema("invalid release closure".to_owned())),
                    };
                    let pin = st.get("pin").map(pin_of).unwrap_or(Pin {
                        stream: String::new(),
                        record_id: String::new(),
                        revision: 0,
                        digest: String::new(),
                    });
                    let no_sink = st
                        .get("no_sink")
                        .is_some_and(|b| b.kind == Kind::Bool && b.bool_val);
                    let mut sink = CollectSink { frames: Vec::new() };
                    let res = if no_sink {
                        s.read_served(&pin, closure, None)?
                    } else {
                        s.read_served(&pin, closure, Some(&mut sink))?
                    };
                    if let Some(e) = res.sink_error {
                        return Err(e);
                    }
                    let mut f = vec![
                        (
                            "outcome",
                            Node::string(match res.outcome {
                                ServedReadOutcome::Served => "served",
                                ServedReadOutcome::NotServed => "not_served",
                                ServedReadOutcome::Refused => "refused",
                                other => panic!("unexpected served read outcome: {other:?}"),
                            }),
                        ),
                        ("frame_count", Node::uint(res.frames as u64)),
                        ("frames_completed", Node::uint(res.frames_completed as u64)),
                        ("frames", Node::array(sink.frames)),
                    ];
                    if let Some(r) = &res.reason {
                        f.push(("reason", Node::string(r)));
                    }
                    if let Some(c) = res.cut {
                        f.push(("cut", Node::uint(c)));
                    }
                    if let Some(d) = res.delivery {
                        f.push((
                            "delivery",
                            Node::string(match d {
                                ReleaseOutcome::Released => "released",
                                ReleaseOutcome::Partial => "released_partial",
                                ReleaseOutcome::Uncertain => "released_uncertain",
                                ReleaseOutcome::Refused => "refused",
                                other => panic!("unexpected delivery outcome: {other:?}"),
                            }),
                        ));
                    }
                    if let Some(i) = res.frame_in_flight {
                        f.push(("frame_in_flight", Node::uint(i as u64)));
                    }
                    Ok(obj(f))
                }
                "ro_continuation_state" => {
                    let cs = s.continuation_state()?;
                    let mut f = vec![
                        ("is_continuation", Node::boolean(cs.is_continuation)),
                        ("review_pending", Node::boolean(cs.review_pending)),
                        (
                            "destination_applied_state_digest",
                            Node::string(&cs.destination_applied_state_digest),
                        ),
                        ("destination_cut_seq", Node::uint(cs.destination_cut_seq)),
                        ("source_sealed", Node::boolean(cs.source_sealed)),
                    ];
                    if let Some(c) = &cs.continues {
                        f.push(("continues", continues_data(c)));
                    }
                    if let Some(sd) = cs.source_state_digest.as_deref().filter(|v| !v.is_empty()) {
                        f.push(("source_state_digest", Node::string(sd)));
                    }
                    if let Some(sd) = cs.source_seal_digest.as_deref().filter(|v| !v.is_empty()) {
                        f.push(("source_seal_digest", Node::string(sd)));
                    }
                    if let Some(seq) = cs.last_review_seq.filter(|&v| v != 0) {
                        f.push(("last_review_seq", Node::uint(seq)));
                    }
                    if let Some(at) = cs.last_review_at.as_deref().filter(|v| !v.is_empty()) {
                        f.push(("last_review_at", Node::string(at)));
                    }
                    Ok(obj(f))
                }
                "ro_resolve_source_pin" => {
                    let pin = st.get("pin").map(pin_of).unwrap_or(Pin {
                        stream: String::new(),
                        record_id: String::new(),
                        revision: 0,
                        digest: String::new(),
                    });
                    Ok(match s.resolve_source_pin(&pin)? {
                        None => obj(vec![("found", Node::boolean(false))]),
                        Some(p) => obj(vec![("found", Node::boolean(true)), ("pin", pin_data(&p))]),
                    })
                }
                "ro_stream_storage_usage" => Ok(stream_usage_data(&s.storage_usage()?)),
                "ro_current_prefix" => {
                    let p = s.current_prefix()?;
                    let j = String::from_utf8(p.to_json_bytes()?).unwrap_or_default();
                    Ok(obj(vec![
                        ("prefix", prefix_data(&p)),
                        ("prefix_json", Node::string(j)),
                    ]))
                }
                "ro_verify_prefix" => {
                    let exp = prefix_from_step(st)?;
                    let v = s.verify_prefix(&exp)?;
                    Ok(prefix_verification_data(&v))
                }
                "ro_read_page" => {
                    let (after, through, lim) = read_page_args_from_step(st)?;
                    let pg = s.read_page(after.as_ref(), through.as_ref(), lim)?;
                    page_data(&pg)
                }
                other => Err(Error::Schema(format!("unsupported ro op {other:?}"))),
            }
        }
    }
}
