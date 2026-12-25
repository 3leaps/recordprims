// SPDX-License-Identifier: MIT OR Apache-2.0

//! External-consumer integration test for `read_page`: verifies external crate
//! ergonomics under `#[non_exhaustive]` (`PageLimits`, `Page`, `PageGroup`,
//! `PageEntry`, `PageEntryKind`, `PrefixBound`) and Scenario 8 consumer
//! restart-equivalence against full `Release(PurposeReuse, MetadataOnly)`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use recordprims::{
    open_or_init, open_read_only, parse_instant, Clock, Error, ErrorCode, FrameHeader, FrameReader,
    FsOptions, Instant, Mode, OpenOrInitOptions, PageEntryKind, PageLimits, Pin, ProtectionRequest,
    ReadOnlyOptions, ReadOnlyStream, ReleaseOutcome, ReleaseSink, RetireOutcome, RetireReason,
    StreamPrefix, UseClosure, UsePurpose, UseRequest, Write,
};

static EXT_CURSOR_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fresh_dir(tag: &str) -> PathBuf {
    let idx = EXT_CURSOR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "recordprims-ext-cursor-{tag}-{}-{idx}",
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

struct ExtClock(std::sync::Mutex<Instant>);

impl ExtClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(
            parse_instant("2026-12-24T16:00:00.000000Z").unwrap(),
        )))
    }

    fn tick(&self) {
        let mut g = self.0.lock().unwrap();
        *g = Instant::from_unix_micros(g.as_unix_micros() + 1_000_000).unwrap();
    }
}

impl Clock for ExtClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }
}

fn record_json(stream: &str, id: &str, rev: u64, sup: Option<&Pin>, step: &str) -> Vec<u8> {
    let sup_part = if let Some(s) = sup {
        format!(
            r#","supersedes":{{"revision":{},"digest":"{}"}}"#,
            s.revision, s.digest
        )
    } else {
        String::new()
    };
    format!(
        r#"{{"v":1,"stream":"{stream}","record_id":"{id}","revision":{rev}{sup_part},"payload_contract":"contract: runner/v1","provenance":{{"actor_kind":"process","actor":"runner"}},"classification":{{"retention":"standard","sensitivity":"0-public"}},"payload":{{"step":"{step}"}}}}"#
    )
    .into_bytes()
}

fn protect_json(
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
            format!(r#","restores":{}"#, restores.unwrap()),
        )
    } else {
        ("security_hold", String::new())
    };
    let dig = "3".repeat(64);
    format!(
        r#"{{"v":1,"stream":"{stream}","idempotency_key":"{key}","action":"{action}","target":{{"stream":"{}","record_id":"{}","revision":{},"digest":"{}"}},"scope":"record"{restores_part},"reason":"{reason}","evidence":{{"ref":"ticket-ext","digest":"sha256:{dig}"}},"observed_at":"{observed_at}","provenance":{{"actor_kind":"human","actor":"auditor"}}}}"#,
        target.stream, target.record_id, target.revision, target.digest
    )
    .into_bytes()
}

type PinKey = (String, u64, String);

fn pin_key(p: &Pin) -> PinKey {
    (p.record_id.clone(), p.revision, p.digest.clone())
}

struct FrameMapSink(BTreeMap<PinKey, Vec<u8>>);

impl ReleaseSink for FrameMapSink {
    fn frame(&mut self, h: &FrameHeader, r: &mut FrameReader<'_>) -> Result<(), Error> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).map_err(|_| Error::SinkError)?;
        self.0.insert(pin_key(&h.pin), buf);
        Ok(())
    }
}

fn full_reuse_recovery(rs: &ReadOnlyStream<'_>) -> BTreeMap<PinKey, Vec<u8>> {
    let mut sink = FrameMapSink(BTreeMap::new());
    let res = rs
        .release(
            &UseRequest {
                purpose: UsePurpose::Reuse,
                selection: Vec::new(),
                closure: UseClosure::MetadataOnly,
            },
            Some(&mut sink),
        )
        .expect("full reuse release");
    assert_eq!(res.outcome, ReleaseOutcome::Released);
    sink.0
}

#[derive(Default, Debug)]
struct IncrementalReuseConsumer {
    cursor_json: Option<Vec<u8>>,
    records: BTreeMap<PinKey, Vec<u8>>,
    selected_merges: usize,
    explicit_refusal_fallbacks: usize,
    control_full_rescans: usize,
}

impl IncrementalReuseConsumer {
    fn persisted_cursor(&self) -> StreamPrefix {
        let raw = self.cursor_json.as_deref().expect("persisted cursor");
        StreamPrefix::from_json_bytes(raw).expect("valid cursor json")
    }

    fn poll_until(
        &mut self,
        rs: &ReadOnlyStream<'_>,
        fixed_through: Option<&StreamPrefix>,
        limits: PageLimits,
        crash_before_checkpoint_on_first_page: bool,
    ) {
        let mut after: Option<StreamPrefix> = self
            .cursor_json
            .as_deref()
            .map(|b| StreamPrefix::from_json_bytes(b).expect("parse cursor json"));
        let mut through: Option<StreamPrefix> = fixed_through.cloned();
        let mut page_num = 0usize;

        loop {
            page_num += 1;
            let pg = rs
                .read_page(after.as_ref(), through.as_ref(), limits)
                .expect("consumer read_page");
            if through.is_none() {
                through = Some(pg.through.clone());
            }

            let mut candidate_pins: Vec<Pin> = Vec::new();
            let mut need_full_rescan = false;
            for g in &pg.groups {
                for e in &g.entries {
                    match e.kind {
                        PageEntryKind::Appended | PageEntryKind::Revised => {
                            candidate_pins.push(e.pin.clone().expect("pin on content entry"));
                        }
                        PageEntryKind::Tombstoned
                        | PageEntryKind::Untombstoned
                        | PageEntryKind::Retired
                        | PageEntryKind::RestrictionsReviewed => {
                            need_full_rescan = true;
                        }
                        _ => {}
                    }
                }
            }

            if need_full_rescan {
                self.control_full_rescans += 1;
                self.records = full_reuse_recovery(rs);
            } else if !candidate_pins.is_empty() {
                let mut sink = FrameMapSink(BTreeMap::new());
                let res = rs
                    .release(
                        &UseRequest {
                            purpose: UsePurpose::Reuse,
                            selection: candidate_pins,
                            closure: UseClosure::MetadataOnly,
                        },
                        Some(&mut sink),
                    )
                    .expect("explicit selection release");
                match res.outcome {
                    ReleaseOutcome::Released => {
                        self.selected_merges += 1;
                        for (k, v) in sink.0 {
                            self.records.insert(k, v);
                        }
                    }
                    ReleaseOutcome::Refused
                        if res.refusal_reason.as_deref() == Some("protected_use") =>
                    {
                        self.explicit_refusal_fallbacks += 1;
                        self.records = full_reuse_recovery(rs);
                    }
                    other => panic!("unexpected release outcome: {other:?}"),
                }
            }

            if crash_before_checkpoint_on_first_page && page_num == 1 {
                return;
            }

            self.cursor_json = Some(pg.next_after.to_json_bytes().expect("serialize cursor"));
            let done = pg.at_bound;
            after = Some(pg.next_after);
            if done {
                break;
            }
        }
    }
}

#[test]
fn external_consumer_restart_equivalence_and_non_exhaustive_ergonomics() {
    let parent = fresh_dir("restart-eq");
    let dir = parent.join("store");
    let clk = ExtClock::new();
    let fso = FsOptions {
        allow_tmpfs: true,
        allow_overlay: true,
    };

    let store = open_or_init(
        &dir,
        OpenOrInitOptions {
            clock: Some(clk.clone()),
            fs: fso,
            ..Default::default()
        },
    )
    .unwrap();
    let wst = store
        .open_stream("runner.v1", Mode::Revisioned, None)
        .unwrap();

    // External caller constructs PageLimits via both builder methods and field mutation.
    let mut lim = PageLimits::default().with_max_groups(2);
    lim.max_entries = 128;
    assert_eq!(lim.max_groups, 2);
    assert_eq!(lim.max_entries, 128);

    let ro = open_read_only(
        &dir,
        ReadOnlyOptions {
            lock_timeout: Duration::from_secs(1),
            fs: fso,
            ..Default::default()
        },
    )
    .unwrap();
    let rst = ro.open_existing_stream("runner.v1").unwrap();

    // Phase 1A: pure appends + revision + crash/restart redelivery with ZERO control
    // entries and ZERO full rescans — proves incremental selected-Release merges build
    // derived state without any subsequent full rescan masking dropped pages.
    clk.tick();
    let r1v1 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-1", 1, None, "s1"),
            idempotency_key: "k-r1v1".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    clk.tick();
    let _r1v2 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-1", 2, Some(&r1v1), "s2"),
            idempotency_key: "k-r1v2".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    clk.tick();
    let r2v1 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-2", 1, None, "s1"),
            idempotency_key: "k-r2v1".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    clk.tick();
    let r3v1 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-3", 1, None, "retired-kept"),
            idempotency_key: "k-r3v1".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    let tip_1a = wst.current_prefix().unwrap();
    assert_eq!(tip_1a.cut_seq, 5);

    let mut consumer = IncrementalReuseConsumer::default();
    consumer.poll_until(&rst, None, lim, true);
    assert!(consumer.cursor_json.is_none());
    assert_eq!(consumer.control_full_rescans, 0);
    assert_eq!(consumer.explicit_refusal_fallbacks, 0);
    assert_eq!(consumer.selected_merges, 1);
    assert_eq!(consumer.records.len(), 1);
    assert!(consumer.records.contains_key(&pin_key(&r1v1)));

    consumer.poll_until(&rst, None, lim, false);
    assert_eq!(consumer.control_full_rescans, 0);
    assert_eq!(consumer.explicit_refusal_fallbacks, 0);
    assert!(consumer.selected_merges >= 3);
    assert_eq!(consumer.persisted_cursor(), tip_1a);
    let want_1a = full_reuse_recovery(&rst);
    assert_eq!(want_1a.len(), 4);
    assert_eq!(consumer.records, want_1a);

    // Phase 1B: retire run-3 (control entry triggers rescan; PurposeReuse retains retired run-3).
    clk.tick();
    let ret = wst
        .retire("run-3", RetireReason::Retention, Some("ret-r3"))
        .unwrap();
    assert_eq!(ret.outcome, RetireOutcome::Retired);
    let tip_1b = wst.current_prefix().unwrap();
    consumer.poll_until(&rst, None, lim, false);
    assert_eq!(consumer.control_full_rescans, 1);
    assert_eq!(consumer.persisted_cursor(), tip_1b);
    let want_1b = full_reuse_recovery(&rst);
    assert!(want_1b.contains_key(&pin_key(&r3v1)));
    assert_eq!(consumer.records, want_1b);

    // Phase 2A (isolated explicit-selection refusal fallback BEFORE any control page is read):
    // Append run-4 and run-5, capture fixed through_2a (seq 8, content appends only),
    // then tombstone run-2 and run-4 at seq 9..10 AFTER through_2a!
    clk.tick();
    let r4v1 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-4", 1, None, "held"),
            idempotency_key: "k-r4v1".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    clk.tick();
    let r5v1 = wst
        .append(&Write {
            record: record_json("runner.v1", "run-5", 1, None, "eligible"),
            idempotency_key: "k-r5v1".to_owned(),
            ..Default::default()
        })
        .unwrap()
        .pin
        .unwrap();
    let through_2a = wst.current_prefix().unwrap();
    assert_eq!(through_2a.cut_seq, 8);

    let obs_at = "2026-12-24T16:00:00.000000Z";
    clk.tick();
    let hold_r2 = wst
        .protect(&ProtectionRequest {
            raw: protect_json("runner.v1", "tombstone", &r2v1, None, "hold-r2", obs_at),
        })
        .unwrap();
    clk.tick();
    wst.protect(&ProtectionRequest {
        raw: protect_json("runner.v1", "tombstone", &r4v1, None, "hold-r4", obs_at),
    })
    .unwrap();

    consumer.poll_until(&rst, Some(&through_2a), lim, false);
    assert_eq!(consumer.control_full_rescans, 1);
    assert_eq!(consumer.explicit_refusal_fallbacks, 1);
    assert_eq!(consumer.persisted_cursor(), through_2a);
    let want2 = full_reuse_recovery(&rst);
    assert!(!want2.contains_key(&pin_key(&r2v1)));
    assert!(!want2.contains_key(&pin_key(&r4v1)));
    assert!(want2.contains_key(&pin_key(&r5v1)));
    assert_eq!(consumer.records, want2);

    // Phase 2B: advance across the control-only tombstone page (seq 9..10).
    let tip_2b = wst.current_prefix().unwrap();
    consumer.poll_until(&rst, None, lim, false);
    assert_eq!(consumer.control_full_rescans, 2);
    assert_eq!(consumer.persisted_cursor(), tip_2b);
    assert_eq!(consumer.records, want2);

    // Phase 3: control-only untombstoned restore of run-2 without content appends!
    clk.tick();
    let rest_r2 = wst
        .protect(&ProtectionRequest {
            raw: protect_json(
                "runner.v1",
                "restore",
                &r2v1,
                hold_r2.seq,
                "restore-r2",
                obs_at,
            ),
        })
        .unwrap();
    assert_eq!(rest_r2.outcome, "untombstoned");
    let tip_3 = wst.current_prefix().unwrap();

    consumer.poll_until(&rst, None, lim, false);
    assert_eq!(consumer.control_full_rescans, 3);
    assert_eq!(consumer.persisted_cursor(), tip_3);
    let want3 = full_reuse_recovery(&rst);
    assert!(want3.contains_key(&pin_key(&r2v1)));
    assert_eq!(consumer.records, want3);

    // Also check ErrorCode::PageLimitExceeded via external crate API.
    let tight_err = rst
        .read_page(None, None, PageLimits::new().with_max_bytes(1))
        .expect_err("1-byte limit must refuse seq=1");
    assert_eq!(tight_err.code(), ErrorCode::PageLimitExceeded);

    ro.close().unwrap();
    store.close().unwrap();
    let _ = fs::remove_dir_all(&parent);
}
