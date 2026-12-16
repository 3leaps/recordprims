// SPDX-License-Identifier: MIT OR Apache-2.0

//! Body reader state, sharing-stream observation, and designated-stream
//! recovery chain validation (rules R1–R19), matching `internal/journal/body.go`.

use std::collections::{HashMap, HashSet};

use super::{
    body_key_of, check_journal, compute_recovery_row, int_of, integral, jcs_string, member, reject,
    sha256_prefixed, slice_digest, str_node, str_of, BodyKey, BodyState, State,
    REASON_BODY_OBSERVATION, REASON_BODY_REMOVAL_STREAM, REASON_RECOVERY_INCOMPLETE,
};
use crate::shape::{self, REASON_SHAPE};
use crate::wire::{
    self, Kind, Node, Reject, KIND_JOURNAL_ENTRY, MAX_SAFE_INTEGER, REASON_NUMERIC_DOMAIN,
};

/// Checks `^sha256:[0-9a-f]{64}$`.
pub(super) fn is_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Store-level inputs for designated-stream recovery chain validation and replay.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct RecoveryInput<'a> {
    pub first_entry: Option<&'a Node>,
    pub quarantined_streams: Option<&'a Node>,
    pub candidate_streams: Option<&'a Node>,
    pub expected_store: Option<&'a Node>,
    pub recovery_contexts: Option<&'a Node>,
}

fn first_line(raw: &str) -> Option<&str> {
    let idx = raw.find('\n')?;
    let ln = &raw[..=idx];
    if ln.contains('\r') {
        return None;
    }
    Some(ln)
}

fn apply_recovery_transition(
    prior_phase: &'static str,
    prior_bound: i64,
    open_set: Option<&HashSet<i64>>,
    floor: i64,
    obs: &str,
    post_state: &str,
) -> (BodyState, HashSet<i64>) {
    let new_open: HashSet<i64> = open_set.cloned().unwrap_or_default();
    if prior_phase == "started" {
        if floor == prior_bound && obs == "present_valid" {
            return (
                BodyState {
                    bound: floor,
                    phase: "published",
                },
                HashSet::new(),
            );
        }
        if floor == prior_bound && obs == "absent" {
            return (
                BodyState {
                    bound: floor,
                    phase: "started",
                },
                new_open,
            );
        }
        if obs == "present_valid" {
            return (
                BodyState {
                    bound: floor,
                    phase: "recovery_publishing",
                },
                HashSet::new(),
            );
        }
        return (
            BodyState {
                bound: floor,
                phase: "recovery_integrity_loss",
            },
            HashSet::new(),
        );
    }
    match post_state {
        "unpublished" => (
            BodyState {
                bound: 0,
                phase: "",
            },
            HashSet::new(),
        ),
        "available" => (
            BodyState {
                bound: floor,
                phase: "published",
            },
            HashSet::new(),
        ),
        "removed" => (
            BodyState {
                bound: floor,
                phase: "removed",
            },
            HashSet::new(),
        ),
        "publishing" => (
            BodyState {
                bound: floor,
                phase: "recovery_publishing",
            },
            HashSet::new(),
        ),
        _ => (
            BodyState {
                bound: floor,
                phase: "recovery_integrity_loss",
            },
            HashSet::new(),
        ),
    }
}

struct ScannedQuarantined {
    longest_prefix: Vec<Node>,
    is_damaged: bool,
    img_digest: String,
    longest_bodies: HashMap<BodyKey, BodyState>,
    longest_open: HashMap<BodyKey, HashSet<i64>>,
}

fn scan_quarantined_designated_image(
    raw_img: Option<&Node>,
    expected_stream: &str,
    init_bodies: &HashMap<BodyKey, BodyState>,
    init_open: &HashMap<BodyKey, HashSet<i64>>,
    window_ms: i64,
) -> Result<ScannedQuarantined, Reject> {
    let Some(raw_img) = raw_img else {
        return Err(reject(
            REASON_RECOVERY_INCOMPLETE,
            "quarantined image is not a string",
        ));
    };
    if raw_img.kind != Kind::String {
        return Err(reject(
            REASON_RECOVERY_INCOMPLETE,
            "quarantined image is not a string",
        ));
    }
    let img_bytes = raw_img.str_val.as_bytes();
    let img_digest = sha256_prefixed(img_bytes);

    let mut hop_st = State::new(&Node::int(window_ms))?;
    hop_st.set_removal_stream(expected_stream);
    hop_st.incarnation_allocation = "prewrite_durable_ledger".to_owned();
    hop_st.bodies = init_bodies.clone();
    hop_st.open_starts = init_open.clone();

    let mut offset = 0usize;
    let mut longest_offset = 0usize;
    let mut longest_prefix: Vec<Node> = Vec::new();
    let mut longest_bodies = init_bodies.clone();
    let mut longest_open = init_open.clone();

    let mut rest = raw_img.str_val.as_str();
    while !rest.is_empty() {
        let Some(idx) = rest.find('\n') else {
            break;
        };
        let ln = &rest[..=idx];
        rest = &rest[idx + 1..];
        if ln.contains('\r') {
            break;
        }
        let Ok(e) = wire::ingest(ln.as_bytes(), KIND_JOURNAL_ENTRY) else {
            break;
        };
        if shape::validate("v1/journal-entry.schema.json", &e).is_err() {
            break;
        }
        let seq = int_of(&e, "seq").unwrap_or(-1);
        let grp = int_of(&e, "group").unwrap_or(-1);
        let gsz = int_of(&e, "group_size").unwrap_or(-1);
        if hop_st.ingest(e).is_err() {
            break;
        }
        offset += ln.len();
        if seq == grp + gsz - 1 {
            longest_prefix = hop_st.journal.clone();
            longest_offset = offset;
            longest_bodies = hop_st.bodies.clone();
            longest_open = hop_st.open_starts.clone();
        }
    }
    let is_damaged = longest_offset < img_bytes.len();
    Ok(ScannedQuarantined {
        longest_prefix,
        is_damaged,
        img_digest,
        longest_bodies,
        longest_open,
    })
}

impl State {
    /// Evaluates a `body_state` request step against the designated
    /// body-removal stream's replayed journal and returns the reader state.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn body_state(&self, step: &Node) -> Result<Node, Reject> {
        if step.kind != Kind::Object || step.fields.len() != 2 {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: expected object with body and present",
            ));
        }
        let (Some(pres), Some(body)) = (step.get("present"), step.get("body")) else {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: invalid present or body",
            ));
        };
        if pres.kind != Kind::Bool || body.kind != Kind::Object || body.fields.len() != 2 {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: invalid present or body",
            ));
        }
        let Some(dig) = body.get("digest") else {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: invalid body.digest",
            ));
        };
        if dig.kind != Kind::String || !is_sha256_digest(&dig.str_val) {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: invalid body.digest",
            ));
        }
        let Some(length) = integral(body.get("length")) else {
            return Err(reject(
                REASON_BODY_OBSERVATION,
                "body_state: invalid body.length",
            ));
        };
        check_journal(&self.journal)?;
        if !self.has_removal || self.removal_stream != self.stream {
            return Err(reject(
                REASON_BODY_REMOVAL_STREAM,
                format!(
                    "body_state: stream {:?} is not the designated body-removal stream",
                    self.stream
                ),
            ));
        }
        let key = BodyKey {
            digest: dig.str_val.clone(),
            length,
        };
        let bs = self.bodies.get(&key).cloned().unwrap_or_default();
        let obs = if pres.bool_val {
            "present_valid"
        } else {
            "absent"
        };
        let st = compute_recovery_row(
            bs.phase,
            bs.bound,
            bs.bound,
            obs,
            false,
            self.referenced_bodies.contains(&key),
        );
        Ok(Node::object(vec![
            member("outcome", str_node("body_state")),
            member("state", str_node(st)),
        ]))
    }

    /// Replays an observed sharing stream to record its referenced bodies.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn observe_sharing_stream(&mut self, entries: &[Node]) -> Result<(), Reject> {
        check_journal(entries)?;
        let mut sh = State::new(&Node::int(self.window))?;
        for se in entries {
            sh.ingest(se.clone())?;
        }
        for rec in sh.records.values() {
            if let Some(b) = rec.get("body").filter(|b| b.kind == Kind::Object) {
                let k = body_key_of(Some(b), "sharing_stream.body")?;
                self.referenced_bodies.insert(k);
            }
        }
        Ok(())
    }

    /// Validates and replays the designated body-removal stream's recovery
    /// chain (rules R1–R19).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn validate_recovery(&mut self, input: RecoveryInput<'_>) -> Result<(), Reject> {
        let quarantined_list = self.quarantined_designated.clone();
        let quarantined_map = input.quarantined_streams;
        let candidates = input.candidate_streams;
        let first_entry = input.first_entry;

        let has_recovery_header =
            first_entry.is_some_and(|fe| fe.kind == Kind::Object && fe.get("recovery").is_some());
        if has_recovery_header {
            let fe_stream = first_entry
                .and_then(|fe| str_of(fe, "stream").ok())
                .unwrap_or("");
            if !self.has_removal || fe_stream != self.removal_stream {
                return Err(reject(
                    REASON_BODY_REMOVAL_STREAM,
                    "recovery header outside designated body-removal stream",
                ));
            }
        }
        if (has_recovery_header || !quarantined_list.is_empty())
            && self.incarnation_allocation != "prewrite_durable_ledger"
        {
            return Err(reject(
                REASON_BODY_REMOVAL_STREAM,
                "recovery requires prewrite_durable_ledger incarnation_allocation",
            ));
        }

        let mut seen_prev: HashMap<String, HashSet<String>> = HashMap::new();
        let mut open_entries: Vec<Node> = Vec::new();
        if has_recovery_header {
            if let Some(fe) = first_entry {
                open_entries.push(fe.clone());
            }
        }
        if let Some(cands) = candidates.filter(|c| c.kind == Kind::Array) {
            for cand in &cands.elems {
                if cand.kind == Kind::Object && cand.get("recovery").is_some() {
                    open_entries.push(cand.clone());
                }
            }
        }
        if let Some(qm) = quarantined_map.filter(|q| q.kind == Kind::Object) {
            for m in &qm.fields {
                if m.value.kind == Kind::String {
                    if let Some(ln) = first_line(&m.value.str_val) {
                        if let Ok(qe) = wire::ingest(ln.as_bytes(), KIND_JOURNAL_ENTRY) {
                            if qe.kind == Kind::Object && qe.get("recovery").is_some() {
                                open_entries.push(qe);
                            }
                        }
                    }
                }
            }
        }
        for oe in &open_entries {
            let Some(rec) = oe.get("recovery").filter(|r| r.kind == Kind::Object) else {
                return Err(reject(REASON_SHAPE, "recovery is not an object"));
            };
            let prev_s = str_of(rec, "previous_stream")?.to_owned();
            let oe_stream = str_of(oe, "stream")?.to_owned();
            seen_prev.entry(prev_s).or_default().insert(oe_stream);
        }
        if seen_prev.values().any(|claimants| claimants.len() > 1) {
            return Err(reject(REASON_BODY_REMOVAL_STREAM, "recovery fork detected"));
        }
        if self.has_removal
            && seen_prev
                .get(&self.removal_stream)
                .is_some_and(|c| !c.is_empty())
        {
            return Err(reject(
                REASON_BODY_REMOVAL_STREAM,
                "stale profile: designated stream has a recovery successor",
            ));
        }

        struct RecoveryHop<'a> {
            succ_open: Node,
            prev_name: String,
            raw_img: &'a Node,
        }
        let mut expected_chain: Vec<String> = Vec::new();
        let mut hops: Vec<RecoveryHop<'_>> = Vec::new();
        let fe_stream = first_entry
            .filter(|fe| fe.kind == Kind::Object)
            .and_then(|fe| str_of(fe, "stream").ok())
            .unwrap_or("");
        if self.has_removal && fe_stream == self.removal_stream {
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(fe_stream.to_owned());
            let mut cur_open: Option<Node> = first_entry.cloned();
            while let Some(co) = cur_open {
                if co.kind != Kind::Object || co.get("recovery").is_none() {
                    break;
                }
                let Some(rec) = co.get("recovery").filter(|r| r.kind == Kind::Object) else {
                    return Err(reject(REASON_SHAPE, "recovery is not an object"));
                };
                let prev_name = str_of(rec, "previous_stream")?.to_owned();
                if !visited.insert(prev_name.clone()) {
                    return Err(reject(
                        REASON_BODY_REMOVAL_STREAM,
                        "cycle in recovery chain",
                    ));
                }
                expected_chain.push(prev_name.clone());
                let Some(raw_img) = quarantined_map
                    .filter(|q| q.kind == Kind::Object)
                    .and_then(|q| q.get(&prev_name))
                else {
                    return Err(reject(
                        REASON_BODY_REMOVAL_STREAM,
                        format!("missing quarantined stream {prev_name:?}"),
                    ));
                };
                hops.push(RecoveryHop {
                    succ_open: co,
                    prev_name: prev_name.clone(),
                    raw_img,
                });
                let mut next_open = None;
                if raw_img.kind == Kind::String {
                    if let Some(ln) = first_line(&raw_img.str_val) {
                        if let Ok(parsed0) = wire::ingest(ln.as_bytes(), KIND_JOURNAL_ENTRY) {
                            if parsed0.kind == Kind::Object {
                                let p_typ = str_of(&parsed0, "type").unwrap_or("");
                                let p_stream = str_of(&parsed0, "stream").unwrap_or("");
                                if p_typ == "stream_opened" && p_stream == prev_name {
                                    next_open = Some(parsed0);
                                }
                            }
                        }
                    }
                }
                cur_open = next_open;
            }
            if quarantined_list != expected_chain {
                return Err(reject(
                    REASON_BODY_REMOVAL_STREAM,
                    "quarantined_designated_streams does not match recovery chain",
                ));
            }
        }
        self.expected_quarantined = expected_chain;

        if hops.is_empty() {
            return Ok(());
        }

        let mut bodies: HashMap<BodyKey, BodyState> = HashMap::new();
        let mut open_starts: HashMap<BodyKey, HashSet<i64>> = HashMap::new();

        for hop in hops.iter().rev() {
            let rec = hop
                .succ_open
                .get("recovery")
                .ok_or_else(|| reject(REASON_SHAPE, "recovery is not an object"))?;
            if let Some(exp_store) = input.expected_store.filter(|e| e.kind == Kind::String) {
                let r_store = str_of(rec, "store")?;
                if r_store != exp_store.str_val {
                    return Err(reject(
                        REASON_BODY_REMOVAL_STREAM,
                        "recovery store mismatch",
                    ));
                }
            }
            let scanned = scan_quarantined_designated_image(
                Some(hop.raw_img),
                &hop.prev_name,
                &bodies,
                &open_starts,
                self.window,
            )?;

            let succ_stream = str_of(&hop.succ_open, "stream").unwrap_or("");
            let hctx = input
                .recovery_contexts
                .filter(|rc| rc.kind == Kind::Object)
                .and_then(|rc| rc.get(succ_stream));
            let mut ledger_map: HashMap<BodyKey, i64> = HashMap::new();
            let mut live_obs_map: HashMap<BodyKey, String> = HashMap::new();
            if let Some(hctx) = hctx.filter(|h| h.kind == Kind::Object) {
                if let Some(lfs) = hctx.get("ledger_floors").filter(|l| l.kind == Kind::Array) {
                    for b in &lfs.elems {
                        if b.kind == Kind::Object {
                            let bk = body_key_of(b.get("body"), "ledger_floors.body")?;
                            let Some(fl) = integral(b.get("floor")) else {
                                return Err(reject(
                                    REASON_SHAPE,
                                    "ledger_floors.floor is not a nonnegative safe integer",
                                ));
                            };
                            ledger_map.insert(bk, fl);
                        }
                    }
                }
                if let Some(laos) = hctx
                    .get("live_activation_observations")
                    .filter(|l| l.kind == Kind::Array)
                {
                    for b in &laos.elems {
                        if b.kind == Kind::Object {
                            let bk =
                                body_key_of(b.get("body"), "live_activation_observations.body")?;
                            let obs = str_of(b, "observation")?.to_owned();
                            live_obs_map.insert(bk, obs);
                        }
                    }
                }
            }

            let Some(items_node) = rec
                .get("reconciled_bodies")
                .filter(|n| n.kind == Kind::Array)
            else {
                return Err(reject(
                    REASON_SHAPE,
                    "recovery.reconciled_bodies is not an array",
                ));
            };
            let items = &items_node.elems;
            let mut jcs_bodies = Vec::with_capacity(items.len());
            let mut item_keys = Vec::with_capacity(items.len());
            let mut item_key_set = HashSet::with_capacity(items.len());
            for it in items {
                if it.kind != Kind::Object {
                    return Err(reject(REASON_SHAPE, "reconciled_body is not an object"));
                }
                let body_node = it
                    .get("body")
                    .ok_or_else(|| reject(REASON_SHAPE, "reconciled_body.body is not an object"))?;
                jcs_bodies.push(jcs_string(body_node)?);
                let bk = body_key_of(Some(body_node), "reconciled_body.body")?;
                item_key_set.insert(bk.clone());
                item_keys.push(bk);
            }

            // R1
            if scanned.longest_prefix.is_empty() || !scanned.is_damaged {
                return Err(reject(
                    REASON_RECOVERY_INCOMPLETE,
                    "recovery R1: predecessor image is empty or not damaged",
                ));
            }
            let q_img_dig = str_of(rec, "quarantined_image_digest")?;
            if q_img_dig != scanned.img_digest {
                return Err(reject(
                    REASON_RECOVERY_INCOMPLETE,
                    "recovery R1: quarantined_image_digest mismatch",
                ));
            }
            let cut_seq = int_of(rec, "cut_seq")?;
            if cut_seq != scanned.longest_prefix.len() as i64 {
                return Err(reject(
                    REASON_RECOVERY_INCOMPLETE,
                    format!(
                        "recovery R1: cut_seq {cut_seq} != longest prefix {}",
                        scanned.longest_prefix.len()
                    ),
                ));
            }
            let cut_dig = str_of(rec, "cut_digest")?;
            let got_cut_dig = slice_digest(&scanned.longest_prefix[..(cut_seq as usize)])?;
            if cut_dig != got_cut_dig {
                return Err(reject(
                    REASON_RECOVERY_INCOMPLETE,
                    "recovery R1: cut_digest mismatch",
                ));
            }
            let is_sorted = jcs_bodies.windows(2).all(|w| w[0] <= w[1]);
            if !is_sorted || item_key_set.len() != item_keys.len() {
                return Err(reject(
                    REASON_RECOVERY_INCOMPLETE,
                    "recovery R1: reconciled_bodies not JCS-sorted or contains duplicates",
                ));
            }
            for k in scanned.longest_bodies.keys() {
                if !item_key_set.contains(k) {
                    return Err(reject(
                        REASON_RECOVERY_INCOMPLETE,
                        "recovery R1: missing body from predecessor prefix",
                    ));
                }
            }
            for k in ledger_map.keys() {
                if !item_key_set.contains(k) {
                    return Err(reject(
                        REASON_RECOVERY_INCOMPLETE,
                        "recovery R1: missing body from ledger_floors",
                    ));
                }
            }
            for (idx, it) in items.iter().enumerate() {
                let k = &item_keys[idx];
                let prior = scanned.longest_bodies.get(k).cloned().unwrap_or_default();
                let fl = int_of(it, "floor")?;
                if fl < prior.bound {
                    return Err(reject(
                        REASON_RECOVERY_INCOMPLETE,
                        format!("recovery R1: floor {fl} < prior bound {}", prior.bound),
                    ));
                }
                if let Some(&lf) = ledger_map.get(k) {
                    if fl != lf {
                        return Err(reject(
                            REASON_RECOVERY_INCOMPLETE,
                            format!("recovery R1: floor {fl} != ledger floor {lf}"),
                        ));
                    }
                }
                let act_obs = str_of(it, "activation_observation")?;
                let post_state = str_of(it, "post_recovery_state")?;
                let expected_state = compute_recovery_row(
                    prior.phase,
                    prior.bound,
                    fl,
                    act_obs,
                    true,
                    self.referenced_bodies.contains(k),
                );
                if post_state != expected_state {
                    return Err(reject(
                        REASON_RECOVERY_INCOMPLETE,
                        format!(
                            "recovery R1: post_recovery_state {post_state:?} != {expected_state:?}"
                        ),
                    ));
                }
            }

            // R2
            for it in items {
                let fl = int_of(it, "floor").unwrap_or(0);
                if fl >= MAX_SAFE_INTEGER {
                    return Err(reject(
                        REASON_NUMERIC_DOMAIN,
                        format!("recovery R2: floor {fl} reaches MaxSafeInteger"),
                    ));
                }
            }

            // R3
            for (idx, it) in items.iter().enumerate() {
                let k = &item_keys[idx];
                let act_obs = str_of(it, "activation_observation").unwrap_or("");
                let live_obs = live_obs_map.get(k).map(String::as_str).unwrap_or(act_obs);
                if live_obs == "present_corrupt" {
                    return Err(reject(
                        REASON_BODY_OBSERVATION,
                        "recovery R3: present_corrupt observation",
                    ));
                }
            }

            // R4–R19
            for (idx, it) in items.iter().enumerate() {
                let k = &item_keys[idx];
                let act_obs = str_of(it, "activation_observation").unwrap_or("");
                let live_obs = live_obs_map.get(k).map(String::as_str).unwrap_or(act_obs);
                if live_obs != act_obs {
                    return Err(reject(
                        REASON_RECOVERY_INCOMPLETE,
                        format!("recovery R4-R19: live observation {live_obs:?} != {act_obs:?}"),
                    ));
                }
            }

            let mut next_bodies = scanned.longest_bodies.clone();
            let mut next_open = scanned.longest_open.clone();
            for (idx, it) in items.iter().enumerate() {
                let k = &item_keys[idx];
                let prior = scanned.longest_bodies.get(k).cloned().unwrap_or_default();
                let fl = int_of(it, "floor").unwrap_or(0);
                let act_obs = str_of(it, "activation_observation").unwrap_or("");
                let post_state = str_of(it, "post_recovery_state").unwrap_or("");
                let (new_bs, new_os) = apply_recovery_transition(
                    prior.phase,
                    prior.bound,
                    scanned.longest_open.get(k),
                    fl,
                    act_obs,
                    post_state,
                );
                next_bodies.insert(k.clone(), new_bs);
                next_open.insert(k.clone(), new_os);
            }
            bodies = next_bodies;
            open_starts = next_open;
        }

        self.bodies = bodies;
        self.open_starts = open_starts;
        Ok(())
    }
}
