// SPDX-License-Identifier: MIT OR Apache-2.0

//! Detached stream seals and multi-hop ancestor finality evaluation, matching
//! `internal/journal/continuation.go` seal helpers.

use std::collections::{HashMap, HashSet};

use super::{
    applied_manifest, capability_by_family, check_journal_source, complete_cut, instant_of, int_of,
    jcs_string, member, observed, parse_source_spec, pin_from_node, pin_of, present, record_digest,
    reject, restriction_state, retirement_request, slice_digest, source_manifest, str_node, str_of,
    State, REASON_CONTINUATION,
};
use crate::instant::parse_instant;
use crate::shape;
use crate::wire::{self, Kind, Node, Reject};

const EMPTY_MANIFEST_DIGEST: &str =
    "sha256:5cb72fd9337154074dc353b97f04c8dc84bba51bf1aa1f73db49a14dd890b93c";

/// Maximum ancestor-seal chain depth explored before refusing.
const MAX_ANCESTOR_SEAL_DEPTH: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StreamKey {
    capability: String,
    stream: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EdgeTuple {
    store: String,
    capability: String,
    stream: String,
    cut_seq: i64,
    seal_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealFinality {
    True,
    False,
    UncurrentFinal,
}

fn is_allowed_seal_ctx_key(name: &str) -> bool {
    matches!(
        name,
        "seal"
            | "raw_seal"
            | "expected_store"
            | "accepted_trust_profile"
            | "closer_authenticated"
            | "source_write_fenced"
            | "trailing_bytes"
            | "live_source_unobservable"
            | "journal"
            | "raw_journal"
            | "expected_manifest"
            | "expected_manifest_jcs"
            | "manifest"
            | "ancestor_seal_contexts"
    )
}

fn validate_seal_ctx_envelope(ctx: &Node, check_top: bool) -> Result<Node, Reject> {
    if ctx.kind != Kind::Object {
        return Err(reject(REASON_CONTINUATION, "seal context is not an object"));
    }
    if ctx.get("seal").is_none()
        || ctx.get("expected_store").is_none()
        || ctx.get("accepted_trust_profile").is_none()
    {
        return Err(reject(
            REASON_CONTINUATION,
            "seal context missing required keys",
        ));
    }
    for m in &ctx.fields {
        if !is_allowed_seal_ctx_key(&m.name) {
            return Err(reject(
                REASON_CONTINUATION,
                format!("unexpected key {:?} in seal context", m.name),
            ));
        }
    }
    let seal = ctx
        .get("seal")
        .ok_or_else(|| reject(REASON_CONTINUATION, "seal context missing seal"))?;
    let typed_seal = wire::ingest(&wire::encode(seal), "stream_seal")?;
    if !check_top {
        return Ok(typed_seal);
    }
    let sealed_at = if typed_seal.kind == Kind::Object {
        typed_seal
            .get("sealed_at")
            .filter(|sa| sa.kind == Kind::String)
            .map(|sa| sa.str_val.as_str())
            .unwrap_or("")
    } else {
        ""
    };
    instant_of(sealed_at, "stream_seal.sealed_at")?;
    if let Some(raw_seal) = ctx.get("raw_seal") {
        if raw_seal.kind != Kind::String {
            return Err(reject(REASON_CONTINUATION, "raw_seal is not a string"));
        }
        let parsed_raw = wire::ingest(raw_seal.str_val.as_bytes(), "stream_seal")
            .map_err(|_| reject(REASON_CONTINUATION, "raw_seal failed wire ingest"))?;
        shape::validate("v1/stream-seal.schema.json", &parsed_raw)
            .map_err(|_| reject(REASON_CONTINUATION, "raw_seal failed shape"))?;
    } else {
        shape::validate("v1/stream-seal.schema.json", &typed_seal)
            .map_err(|_| reject(REASON_CONTINUATION, "seal failed shape"))?;
    }
    Ok(typed_seal)
}

/// Verifies that `m_doc` is a valid `{holds, retired, inherited}` manifest
/// object whose JCS SHA-256 digest equals `expected_digest`, and reports
/// whether its `holds` array is non-empty.
pub(crate) fn verify_manifest_preimage_has_holds(
    m_doc: &Node,
    expected_digest: &str,
) -> Result<bool, Reject> {
    verify_manifest_preimage(m_doc, expected_digest)?;
    let has_holds = m_doc
        .get("holds")
        .is_some_and(|h| h.kind == Kind::Array && !h.elems.is_empty());
    Ok(has_holds)
}

fn verify_manifest_preimage(m_doc: &Node, expected_digest: &str) -> Result<(), Reject> {
    if m_doc.kind != Kind::Object || m_doc.fields.len() != 3 {
        return Err(reject(REASON_CONTINUATION, "manifest preimage invalid"));
    }
    for k in ["holds", "retired", "inherited"] {
        let Some(v) = m_doc.get(k) else {
            return Err(reject(
                REASON_CONTINUATION,
                format!("manifest.{k} is not an array"),
            ));
        };
        if v.kind != Kind::Array {
            return Err(reject(
                REASON_CONTINUATION,
                format!("manifest.{k} is not an array"),
            ));
        }
    }
    let dig = record_digest(m_doc)
        .map_err(|_| reject(REASON_CONTINUATION, "manifest digest mismatch"))?;
    if dig != expected_digest {
        return Err(reject(REASON_CONTINUATION, "manifest digest mismatch"));
    }
    Ok(())
}

fn nodes_equal_jcs(a: Option<&Node>, b: Option<&Node>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    match (jcs_string(a), jcs_string(b)) {
        (Ok(sa), Ok(sb)) => sa == sb,
        _ => false,
    }
}

fn verify_seal_against_journal(
    seal_ctx: &Node,
    seal: &Node,
    source_journal: &[Node],
) -> Result<Vec<Node>, Reject> {
    let v = int_of(seal, "v").map_err(|_| reject(REASON_CONTINUATION, "seal.v != 1"))?;
    if v != 1 {
        return Err(reject(REASON_CONTINUATION, "seal.v != 1"));
    }
    let store =
        str_of(seal, "store").map_err(|_| reject(REASON_CONTINUATION, "seal.store invalid"))?;
    let exp_store = str_of(seal_ctx, "expected_store")
        .map_err(|_| reject(REASON_CONTINUATION, "seal.store != expected_store"))?;
    if store != exp_store {
        return Err(reject(REASON_CONTINUATION, "seal.store != expected_store"));
    }
    if !nodes_equal_jcs(
        seal.get("trust_profile"),
        seal_ctx.get("accepted_trust_profile"),
    ) {
        return Err(reject(
            REASON_CONTINUATION,
            "seal.trust_profile != accepted_trust_profile",
        ));
    }
    if source_journal.is_empty() {
        return Err(reject(REASON_CONTINUATION, "sourceJournal is empty"));
    }
    let sj_v = int_of(&source_journal[0], "v")
        .map_err(|_| reject(REASON_CONTINUATION, "sourceJournal[0].v invalid"))?;
    let sj_stream = str_of(&source_journal[0], "stream")
        .map_err(|_| reject(REASON_CONTINUATION, "sourceJournal[0].stream invalid"))?;
    let seal_cap = str_of(seal, "capability").unwrap_or("");
    let seal_stream = str_of(seal, "stream").unwrap_or("");
    if capability_by_family(sj_v) != Some(seal_cap) || seal_stream != sj_stream {
        return Err(reject(
            REASON_CONTINUATION,
            "seal capability/stream mismatch",
        ));
    }
    let cut_seq = int_of(seal, "cut_seq")
        .map_err(|_| reject(REASON_CONTINUATION, "seal cut_seq is not a complete cut"))?;
    if !complete_cut(source_journal, cut_seq) {
        return Err(reject(
            REASON_CONTINUATION,
            "seal cut_seq is not a complete cut",
        ));
    }
    let prefix = source_journal[..(cut_seq as usize)].to_vec();
    let pref_dig =
        slice_digest(&prefix).map_err(|_| reject(REASON_CONTINUATION, "prefix digest failed"))?;
    let seal_cut_dig = str_of(seal, "cut_digest").unwrap_or("");
    if pref_dig != seal_cut_dig {
        return Err(reject(REASON_CONTINUATION, "seal cut_digest mismatch"));
    }
    if let Some(tb) = seal_ctx.get("trailing_bytes") {
        if tb.kind != Kind::String || !tb.str_val.is_empty() {
            return Err(reject(REASON_CONTINUATION, "non-empty trailing_bytes"));
        }
    }
    if seal_ctx
        .get("source_write_fenced")
        .is_some_and(|swf| swf.kind == Kind::Bool && swf.bool_val)
        && (source_journal.len() as i64) != cut_seq
    {
        return Err(reject(
            REASON_CONTINUATION,
            "source_write_fenced but journal continues past cut_seq",
        ));
    }
    let sm_dig = source_manifest(&prefix)?;
    let eff_dig = str_of(seal, "effective_restriction_manifest_digest").unwrap_or("");
    if sm_dig != eff_dig {
        return Err(reject(
            REASON_CONTINUATION,
            "effective_restriction_manifest_digest mismatch",
        ));
    }
    let Some(anc_seals) = seal.get("ancestor_seals").filter(|a| a.kind == Kind::Array) else {
        return Err(reject(
            REASON_CONTINUATION,
            "ancestor_seals is not an array",
        ));
    };
    let mut jcs_anc = Vec::with_capacity(anc_seals.elems.len());
    let mut seen_keys = HashSet::new();
    for m in &anc_seals.elems {
        let s =
            jcs_string(m).map_err(|_| reject(REASON_CONTINUATION, "ancestor_seal JCS failed"))?;
        jcs_anc.push(s);
        let sk = StreamKey {
            capability: str_of(m, "capability").unwrap_or("").to_owned(),
            stream: str_of(m, "stream").unwrap_or("").to_owned(),
        };
        if !seen_keys.insert(sk) {
            return Err(reject(
                REASON_CONTINUATION,
                "duplicate ancestor_seal stream",
            ));
        }
    }
    if !jcs_anc.windows(2).all(|w| w[0] <= w[1]) {
        return Err(reject(REASON_CONTINUATION, "ancestor_seals not JCS-sorted"));
    }
    Ok(prefix)
}

fn check_sealed_intermediate_journal(
    journal: &[Node],
    anc_seal: Option<&Node>,
    window_ms: i64,
) -> Result<bool, Reject> {
    if journal.is_empty() {
        return Err(reject(REASON_CONTINUATION, "empty intermediate journal"));
    }
    let family = int_of(&journal[0], "v")
        .map_err(|_| reject(REASON_CONTINUATION, "intermediate[0].v invalid"))?;
    let schema_name = match family {
        0 => "v0/journal-entry.schema.json",
        1 => "v1/journal-entry.schema.json",
        _ => {
            return Err(reject(
                REASON_CONTINUATION,
                format!("unsupported family {family}"),
            ))
        }
    };
    for e in journal {
        let ev = int_of(e, "v")
            .map_err(|_| reject(REASON_CONTINUATION, "intermediate family mismatch"))?;
        if ev != family {
            return Err(reject(REASON_CONTINUATION, "intermediate family mismatch"));
        }
        shape::validate(schema_name, e)
            .map_err(|_| reject(REASON_CONTINUATION, "intermediate entry failed shape"))?;
    }
    check_journal_source(journal)?;
    let Some(continues) = journal[0]
        .get("continues")
        .filter(|c| c.kind == Kind::Object)
    else {
        return Err(reject(
            REASON_CONTINUATION,
            "intermediate journal missing continues",
        ));
    };
    let cont_cap = str_of(continues, "capability").unwrap_or("");
    let cont_stream = str_of(continues, "stream").unwrap_or("");
    let cont_cut_seq = int_of(continues, "cut_seq").unwrap_or(0);
    let cont_cut_dig = str_of(continues, "cut_digest").unwrap_or("");
    if let Some(anc_seal) = anc_seal {
        let anc_cap = str_of(anc_seal, "capability").unwrap_or("");
        let anc_stream = str_of(anc_seal, "stream").unwrap_or("");
        let anc_cut_seq = int_of(anc_seal, "cut_seq").unwrap_or(0);
        let anc_cut_dig = str_of(anc_seal, "cut_digest").unwrap_or("");
        if cont_cap != anc_cap || cont_stream != anc_stream || cont_cut_seq > anc_cut_seq {
            return Err(reject(
                REASON_CONTINUATION,
                "intermediate continues does not match ancestor seal",
            ));
        }
        if cont_cut_seq == anc_cut_seq && cont_cut_dig != anc_cut_dig {
            return Err(reject(
                REASON_CONTINUATION,
                "intermediate continues cut_digest mismatch",
            ));
        }
    }
    if family == 0 {
        return Ok(true);
    }
    let mut st = State::new(&Node::int(window_ms))
        .map_err(|_| reject(REASON_CONTINUATION, "window invalid"))?;
    let mut latest_rev: Option<&Node> = None;
    let mut imports_seq: Vec<i64> = Vec::new();
    let mut restricted_seq: Vec<i64> = Vec::new();

    for (idx, e) in journal.iter().enumerate() {
        let at_str = str_of(e, "at").map_err(|_| reject(REASON_CONTINUATION, "missing at"))?;
        let at = instant_of(at_str, "intermediate.at")
            .map_err(|_| reject(REASON_CONTINUATION, "invalid at"))?;
        if idx > 0 {
            let prev_at_str = str_of(&journal[idx - 1], "at").unwrap_or("");
            if let Ok(prev_at) = parse_instant(prev_at_str) {
                if at < prev_at {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "backwards time in intermediate journal",
                    ));
                }
            }
        }
        if let Some(rec) = e.get("record") {
            let rv = int_of(rec, "v")
                .map_err(|_| reject(REASON_CONTINUATION, "intermediate record.v != 1"))?;
            if rv != 1 {
                return Err(reject(REASON_CONTINUATION, "intermediate record.v != 1"));
            }
            if let Some(pa) = rec.get("produced_at") {
                let ps = str_of(pa, "instant")
                    .map_err(|_| reject(REASON_CONTINUATION, "invalid produced_at"))?;
                instant_of(ps, "produced_at.instant")
                    .map_err(|_| reject(REASON_CONTINUATION, "invalid produced_at.instant"))?;
            }
        }
        if let Some(req) = e.get("request") {
            let obs = str_of(req, "observed_at")
                .map_err(|_| reject(REASON_CONTINUATION, "invalid observed_at"))?;
            instant_of(obs, "observed_at")
                .map_err(|_| reject(REASON_CONTINUATION, "invalid observed_at"))?;
        }
        let typ = str_of(e, "type").unwrap_or("");
        let seq = int_of(e, "seq").unwrap_or(0);
        match typ {
            "stream_opened" => {
                st.stream = str_of(e, "stream").unwrap_or("").to_owned();
                st.failure_model = str_of(e, "failure_model").unwrap_or("").to_owned();
                st.continues = Some(continues.clone());
            }
            "appended" | "revised" => {
                let p = pin_of(e, "intermediate").map_err(|_| {
                    reject(
                        REASON_CONTINUATION,
                        "retired record in intermediate journal",
                    )
                })?;
                if st.retired.contains(&p.record_id) {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "retired record in intermediate journal",
                    ));
                }
                if present(e, "imported_from") {
                    let Some(imp) = e.get("imported_from") else {
                        return Err(reject(
                            REASON_CONTINUATION,
                            "intermediate imported_from mismatch",
                        ));
                    };
                    let ic = str_of(imp, "capability").unwrap_or("");
                    let ip = pin_from_node(imp.get("pin"), "imported_from.pin").map_err(|_| {
                        reject(REASON_CONTINUATION, "intermediate imported_from mismatch")
                    })?;
                    if ic != cont_cap || ip.stream != cont_stream {
                        return Err(reject(
                            REASON_CONTINUATION,
                            "intermediate imported_from mismatch",
                        ));
                    }
                    imports_seq.push(seq);
                }
                if let Some(rec) = e.get("record") {
                    st.records.insert(p, rec.clone());
                }
            }
            "tombstoned" | "untombstoned" => {
                let Some(r) = e.get("request") else {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "intermediate request_digest mismatch",
                    ));
                };
                let rd = str_of(e, "request_digest").unwrap_or("");
                let got_dig = record_digest(r).map_err(|_| {
                    reject(REASON_CONTINUATION, "intermediate request_digest mismatch")
                })?;
                if rd != got_dig {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "intermediate request_digest mismatch",
                    ));
                }
                let act = str_of(r, "action").unwrap_or("");
                let want_typ = if act == "tombstone" {
                    "tombstoned"
                } else {
                    "untombstoned"
                };
                if typ != want_typ {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "intermediate operation_type mismatch",
                    ));
                }
                let reason = st
                    .refusal(r, at)
                    .map_err(|_| reject(REASON_CONTINUATION, "intermediate protection refused"))?;
                if !reason.is_empty() {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "intermediate protection refused",
                    ));
                }
                st.apply(r, seq)
                    .map_err(|_| reject(REASON_CONTINUATION, "intermediate apply failed"))?;
                restricted_seq.push(seq);
            }
            "retired" => {
                let rid = str_of(e, "record_id").unwrap_or("").to_owned();
                if !st.has_record_id(&rid) {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "intermediate retired target not found",
                    ));
                }
                if present(e, "idempotency_key") {
                    let r = retirement_request(e);
                    let rd = str_of(e, "request_digest").unwrap_or("");
                    let got_dig = record_digest(&r).map_err(|_| {
                        reject(
                            REASON_CONTINUATION,
                            "intermediate retirement digest mismatch",
                        )
                    })?;
                    if rd != got_dig {
                        return Err(reject(
                            REASON_CONTINUATION,
                            "intermediate retirement digest mismatch",
                        ));
                    }
                }
                st.retired.insert(rid);
                restricted_seq.push(seq);
            }
            "restrictions_reviewed" => {
                let Some(src) = e.get("source") else {
                    return Err(reject(REASON_CONTINUATION, "intermediate review invalid"));
                };
                let sc = str_of(src, "capability").unwrap_or("");
                let ss = str_of(src, "stream").unwrap_or("");
                let s_cut_seq = int_of(src, "cut_seq").unwrap_or(0);
                let s_cut_dig = str_of(src, "cut_digest").unwrap_or("");
                let grp = int_of(e, "group").unwrap_or(0);
                let gsz = int_of(e, "group_size").unwrap_or(0);
                let d_cut_seq = int_of(e, "destination_cut_seq").unwrap_or(0);
                let am_dig = applied_manifest(&journal[..idx])?;
                let want_app_dig = str_of(e, "destination_applied_state_digest").unwrap_or("");
                if sc != cont_cap
                    || ss != cont_stream
                    || grp != seq
                    || gsz != 1
                    || d_cut_seq != seq - 1
                    || s_cut_seq < cont_cut_seq
                    || am_dig != want_app_dig
                {
                    return Err(reject(REASON_CONTINUATION, "intermediate review invalid"));
                }
                if let Some(anc_seal) = anc_seal {
                    let anc_cut_seq = int_of(anc_seal, "cut_seq").unwrap_or(0);
                    let anc_cut_dig = str_of(anc_seal, "cut_digest").unwrap_or("");
                    let anc_eff_dig =
                        str_of(anc_seal, "effective_restriction_manifest_digest").unwrap_or("");
                    let rev_src_dig = str_of(e, "source_state_digest").unwrap_or("");
                    if s_cut_seq != anc_cut_seq
                        || s_cut_dig != anc_cut_dig
                        || rev_src_dig != anc_eff_dig
                    {
                        return Err(reject(
                            REASON_CONTINUATION,
                            "intermediate review does not match ancestor seal",
                        ));
                    }
                }
                latest_rev = Some(e);
            }
            _ => {}
        }
    }
    let Some(latest_rev) = latest_rev else {
        return Ok(false);
    };
    let after = int_of(latest_rev, "seq").unwrap_or(0);
    if imports_seq.iter().any(|&sq| sq > after) || restricted_seq.iter().any(|&sq| sq > after) {
        return Ok(false);
    }
    Ok(true)
}

fn seal_establishes_finality(seal_ctx: &Node, ancestors_final: bool) -> bool {
    let ca = seal_ctx
        .get("closer_authenticated")
        .is_some_and(|n| n.kind == Kind::Bool && n.bool_val);
    let swf = seal_ctx
        .get("source_write_fenced")
        .is_some_and(|n| n.kind == Kind::Bool && n.bool_val);
    ca && swf && ancestors_final
}

struct AncestorWalk<'a> {
    top_anc_by_key: &'a HashMap<StreamKey, &'a Node>,
    ctx_by_key: &'a HashMap<StreamKey, &'a Node>,
    seal_by_key: &'a HashMap<StreamKey, Node>,
    anc_journal_uncurrent: &'a HashSet<StreamKey>,
    anc_journal_upstreams: &'a HashMap<StreamKey, StreamKey>,
    ancestors_final: bool,
    unobserved_anc_hold: bool,
    reachable_keys: HashSet<StreamKey>,
    canonical_edge_by_key: HashMap<StreamKey, EdgeTuple>,
}

impl<'a> AncestorWalk<'a> {
    fn bind_edge(&mut self, key: &StreamKey, edge: EdgeTuple) -> Result<(), Reject> {
        if let Some(prev) = self.canonical_edge_by_key.get(key) {
            if *prev != edge {
                return Err(reject(
                    REASON_CONTINUATION,
                    "conflicting ancestor seal edge",
                ));
            }
        } else {
            self.canonical_edge_by_key.insert(key.clone(), edge);
        }
        Ok(())
    }

    fn walk(&mut self, root_key: StreamKey, seal_key: StreamKey) -> Result<(), Reject> {
        enum Frame<'a> {
            Enter(StreamKey, Option<&'a Node>),
            Exit(StreamKey),
        }

        let mut visiting = HashSet::new();
        visiting.insert(seal_key);
        let mut finished = HashSet::new();
        let mut stack = vec![Frame::Enter(root_key, None)];

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Exit(key) => {
                    visiting.remove(&key);
                    finished.insert(key);
                }
                Frame::Enter(key, expected_entry) => {
                    if visiting.contains(&key) {
                        return Err(reject(REASON_CONTINUATION, "cycle in ancestor seals"));
                    }
                    if let Some(ee) = expected_entry {
                        self.bind_edge(
                            &key,
                            EdgeTuple {
                                store: str_of(ee, "store").unwrap_or("").to_owned(),
                                capability: str_of(ee, "capability").unwrap_or("").to_owned(),
                                stream: str_of(ee, "stream").unwrap_or("").to_owned(),
                                cut_seq: int_of(ee, "cut_seq").unwrap_or(0),
                                seal_digest: str_of(ee, "seal_digest").unwrap_or("").to_owned(),
                            },
                        )?;
                    }
                    if finished.contains(&key) {
                        continue;
                    }
                    if visiting.len() > MAX_ANCESTOR_SEAL_DEPTH {
                        return Err(Reject::local_limit(format!(
                            "ancestor seal depth exceeds {MAX_ANCESTOR_SEAL_DEPTH}"
                        )));
                    }
                    self.reachable_keys.insert(key.clone());
                    if let Some(&top_e) = self.top_anc_by_key.get(&key) {
                        self.bind_edge(
                            &key,
                            EdgeTuple {
                                store: str_of(top_e, "store").unwrap_or("").to_owned(),
                                capability: str_of(top_e, "capability").unwrap_or("").to_owned(),
                                stream: str_of(top_e, "stream").unwrap_or("").to_owned(),
                                cut_seq: int_of(top_e, "cut_seq").unwrap_or(0),
                                seal_digest: str_of(top_e, "seal_digest").unwrap_or("").to_owned(),
                            },
                        )?;
                    } else {
                        self.ancestors_final = false;
                        self.unobserved_anc_hold = true;
                    }
                    let Some(&ac) = self.ctx_by_key.get(&key) else {
                        self.ancestors_final = false;
                        self.unobserved_anc_hold = true;
                        finished.insert(key);
                        continue;
                    };
                    let ac_seal = &self.seal_by_key[&key];
                    let ac_dig = record_digest(ac_seal)?;
                    self.bind_edge(
                        &key,
                        EdgeTuple {
                            store: str_of(ac_seal, "store").unwrap_or("").to_owned(),
                            capability: str_of(ac_seal, "capability").unwrap_or("").to_owned(),
                            stream: str_of(ac_seal, "stream").unwrap_or("").to_owned(),
                            cut_seq: int_of(ac_seal, "cut_seq").unwrap_or(0),
                            seal_digest: ac_dig,
                        },
                    )?;
                    let ca = ac
                        .get("closer_authenticated")
                        .is_some_and(|n| n.kind == Kind::Bool && n.bool_val);
                    let swf = ac
                        .get("source_write_fenced")
                        .is_some_and(|n| n.kind == Kind::Bool && n.bool_val);
                    if !ca || !swf || self.anc_journal_uncurrent.contains(&key) {
                        self.ancestors_final = false;
                    }
                    let m_digest =
                        str_of(ac_seal, "effective_restriction_manifest_digest").unwrap_or("");
                    if let Some(m_doc) = ac.get("manifest") {
                        if m_doc
                            .get("holds")
                            .is_some_and(|holds| !holds.elems.is_empty())
                        {
                            self.unobserved_anc_hold = true;
                        }
                    } else if m_digest != EMPTY_MANIFEST_DIGEST {
                        self.unobserved_anc_hold = true;
                    }

                    visiting.insert(key.clone());
                    stack.push(Frame::Exit(key.clone()));

                    let mut children: Vec<(StreamKey, Option<&Node>)> = Vec::new();
                    let mut sub_keys_present = HashSet::new();
                    if let Some(anc_seals) = ac_seal.get("ancestor_seals") {
                        for sub_e in &anc_seals.elems {
                            let sub_k = StreamKey {
                                capability: str_of(sub_e, "capability").unwrap_or("").to_owned(),
                                stream: str_of(sub_e, "stream").unwrap_or("").to_owned(),
                            };
                            sub_keys_present.insert(sub_k.clone());
                            children.push((sub_k, Some(sub_e)));
                        }
                    }
                    if let Some(up_k) = self.anc_journal_upstreams.get(&key) {
                        if !sub_keys_present.contains(up_k) {
                            children.push((up_k.clone(), None));
                        }
                    }
                    for (child_k, child_entry) in children.into_iter().rev() {
                        stack.push(Frame::Enter(child_k, child_entry));
                    }
                }
            }
        }
        Ok(())
    }
}

fn evaluate_seal_context(
    seal_ctx: &Node,
    source_journal: &[Node],
    window_ms: i64,
    observed_upstream: bool,
    check_top_seal: bool,
) -> Result<(SealFinality, bool, Vec<Node>), Reject> {
    let seal = validate_seal_ctx_envelope(seal_ctx, check_top_seal)?;
    if let Some(m_doc) = seal_ctx.get("manifest") {
        let eff_dig = str_of(&seal, "effective_restriction_manifest_digest").unwrap_or("");
        verify_manifest_preimage(m_doc, eff_dig)?;
    }

    if source_journal.is_empty() {
        return Err(reject(REASON_CONTINUATION, "empty source journal"));
    }
    let is_cont = source_journal[0].get("continues").is_some();
    let seal_key = StreamKey {
        capability: str_of(&seal, "capability").unwrap_or("").to_owned(),
        stream: str_of(&seal, "stream").unwrap_or("").to_owned(),
    };

    struct AncJournalInfo<'a> {
        ac: &'a Node,
        seal: Node,
        journal: Vec<Node>,
    }
    let mut ctx_by_key: HashMap<StreamKey, &Node> = HashMap::new();
    let mut seal_by_key: HashMap<StreamKey, Node> = HashMap::new();
    let mut anc_journals_by_key: HashMap<StreamKey, AncJournalInfo<'_>> = HashMap::new();

    let anc_ctxs: &[Node] = match seal_ctx.get("ancestor_seal_contexts") {
        None => &[],
        Some(ac_node) if ac_node.kind == Kind::Array => &ac_node.elems,
        Some(_) => {
            return Err(reject(
                REASON_CONTINUATION,
                "ancestor_seal_contexts is not an array",
            ))
        }
    };

    for ac in anc_ctxs {
        let ac_seal = validate_seal_ctx_envelope(ac, true)?;
        let ac_v = int_of(&ac_seal, "v")
            .map_err(|_| reject(REASON_CONTINUATION, "ancestor seal.v != 1"))?;
        if ac_v != 1 {
            return Err(reject(REASON_CONTINUATION, "ancestor seal.v != 1"));
        }
        let ac_store = str_of(&ac_seal, "store")
            .map_err(|_| reject(REASON_CONTINUATION, "ancestor seal.store invalid"))?;
        let ac_exp_store = str_of(ac, "expected_store")
            .map_err(|_| reject(REASON_CONTINUATION, "ancestor seal.store != expected_store"))?;
        if ac_store != ac_exp_store {
            return Err(reject(
                REASON_CONTINUATION,
                "ancestor seal.store != expected_store",
            ));
        }
        if !nodes_equal_jcs(
            ac_seal.get("trust_profile"),
            ac.get("accepted_trust_profile"),
        ) {
            return Err(reject(
                REASON_CONTINUATION,
                "ancestor seal.trust_profile != accepted_trust_profile",
            ));
        }
        if let Some(tb) = ac.get("trailing_bytes") {
            if tb.kind != Kind::String || !tb.str_val.is_empty() {
                return Err(reject(
                    REASON_CONTINUATION,
                    "ancestor non-empty trailing_bytes",
                ));
            }
        }
        let Some(ac_anc_seals) = ac_seal
            .get("ancestor_seals")
            .filter(|a| a.kind == Kind::Array)
        else {
            return Err(reject(
                REASON_CONTINUATION,
                "ancestor_seals is not an array",
            ));
        };
        let mut ac_jcs = Vec::with_capacity(ac_anc_seals.elems.len());
        let mut ac_jcs_set = HashSet::with_capacity(ac_anc_seals.elems.len());
        for m in &ac_anc_seals.elems {
            let s = jcs_string(m)?;
            ac_jcs_set.insert(s.clone());
            ac_jcs.push(s);
        }
        if !ac_jcs.windows(2).all(|w| w[0] <= w[1]) || ac_jcs_set.len() != ac_jcs.len() {
            return Err(reject(
                REASON_CONTINUATION,
                "ancestor_seals not sorted or has duplicates",
            ));
        }
        let ac_key = StreamKey {
            capability: str_of(&ac_seal, "capability").unwrap_or("").to_owned(),
            stream: str_of(&ac_seal, "stream").unwrap_or("").to_owned(),
        };
        if ac_key == seal_key || ctx_by_key.contains_key(&ac_key) {
            return Err(reject(
                REASON_CONTINUATION,
                "duplicate or self ancestor_seal_context",
            ));
        }
        let mut sub_keys = HashSet::new();
        for m in &ac_anc_seals.elems {
            let sk = StreamKey {
                capability: str_of(m, "capability").unwrap_or("").to_owned(),
                stream: str_of(m, "stream").unwrap_or("").to_owned(),
            };
            if sk == ac_key || !sub_keys.insert(sk) {
                return Err(reject(
                    REASON_CONTINUATION,
                    "invalid sub-key in ancestor_seals",
                ));
            }
        }
        if let Some(m_doc) = ac.get("manifest") {
            let eff_dig = str_of(&ac_seal, "effective_restriction_manifest_digest").unwrap_or("");
            verify_manifest_preimage(m_doc, eff_dig)?;
        }
        if let Some(j_spec) = ac.get("raw_journal").or_else(|| ac.get("journal")) {
            let aj = parse_source_spec(j_spec)?;
            anc_journals_by_key.insert(
                ac_key.clone(),
                AncJournalInfo {
                    ac,
                    seal: ac_seal.clone(),
                    journal: aj,
                },
            );
        }
        ctx_by_key.insert(ac_key.clone(), ac);
        seal_by_key.insert(ac_key, ac_seal);
    }

    let mut anc_journal_uncurrent: HashSet<StreamKey> = HashSet::new();
    let mut anc_journal_upstreams: HashMap<StreamKey, StreamKey> = HashMap::new();
    for (ac_key, info) in &anc_journals_by_key {
        let aj = &info.journal;
        let ac_seal = &info.seal;
        if aj[0].get("continues").is_none() {
            observed(aj, window_ms, Vec::new(), None, false)?;
            verify_seal_against_journal(info.ac, ac_seal, aj)?;
            if ac_seal
                .get("ancestor_seals")
                .is_some_and(|a| !a.elems.is_empty())
            {
                return Err(reject(
                    REASON_CONTINUATION,
                    "non-continuation ancestor has ancestor_seals",
                ));
            }
        } else {
            let aj_prefix = verify_seal_against_journal(info.ac, ac_seal, aj)?;
            let (_, _, aj_rev) = restriction_state(&aj_prefix)?;
            let aj_up_key = if let Some(ref rev) = aj_rev {
                let src = rev.get("source");
                StreamKey {
                    capability: src
                        .and_then(|s| str_of(s, "capability").ok())
                        .unwrap_or("")
                        .to_owned(),
                    stream: src
                        .and_then(|s| str_of(s, "stream").ok())
                        .unwrap_or("")
                        .to_owned(),
                }
            } else {
                let cont = aj_prefix[0].get("continues");
                StreamKey {
                    capability: cont
                        .and_then(|c| str_of(c, "capability").ok())
                        .unwrap_or("")
                        .to_owned(),
                    stream: cont
                        .and_then(|c| str_of(c, "stream").ok())
                        .unwrap_or("")
                        .to_owned(),
                }
            };
            anc_journal_upstreams.insert(ac_key.clone(), aj_up_key.clone());
            let up_seal = seal_by_key.get(&aj_up_key);
            let aj_cur = check_sealed_intermediate_journal(aj, up_seal, window_ms)?;
            let has_up_in_seal = ac_seal.get("ancestor_seals").is_some_and(|a| {
                a.elems.iter().any(|m| {
                    StreamKey {
                        capability: str_of(m, "capability").unwrap_or("").to_owned(),
                        stream: str_of(m, "stream").unwrap_or("").to_owned(),
                    } == aj_up_key
                })
            });
            if !aj_cur || !has_up_in_seal {
                anc_journal_uncurrent.insert(ac_key.clone());
            }
        }
    }

    if !is_cont {
        if !observed_upstream {
            observed(source_journal, window_ms, Vec::new(), None, false)?;
        }
        let prefix = verify_seal_against_journal(seal_ctx, &seal, source_journal)?;
        if seal
            .get("ancestor_seals")
            .is_some_and(|a| !a.elems.is_empty())
            || !anc_ctxs.is_empty()
        {
            return Err(reject(
                REASON_CONTINUATION,
                "non-continuation source seal has ancestors",
            ));
        }
        let fin = if seal_establishes_finality(seal_ctx, true) {
            SealFinality::True
        } else {
            SealFinality::False
        };
        return Ok((fin, false, prefix));
    }

    let prefix = verify_seal_against_journal(seal_ctx, &seal, source_journal)?;
    let mut top_anc_by_key: HashMap<StreamKey, &Node> = HashMap::new();
    if let Some(anc_seals) = seal.get("ancestor_seals") {
        for entry in &anc_seals.elems {
            let key = StreamKey {
                capability: str_of(entry, "capability").unwrap_or("").to_owned(),
                stream: str_of(entry, "stream").unwrap_or("").to_owned(),
            };
            if key == seal_key {
                return Err(reject(REASON_CONTINUATION, "self key in ancestor_seals"));
            }
            top_anc_by_key.insert(key.clone(), entry);
            if let Some(ac_seal) = seal_by_key.get(&key) {
                let ac_dig = record_digest(ac_seal)?;
                let e_seal_dig = str_of(entry, "seal_digest").unwrap_or("");
                let e_store = str_of(entry, "store").unwrap_or("");
                let e_cut_seq = int_of(entry, "cut_seq").unwrap_or(0);
                let ac_store = str_of(ac_seal, "store").unwrap_or("");
                let ac_cut_seq = int_of(ac_seal, "cut_seq").unwrap_or(0);
                if ac_dig != e_seal_dig || ac_store != e_store || ac_cut_seq != e_cut_seq {
                    return Err(reject(REASON_CONTINUATION, "ancestor_seal entry mismatch"));
                }
            }
        }
    }

    let (_, _, mid_rev) = restriction_state(&prefix)?;
    let needed_key = if let Some(ref rev) = mid_rev {
        let src = rev.get("source");
        StreamKey {
            capability: src
                .and_then(|s| str_of(s, "capability").ok())
                .unwrap_or("")
                .to_owned(),
            stream: src
                .and_then(|s| str_of(s, "stream").ok())
                .unwrap_or("")
                .to_owned(),
        }
    } else {
        let cont = prefix[0].get("continues");
        StreamKey {
            capability: cont
                .and_then(|c| str_of(c, "capability").ok())
                .unwrap_or("")
                .to_owned(),
            stream: cont
                .and_then(|c| str_of(c, "stream").ok())
                .unwrap_or("")
                .to_owned(),
        }
    };
    let matching_seal = seal_by_key.get(&needed_key);
    let mid_current = check_sealed_intermediate_journal(source_journal, matching_seal, window_ms)?;

    let mut walker = AncestorWalk {
        top_anc_by_key: &top_anc_by_key,
        ctx_by_key: &ctx_by_key,
        seal_by_key: &seal_by_key,
        anc_journal_uncurrent: &anc_journal_uncurrent,
        anc_journal_upstreams: &anc_journal_upstreams,
        ancestors_final: true,
        unobserved_anc_hold: false,
        reachable_keys: HashSet::new(),
        canonical_edge_by_key: HashMap::new(),
    };
    walker.walk(needed_key, seal_key)?;

    for k in top_anc_by_key.keys() {
        if !walker.reachable_keys.contains(k) {
            return Err(reject(
                REASON_CONTINUATION,
                "unreachable entry in ancestor_seals",
            ));
        }
    }
    let is_final = seal_establishes_finality(seal_ctx, walker.ancestors_final);
    let fin = if !mid_current && is_final {
        SealFinality::UncurrentFinal
    } else if is_final {
        SealFinality::True
    } else {
        SealFinality::False
    };
    Ok((fin, walker.unobserved_anc_hold, prefix))
}

impl State {
    pub(super) fn apply_case_source_seal(&mut self, seal_ctx: &Node) -> Result<(), Reject> {
        let observed_up = self.upstream.is_some() || self.upstream_unobserved;
        let (finality, anc_hold, prefix) =
            evaluate_seal_context(seal_ctx, &self.source, self.window, observed_up, true)?;
        match finality {
            SealFinality::UncurrentFinal => {
                self.source = prefix;
                self.upstream = None;
                self.upstream_unobserved = false;
                self.upstream_uncurrent_sealed = true;
                self.source_seal_final = false;
                self.sealed_ancestor_hold = anc_hold;
            }
            SealFinality::True => {
                self.upstream = None;
                self.upstream_unobserved = false;
                self.upstream_uncurrent_sealed = false;
                self.source_seal_final = true;
                self.sealed_ancestor_hold = anc_hold;
            }
            SealFinality::False => {
                self.upstream_uncurrent_sealed = false;
                self.source_seal_final = false;
                self.sealed_ancestor_hold = false;
                if seal_ctx
                    .get("live_source_unobservable")
                    .is_some_and(|lsu| lsu.kind == Kind::Bool && lsu.bool_val)
                {
                    self.upstream = None;
                    self.upstream_unobserved = true;
                }
            }
        }
        Ok(())
    }

    /// Evaluates a `verify_seal` step context.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn verify_seal_step(&self, step_ctx: &Node) -> Result<Node, Reject> {
        let seal = validate_seal_ctx_envelope(step_ctx, true)?;
        let j_spec = step_ctx
            .get("raw_journal")
            .or_else(|| step_ctx.get("journal"))
            .ok_or_else(|| reject(REASON_CONTINUATION, "invalid source journal container"))?;
        let journal = parse_source_spec(j_spec)?;
        let obs_up = journal[0].get("continues").is_some();
        let (finality, _, _) =
            evaluate_seal_context(step_ctx, &journal, self.window, obs_up, false)?;
        let eff_dig = str_of(&seal, "effective_restriction_manifest_digest").unwrap_or("");
        if let Some(exp_m) = step_ctx.get("expected_manifest") {
            if let Some(exp_jcs) = step_ctx.get("expected_manifest_jcs") {
                if exp_jcs.kind != Kind::String {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "expected_manifest_jcs is not a string",
                    ));
                }
                let got_jcs = jcs_string(exp_m)
                    .map_err(|_| reject(REASON_CONTINUATION, "expected_manifest_jcs mismatch"))?;
                if got_jcs != exp_jcs.str_val {
                    return Err(reject(
                        REASON_CONTINUATION,
                        "expected_manifest_jcs mismatch",
                    ));
                }
            }
            let got_dig = record_digest(exp_m)
                .map_err(|_| reject(REASON_CONTINUATION, "expected_manifest digest mismatch"))?;
            if got_dig != eff_dig {
                return Err(reject(
                    REASON_CONTINUATION,
                    "expected_manifest digest mismatch",
                ));
            }
        }
        let is_final = finality == SealFinality::True;
        Ok(Node::object(vec![
            member("outcome", str_node("seal_verified")),
            member("final", Node::boolean(is_final)),
            member("effective_restriction_manifest_digest", str_node(eff_dig)),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{SourceInput, REASON_RESTRICTIONS_PENDING};
    use crate::wire::{KIND_JOURNAL_ENTRY, REASON_LOCAL_LIMIT};

    fn parse_entry(raw: &str) -> Node {
        wire::ingest(raw.as_bytes(), KIND_JOURNAL_ENTRY).expect("valid journal entry")
    }

    fn make_source_and_dest_journals() -> (Vec<Node>, Vec<Node>, Node) {
        let s1 = parse_entry(
            r#"{"v":1,"seq":1,"group":1,"group_size":1,"stream":"src.1","type":"stream_opened","at":"2026-10-01T00:00:00.000000Z","mode":"revisioned","failure_model":"survives_power_loss"}"#,
        );
        let rec = wire::ingest(
            br#"{"v":1,"stream":"src.1","record_id":"r1","revision":1,"payload_contract":"contract: example/v0","payload":{"x":1},"provenance":{"actor_kind":"process","actor":"t"},"classification":{"retention":"standard","sensitivity":"0-public"}}"#,
            "record",
        )
        .expect("record");
        let rec_dig = record_digest(&rec).expect("rec digest");
        let s2 = parse_entry(&format!(
            r#"{{"v":1,"seq":2,"group":2,"group_size":1,"stream":"src.1","type":"appended","at":"2026-10-01T00:00:01.000000Z","record":{},"digest":"{rec_dig}","idempotency_key":"k1"}}"#,
            String::from_utf8(wire::encode(&rec)).unwrap()
        ));
        let s3 = parse_entry(
            r#"{"v":1,"seq":3,"group":3,"group_size":1,"stream":"src.1","type":"retired","at":"2026-10-01T00:00:02.000000Z","record_id":"r1","reason":"withdrawn"}"#,
        );
        let src_cut2_dig = slice_digest(&[s1.clone(), s2.clone()]).expect("cut2 digest");
        let src_m2_dig = source_manifest(&[s1.clone(), s2.clone()]).expect("m2 digest");
        let src_all = vec![s1, s2, s3];
        let src_cut3_dig = slice_digest(&src_all).expect("cut3 digest");
        let src_m3_dig = source_manifest(&src_all).expect("m3 digest");
        assert_ne!(src_m2_dig, src_m3_dig, "retirement must change manifest");

        let d1 = parse_entry(&format!(
            r#"{{"v":1,"seq":1,"group":1,"group_size":1,"stream":"dst.1","type":"stream_opened","at":"2026-10-01T00:01:00.000000Z","mode":"revisioned","failure_model":"survives_power_loss","continues":{{"capability":"contract: durable-record/v1","stream":"src.1","cut_seq":2,"cut_digest":"{src_cut2_dig}"}}}}"#
        ));
        let app_dig = applied_manifest(std::slice::from_ref(&d1)).expect("applied manifest");
        let d2 = parse_entry(&format!(
            r#"{{"v":1,"seq":2,"group":2,"group_size":1,"stream":"dst.1","type":"restrictions_reviewed","at":"2026-10-01T00:01:01.000000Z","source":{{"capability":"contract: durable-record/v1","stream":"src.1","cut_seq":2,"cut_digest":"{src_cut2_dig}"}},"source_state_digest":"{src_m2_dig}","destination_cut_seq":1,"destination_applied_state_digest":"{app_dig}","provenance":{{"actor_kind":"process","actor":"t"}},"authorization":{{"ref":"a1","digest":"sha256:{}"}}}}"#,
            "1".repeat(64)
        ));

        let seal_ctx = wire::ingest(
            format!(
                r#"{{"seal":{{"v":1,"store":"st1","capability":"contract: durable-record/v1","stream":"src.1","cut_seq":3,"cut_digest":"{src_cut3_dig}","effective_restriction_manifest_digest":"{src_m3_dig}","ancestor_seals":[],"trust_profile":{{"id":"recordprims-fs","version":"v2"}},"sealed_at":"2026-10-01T00:00:03.000000Z","provenance":{{"actor_kind":"process","actor":"t"}},"authorization":{{"ref":"a2","digest":"sha256:{}"}}}},"expected_store":"st1","accepted_trust_profile":{{"id":"recordprims-fs","version":"v2"}},"closer_authenticated":true,"source_write_fenced":true}}"#,
                "2".repeat(64)
            )
            .as_bytes(),
            "seal_context",
        )
        .expect("seal context");

        (src_all, vec![d1, d2], seal_ctx)
    }

    #[test]
    fn final_seal_does_not_bypass_stale_source_manifest_review() {
        let (src_all, dst_all, seal_ctx) = make_source_and_dest_journals();
        let src_m3_dig = source_manifest(&src_all).expect("m3 digest");

        let mut st = State::new(&Node::int(60_000)).expect("state");
        st.set_source_chain(SourceInput {
            source_journal: Some(Node::array(src_all)),
            source_seal: Some(seal_ctx),
            ..Default::default()
        })
        .expect("source chain with final seal");
        assert!(st.source_seal_final);

        for e in dst_all {
            st.ingest(e).expect("ingest dest");
        }
        assert!(
            !st.review_current().expect("review_current"),
            "destination reviewed cut_seq=2, not the final sealed cut_seq=3 manifest"
        );

        let use_req = wire::ingest(
            format!(
                r#"{{"stream":"dst.1","purpose":"export","protection_state":"verified","protection_cut":2,"current_cut":2,"inherited_block":false,"selection":[],"omitted":[],"closure":"metadata_only","bodies":[],"source_state_digest":"{src_m3_dig}"}}"#
            )
            .as_bytes(),
            "export_request",
        )
        .expect("use req");
        let res = st.use_request(&use_req).expect("use_request");
        assert_eq!(str_of(&res, "outcome").unwrap(), "refused");
        assert_eq!(str_of(&res, "reason").unwrap(), REASON_RESTRICTIONS_PENDING);
    }

    #[test]
    fn set_source_chain_resets_prior_seal_flags() {
        let (src_all, _, seal_ctx) = make_source_and_dest_journals();
        let mut st = State::new(&Node::int(60_000)).expect("state");
        st.set_source_chain(SourceInput {
            source_journal: Some(Node::array(src_all.clone())),
            source_seal: Some(seal_ctx),
            ..Default::default()
        })
        .expect("initial sealed chain");
        assert!(st.source_seal_final);

        st.set_source_chain(SourceInput {
            source_journal: Some(Node::array(src_all)),
            source_seal: None,
            ..Default::default()
        })
        .expect("unsealed chain");
        assert!(!st.source_seal_final);
        assert!(!st.upstream_uncurrent_sealed);
        assert!(!st.sealed_ancestor_hold);
    }

    #[test]
    fn ancestor_seal_missing_store_is_rejected_even_with_empty_expected_store() {
        let raw_seal = format!(
            r#"{{"v":1,"store":"st1","capability":"contract: durable-record/v1","stream":"anc.1","cut_seq":1,"cut_digest":"sha256:{0}","effective_restriction_manifest_digest":"{EMPTY_MANIFEST_DIGEST}","ancestor_seals":[],"trust_profile":{{"id":"recordprims-fs","version":"v2"}},"sealed_at":"2026-10-01T00:00:00.000000Z","provenance":{{"actor_kind":"process","actor":"t"}},"authorization":{{"ref":"a1","digest":"sha256:{1}"}}}}"#,
            "a".repeat(64),
            "b".repeat(64)
        );
        let malformed_seal = wire::parse_json(
            format!(
                r#"{{"v":1,"capability":"contract: durable-record/v1","stream":"anc.1","cut_seq":1,"cut_digest":"sha256:{0}","effective_restriction_manifest_digest":"{EMPTY_MANIFEST_DIGEST}","ancestor_seals":[],"trust_profile":{{"id":"recordprims-fs","version":"v2"}},"sealed_at":"2026-10-01T00:00:00.000000Z"}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .expect("malformed seal");
        let ac = Node::object(vec![
            member("seal", malformed_seal),
            member("raw_seal", str_node(&raw_seal)),
            member("expected_store", str_node("")),
            member(
                "accepted_trust_profile",
                Node::object(vec![
                    member("id", str_node("recordprims-fs")),
                    member("version", str_node("v2")),
                ]),
            ),
        ]);
        let (src_all, _, mut seal_ctx) = make_source_and_dest_journals();
        seal_ctx
            .fields
            .push(member("ancestor_seal_contexts", Node::array(vec![ac])));
        let err = evaluate_seal_context(&seal_ctx, &src_all, 60_000, false, true)
            .expect_err("missing ac_seal.store must be refused");
        assert_eq!(err.reason, REASON_CONTINUATION);
    }

    fn synth_seal_node(stream: &str, anc_entries: Vec<Node>) -> Node {
        Node::object(vec![
            member("v", Node::int(1)),
            member("store", str_node("st1")),
            member("capability", str_node("contract: durable-record/v1")),
            member("stream", str_node(stream)),
            member("cut_seq", Node::int(1)),
            member(
                "cut_digest",
                str_node(&format!("sha256:{}", "a".repeat(64))),
            ),
            member(
                "effective_restriction_manifest_digest",
                str_node(EMPTY_MANIFEST_DIGEST),
            ),
            member("ancestor_seals", Node::array(anc_entries)),
        ])
    }

    fn synth_edge(stream: &str, seal_digest: &str) -> Node {
        Node::object(vec![
            member("store", str_node("st1")),
            member("capability", str_node("contract: durable-record/v1")),
            member("stream", str_node(stream)),
            member("cut_seq", Node::int(1)),
            member("seal_digest", str_node(seal_digest)),
        ])
    }

    fn synth_ctx() -> Node {
        Node::object(vec![
            member("closer_authenticated", Node::boolean(true)),
            member("source_write_fenced", Node::boolean(true)),
        ])
    }

    #[test]
    fn ancestor_walk_handles_dense_dag_linearly_and_catches_diamond_conflict() {
        // 30 layers x 2 nodes = 60 seals (~2^30 distinct paths without memoization).
        let layers = 30usize;
        let mut seal_by_key: HashMap<StreamKey, Node> = HashMap::new();
        let mut edge_by_key: HashMap<StreamKey, Node> = HashMap::new();
        let mut ctx_store: Vec<(StreamKey, Node)> = Vec::new();
        let cap = "contract: durable-record/v1";

        let mut next_layer: Vec<(StreamKey, Node)> = Vec::new();
        for layer in (0..layers).rev() {
            let mut cur_layer = Vec::new();
            for side in 0..2 {
                let sname = format!("dag.{layer}.{side}");
                let key = StreamKey {
                    capability: cap.to_owned(),
                    stream: sname.clone(),
                };
                let anc_entries: Vec<Node> = next_layer.iter().map(|(_, e)| e.clone()).collect();
                let seal = synth_seal_node(&sname, anc_entries);
                let dig = record_digest(&seal).expect("seal digest");
                let edge = synth_edge(&sname, &dig);
                seal_by_key.insert(key.clone(), seal);
                edge_by_key.insert(key.clone(), edge.clone());
                ctx_store.push((key.clone(), synth_ctx()));
                cur_layer.push((key, edge));
            }
            next_layer = cur_layer;
        }
        let root_key = StreamKey {
            capability: cap.to_owned(),
            stream: "dag.root".to_owned(),
        };
        let root_seal = synth_seal_node(
            "dag.root",
            next_layer.iter().map(|(_, e)| e.clone()).collect(),
        );
        let root_dig = record_digest(&root_seal).expect("root dig");
        let root_edge = synth_edge("dag.root", &root_dig);
        seal_by_key.insert(root_key.clone(), root_seal);
        edge_by_key.insert(root_key.clone(), root_edge);
        ctx_store.push((root_key.clone(), synth_ctx()));

        let ctx_by_key: HashMap<StreamKey, &Node> =
            ctx_store.iter().map(|(k, v)| (k.clone(), v)).collect();
        let top_anc_by_key: HashMap<StreamKey, &Node> =
            edge_by_key.iter().map(|(k, v)| (k.clone(), v)).collect();
        let empty_uncurrent = HashSet::new();
        let empty_upstreams = HashMap::new();

        let mut walker = AncestorWalk {
            top_anc_by_key: &top_anc_by_key,
            ctx_by_key: &ctx_by_key,
            seal_by_key: &seal_by_key,
            anc_journal_uncurrent: &empty_uncurrent,
            anc_journal_upstreams: &empty_upstreams,
            ancestors_final: true,
            unobserved_anc_hold: false,
            reachable_keys: HashSet::new(),
            canonical_edge_by_key: HashMap::new(),
        };
        walker
            .walk(
                root_key.clone(),
                StreamKey {
                    capability: cap.to_owned(),
                    stream: "top".to_owned(),
                },
            )
            .expect("dense DAG completes quickly");
        assert!(walker.ancestors_final);
        assert_eq!(walker.reachable_keys.len(), layers * 2 + 1);

        // Now corrupt one incoming edge on a shared diamond node (already finished via dag.0.0),
        // recomputing dag.0.1 and dag.root digests so dag.0.1 is reached cleanly and rejection
        // happens specifically on the conflicting edge into already-finished dag.1.0.
        let mut bad_seals = seal_by_key.clone();
        let mut bad_edges = edge_by_key.clone();
        let side1_key = StreamKey {
            capability: cap.to_owned(),
            stream: "dag.0.1".to_owned(),
        };
        let target_stream = "dag.1.0";
        let forged_edge = synth_edge(target_stream, &format!("sha256:{}", "f".repeat(64)));
        let new_s1_dig = {
            let s1_seal = bad_seals.get_mut(&side1_key).expect("dag.0.1");
            let anc_field = s1_seal
                .fields
                .iter_mut()
                .find(|f| f.name == "ancestor_seals")
                .unwrap();
            anc_field.value.elems[0] = forged_edge;
            record_digest(s1_seal).expect("recomputed dag.0.1 digest")
        };
        let new_s1_edge = synth_edge("dag.0.1", &new_s1_dig);
        bad_edges.insert(side1_key.clone(), new_s1_edge.clone());
        let new_root_dig = {
            let r_seal = bad_seals.get_mut(&root_key).expect("dag.root");
            let anc_field = r_seal
                .fields
                .iter_mut()
                .find(|f| f.name == "ancestor_seals")
                .unwrap();
            anc_field.value.elems[1] = new_s1_edge;
            record_digest(r_seal).expect("recomputed dag.root digest")
        };
        bad_edges.insert(root_key.clone(), synth_edge("dag.root", &new_root_dig));
        let bad_top_anc: HashMap<StreamKey, &Node> =
            bad_edges.iter().map(|(k, v)| (k.clone(), v)).collect();

        let mut bad_walker = AncestorWalk {
            top_anc_by_key: &bad_top_anc,
            ctx_by_key: &ctx_by_key,
            seal_by_key: &bad_seals,
            anc_journal_uncurrent: &empty_uncurrent,
            anc_journal_upstreams: &empty_upstreams,
            ancestors_final: true,
            unobserved_anc_hold: false,
            reachable_keys: HashSet::new(),
            canonical_edge_by_key: HashMap::new(),
        };
        let err = bad_walker
            .walk(
                root_key,
                StreamKey {
                    capability: cap.to_owned(),
                    stream: "top".to_owned(),
                },
            )
            .expect_err("conflicting edge into already-finished node must be rejected");
        assert_eq!(err.reason, REASON_CONTINUATION);
        assert!(
            bad_walker.reachable_keys.contains(&side1_key),
            "walk must enter dag.0.1 cleanly before failing on the conflicting edge to finished dag.1.0"
        );
        assert!(
            err.detail.contains("conflicting ancestor seal edge"),
            "unexpected error detail: {}",
            err.detail
        );
    }

    #[test]
    fn ancestor_walk_caps_deep_chain_without_stack_overflow() {
        let depth = MAX_ANCESTOR_SEAL_DEPTH + 100;
        let cap = "contract: durable-record/v1";
        let mut seal_by_key: HashMap<StreamKey, Node> = HashMap::new();
        let mut edge_by_key: HashMap<StreamKey, Node> = HashMap::new();
        let mut ctx_store: Vec<(StreamKey, Node)> = Vec::new();

        let mut prev_edge: Option<Node> = None;
        let mut head_key = StreamKey {
            capability: cap.to_owned(),
            stream: String::new(),
        };
        for i in (0..depth).rev() {
            let sname = format!("deep.{i}");
            let key = StreamKey {
                capability: cap.to_owned(),
                stream: sname.clone(),
            };
            let seal = synth_seal_node(&sname, prev_edge.into_iter().collect());
            let dig = record_digest(&seal).expect("seal dig");
            let edge = synth_edge(&sname, &dig);
            seal_by_key.insert(key.clone(), seal);
            edge_by_key.insert(key.clone(), edge.clone());
            ctx_store.push((key.clone(), synth_ctx()));
            prev_edge = Some(edge);
            head_key = key;
        }

        let ctx_by_key: HashMap<StreamKey, &Node> =
            ctx_store.iter().map(|(k, v)| (k.clone(), v)).collect();
        let top_anc_by_key: HashMap<StreamKey, &Node> =
            edge_by_key.iter().map(|(k, v)| (k.clone(), v)).collect();
        let empty_uncurrent = HashSet::new();
        let empty_upstreams = HashMap::new();

        let mut walker = AncestorWalk {
            top_anc_by_key: &top_anc_by_key,
            ctx_by_key: &ctx_by_key,
            seal_by_key: &seal_by_key,
            anc_journal_uncurrent: &empty_uncurrent,
            anc_journal_upstreams: &empty_upstreams,
            ancestors_final: true,
            unobserved_anc_hold: false,
            reachable_keys: HashSet::new(),
            canonical_edge_by_key: HashMap::new(),
        };
        let err = walker
            .walk(
                head_key,
                StreamKey {
                    capability: cap.to_owned(),
                    stream: "top".to_owned(),
                },
            )
            .expect_err("chain deeper than cap must fail cleanly");
        assert_eq!(err.reason, REASON_LOCAL_LIMIT);
    }
}
