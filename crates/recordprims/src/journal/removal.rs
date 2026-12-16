// SPDX-License-Identifier: MIT OR Apache-2.0

//! Body removal eligibility evaluation (rules P1–P5), matching
//! `internal/journal/removal.go`.

use std::collections::{HashMap, HashSet};

use super::recovery::is_sha256_digest;
use super::{
    body_matches_target, chain_with_journals, check_journal, instant_of, integral, jcs_string,
    member, restriction_state, str_node, str_of, BodyKey, Pin, State, REASON_BODY_LIFECYCLE,
    REASON_BODY_REMOVAL_STREAM, REASON_JOURNAL_TIME, REASON_PROTECTED_USE,
    REASON_PROTECTION_UNAVAILABLE, REASON_REMOVAL_AUTHORIZATION, REASON_STILL_REFERENCED,
};
use crate::instant::{parse_instant, Instant};
use crate::shape;
use crate::wire::{self, Kind, Node, Reject, KIND_JOURNAL_ENTRY};

const REQUIRED_REMOVAL_STEP_KEYS: &[&str] = &[
    "store",
    "store_streams",
    "observed_streams",
    "body",
    "incarnation",
    "mode",
    "reason",
    "decision_time",
    "expected_policy",
];

const REQUIRED_AUTH_KEYS: &[&str] = &[
    "ref",
    "digest",
    "store",
    "body",
    "incarnation",
    "policy",
    "action",
    "scope_verified",
    "not_before",
    "expires_at",
];

fn is_allowed_removal_step_key(name: &str) -> bool {
    matches!(
        name,
        "store"
            | "store_streams"
            | "observed_streams"
            | "body"
            | "incarnation"
            | "mode"
            | "reason"
            | "decision_time"
            | "expected_policy"
            | "authorization"
            | "quarantined_designated_streams"
    )
}

fn is_allowed_obs_key(name: &str) -> bool {
    matches!(
        name,
        "stream"
            | "damaged"
            | "journal"
            | "raw_journal"
            | "source_journal"
            | "raw_source_journal"
            | "ancestors"
            | "raw_ancestors"
            | "inherited_block"
            | "source_seal"
    )
}

fn has_exact_keys(n: Option<&Node>, want: &[&str]) -> bool {
    let Some(n) = n else {
        return false;
    };
    if n.kind != Kind::Object || n.fields.len() != want.len() {
        return false;
    }
    want.iter().all(|k| n.get(k).is_some())
}

fn non_empty_str<'a>(n: Option<&'a Node>, key: &str) -> Option<&'a str> {
    let n = n?;
    if n.kind != Kind::Object {
        return None;
    }
    let v = n.get(key)?;
    if v.kind != Kind::String || v.str_val.is_empty() {
        return None;
    }
    Some(&v.str_val)
}

fn valid_body_obj(b: Option<&Node>) -> Option<BodyKey> {
    if !has_exact_keys(b, &["digest", "length"]) {
        return None;
    }
    let b = b?;
    let dig = non_empty_str(Some(b), "digest")?;
    if !is_sha256_digest(dig) {
        return None;
    }
    let length = integral(b.get("length"))?;
    Some(BodyKey {
        digest: dig.to_owned(),
        length,
    })
}

fn journals_equal(a: &[Node], b: &[Node]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (ea, eb) in a.iter().zip(b) {
        match (jcs_string(ea), jcs_string(eb)) {
            (Ok(sa), Ok(sb)) if sa == sb => {}
            _ => return false,
        }
    }
    true
}

fn valid_removal_authorization(
    auth: Option<&Node>,
    step: &Node,
    target_body: &BodyKey,
    decision_ts: Instant,
    not_before_ts: Option<Instant>,
    expires_at_ts: Option<Instant>,
) -> bool {
    if !has_exact_keys(auth, REQUIRED_AUTH_KEYS) {
        return false;
    }
    let Some(auth) = auth else {
        return false;
    };
    if non_empty_str(Some(auth), "ref").is_none() {
        return false;
    }
    let Some(auth_dig) = non_empty_str(Some(auth), "digest") else {
        return false;
    };
    if !is_sha256_digest(auth_dig) {
        return false;
    }
    let auth_policy = auth.get("policy");
    if !has_exact_keys(auth_policy, &["id", "version"]) {
        return false;
    }
    let (Some(pol_id), Some(pol_ver)) = (
        non_empty_str(auth_policy, "id"),
        non_empty_str(auth_policy, "version"),
    ) else {
        return false;
    };
    let exp_pol = step.get("expected_policy");
    if Some(pol_id) != non_empty_str(exp_pol, "id")
        || Some(pol_ver) != non_empty_str(exp_pol, "version")
    {
        return false;
    }
    let Some(auth_store) = non_empty_str(Some(auth), "store") else {
        return false;
    };
    if Some(auth_store) != non_empty_str(Some(step), "store") {
        return false;
    }
    if valid_body_obj(auth.get("body")).as_ref() != Some(target_body) {
        return false;
    }
    let (Some(auth_inc), Some(step_inc)) = (
        integral(auth.get("incarnation")),
        integral(step.get("incarnation")),
    ) else {
        return false;
    };
    if auth_inc < 1 || auth_inc != step_inc {
        return false;
    }
    if non_empty_str(Some(auth), "action") != Some("remove_body") {
        return false;
    }
    if !auth
        .get("scope_verified")
        .is_some_and(|sv| sv.kind == Kind::Bool && sv.bool_val)
    {
        return false;
    }
    let (Some(nb), Some(ea)) = (not_before_ts, expires_at_ts) else {
        return false;
    };
    decision_ts >= nb && decision_ts <= ea
}

enum ObservedSharingOutcome {
    Replayed {
        st: Box<State>,
        chain_journals: Vec<Vec<Node>>,
    },
    Damaged,
    Unobservable,
}

fn replay_observed_sharing_stream(obs: &Node, window_ms: i64) -> ObservedSharingOutcome {
    if obs.kind != Kind::Object {
        return ObservedSharingOutcome::Damaged;
    }
    let Some(obs_stream_node) = obs.get("stream") else {
        return ObservedSharingOutcome::Damaged;
    };
    if obs_stream_node.kind != Kind::String {
        return ObservedSharingOutcome::Damaged;
    }
    let obs_stream = obs_stream_node.str_val.as_str();
    if obs.fields.iter().any(|m| !is_allowed_obs_key(&m.name)) {
        return ObservedSharingOutcome::Damaged;
    }
    if let Some(dmg) = obs.get("damaged") {
        if dmg.kind != Kind::Bool || dmg.bool_val {
            return ObservedSharingOutcome::Damaged;
        }
    }
    if (obs.get("journal").is_some() && obs.get("raw_journal").is_some())
        || (obs.get("source_journal").is_some() && obs.get("raw_source_journal").is_some())
        || (obs.get("ancestors").is_some() && obs.get("raw_ancestors").is_some())
    {
        return ObservedSharingOutcome::Damaged;
    }
    let has_anc = obs.get("ancestors").is_some() || obs.get("raw_ancestors").is_some();
    let has_src = obs.get("source_journal").is_some() || obs.get("raw_source_journal").is_some();
    if has_anc && !has_src {
        return ObservedSharingOutcome::Unobservable;
    }

    let journal: Vec<Node> = if let Some(rj) = obs.get("raw_journal") {
        if rj.kind != Kind::Array || rj.elems.is_empty() {
            return ObservedSharingOutcome::Damaged;
        }
        let mut parsed = Vec::with_capacity(rj.elems.len());
        for raw in &rj.elems {
            if raw.kind != Kind::String {
                return ObservedSharingOutcome::Damaged;
            }
            let Ok(n) = wire::ingest(raw.str_val.as_bytes(), KIND_JOURNAL_ENTRY) else {
                return ObservedSharingOutcome::Damaged;
            };
            parsed.push(n);
        }
        parsed
    } else if let Some(j) = obs
        .get("journal")
        .filter(|j| j.kind == Kind::Array && !j.elems.is_empty())
    {
        j.elems.clone()
    } else {
        return ObservedSharingOutcome::Damaged;
    };

    for entry in &journal {
        if shape::validate("v1/journal-entry.schema.json", entry).is_err() {
            return ObservedSharingOutcome::Damaged;
        }
    }

    let Ok(mut st) = State::new(&Node::int(window_ms)) else {
        return ObservedSharingOutcome::Damaged;
    };
    let mut chain_journals: Vec<Vec<Node>> = Vec::new();
    if has_src {
        let Some(first_spec) = obs
            .get("raw_source_journal")
            .or_else(|| obs.get("source_journal"))
        else {
            return ObservedSharingOutcome::Unobservable;
        };
        let anc_specs = obs.get("raw_ancestors").or_else(|| obs.get("ancestors"));
        let Ok((src, up, up_unobs, cj)) = chain_with_journals(first_spec, anc_specs, window_ms)
        else {
            return ObservedSharingOutcome::Unobservable;
        };
        st.source = src;
        st.upstream = up.map(Box::new);
        st.upstream_unobserved = up_unobs;
        chain_journals = cj;
        if let Some(ss) = obs.get("source_seal") {
            if chain_journals.is_empty() && !st.source.is_empty() {
                chain_journals.push(st.source.clone());
            }
            if st.apply_case_source_seal(ss).is_err() {
                return ObservedSharingOutcome::Unobservable;
            }
        }
        if st.upstream_unobserved {
            return ObservedSharingOutcome::Unobservable;
        }
    } else if obs.get("source_seal").is_some() {
        return ObservedSharingOutcome::Unobservable;
    }

    let mut replay_err = check_journal(&journal).is_err();
    if !replay_err {
        for entry in &journal {
            if st.ingest(entry.clone()).is_err() {
                replay_err = true;
                break;
            }
        }
    }
    if replay_err {
        if journal[0].kind == Kind::Object
            && journal[0].get("continues").is_some()
            && st.source.is_empty()
        {
            return ObservedSharingOutcome::Unobservable;
        }
        return ObservedSharingOutcome::Damaged;
    }

    if st.stream != obs_stream {
        return ObservedSharingOutcome::Damaged;
    }
    if st.continues.is_some() {
        if !obs
            .get("inherited_block")
            .is_some_and(|ib| ib.kind == Kind::Bool)
        {
            return ObservedSharingOutcome::Unobservable;
        }
    } else if obs.get("inherited_block").is_some()
        || obs.get("source_journal").is_some()
        || obs.get("raw_source_journal").is_some()
        || obs.get("ancestors").is_some()
        || obs.get("raw_ancestors").is_some()
        || obs.get("source_seal").is_some()
    {
        return ObservedSharingOutcome::Unobservable;
    }
    ObservedSharingOutcome::Replayed {
        st: Box::new(st),
        chain_journals,
    }
}

impl State {
    fn removable_incarnation_ok(&self, body: &BodyKey, incarnation: i64, mode: &str) -> bool {
        let bs = self.bodies.get(body).cloned().unwrap_or_default();
        match mode {
            "start" => bs.phase == "published" && incarnation == bs.bound,
            "retry_unlink" => {
                self.open_starts
                    .get(body)
                    .is_some_and(|s| s.contains(&incarnation))
                    && bs.phase == "started"
                    && incarnation == bs.bound
            }
            _ => false,
        }
    }

    /// Evaluates a body removal eligibility request against the designated
    /// removal stream and observed sharing streams.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn removal_eligibility(&self, step: &Node) -> Result<Node, Reject> {
        let step = wire::ingest(&wire::encode(step), "removal_eligibility")?;
        check_journal(&self.journal)?;

        let decision_str = if step.kind == Kind::Object {
            step.get("decision_time")
                .filter(|dt| dt.kind == Kind::String)
                .map(|dt| dt.str_val.as_str())
                .unwrap_or("")
        } else {
            ""
        };
        let decision_ts = instant_of(decision_str, "removal_eligibility.decision_time")?;

        let auth = if step.kind == Kind::Object {
            step.get("authorization")
        } else {
            None
        };
        let mut auth_not_before_ts: Option<Instant> = None;
        let mut auth_expires_at_ts: Option<Instant> = None;
        if let Some(auth_obj) = auth.filter(|a| a.kind == Kind::Object) {
            if let Some(nb) = auth_obj.get("not_before") {
                let nb_str = if nb.kind == Kind::String {
                    nb.str_val.as_str()
                } else {
                    ""
                };
                auth_not_before_ts = Some(instant_of(nb_str, "authorization.not_before")?);
            }
            if let Some(ea) = auth_obj.get("expires_at") {
                let ea_str = if ea.kind == Kind::String {
                    ea.str_val.as_str()
                } else {
                    ""
                };
                auth_expires_at_ts = Some(instant_of(ea_str, "authorization.expires_at")?);
            }
        }

        let removal_refused = |reason: &str| {
            Ok(Node::object(vec![
                member("outcome", str_node("removal_eligibility")),
                member("verdict", str_node("refused")),
                member("reason", str_node(reason)),
            ]))
        };

        let (target_body_node, exp_pol_node, store_streams_node, observed_list_node) =
            if step.kind == Kind::Object {
                (
                    step.get("body"),
                    step.get("expected_policy"),
                    step.get("store_streams"),
                    step.get("observed_streams"),
                )
            } else {
                (None, None, None, None)
            };

        let target_body = valid_body_obj(target_body_node);
        let step_shape_ok = (|| -> bool {
            if step.kind != Kind::Object {
                return false;
            }
            if REQUIRED_REMOVAL_STEP_KEYS
                .iter()
                .any(|req| step.get(req).is_none())
            {
                return false;
            }
            if step
                .fields
                .iter()
                .any(|m| !is_allowed_removal_step_key(&m.name))
            {
                return false;
            }
            if non_empty_str(Some(&step), "store").is_none() {
                return false;
            }
            let Some(ss) = store_streams_node else {
                return false;
            };
            if ss.kind != Kind::Array || ss.elems.is_empty() {
                return false;
            }
            if ss
                .elems
                .iter()
                .any(|el| el.kind != Kind::String || el.str_val.is_empty())
            {
                return false;
            }
            if !observed_list_node.is_some_and(|ol| ol.kind == Kind::Array) {
                return false;
            }
            if target_body.is_none() {
                return false;
            }
            if !has_exact_keys(exp_pol_node, &["id", "version"]) {
                return false;
            }
            if non_empty_str(exp_pol_node, "id").is_none()
                || non_empty_str(exp_pol_node, "version").is_none()
            {
                return false;
            }
            true
        })();

        let mut duplicate_store_streams = false;
        let mut duplicate_observed_streams = false;
        let mut coverage_missing = false;
        let mut stream_damaged = false;
        let mut unobservable_source = false;
        let mut same_store_source_mismatch = false;
        let mut quarantined_in_store_streams = false;
        let mut quarantined_chain_mismatch = false;
        let mut local_hold = false;
        let mut inherited_hold = false;
        let mut source_chain_hold = false;
        let mut pending_review_hold = false;
        let mut sealed_ancestor_hold = false;

        let mut all_refs: Vec<(String, Pin)> = Vec::new();
        let mut active_refs: Vec<(String, Pin)> = Vec::new();

        struct ReplayedEntry {
            st: State,
        }
        let mut replayed_by_name: HashMap<String, ReplayedEntry> = HashMap::new();
        let mut replayed_order: Vec<String> = Vec::new();

        let mut eff_quarantined: Vec<String> = Vec::new();
        let eff_quarantined_is_list: bool;
        if let Some(qds) = (step.kind == Kind::Object)
            .then(|| step.get("quarantined_designated_streams"))
            .flatten()
        {
            if qds.kind == Kind::Array {
                eff_quarantined_is_list = true;
                let mut all_str = true;
                for el in &qds.elems {
                    if el.kind == Kind::String {
                        eff_quarantined.push(el.str_val.clone());
                    } else {
                        all_str = false;
                    }
                }
                if !all_str || eff_quarantined != self.expected_quarantined {
                    quarantined_chain_mismatch = true;
                }
            } else {
                eff_quarantined_is_list = false;
                quarantined_chain_mismatch = true;
            }
        } else {
            eff_quarantined_is_list = true;
            eff_quarantined = self.quarantined_designated.clone();
            if eff_quarantined != self.expected_quarantined {
                quarantined_chain_mismatch = true;
            }
        }

        if let (Some(ss_node), Some(ol_node)) = (
            store_streams_node.filter(|n| n.kind == Kind::Array),
            observed_list_node.filter(|n| n.kind == Kind::Array),
        ) {
            let mut store_stream_names: Vec<String> = Vec::with_capacity(ss_node.elems.len());
            let mut store_stream_set: HashSet<String> = HashSet::new();
            for el in &ss_node.elems {
                if el.kind == Kind::String {
                    if !store_stream_set.insert(el.str_val.clone()) {
                        duplicate_store_streams = true;
                    }
                    store_stream_names.push(el.str_val.clone());
                }
            }
            if eff_quarantined_is_list
                && store_stream_names
                    .iter()
                    .any(|ss| eff_quarantined.contains(ss))
            {
                quarantined_in_store_streams = true;
            }
            let expected_sharing: Vec<String> = store_stream_names
                .iter()
                .filter(|ss| !self.has_removal || **ss != self.removal_stream)
                .cloned()
                .collect();

            let mut obs_names: Vec<String> = Vec::new();
            let mut obs_name_set: HashSet<String> = HashSet::new();
            let mut observed_by_name: HashMap<String, &Node> = HashMap::new();
            for obs in &ol_node.elems {
                if obs.kind == Kind::Object {
                    if let Some(sn) = obs.get("stream").filter(|s| s.kind == Kind::String) {
                        if !obs_name_set.insert(sn.str_val.clone()) {
                            duplicate_observed_streams = true;
                        }
                        obs_names.push(sn.str_val.clone());
                        observed_by_name.insert(sn.str_val.clone(), obs);
                    }
                }
            }
            if (self.has_removal && !store_stream_set.contains(&self.removal_stream))
                || obs_names.len() != ol_node.elems.len()
            {
                coverage_missing = true;
            }
            for name in &obs_names {
                if !store_stream_set.contains(name)
                    || (self.has_removal && *name == self.removal_stream)
                {
                    coverage_missing = true;
                }
            }

            for s_name in &expected_sharing {
                let Some(&obs) = observed_by_name.get(s_name) else {
                    coverage_missing = true;
                    continue;
                };
                let (st, cj) = match replay_observed_sharing_stream(obs, self.window) {
                    ObservedSharingOutcome::Damaged => {
                        stream_damaged = true;
                        continue;
                    }
                    ObservedSharingOutcome::Unobservable => {
                        unobservable_source = true;
                        continue;
                    }
                    ObservedSharingOutcome::Replayed { st, chain_journals } => {
                        (*st, chain_journals)
                    }
                };
                if obs
                    .get("inherited_block")
                    .is_some_and(|ib| ib.kind == Kind::Bool && ib.bool_val)
                {
                    inherited_hold = true;
                }
                if st.sealed_ancestor_hold {
                    sealed_ancestor_hold = true;
                }
                for anc_j in &cj {
                    if let Ok((anc_holds, _, _)) = restriction_state(anc_j) {
                        if !anc_holds.is_empty() {
                            source_chain_hold = true;
                        }
                    }
                }
                if !st.review_current().unwrap_or(false) {
                    pending_review_hold = true;
                }
                if has_exact_keys(target_body_node, &["digest", "length"]) {
                    if let Some(tb_node) = target_body_node {
                        if let Some(t_len) = integral(tb_node.get("length")) {
                            let t_dig = tb_node
                                .get("digest")
                                .filter(|d| d.kind == Kind::String)
                                .map(|d| d.str_val.clone())
                                .unwrap_or_default();
                            let tb = BodyKey {
                                digest: t_dig,
                                length: t_len,
                            };
                            for (pk, rec) in &st.records {
                                if body_matches_target(rec.get("body"), &tb) {
                                    all_refs.push((s_name.clone(), pk.clone()));
                                    if st.blocked(pk).unwrap_or(true) {
                                        local_hold = true;
                                    }
                                    if !st.retired.contains(&pk.record_id) {
                                        active_refs.push((s_name.clone(), pk.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
                replayed_by_name.insert(s_name.clone(), ReplayedEntry { st });
                replayed_order.push(s_name.clone());
            }

            for s_name in &replayed_order {
                let rep = &replayed_by_name[s_name];
                if let Some(ref cont) = rep.st.continues {
                    let cont_stream = str_of(cont, "stream").unwrap_or("");
                    if store_stream_set.contains(cont_stream) {
                        match replayed_by_name.get(cont_stream) {
                            None => unobservable_source = true,
                            Some(src_rep) => {
                                if !journals_equal(&rep.st.source, &src_rep.st.journal) {
                                    same_store_source_mismatch = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // P1: designated stream & body lifecycle preconditions.
        if !self.has_removal || self.stream != self.removal_stream {
            return removal_refused(REASON_BODY_REMOVAL_STREAM);
        }
        if !step_shape_ok {
            return removal_refused(REASON_BODY_LIFECYCLE);
        }
        let mode = non_empty_str(Some(&step), "mode").unwrap_or("");
        if mode != "start" && mode != "retry_unlink" {
            return removal_refused(REASON_BODY_LIFECYCLE);
        }
        let reason = non_empty_str(Some(&step), "reason").unwrap_or("");
        if !matches!(reason, "retention" | "operator" | "rights_restricted") {
            return removal_refused(REASON_BODY_LIFECYCLE);
        }
        let Some(inc) = integral(step.get("incarnation")).filter(|&i| i >= 1) else {
            return removal_refused(REASON_BODY_LIFECYCLE);
        };
        let Some(ref tb) = target_body else {
            return removal_refused(REASON_BODY_LIFECYCLE);
        };
        if !self.removable_incarnation_ok(tb, inc, mode) {
            return removal_refused(REASON_BODY_LIFECYCLE);
        }

        // P2: store & sharing-stream protection coverage.
        if duplicate_store_streams
            || duplicate_observed_streams
            || coverage_missing
            || stream_damaged
            || unobservable_source
            || same_store_source_mismatch
            || quarantined_in_store_streams
            || quarantined_chain_mismatch
        {
            return removal_refused(REASON_PROTECTION_UNAVAILABLE);
        }

        // P2b: decision_time monotonicity against designated & sharing streams.
        if let Some(last) = self.journal.last() {
            if let Ok(last_at) = parse_instant(str_of(last, "at").unwrap_or("")) {
                if decision_ts < last_at {
                    return removal_refused(REASON_JOURNAL_TIME);
                }
            }
        }
        for s_name in &replayed_order {
            let st = &replayed_by_name[s_name].st;
            if let Some(last) = st.journal.last() {
                if let Ok(st_last_at) = parse_instant(str_of(last, "at").unwrap_or("")) {
                    if decision_ts < st_last_at {
                        return removal_refused(REASON_JOURNAL_TIME);
                    }
                }
            }
        }

        // P3: active holds, inherited blocks, source-chain holds, pending review, sealed ancestor holds.
        if local_hold
            || inherited_hold
            || source_chain_hold
            || pending_review_hold
            || sealed_ancestor_hold
        {
            return removal_refused(REASON_PROTECTED_USE);
        }

        // P4: non-retired references remain.
        if !active_refs.is_empty() {
            return removal_refused(REASON_STILL_REFERENCED);
        }

        // P5: removal authorization required when any historical reference exists.
        if !all_refs.is_empty()
            && !valid_removal_authorization(
                auth,
                &step,
                tb,
                decision_ts,
                auth_not_before_ts,
                auth_expires_at_ts,
            )
        {
            return removal_refused(REASON_REMOVAL_AUTHORIZATION);
        }

        Ok(Node::object(vec![
            member("outcome", str_node("removal_eligibility")),
            member("verdict", str_node("eligible")),
        ]))
    }
}
