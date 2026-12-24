// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable stream prefix inspection and verification (`CurrentPrefix`,
//! `VerifyPrefix`, `VerifyStreamPrefix`, and portable `"v": 1` JSON helpers),
//! matching `prefix.go` in the pure-Go tree.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::Ordering;

use crate::canon;
use crate::error::Error;
use crate::journal;
use crate::store::{stream_dir, valid_digest, valid_stream_id, Store, StoreInner};
use crate::stream::{OwnedStream, Replayed, Stream};
use crate::wire::{self, Kind, Member, Node, MAX_SAFE_INTEGER};

/// Schema version (`"v": 1`) carried by portable JSON encodings of [`StreamPrefix`].
pub const STREAM_PREFIX_VERSION: i64 = 1;

const DURABLE_RECORD_V1_CAPABILITY: &str = "contract: durable-record/v1";
const MAX_STREAM_PREFIX_JSON_BYTES: usize = 4096;

/// Identifies a complete committed prefix of one `durable-record/v1` stream
/// journal by logical store identifier, contract capability, stream ID, final
/// complete-group sequence number, and RFC 8785 JCS SHA-256 cut digest over all
/// journal entries `1..=cut_seq`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamPrefix {
    /// Logical store identifier (matches [`crate::StreamSeal::store`]).
    pub store: String,
    /// Contract capability (`"contract: durable-record/v1"`).
    pub capability: String,
    /// Stream identifier.
    pub stream: String,
    /// Final sequence number (`>= 1`) of a complete atomic group.
    pub cut_seq: u64,
    /// Canonical JCS SHA-256 digest (`"sha256:<64-lower-hex>"`) over entries `1..=cut_seq`.
    pub cut_digest: String,
}

impl StreamPrefix {
    /// Validates `self` and formats it as canonical RFC 8785 JCS JSON carrying
    /// explicit `"v": 1`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, Error> {
        validate_stream_prefix(self)?;
        let cut_seq_i64 =
            i64::try_from(self.cut_seq).map_err(|_| Error::schema("stream prefix cut_seq"))?;
        let node = Node::object(vec![
            Member {
                name: "v".to_owned(),
                value: Node::int(STREAM_PREFIX_VERSION),
            },
            Member {
                name: "store".to_owned(),
                value: Node::string(&self.store),
            },
            Member {
                name: "capability".to_owned(),
                value: Node::string(&self.capability),
            },
            Member {
                name: "stream".to_owned(),
                value: Node::string(&self.stream),
            },
            Member {
                name: "cut_seq".to_owned(),
                value: Node::int(cut_seq_i64),
            },
            Member {
                name: "cut_digest".to_owned(),
                value: Node::string(&self.cut_digest),
            },
        ]);
        canon::canonicalize(&wire::encode(&node))
    }

    /// Parses a portable `"v": 1` JSON representation of [`StreamPrefix`] using
    /// strict wire-reader rules: duplicate member names, unknown or missing
    /// fields, null values, trailing tokens, fractional or exponent numbers,
    /// out-of-range `cut_seq` values, and non-canonical digests are refused
    /// with [`Error::Schema`].
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, Error> {
        if raw.is_empty() || raw.len() > MAX_STREAM_PREFIX_JSON_BYTES {
            return Err(Error::schema("invalid stream prefix json length"));
        }
        let node = wire::parse_json(raw)
            .map_err(|r| Error::schema(format!("invalid stream prefix json: {}", r.reason)))?;
        if node.kind != Kind::Object || node.fields.len() != 6 {
            return Err(Error::schema("stream prefix json must be a 6-field object"));
        }
        let Some(v_node) = node.get("v") else {
            return Err(Error::schema("missing stream prefix version"));
        };
        if v_node.kind != Kind::Number || v_node.token != "1" {
            return Err(Error::schema(
                "unsupported or invalid stream prefix version",
            ));
        }
        let Some(store_node) = node.get("store").filter(|n| n.kind == Kind::String) else {
            return Err(Error::schema("invalid stream prefix store field"));
        };
        let Some(cap_node) = node.get("capability").filter(|n| n.kind == Kind::String) else {
            return Err(Error::schema("invalid stream prefix capability field"));
        };
        let Some(stream_node) = node.get("stream").filter(|n| n.kind == Kind::String) else {
            return Err(Error::schema("invalid stream prefix stream field"));
        };
        let Some(seq_node) = node.get("cut_seq").filter(|n| n.kind == Kind::Number) else {
            return Err(Error::schema("invalid stream prefix cut_seq field"));
        };
        if !valid_nonneg_int_token(&seq_node.token) {
            return Err(Error::schema("invalid stream prefix cut_seq token"));
        }
        let cut_seq = seq_node
            .token
            .parse::<u64>()
            .map_err(|_| Error::schema("stream prefix cut_seq out of range"))?;
        if cut_seq < 1 || cut_seq > MAX_SAFE_INTEGER as u64 {
            return Err(Error::schema("stream prefix cut_seq out of range"));
        }
        let Some(dig_node) = node.get("cut_digest").filter(|n| n.kind == Kind::String) else {
            return Err(Error::schema("invalid stream prefix cut_digest field"));
        };
        let out = Self {
            store: store_node.str_val.clone(),
            capability: cap_node.str_val.clone(),
            stream: stream_node.str_val.clone(),
            cut_seq,
            cut_digest: dig_node.str_val.clone(),
        };
        validate_stream_prefix(&out)?;
        Ok(out)
    }
}

/// Whether a [`PrefixVerification`] was evaluated by replaying journal bytes or
/// from verified detached seal and reclamation metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrefixBasis {
    /// Evaluated by replaying and validating the stream's live journal (`"recomputed"`).
    Recomputed,
    /// Evaluated from verified `stream-seal.json` + `reclaimed.json` after predecessor reclamation (`"recorded_seal"`).
    RecordedSeal,
}

impl PrefixBasis {
    /// Stable wire spelling (`"recomputed"` or `"recorded_seal"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recomputed => "recomputed",
            Self::RecordedSeal => "recorded_seal",
        }
    }
}

impl fmt::Display for PrefixBasis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of verifying a well-formed [`StreamPrefix`] against a stream or store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrefixOutcome {
    /// Identity matches and `expected` equals the current tip or final sealed cut (`"exact"`).
    Exact,
    /// Identity matches and `expected` is an authentic earlier complete cut (`"extended"`).
    Extended,
    /// Identity and cut boundary exist, but the digest at `cut_seq` differs (`"digest_mismatch"`).
    DigestMismatch,
    /// Identity matches, but `expected.cut_seq` exceeds the current tip or sealed cut (`"beyond_tip"`).
    BeyondTip,
    /// Identity matches, `1 <= expected.cut_seq <= tip`, and `cut_seq` falls inside a multi-entry atomic group (`"incomplete_group"`).
    IncompleteGroup,
    /// `store`, `capability`, or `stream` differs from the target store or stream handle (`"identity_mismatch"`).
    IdentityMismatch,
    /// Reclaimed stream (`recorded_seal`) where `expected.cut_seq < sealed_final.cut_seq` is not among the recorded historical cuts (`"reclaimed_unavailable"`).
    ReclaimedUnavailable,
}

impl PrefixOutcome {
    /// Stable wire spelling of this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Extended => "extended",
            Self::DigestMismatch => "digest_mismatch",
            Self::BeyondTip => "beyond_tip",
            Self::IncompleteGroup => "incomplete_group",
            Self::IdentityMismatch => "identity_mismatch",
            Self::ReclaimedUnavailable => "reclaimed_unavailable",
        }
    }
}

impl fmt::Display for PrefixOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result returned by [`Stream::verify_prefix`], [`OwnedStream::verify_prefix`],
/// [`crate::ReadOnlyStream::verify_prefix`],
/// [`crate::OwnedReadOnlyStream::verify_prefix`],
/// [`Store::verify_stream_prefix`], and
/// [`crate::ReadOnlyStore::verify_stream_prefix`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrefixVerification {
    /// Classification of the comparison.
    pub outcome: PrefixOutcome,
    /// Evidence source used for the comparison.
    pub basis: PrefixBasis,
    /// Echo of the verified input prefix.
    pub expected: StreamPrefix,
    /// Live observed tip in the same locked read view when `basis == Recomputed`
    /// and `outcome != IdentityMismatch`.
    pub observed: Option<StreamPrefix>,
    /// Verified final sealed cut when `basis == RecordedSeal` and
    /// `outcome != IdentityMismatch`.
    pub sealed_final: Option<StreamPrefix>,
}

fn valid_nonneg_int_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.is_empty() {
        return false;
    }
    if b == b"0" {
        return true;
    }
    b[0].is_ascii_digit() && b[0] != b'0' && b.iter().all(u8::is_ascii_digit)
}

fn valid_prefix_store_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

fn valid_prefix_capability(s: &str) -> bool {
    if s.len() > 128 {
        return false;
    }
    let Some(rest) = s.strip_prefix("contract: ") else {
        return false;
    };
    let Some((slug, ver)) = rest.split_once('/') else {
        return false;
    };
    let sb = slug.as_bytes();
    if sb.is_empty()
        || sb.len() > 64
        || !(sb[0].is_ascii_lowercase() || sb[0].is_ascii_digit())
        || !sb.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
    {
        return false;
    }
    let Some(digits) = ver.strip_prefix('v') else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 4 && digits.bytes().all(|c| c.is_ascii_digit())
}

pub(crate) fn validate_stream_prefix(p: &StreamPrefix) -> Result<(), Error> {
    if !valid_prefix_store_id(&p.store) {
        return Err(Error::schema("invalid stream prefix store"));
    }
    if !valid_prefix_capability(&p.capability) {
        return Err(Error::schema("invalid stream prefix capability"));
    }
    if !valid_stream_id(&p.stream) {
        return Err(Error::schema("invalid stream prefix stream"));
    }
    if p.cut_seq < 1 || p.cut_seq > MAX_SAFE_INTEGER as u64 {
        return Err(Error::schema("stream prefix cut_seq out of range"));
    }
    if !valid_digest(&p.cut_digest) {
        return Err(Error::schema("invalid stream prefix cut_digest"));
    }
    Ok(())
}

impl StoreInner {
    pub(crate) fn tip_prefix_from_replayed(
        &self,
        stream_id: &str,
        rep: &Replayed,
    ) -> Result<StreamPrefix, Error> {
        if rep.last_seq < 1 || !rep.st.is_complete_cut(rep.last_seq) {
            return Err(Error::journal_invalid(journal::REASON_GROUP));
        }
        let dig = rep
            .st
            .cut_digest(rep.last_seq)
            .map_err(|r| Error::journal_invalid(r.reason))?;
        Ok(StreamPrefix {
            store: self.meta.store_id.clone(),
            capability: DURABLE_RECORD_V1_CAPABILITY.to_owned(),
            stream: stream_id.to_owned(),
            cut_seq: u64::try_from(rep.last_seq).unwrap_or(0),
            cut_digest: dig,
        })
    }

    pub(crate) fn evaluate_recomputed_prefix(
        &self,
        stream_id: &str,
        rep: &Replayed,
        expected: &StreamPrefix,
    ) -> Result<PrefixVerification, Error> {
        let tip = self.tip_prefix_from_replayed(stream_id, rep)?;
        if expected.store != self.meta.store_id
            || expected.capability != DURABLE_RECORD_V1_CAPABILITY
            || expected.stream != stream_id
        {
            return Ok(PrefixVerification {
                outcome: PrefixOutcome::IdentityMismatch,
                basis: PrefixBasis::Recomputed,
                expected: expected.clone(),
                observed: None,
                sealed_final: None,
            });
        }
        if expected.cut_seq > tip.cut_seq {
            return Ok(PrefixVerification {
                outcome: PrefixOutcome::BeyondTip,
                basis: PrefixBasis::Recomputed,
                expected: expected.clone(),
                observed: Some(tip),
                sealed_final: None,
            });
        }
        let expected_seq_i64 = i64::try_from(expected.cut_seq)
            .map_err(|_| Error::schema("stream prefix cut_seq out of range"))?;
        if !rep.st.is_complete_cut(expected_seq_i64) {
            return Ok(PrefixVerification {
                outcome: PrefixOutcome::IncompleteGroup,
                basis: PrefixBasis::Recomputed,
                expected: expected.clone(),
                observed: Some(tip),
                sealed_final: None,
            });
        }
        let got_dig = rep
            .st
            .cut_digest(expected_seq_i64)
            .map_err(|r| Error::journal_invalid(r.reason))?;
        let outcome = if got_dig != expected.cut_digest {
            PrefixOutcome::DigestMismatch
        } else if expected.cut_seq == tip.cut_seq {
            PrefixOutcome::Exact
        } else {
            PrefixOutcome::Extended
        };
        Ok(PrefixVerification {
            outcome,
            basis: PrefixBasis::Recomputed,
            expected: expected.clone(),
            observed: Some(tip),
            sealed_final: None,
        })
    }
}

impl<'s> Stream<'s> {
    /// Returns the validated current tip prefix of this stream without
    /// modifying any store or index bytes.
    pub fn current_prefix(&self) -> Result<StreamPrefix, Error> {
        let store = &*self.store.inner;
        store.check_reentry()?;
        if store.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        store.with_lock_no_create(|| {
            let rep = store.replay_stream_mode(&self.id, false)?;
            store.tip_prefix_from_replayed(&self.id, &rep)
        })
    }

    /// Validates `expected` and compares it against this stream in a single
    /// locked read view, returning both the verification outcome and the
    /// observed live tip (except on [`PrefixOutcome::IdentityMismatch`])
    /// without modifying the store.
    pub fn verify_prefix(&self, expected: &StreamPrefix) -> Result<PrefixVerification, Error> {
        let store = &*self.store.inner;
        store.check_reentry()?;
        validate_stream_prefix(expected)?;
        if store.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        store.with_lock_no_create(|| {
            let rep = store.replay_stream_mode(&self.id, false)?;
            store.evaluate_recomputed_prefix(&self.id, &rep, expected)
        })
    }
}

impl OwnedStream {
    /// Returns the validated current tip prefix of this stream without
    /// modifying any store or index bytes.
    pub fn current_prefix(&self) -> Result<StreamPrefix, Error> {
        self.as_stream().current_prefix()
    }

    /// Validates `expected` and compares it against this stream in a single
    /// locked read view without modifying the store.
    pub fn verify_prefix(&self, expected: &StreamPrefix) -> Result<PrefixVerification, Error> {
        self.as_stream().verify_prefix(expected)
    }
}

impl Store {
    /// Verifies `expected` against the stream named in `expected.stream` on
    /// this store without creating or modifying any store files.
    ///
    /// Unlike stream-handle `verify_prefix`, `verify_stream_prefix` can also
    /// verify a reclaimed predecessor stream (whose raw journal has been
    /// removed after [`Store::reclaim_sealed_ancestor`]) against its verified
    /// detached `stream-seal.json` and `reclaimed.json` metadata (reporting
    /// `basis == PrefixBasis::RecordedSeal`).
    pub fn verify_stream_prefix(
        &self,
        expected: &StreamPrefix,
    ) -> Result<PrefixVerification, Error> {
        let store = &*self.inner;
        store.check_reentry()?;
        validate_stream_prefix(expected)?;
        if store.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        if expected.stream == store.profile.runtime.body_removal_stream {
            return Err(Error::schema(format!(
                "{} is the designated body-removal stream",
                expected.stream
            )));
        }
        store.with_lock_no_create(|| {
            let identity_match = expected.store == store.meta.store_id
                && expected.capability == DURABLE_RECORD_V1_CAPABILITY;
            let sdir = stream_dir(&expected.stream);
            if !store.dir_exists(&sdir)? {
                if !identity_match {
                    return Ok(PrefixVerification {
                        outcome: PrefixOutcome::IdentityMismatch,
                        basis: PrefixBasis::Recomputed,
                        expected: expected.clone(),
                        observed: None,
                        sealed_final: None,
                    });
                }
                return Err(Error::StreamNotFound);
            }
            if store.exists(&format!("{sdir}/SEALED"))? {
                return Err(Error::StreamSealed);
            }
            if store.exists(&format!("{sdir}/reclaimed.json"))? {
                let Some(summary) =
                    store.verify_reclaimed_predecessor_dir(&expected.stream, &HashSet::new())
                else {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                };
                let Some(seal) = store.load_and_verify_seal_doc(&expected.stream) else {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                };
                if !identity_match {
                    return Ok(PrefixVerification {
                        outcome: PrefixOutcome::IdentityMismatch,
                        basis: PrefixBasis::RecordedSeal,
                        expected: expected.clone(),
                        observed: None,
                        sealed_final: None,
                    });
                }
                let sealed_final = StreamPrefix {
                    store: store.meta.store_id.clone(),
                    capability: DURABLE_RECORD_V1_CAPABILITY.to_owned(),
                    stream: expected.stream.clone(),
                    cut_seq: seal.cut_seq,
                    cut_digest: seal.cut_digest.clone(),
                };
                let outcome = if expected.cut_seq > seal.cut_seq {
                    PrefixOutcome::BeyondTip
                } else {
                    let expected_seq_i64 = i64::try_from(expected.cut_seq)
                        .map_err(|_| Error::schema("stream prefix cut_seq out of range"))?;
                    if let Some(ci) = summary.cut_at(expected_seq_i64) {
                        if ci.cut_digest != expected.cut_digest {
                            PrefixOutcome::DigestMismatch
                        } else if expected.cut_seq == seal.cut_seq {
                            PrefixOutcome::Exact
                        } else {
                            PrefixOutcome::Extended
                        }
                    } else {
                        PrefixOutcome::ReclaimedUnavailable
                    }
                };
                return Ok(PrefixVerification {
                    outcome,
                    basis: PrefixBasis::RecordedSeal,
                    expected: expected.clone(),
                    observed: None,
                    sealed_final: Some(sealed_final),
                });
            }

            let rep = store.replay_stream_mode(&expected.stream, false)?;
            store.evaluate_recomputed_prefix(&expected.stream, &rep, expected)
        })
    }
}
