// Package collection implements the record-collection/v0 contract: a named
// statement that a bounded set or ordered list of exact durable-record/v1
// revisions belong together. A collection is carried as the payload of an
// ordinary record. The shape layer (NewSet, NewList, Payload, Parse,
// CheckSuccessor) builds, parses and checks that payload without a store;
// AppendCollection writes it on a stream and Verify reads its members, both
// through the root package's public API.
//
// Experimental: the record-collection/v0 contract is proposed, and this
// package may change in a 0.3.x release while it is.
//
// # Kinds
//
// A set has no repeated pins and is stored in the contract's canonical order,
// ascending by (digest, stream, record_id, revision), so identical membership
// and identical other fields give identical payload bytes. A list keeps the
// stored order, and repeats a pin only when AllowRepeats is set. Members carry
// an exact pin and nothing else.
//
// # Canonical construction and replay
//
// NewSet and NewList build canonical payloads: an optional field at its
// default (append_only false, allow_repeats false, closure_claim "none") is
// omitted. Parse records which optional fields a payload carried, so Payload
// on a parsed collection reproduces them, explicit defaults included. The two
// forms are different payloads with different digests under RFC 8785; Payload
// of a parsed collection is the RFC 8785 form of the parsed bytes, and equals
// them when they were already canonical.
//
// # Writing
//
// AppendCollection reads the exact predecessor revision from the stream,
// checks the successor against its stored payload, and appends superseding
// exactly that revision, so the store refuses the write if the head moved.
// Before the append it reads every member and returns those reads to the
// caller as observations, each with the decision cut it was made at. The
// observations are bound to the accepted collection pin only when the receipt
// (direct, or found by AppendResult.Reconcile on the same stream handle)
// accepts exactly the record the write built at a journal position after a
// cut of the stream taken once every read was made: Bound means the
// acceptance is in the journal after every observation in the result. They
// are never stored.
//
// # Closure claims
//
// ClosureCompleteAtWrite is a writer claim. AppendCollection refuses to write
// it (a *ClosureRefusal, before anything is read or published): this release
// cannot bind member resolution and publication to one authoritative
// boundary. Verify is a current read and reports a complete_at_write claim as
// ClosureUnproven.
//
// # Serving mode
//
// Verify, VerifyReadOnly and the AppendCollection observations read members
// through the serving path (a per-stream batched Release with PurposeServe for
// metadata-only reads when every member on a stream is served, falling back to
// per-pin Stream.ReadServed on refusal; Bodies: true reads stay per-pin so
// peak memory and lock hold remain bounded). A pin the serving path does not
// serve is OutcomeNotServed whatever the reason (held, retired, absent, a
// digest that names no revision); no member bytes are returned, and a digest
// mismatch is reported only over bytes the serving path delivered. Opacity
// applies to the reported result, not constant execution timing. An integrity
// outcome decides a report ahead of not_served. With VerifyOptions.Bodies
// every body byte is read and checked.
//
// # Collections above MaxMembers
//
// Groupings above MaxMembers (10,000) compose exact pins of child collection
// records in a parent collection. Parent member_count counts children, parent
// append_only compares the child pins themselves without making children
// append-only, and Verify on the parent checks only the child records; leaf
// verification is a separate caller traversal (see
// docs/collection-of-collections.md).
package collection
