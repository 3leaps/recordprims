// Package collection is the shape layer of the record-collection/v0 contract:
// a named statement that a bounded set or ordered list of exact
// durable-record/v1 revisions belong together. A collection is carried as the
// payload of an ordinary record; this package builds, parses and checks that
// payload and never touches a store.
//
// Experimental: the record-collection/v0 contract is proposed, and this
// package may change in a 0.2.x release while it is.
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
// # Closure claims
//
// ClosureCompleteAtWrite is a writer claim, carried and parsed here as a
// value. Nothing in this package resolves members or verifies the claim.
package collection
