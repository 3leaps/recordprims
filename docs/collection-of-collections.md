# Collections above 10,000 members

Each `record-collection/v0` payload holds at most `collection.MaxMembers`
(10,000) member pins. A caller whose logical grouping exceeds that bound
composes collections using exact pins of child collection records: a parent
collection whose members are `durable-record/v1` records carrying
`contract: record-collection/v0` payloads.

This is an adopter composition pattern built on the existing contract and the
public `collection` package. It introduces no new contract feature and no
recursive store API.

## Layout

For an ordered run (for example, a sequence of data segments):

1. Group leaf pins into sealed child collections (chunks), each with at most
   `collection.MaxMembers` members, and write each chunk with
   `collection.AppendCollection`.
2. Publish a parent `list` (`collection.NewList`) whose members are the exact
   pins of those sealed child collection revisions.

Unordered groupings follow the same pattern with `collection.NewSet` for the
children and the parent.

## Semantics

### Member count

The parent's `member_count` counts its direct members (the child collection
pins), not the total number of logical leaves across all children.

### Append-only parents and child mutability

`append_only: true` on the parent applies only to the parent's own member list:

- `collection.CheckSuccessor` compares the parent's child pins directly (strict
  superset for a `set`, strict prefix extension for a `list`).
- Replacing a prior tail chunk with a new revision changes that member's pin
  and violates the prefix rule of an `append_only` parent `list`. To grow an
  `append_only` parent, append a newly sealed child chunk rather than rewriting
  an earlier chunk, or use an explicitly mutable parent (`append_only: false`).
- `append_only: true` on the parent does **not** make child collections
  append-only. A child written with `append_only: false` can still be
  superseded on its own stream; because the parent pins exact revisions, the
  parent continues to name the original child revision.

### Duplicates across children

Uniqueness (`KindSet`, or `KindList` with `AllowRepeats: false`) is enforced
within each collection, not across sibling children. Two valid child sets can
pin the same leaf revision, and a parent `set` or non-repeating `list` admits
both children because the child collection pins themselves are distinct. An
adopter that requires leaf uniqueness across the whole composition enforces
disjoint partitioning when sealing chunks or tracks seen leaf pins during
traversal.

## Verification and traversal

### Parent verification is shallow

`collection.Verify` checks only the direct members of the collection passed to
it. Calling `collection.Verify` on a parent collection verifies that the child
collection records resolve (and match their pinned digests); it does **not**
parse child payloads or verify leaf records or leaf bodies.

### Declared leaf traversal

Verifying leaves (and leaf bodies) is a separate, explicit traversal performed
by the caller through the serving path:

1. Read each child pin through `Stream.ReadServed` (`ClosureMetadataOnly`,
   verifying the delivered record frame is complete and hashes to the child
   pin's digest). A caller may also run a shallow `collection.Verify` on the
   parent first, but `Verify` intentionally returns no member bytes, so reading
   the child records via `Stream.ReadServed` is required to inspect and parse
   child payloads.
2. Confirm each child record carries `payload_contract: "contract: record-collection/v0"`
   and parse its payload with `collection.Parse`.
3. Verify each child's leaves with `collection.Verify` (setting
   `VerifyOptions{Bodies: true}` when leaf body bytes must be read and checked).

Serving-mode visibility applies at every level. A held, retired, absent, or
wrong-digest child or leaf reports one opaque `OutcomeNotServed` without
returning protected bytes. A parent can verify `ReportOK` even while a leaf
inside one of its children is held or absent; the declared leaf traversal is
what surfaces that `OutcomeNotServed`.

### Bounded traversal and cancellation

A caller traversing many leaves may bound the walk with `context.Context`
cancellation/deadlines or an explicit verification budget (such as a maximum
number of children or leaves inspected in one pass).

Follow the same outcome precedence as `collection.Verify`:

1. Any integrity failure (`OutcomeMemberDigestMismatch`,
   `OutcomeBodyDigestMismatch`) decides `ReportRefuse`.
2. Otherwise, any unserved child or leaf (`OutcomeNotServed`) decides
   `ReportRefuse`.
3. Otherwise, if the traversal stopped early due to context cancellation or
   budget exhaustion before every child and leaf was verified, report
   `ReportIncomplete` — never `ReportOK`.
4. Report `ReportOK` only when every child and every leaf within the declared
   traversal verified completely.

See `collection/nested_test.go` for a reference traversal using only the
exported `recordprims` and `collection` APIs.
