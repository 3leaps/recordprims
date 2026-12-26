# Storage strata

A *stratum* is the physical storage beneath a recordprims store. Journal
semantics (streams, revisions, receipts, holds, continuations) are defined by
the `durable-record/v1` contract and are the same on every stratum. What
changes is how bytes reach durable storage and how a writer learns whether a
write took effect.

Two strata exist today:

| Stratum | Store format | Status |
| --- | --- | --- |
| `journal-files` | `recordprims-fs/v2` | The shared local filesystem store behind the public Go and Rust APIs. |
| `ndjson-cas` | bucket CAS | Internal. A conditional-write object store layout; not yet reachable through the public API. |

The stratum seam is internal and may change in any release. This document
records the guarantees a backend must give, so that backend implementations and
test harnesses can be built against them.

## Filesystem stratum

The filesystem stratum runs inside a verified store root: paths are confined to
the root, symlinks are refused, and files and directories must be owned by the
running user with no group or other access. On Windows the ACL may grant only
the owner, SYSTEM, the Administrators group, CREATOR OWNER and OWNER RIGHTS. A
cross-process store file lock (Unix advisory `flock` `LOCK_EX`/`LOCK_SH`;
Windows `LockFileEx` exclusive/shared) serializes writers and concurrent
read-only handles per operation. Journal appends are
written and synced before a receipt is returned; bodies are staged in a
temporary file, synced and then renamed into place before any record refers to
them.

The declared failure model is `survives_process_loss`: an accepted write with a
receipt survives the writer process being killed. Power loss is not claimed.

### Atomic open-or-initialize (`OpenOrInit` / `open_or_init`)

`OpenOrInit` (Go) and `open_or_init` (Rust) replace consumer-maintained
check-then-initialize sequences with a single race-free, parent-confined
primitive:

- **Parent creation is the caller's responsibility (never `MkdirAll`):**
  `OpenOrInit` creates at most the single final directory component (`leaf`)
  inside an already-existing, non-symlink parent directory with owner-only
  permissions from creation (`0700` on Unix; a protected owner-only DACL via
  relative `NtCreateFile` `FILE_CREATE` on Windows) and never mutates
  permissions or DACLs on a pre-existing entry. Any `..` path segment is
  refused. If the parent directory does not exist, `OpenOrInit` fails
  determinately with `IOError{Op: "open", Class: "not_found"}` (within
  `OpenOrInit`, `not_found` means only a missing parent). On macOS, `/tmp`,
  `/var`, and `/etc` are symlinks and are refused when used as the immediate
  parent; place stores under a real application state directory (for example
  `~/Library/Application Support/<app>/<store>`, `~/.local/state/<app>/<store>`,
  or `%LOCALAPPDATA%\<app>\<store>`). A world-writable parent remains a
  trusted-ancestor assumption for directory renames, while owner and mode/DACL
  checks fail closed on any swapped leaf.
- **Exclusive serialization & `InitializedByOpen` signal:** `OpenOrInit`
  acquires the exclusive store lock (`LOCK_EX` / exclusive `LockFileEx`) before
  deciding whether to initialize or open, so concurrent callers serialize
  cleanly without racing partial metadata. Callers that require pre-existing
  history must use `OpenExisting` / `open_existing`; after `OpenOrInit`
  returns, `Store.InitializedByOpen()` / `Store::initialized_by_open()` reports
  whether this call initialized a new store (`true`) or opened an existing one
  (`false`).
- **No auto-repair — operator remedy for incomplete initialization:** When
  `STORE` is absent and initialization artifacts (`attempt.key`, `diag.key`,
  `profile.json`, `streams`, or `bodies`) are present, `OpenOrInit` refuses
  determinately with `ErrIncompleteInit` (wrapping `ErrStoreInvalid`; Rust
  `Error::is_incomplete_init()` / `STORE_INVALID_INCOMPLETE_INIT`). Because
  `STORE` is written last, no store existed and no records were accepted; a
  crash during first initialization requires a human operator to inspect and
  remove the directory before the next start — `recordprims` never repairs or
  deletes it automatically.
- **Foreign directories & `lock`-only cases:** A non-empty directory without
  `STORE` and without store initialization artifacts (including a directory
  containing a non-empty file named `lock`) refuses determinately with
  `ErrDirectoryNotEmpty` (wrapping `ErrStoreInvalid`; Rust
  `Error::is_directory_not_empty()` / `STORE_INVALID_DIR_NOT_EMPTY`) without
  creating a `lock` file. By contrast, a directory containing **only** an empty
  0-byte `lock` file is initialized cleanly: this covers both recovery from a
  crash after `lock` creation before `attempt.key` and (indistinguishably) a
  foreign directory holding only an empty 0-byte file named `lock`.
- **Fixed creation options (`IdempotencyWindow`, `BodyRemovalStream`):** When
  opening an existing store, leaving `IdempotencyWindow` or `BodyRemovalStream`
  unset accepts the store's persisted values. Passing an explicit value is an
  assertion about the existing store (these settings are fixed at creation and
  never rewritten); `IdempotencyWindow` assertions compare integer millisecond
  values (`Milliseconds()` / `as_millis()`), checked before
  `BodyRemovalStream` when both differ. Any mismatch refuses determinately with
  `ErrOptionMismatch` (wrapping `ErrStoreInvalid`; Rust
  `Error::is_option_mismatch()` with `STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH`
  or `STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH`), while store-integrity
  damage (such as a profile digest mismatch) remains plain `ErrStoreInvalid`
  and does not match `ErrOptionMismatch`. On an option mismatch, open the store
  with `Open` / `OpenExisting` (`open` / `open_existing`) to read its persisted
  values — never re-initialize the directory. Leave both unset unless you
  intend to assert.

### Read-only and offline snapshot access

Two explicit read-only entry points expose the filesystem stratum without
creating or modifying any file, directory, or derived index inside the store
root:

- **Concurrent read-only (`OpenReadOnly` / `open_read_only`):** acquires a
  shared store lock (Unix advisory `LOCK_SH`; Windows shared `LockFileEx`) on
  the existing `lock` file during open-time metadata validation (`STORE`,
  `profile.json`, `attempt.key`, `diag.key`) and for the duration of each
  logical read call (including the full `Release` / `ReadServed` decision and
  frame-delivery loop). Multiple concurrent readers run in parallel and
  serialize cleanly against an exclusive writer (`LOCK_EX` / exclusive
  `LockFileEx`), returning `ErrLocked` when `LockTimeout` expires. Consistency
  is per logical read call: successive calls may observe different cuts as
  writers commit between calls. `OpenReadOnly` never creates `lock` and never
  falls back to lockless access: if `lock` is missing (for example on a
  pre-`0.1.3` store before its first mutation), it returns a determinate
  `not_found` I/O error on `"lock"`.
- **Whole-call fail-closed stream discovery (`ListStreams` / `list_streams`):**
  detached-sealed streams and sealed or reclaimed compaction predecessors list
  cleanly with `Sealed: true`. Discovery fails closed for the entire call
  (without disclosing host paths or internal stream hashes) when it detects a
  quarantine `SEALED` marker, a stray entry under `streams/`, a missing or
  invalid `seq=1` `stream_opened` header, a hash mismatch, an invalid
  `stream-seal.json` or `reclaimed.json` document, or a failed replay on a
  detached-sealed stream. For live unsealed streams, discovery inspects only
  the `seq=1` header; verifying the rest of a live journal (such as detecting a
  torn tail) requires opening the stream. Healthy streams remain directly
  accessible by stream ID through `OpenExistingStream` /
  `open_existing_stream`.
- **Offline / frozen snapshot (`OpenSnapshot` / `open_snapshot`):** opens a
  frozen copy or offline snapshot with zero OS locking and without requiring a
  `lock` file, while preserving full confined-root verification (ownership,
  permissions, symlink/hardlink refusal, filesystem allowlist) and in-process
  reentry/close fencing. Callers must ensure no writer is mutating the target
  directory concurrently. If a stream journal in a crash-consistent snapshot
  carries a torn final line or incomplete atomic group, reads fail closed with
  `ErrDamagedTail` (`Error::DamagedTail`) rather than serving a prefix.

## Object-store stratum (`ndjson-cas`)

The object-store stratum keeps each stream as segmented NDJSON objects plus a
small `head.json` that names the committed segments. Every state change is a
conditional write of `head.json`, so concurrent writers are linearized by the
backend rather than by a lock.

### Required backend capabilities

A backend must provide all three of the following. A store refuses to
initialize or open on a backend that does not advertise them, and never falls
back to unconditional writes.

| Capability | Meaning | S3-style request |
| --- | --- | --- |
| Create-only write | Write a key only if it does not exist. | `PUT` with `If-None-Match: *` |
| Compare-and-swap write | Write a key only if its current validator matches. | `PUT` with `If-Match: <etag>` |
| Coherent read | One read returns the full bytes and the validator of those same bytes, with read-after-write consistency. | `GET` returning body and `ETag` |

The backend must also list keys under a prefix in byte order and delete keys.

### Write outcomes

Every conditional write and every delete reports one of four outcomes:

| Outcome | Meaning |
| --- | --- |
| `not_started` | The request failed before it was sent. Nothing changed. |
| `not_committed` | The backend rejected the write without changing state, for example a failed precondition (HTTP 412). The rejection names its kind: `already_exists`, `token_mismatch` or `other`. |
| `committed` | The backend acknowledged the write as durable. |
| `unknown` | The request was sent and the outcome is not known, for example a dropped connection or a timeout after sending. |

The store holds backends to one rule: **a write succeeded if and only if it
reports `committed` with no error.**

- Any other outcome reported without an error is treated as a failure, and
  the outcome is kept.
- An error reported together with `committed` is treated as `unknown`.

### How the store uses outcomes

State advances only through a `committed` write of a stream's `head.json`.

Other writes are handled by kind:

- **Segments and checkpoints** are content-addressed: the key embeds the
  SHA-256 of the bytes. A determinate create-only write (`not_committed`) that
  reports `already_exists` is accepted as the same content without reading it
  back, and the operation continues to the head write. When `already_exists` is
  accompanied by an `unknown` commit outcome, the stored object is read back
  and accepted only when its bytes are identical; if the read fails, an
  indeterminate error is returned before the head is written. Any other
  failure, including `unknown` without `already_exists`, stops the operation
  before the head is written.
- **Bodies** are compared byte for byte. A create-only write that reports
  `already_exists` is accepted only when the stored bytes are identical;
  otherwise the operation is refused.
- **The reclamation summary** returns an indeterminate error on `unknown`
  before any comparison. A determinate `already_exists` is accepted only when
  the stored bytes are identical.
- **Head writes** that report `unknown` during an append are followed by a
  read of the head. If the head holds a live entry for the same idempotency
  key with the same record digest, that receipt is returned; otherwise the
  caller receives an indeterminate error.
- **Reclamation** returns an indeterminate error on an `unknown` write of the
  head, as for the summary, before any segment is deleted. Once the head write
  has committed, segment deletes run in turn; if one fails or its outcome is
  unknown, earlier segments may already be gone and that delete may itself have
  landed. Retrying with the same successor re-issues the deletes for every
  segment in the summary, including any already removed.

### Compaction and reclamation

A stream can be sealed and continued into a compacted successor stream. Once
the successor is established, the sealed predecessor's segments can be
reclaimed. Reclamation first publishes a write-once summary of the predecessor
(its historical cuts and pin sequences, so continuations opened at earlier cuts
remain verifiable), then records the reclaiming successor in the predecessor's
head through a compare-and-swap, and only then deletes segments. A second
reclaimer that finds the head already reclaimed by the same successor re-issues
the segment deletes; it never rewrites the summary or the head. A reclaimer
naming a different successor is refused.

## Testing a backend

The bucket stratum is tested against an in-memory backend that can inject each
outcome on any key, including `unknown` with and without the write having
landed. Tests show that an unknown or contract-violating write of the
reclamation summary or head deletes no segments, and that the tested retry
paths for append, compaction and reclamation converge. Tests against live S3-compatible services are not yet part of
the suite.
