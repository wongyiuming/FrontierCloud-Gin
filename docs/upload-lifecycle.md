# Upload lifecycle and abandoned-browser recovery

Refreshing a page can interrupt a transfer or lose the reply after the owner
has already written the file. A browser disconnect, an expired capability or
a missing response alone cannot justify deleting data or refunding quota.

## Current encrypted-tree uploads

Select a writable member in Admin. Select the Master for lyrics. The browser
encrypts the file and computes its ciphertext digest before requesting a
reservation at `/api/v1/media/admin/upload/selected/prepare`. The Master binds
the upload ID, destination member, path, digest and encryption descriptor.
Direct uploads send ciphertext to the named owner. Local and Relay transfers
enter through the Master. The Master verifies the signed owner receipt before
completing publication.

If the transfer or its final reply is interrupted, keep the page open. The
browser checks the original task's status and can recover its receipt.
When prompted after a disconnect, restore connectivity and use the button
in the upload progress panel to recheck the original task. The client can
finish an existing receipt without resending
the bytes. If it must cancel, the Master first records cancellation and blocks
completion. The original owner must confirm cleanup of that operation before
the Master releases its pending name and quota. A transient write failure can
trigger one clean retry after confirmed cancellation.

After reloading, select the same destination and files again. The Admin UI
skips occupied names. For a pending conflict, review the old task before
confirming completion or cancellation. Confirm other windows have stopped
uploading before authorizing cleanup. If the owner is offline, restore its
availability and recheck the original task. Preserve the original data and
operation records until recovery succeeds.

The encrypted-tree workflow uses signed publication and cleanup receipts.
The legacy reservation expiry schedule below does not provide a deadline for
releasing a selected upload.

## Legacy upload-session recovery

The Master retains the existing 30-minute reservation deadline. A background
sweep runs immediately at startup, then waits a full 30 seconds after each
sweep finishes before starting another. Each sweep examines at most 50 expired
reservations serially. A long sweep cannot accumulate timer ticks and cause
continuous verification work without a cooldown. Checks start with ten seconds and allow one additional
second per 16 MiB, capped at 180 seconds; a sweep is capped at 180 seconds.
Storage digest verification uses a separate one-connection pool, so hashing
large files does not consume the ten-second heartbeat pool. Failed checks
rotate without renewing expiry or refunding quota.
Expiry permits investigation; it is **never evidence to delete media**.

Each role also performs an online sweep of orphan `.upload-<id>.part`, lease
and temporary-journal names, with at most 50 removals per pass. It holds the
exclusive volume lease, checks the stage OS lease and refuses publication
recovery fences. Live streams, final managed files, unknown names and durable
publication journals are preserved. This closes the ordinary Standalone and
Master staging-cleanup gap without requiring a restart. It reclaims physical
staging bytes independently of the Master's unchanged reservation deadline;
it does not prematurely refund logical quota or replay/hash publication work.
Stage-only housekeeping retains warm catalog entries; ordinary business write
leases continue to invalidate the catalog.

- Master-local: acquire the same cross-process session lease as transfer,
  finalize and cancel; take the volume mutation lease. If a committed media
  identity, unknown file, recovery journal or active writer exists, defer.
  Only confirmed absence permits atomic reservation/quota release.
- Direct/Relay: query the currently paired, verified HTTPS storage node.
  A complete matching object/size/SHA-256/ETag receipt repairs the lost
  Master finalize. The file is preserved. A not-found response must additionally
  pass the signed, **non-destructive** `storage-control/upload-absence` operation
  before refunding capacity. It checks identity, path, pending stages and journals
  under the same exclusive cross-process volume lease as publication, then
  durably fences that upload generation. It never calls ordinary media delete.
- Offline, authentication failure, generic HTTP failure, invalid receipt or
  cancellation keeps the reservation; retry later. Completed catalog entries
  do not enter this expiry sweep.
- Storage appliances also reconcile abandoned stage reservations during
  normal service, using their stage OS lease. They do not discard live streams
  or publication journals. Quota release and audit remain transactional.

Direct browser upload capabilities expire after five minutes and are issued
with the initial reservation; the thirty-minute Master deadline does not
renew them. An admitted long upload still holds its storage stage lease.
Server-relayed transfers hold the Master session lease. Timeout cannot race
these live writers. No unload beacon is trusted as physical cleanup proof.

### Browser refresh and storage upgrade boundary

Refreshing or closing a browser does not by itself prove an incomplete upload
safe to discard. The Master investigates after the original 30-minute deadline,
with at most 50 items per sweep and a full 30-second cooldown after completion.
Capacity is released transactionally only after local leases and absence checks,
or a signed remote `upload-absence` durable generation fence, establish safety.
Offline storage, interrupted checks, timeouts, unknown bytes and publication
journals retain the reservation for later investigation.

An admitted transfer remains protected by its real upload lease across expiry.
Local publication can finish normally. A Direct or Relay transfer that finishes
after ordinary finalize expires is repaired by subsequent complete-object,
length and SHA-256 receipt verification. Recovery preserves committed bytes and
never refunds unverified capacity to a new upload.

Older storage without `upload-absence` can repair complete objects but cannot
prove missing uploads safe to release. Upgrading only the Master cannot enable
automatic release on those nodes. Operators must manually upgrade each affected
storage appliance while preserving media, database, identity, keys and
`.storage-abort-*` / `.storage-legacy-fence-*` metadata. Recovery never falls back
to the old deletion endpoint, and production storage is never auto-upgraded.

Actual blocked body-reader regressions cover plain and encrypted Local, Direct
and Relay transfers crossing expiry, protecting reservations and quota until
publication or verified recovery. An encrypted abandoned-upload regression
also retains the consumed file-key/nonce tombstone while allowing a fresh
same-path selection. Added tests are not deployment evidence; executed results
are recorded separately in the current validation evidence.

### Atomic absence and storage upgrade boundary

An old `stat -> delete -> refund` sequence was unsafe: a direct PUT could commit
between the stat's 404 and delete. The deletion endpoint is intentionally allowed
to delete committed media for ordinary admin deletion, so using it for upload
recovery or cancellation could remove a valid file without publishing it on the
Master. A second stat would merely move, not close, this race window.

The new paired absence operation returns a receipt matching the exact
`upload_id`, `object_id`, path and `durable-generation-v1` fence. A committed row,
unknown file, pending reservation or unassociated private stage/journal causes
deferral, without changing bytes or either node's quota. The signed upload token
now carries its reservation generation. PUT checks its expiry and generation
fence **again inside the exclusive lease immediately before ReserveOwnedUpload**;
a request authenticated earlier but still queued cannot start writing after the
absence receipt. A fresh reservation has a different generation and can upload
the same path. Explicit cancellation uses the same non-destructive operation.

Storage nodes must be manually upgraded to implement this capability. Older
nodes without this operation may support complete-object stat/finalize
recovery, but cannot automatically release absent uploads: missing API, auth,
network errors or invalid receipts retain the reservation. There is deliberately
**no fallback to the legacy destructive endpoint**, and no automatic storage
version synchronization or production storage update.

Small private `.storage-abort-<upload_id>` metadata files persist with the media
root, not the SQL database; keep them in filesystem/migration backups. A separate
`.storage-legacy-fence-<object_id>` marker rejects only old generation-less
capabilities for that object; new signed generations remain writable. These
markers are not media or catalog entries and must not be age-pruned while a late
admitted worker may exist. They consume one small filesystem allocation each per
aborted generation/object, so monitor inode and disk use. Publication writes a
bounded 2 KiB maximum temporary file, fsyncs it, hard-links it atomically without
overwrite and fsyncs the directory. Normal failure removes only its unpublished
temporary name; a hard crash can leave a private `.storage-fence-tmp-*` artifact
which is not an authorization fence. Offline maintenance may remove those exact
temporary artifacts after all writers stop; never remove final fences by age or
mistake them for cache. Missing media-root metadata backups weaken admission
fencing and must not be presented as lossless restoration.

## Distinguishing placement conflicts from invalid paths

Direct children of a media directory share a storage member. A pending
reservation can block other filenames in that directory when a different
member is selected. A historical completed session without live placement
alone cannot establish that affinity.

MP3 under `vido/` is a separate type/path rejection, not a stale reservation:
audio belongs under `music/`. Do not weaken category validation or silently
move an operator's file while repairing reservations.

## Regression coverage

The selected upload HTTP tests cover Local, Direct and Relay completion.
The [private browser suite](private-browser-acceptance.md) exercises the real
Admin picker and encrypted uploads. Admin aborts active byte transfers on
`pagehide` and `offline`. Browser cleanup is best effort, so a lost peer
may leave the server to resolve the operation through its durable state.

The following checks apply to the legacy upload-session protocol.
Tests cover abandoned retry, live lease, unknown bytes, completed placement,
unexpired reservation, audit rollback, periodic dead-stage cleanup without
restart, Direct/Relay lost-finalize preservation, offline deferral and wrong
receipt rejection. Real TLS tests distinguish 404 from 401/403/409/5xx.
Race tests publish after a stat 404 and prove that absence conflicts while media
bytes, storage catalog and quota survive; they also cover late admitted PUT,
legacy unsupported API, live writer/journal rejection and fresh same-path retry.
Controlled-clock scheduler tests execute the production scheduling function
with short and long sweeps, proving a full completion-relative cooldown and
parent cancellation during work, waiting, and before the first sweep. They do
not sleep for 30 seconds or change the system clock.
Business repository tests run against SQLite on the bounded
development host, not production fixtures or the three-minute hosted test CI.
