# Browser media encryption contract

Every new file or folder upload uses browser encryption. The picker opens
directly. Missing or changed descriptors, invalid preparation tokens and
plaintext upload requests are rejected by the server.

## Data and key paths

The browser encrypts each complete upload into private temporary ciphertext
storage before reserving its storage destination. It reads at most one 1 MiB
plaintext chunk at a time; the temporary file is removed after completion or
failure. The Master and storage nodes receive ciphertext, including for
Master-owned objects. Master-managed lyrics use the same format and the Master
retains lyric relations. Existing content can be downloaded before cutover and
uploaded again through this same workflow.

The configured single-file upload limit applies to the input file size.
Encrypted transport allows the bounded GCM tag overhead above that
limit; preparation and upload enforce the same descriptor and size rules.

Version 1 uses AES-256-GCM with independent 1 MiB chunks and 128-bit tags. A file
descriptor contains a random 128-bit `file_id`, random 64-bit `nonce_prefix`,
plaintext size, ciphertext size, chunk size, version and algorithm. Chunk IVs
are `nonce_prefix || uint32_be(chunk_index)`; additional authenticated data is
`frontiercloud:chunk:v1:<file_id>:<plaintext_size>:<chunk_index>`. Ciphertext size
is `plaintext_size + 16 * ceil(plaintext_size / 1048576)`. Descriptors are checked
at every persistence, signed capability and restore boundary.

Each file key is HMAC-SHA-256 of an independently generated persistent 256-bit
premaster, with message `frontiercloud:file-key:v1:<file_id>`. Unique file IDs
and retained small tombstones prevent reusing a key/nonce pair after canceled
or deleted uploads. A storage retry may resume the same authorized object and
identical descriptor; it cannot attach that descriptor to a different object.

A browser and Master establish ephemeral P-256 ECDH once per authorization
session. HKDF-SHA-256 uses a random 32-byte salt and
`frontiercloud:browser-wrap:v1:<session_id>` to derive an AES-256 wrapping key.
Master returns each authorized file key as an AES-GCM envelope with random
96-bit IV and AAD `frontiercloud:key-envelope:v1:<session_id>:<file_id>`.
Master computes these small envelopes, permissions and byte hashes; it does
not encrypt, decrypt, transcode or compress ordinary media content.

Algorithms and nonce requirements follow
[Web Cryptography](https://www.w3.org/TR/WebCryptoAPI/) and
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).
[Build-time obfuscation](browser-crypto-assets.md) adds bounded reading effort
without replacing those algorithms or adding expensive playback transformations.

## Authorization consumption and expiration

An authorization is bound to either the authenticated Admin session or an
HttpOnly same-site browser cookie. Key endpoints require same-origin requests
and HTTPS, with a loopback-only development exception. Public media authorization
checks the current object and ownership for each envelope. Hiding an audio or
video directory filters the default list. An exact address or the reveal gesture
uses the same playback authorization. A public session is limited to its own cookie
and public operations.

On the sealed tree, the Master checks the exact audio track and its current
link to the requested lyric. Hiding the track's directory removes it from
ordinary listings but preserves playback and linked lyrics at its exact
address. An orphan lyric or a link from a different track cannot authorize
the request. The built-in fallback is available only when the tree selects
it. A failed read of an explicitly linked lyric never triggers that fallback.

The session has a fixed 15-minute lifetime. Multiple files, Range requests,
seeks and continuous playback reuse its wrapping key; file requests do not
extend its deadline. The server returns a conservative `expires_in` of 1–900
seconds. Page and service worker use a shared monotonic countdown starting
before the handshake request, so client clock offsets and wall-clock changes
cannot renew authorization. Envelopes retain the original server `expires_at`.
“One-time” means one ephemeral handshake and one bounded
authorization session, not one file or one HTTP request. The server bounds its
in-memory session registry to 4096 entries: up to 3584 public authorizations and
512 separately reserved Admin authorizations. One cookie or Admin binding may
hold at most 16 unexpired authorizations, allowing independent browser tabs.
Public handshakes additionally allow at most 8 creations per browser cookie and
64 per client IP in a fixed one-minute creation window. Client IPs come from the
configured trusted-proxy resolver. The bounded window cache holds at most 8192
entries and reclaims expired windows. Admission failures return HTTP 429 with
`Retry-After: 60`; playback stops with a retryable user-visible failure instead
of repeatedly creating sessions. These limits never evict or renew existing
authorizations, and file-key/Range requests do not consume creation windows.
Master process restart, explicit server
revocation through `/api/v1/media/crypto/revoke`,
Admin logout or timeout invalidates further envelope issuance. Upload preparation
tokens are independently signed, bound to the Admin session and descriptor, and
expire after 15 minutes; reservations still follow the upload lifecycle.

The browser keeps non-extractable CryptoKey objects in memory and obtains a new
authorization when needed after expiration. A restarted worker re-registers the
live page and retrieves its still-valid in-memory keys without another ECDH
handshake or an extended deadline. A non-persisted page exit clears that page's
key caches and revokes its worker capability; it does not clear other pages'
worker access or call the server revocation endpoint. Decryption tag
failure or identity mismatch is terminal: no plaintext fallback or unverified
chunk is delivered. This controls this application's behavior. An authorized
browser user can preserve keys or plaintext; revocation cannot erase already
received bytes and this feature provides no DRM guarantee.

## Playback, downloads and durable lifecycle

A same-origin service-worker URL represents plaintext. For sealed catalog
entries, a random page-local handle replaces the logical path in that URL.
The owning page resolves it for Master authorization. It is neither the disk
locator nor an authorization credential. Logical names remain visible to
the authorized catalog and the Master. Sealed inline and standalone lyric
URLs use the existing opaque catalog handle and resource ID. The Master
matches both before resolving the current association. The worker maps plaintext HTTP
Range requests to whole ciphertext chunks, authenticates before exposing each
chunk, trims the requested range and returns plaintext-sized headers. Native
video and the existing continuous MP3 MediaSource path use the same adapter.
The continuous MP3 reader retries interrupted network reads from the delivered
offset. Local, Direct and Relay storage transport opaque ciphertext through
the authorized route.

Public encrypted-tree grants use the Master's authenticated placement and
the acknowledged transport revision. Both the wrapped key and the read
capability remain available when an otherwise paired storage owner is
offline. Direct uses only the confirmed HTTPS origin. A new advertisement,
revocation or policy change invalidates the old binding. Policy application
still verifies the reader. Reissuing a playback grant sends no probe to the
owner. Issuing or renewing a grant requires a reachable Master. A cache miss
also requires a ciphertext read over the authorized transport.

Admin downloads decrypt in the browser. The sealed download plan binds each
file to its identity and snapshot and allows up to 5000 files. Folder downloads
use browser-streamed ZIP64 with CRC32. ZIP entries retain full managed paths even when their
attachment basenames match. An encrypted or mixed download plan records one
canonical Admin download audit before it is returned; an audit failure refuses
the plan. Subsequent chunk/Range requests do not add per-file download audits.

The legacy mixed-file path also accepts plaintext entries. They bind the
issued durable media ID and a small
digest of source identity/version, rather than reopening an unqualified path.
A renamed/deleted/replaced source fails closed; equal byte counts do not permit
substitution. Local reads retain a mutation lease through the pinned descriptor
stream. Direct/Relay grants still bind the immutable storage object ID. Pure
plaintext attachments retain their existing download audit and delivery path.
The 5000-file browser plan limit applies to encrypted or mixed selections.
The server checks the complete selection in metadata batches before choosing
the download path; all-plaintext selections retain the existing uncapped ZIP
path, including directories larger than that browser limit. Invalid metadata
or a later encrypted entry cannot trigger plaintext fallback.

The worker keeps authenticated ciphertext in memory only, with LRU eviction,
a 32 MiB total limit and a five-minute lifetime per chunk. It writes no playback
cache to disk. The cache contains no keys, plaintext, credentials or signed
URLs. Each read still requires a page capability, a valid grant and AES-GCM
verification before any plaintext is delivered.

The public MSE player marks its virtual sealed audio requests with
`X-Fc-Audio-Playback: 1`. This signals playback intent and grants no access.
Only the client that owns the page capability may play a cached chunk locally
under a still-valid grant for the same resource and encryption descriptor.
This includes a manual switch to a prefetched song. Neither the Master nor
the owner is contacted for that hit. Concurrent playback and prefetch reads
of the same chunk under the same authorization share one in-flight request.

Local hits can use the grant until its deadline. A network read retains the
ten-second renewal margin. Expiry, known invalidation or a changed identity
requires fresh authorization. If the Master rejects the public browser
session with HTTP 401, the page discards that session and its grants.
Selecting the track again requires a new handshake.
The server can revoke access before the page learns of the change. Until the
page learns of it or the grant expires, eligible cached audio can still play.
Other clients, ordinary reads, downloads and non-audio content gain no such
exception. Ordinary cached reads still require a fresh server decision for
the expected file ID. Pages without the revalidation acknowledgement fall
back to normal authenticated source reads.

For sealed MP3 playback, the first successful append starts a sequential
background read. The current song has priority. The next compatible song
can use the remaining byte budget, including authentication tags. When the
current ciphertext alone exceeds 32 MiB, read-ahead moves with the append
position and covers at most four additional blocks. Low playback buffers
reduce speculative work to the imminent block. An older worker receives
only selection changes and cancellations. Hits update eviction order without extending the five-minute lifetime
of a chunk. Switching tracks, invalidating a descriptor or leaving the page
cancels outstanding prefetch. Loss of the worker or expiry can require new
source reads.

Only same-origin Relay prefetch GETs carry `X-Fc-Audio-Prefetch: 1`.
The relay keeps one of four slots available for foreground traffic. The
dedicated ingress Relay connection pool waits up to 30 seconds for headers.
Control and ticket pool budgets and absolute drain deadlines stay unchanged.
Known temporary file-open failures and busy slots return HTTP 503. A
foreground reader joining a speculative read can share its 503 and resume
with ordinary priority. Identity and authorization errors remain terminal.

In the sealed catalog, Admin directory hiding commits the discovery rule
before success. The default listing omits hidden descendants. An exact media
address still requires a valid session and an authorized placement. Hiding
a directory is not access revocation. Lyrics and recordings
retain their separate authorization rules. Previously issued Direct bearer
grants expire on their original deadlines. Restoring a
directory clears its explicit rule and supported descendant directory rules
while keeping any rule above it and preserving placements and ciphertext.

A changed encryption descriptor cannot reuse an earlier object's
entry. Page exit still revokes that page's grants; worker restart loses the
ciphertext cache. Renames preserve file
identity and descriptors; delete/recovery journals and backup validation include
the metadata. Admin trees and search results carry the same descriptor, so
encrypted media and lyrics retain their status after rename.

Admin virtual encrypted downloads and ZIP downloads use attachment navigation and the
worker's `Content-Disposition` filename. They omit the link's `download`
attribute so Chromium dispatches the worker fetch; the live page remains open
to provide its existing keys.

Encrypted lyrics use the same LRC parsing and normalization contract as server
`ParseLRC`, including millisecond `.`/`:` fractions, second bounds, offsets,
Unicode line boundaries, trimming and deduplication. Shared regression vectors
cover both implementations; invalid UTF-8 and invalid timelines fail closed.

### Personal recordings

Karaoke decrypts linked lyrics in the browser. When recording starts, the
page captures the available lyrics. A guest preview keeps encrypted-source
lyrics in page memory and omits them from the preview file. To save the
recording to an account, sign in and select a writable Direct storage member.
Without one, the upload stays unavailable.

For a sealed recording the browser appends the captured lyric entries and
title in a footer with a 2 MiB JSON limit. It then encrypts the entire
recording, including that footer. The ticket carries the recording identity,
destination, title, ciphertext digest, encryption descriptor and preparation
credentials. The lyric text stays out of the ticket and the account listing.
The Master verifies the owner's receipt before publishing the recording.

History playback authorizes the current recording owner and reads the
encrypted footer through the worker. The snapshot survives renaming or
deleting the original lyric. For a download the authorized tab fetches the
worker response itself, checks the full length and account identity, and
saves a temporary Blob. Saving requires browser space for the complete file.
The page revokes the object URL after handoff.

The separate legacy recording path encrypts lyric JSON independently, with
a 1400 KiB plaintext limit and a dedicated `recording_lyric` key namespace.
Its preparation and ticket checks bind the original source and lyric
relation. These limits and checks concern the legacy snapshot format.

### Premaster recovery

The premaster lives at `DATA_ROOT/media-keys/media-premaster.key`, separate from
node signing credentials, and requires regular-file ownership/permissions.
It must be backed up independently into operator-controlled offline recovery
material. Business backups sent to storage contain metadata, not this secret;
encrypted recovery requires a separate key proof. Missing key material with
encrypted objects fails startup instead of generating a replacement. A durable,
domain-separated public key fingerprint in SQL is included in business backups;
startup rejects a different valid-length key, a missing registered key, and
encrypted metadata without that fingerprint. Storage nodes do not load the
Master premaster or issue browser key envelopes. Losing
the premaster makes existing encrypted media unrecoverable.

The public verifier is stored in `media_crypto_keys`. A Master restored from a
business backup must restore and prove the original premaster before starting
its browser key service. An existing Standalone promoted to Master continues
using its existing verified premaster.

The database must already match the release snapshot, or be empty on
first activation. See [schema requirements](../migrations/README.md),
[Compose rebuild](compose-rebuild.md) and [abandoned-upload recovery](upload-lifecycle.md).
First activation still requires independent backups and stopped database/file
writers. Production upgrades remain explicit host-side operator actions.
