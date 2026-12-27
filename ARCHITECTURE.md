# FrontierCloud Architecture Boundaries

This document records invariants that must survive feature work. It is intentionally stricter than a feature list: contributors should understand **what FrontierCloud is allowed to become** before changing cross-cutting code.

## 1. Roles and authority

FrontierCloud runs as one of three roles:

- **Standalone** — one node owns business state and local media.
- **Master** — the only business authority in a cluster. It is the default public ingress and owns the Admin domain and APIs.
- **storage node** — a resource node paired to a Master. A storage node provides authenticated health, storage/data-plane and node-control capabilities; it is not a second business authority.

A cluster has exactly one business Master. Do not introduce multi-Master, implicit leader election, automatic Master failover, or peer-to-peer business writes under an unrelated feature change.

Fixed Master/storage node roles require certificate-verified HTTPS. Loss of the TLS requirement must fail closed rather than silently downgrading a fixed role.

### Public ingress and native resource transport

Business authority, public ingress, resource ownership and resource transport
are separate facts. The Master remains the sole business writer and retains the
media premaster. One active ingress serves new public sessions; the Master is
the default. An eligible storage node may be explicitly selected as ingress
without becoming a Master. Prepared Linux SQLite Master startup installs the
ingress prerequisite using the authenticated Owner and encrypted catalog tree.
Each candidate must still pass the signed proxy and encrypted media probes.
Deployment acceptance requires verified new-format uploads, reads,
authorization and recovery on the supported paths.

Each native owner has an independently configured Direct or Relay policy.
Relative to the active ingress, an object owned by that ingress is Local;
otherwise its effective access is its owner's applied policy. Switching ingress
does not change policies or ownership. Direct failure must not trigger Relay,
an ingress switch or Master failover. A Master with no non-ingress policy
requires an explicit administrator choice; Local does not imply Direct or Relay.
Historical follower mode remains an observed compatibility value pending manual
confirmation.

The existing storage-member `MasterLocal`/`Local` fields describe historical
placement and are not the new ingress-relative access classification. Do not
rewrite member kinds, object IDs, paths, versions or encryption descriptors to
change that classification. Address and routing constraints, recovery and stage
boundaries are specified in [public ingress](docs/public-ingress.md).

## 2. Business state versus resource state

The Master owns business truth, including lyrics and lyric relations, playback/business facts, karaoke users/recording business state, Admin audit facts, and the global media catalog.

storage nodes own only the resource state required to serve their assigned data and maintain the authenticated relationship with the Master. A storage node must not become an alternate source of truth for Master business records.

## 3. Storage model

The Master exposes one logical storage pool containing Master Local and enabled native storage nodes. S3 support is excluded from the project.

- One logical media path identifies one complete media object.
- One complete object belongs to exactly one storage member at a time.
- Placement is transparent to playback/download: Local, Direct and Relay do not create different business objects. Local is an effective access classification relative to ingress, not an administrator-selected native policy.
- Storage allocation is FrontierCloud logical capacity. Physical disk capacity is observed separately.
- Admin Storage wording is intentionally split into `physical used / all` and `used / allocated`; do not conflate filesystem free space with FrontierCloud quota.

### Upload destination

Admin media upload must explicitly select the destination storage member. The
UI displays the member’s configured, authenticated node address and identity.
The selector starts empty. A display address is not an authority to send bytes:
the request identifies the selected member by its stable ID and the server
validates the current relationship, configuration and applicable transport.
The active public ingress is a separate choice and uploading never changes it.

The Admin selector submits one stable member ID; a site-type label does not
authorize automatic placement. The non-tree reservation uses the existing
transaction and upload/finalize/cancel lifecycle for that exact member. The new
encrypted-tree upload and recovery paths are still being connected and must
not be described as complete based on this non-tree path.
Direct uploads use the authenticated owner's configured upload endpoint; Relay
and Local follow their applicable serving paths.
Selecting a Relay member's displayed address does not turn it into a browser
Direct endpoint. Never accept an arbitrary browser-supplied URL as the target.

The existing immediate-parent affinity remains in force: live objects and
reservations in a folder must have one owner, and each child folder is a
separate affinity unit. When a chosen member conflicts with that owner, or is
offline, non-writable or lacks quota or physical capacity, refuse with an
actionable error; never silently select another member or move existing data.
Historical split-owner folders fail closed. The server rechecks destination,
relationship, applicable policy and capacity in the reservation transaction.
Concurrent reservations account for `reserved_bytes`, and resume, cancel and
recovery remain bound to the original member, relationship and object identity.
A new upload ticket uses the currently acknowledged owner policy. An
administrator can explicitly change it while work is pending. Loss of
connectivity never selects another route. After a cleanup receipt is durable,
retrying cancellation with the same upload ID finishes the original settlement
without another request to the owner.

Historical media requires **no migration** for this feature. Existing `storage_member_id`, `member_kind`, and `transport` remain the source of truth for the existing placement/site-type model; they are not a substitute for the independent native transport policy and ingress-relative effective access. A missing transport in a local/Standalone media tree is treated as primary/local for that existing presentation. Changing this presentation must not rewrite historical ownership.

Site-type colors in Admin are observation aids only: local/primary uses a muted green marker, Direct a muted amber marker and Relay a muted red marker. They must remain low-saturation badges rather than full-row alert colors.

Compute Worker is **retired**. Worker slots, leased compute scheduling, worker UI, or product-level Compute configuration must not be reintroduced accidentally through compatibility code.

## 4. Heartbeat and encrypted resources

### Browser encryption boundary

New managed resources use one encrypted format on every storage owner,
including the Master. The active ingress and Local, Direct or Relay
transport may change how bytes travel. They never change the encryption,
catalog or object format. Keep the logical tree encrypted at rest and use
random physical object names throughout upload and publication. The upload
UI opens the file picker directly. The server rejects uploads without valid
encryption preparation.

Start this release on its own database schema and a clean data directory.
Carry forward old media and lyrics through the existing deployment's business
download APIs and the new deployment's normal upload APIs. Record lyric
associations and ordering before cutover and compare them after upload. Keep
the verified download until the comparison succeeds. The release contract
covers the new version's own startup, restart, recovery and business workflows.
Previous versions, previous schema layouts and previous internal relationships
are outside that contract.

Before replacing a deployment, inventory and back up its complete durable
application state. Derive the inventory from the effective deployment on
the Master and every retained node, including active mounts, runtime secret
sources, databases, state directories, configured remote stores and retained
application logs outside those mounts. Preserve deployment configuration,
node identities and credentials, key material and managed resources. The
permanent AdminKey is part of that state and must be restored byte for byte.
Treat an inventory as complete only when it reconciles every durable source,
including unclassified files. Exclude only state proven to be reproducible or
explicitly approved for removal. Protect credentials and private keys during
capture, in transit, at rest and during recovery. Keep a protected copy whose
authorized recovery does not depend on the original host being available.

Verify recovery in isolation before replacing the live deployment. Confirm
that the original AdminKey authenticates through the normal Admin login and
that application settings, security state, observations, history and managed
resources can be recovered. An unaccounted durable source or a failed recovery
check blocks replacement.
Use the backup as a recovery source. Import into the new version through its
supported interfaces and its own schema.

Browser AES-GCM chunks preserve bounded Range playback and one complete object
per storage owner. The Master owns durable encryption metadata and permissions
and wraps small file keys through session-scoped asymmetric handshakes; ordinary
media encryption/decryption runs only in the browser. Fixed authorization expiry
covers multiple files without per-request ECDH. Obfuscation does not replace
standard cryptography or prevent authorized users retaining keys or plaintext.
Premaster recovery is independent of the Compose deployment lifecycle. See the
[browser encryption contract](docs/browser-media-encryption.md).

Heartbeats report node health and applied storage configuration.

For public encrypted-tree playback, the Master issues the key envelope and
short-lived read capability locally. Reader probes belong to policy application
and ingress selection. A lost heartbeat or unavailable reader must not prevent
reauthorization of cached ciphertext. The active relationship, exact policy
revision, confirmed Direct origin, ingress, browser session and authenticated
placement still bind the grant. A changed origin or unacknowledged policy
cannot inherit a grant. An uncached read waits for its original transport.
Upload admission and Admin download authorization have separate requirements.

Only the owning public page's sealed audio MSE player may reuse cached
ciphertext without contacting the Master or owner. The file identity must
match a still-valid playback grant. Expiry, known invalidation or an identity
change requires fresh authorization. After server-side revocation, cached
audio may still play until the page learns of the change or the grant expires.
The worker keeps at most 32 MiB in memory for up to five minutes per chunk.
Sealed audio read-ahead follows the MSE append position and yields to
foreground reads when playable time runs low. The worker measures idle time
at the owner while retaining the grant deadline and full-block verification.
On same-origin Relay GETs, the optional `X-Fc-Audio-Prefetch: 1` hint can
only lower scheduling priority. It grants no access. Remote ingress binds
the hint to its signed request to the Master. Storage receives no such hint.
Each participating relay limits reads to four and admits a speculative read
only while fewer than three are active.

## 5. Managed media mutation

Managed filesystem paths and database metadata form one business object lifecycle. Direct filesystem changes are not a supported substitute for FrontierCloud mutations.

Deletion uses the recovery journal/quarantine transaction path. Rename must update both bytes and metadata or roll back.

The upload recovery loop also reclaims abandoned staging on every role during
normal service. A bounded sweep owns the exclusive volume lease and removes
only reserved upload staging names without a live process lease or publication
journal. It never hashes or replays publication intents online, removes managed
final files, or treats elapsed time alone as proof that bytes may be discarded.

### Folder rename

Folder rename is deliberately narrower than a general move API:

- only supported managed `music`/`vido` folders are rename targets;
- the parent directory does not change;
- target collisions are rejected;
- active uploads and pending deletion state block rename;
- a Master coordinates all storage members containing that logical folder;
- if a later member or Master metadata commit fails, already moved members are rolled back in reverse order;
- offline storage nodes block a rename that cannot be completed safely.

All Master path mutations participate in one process-local reader/writer fence. Cross-member folder rename owns the exclusive fence from preflight through commit/rollback. Upload-session reservation, global delete, hide/unhide, and priority mutations enter through a shared fence; upload reservations and `pending_delete` then remain durable database fences after that short shared section ends. A new path-mutation entry point must join this protocol instead of creating an independent race window.

### Process model for mutation safety

The production Web service must remain a single native Go process. Media mutation fences and recovery OS leases do not authorize horizontally replicated Web services or multiple independent business authorities. Python application and display references are removed; Python is restricted to script and test drivers.

Do not add multiple Web workers as a performance tweak. Multi-process or horizontally scaled Web execution requires replacing the process-local media mutation fence with a database-backed or distributed lock, plus new cross-process concurrency regressions, before deployment topology changes are allowed.

Do not turn folder rename into an arbitrary cross-parent move without a new transaction design and federation regression coverage.

## 6. Directory priority

Folders are first-class sorting objects. Directory priority is distinct from media-file priority and uses the same bounded preference range.

The preference range is **-7 through 500000**, inclusive. Existing persisted
values retain their exact meaning; there is no reset, scaling or rank migration.
Admin dragging changes only same-parent, same-kind siblings. The Master reads the
complete scope (including hidden and off-page peers), checks a content revision,
then plans and audits a bounded integer batch in one transaction. Equal-value
ties still use the public directory/media comparators. Collisions expand a
contiguous adjustment window; peers outside it keep their values and order.
Uploads, pending deletions and renames fence unsafe scopes. Stale pages receive
409, and an unrepresentable bounded order receives 422 with no partial writes.
Slider and exact numeric entry use this same range and retain existing APIs.

Public category/subcategory ordering is `directory priority descending -> name`. Priority state is stored as managed metadata and must migrate with a successful folder rename.

Media catalog ordering is `file priority descending -> managed path -> stable media ID`.
Equal priorities must keep the same order across page loads, playback sessions,
Local/Master catalogs and cache hits. Session IDs never seed a shuffle.

Catalog ordering is cached server-side. A cache hit must not cause a new SQLite sort query; changing priority or a directory name must invalidate the catalog generation.

## 7. Lyrics

The Master owns lyric business facts and relations even when media bytes are stored on storage nodes. Lyric files are currently held on the Master; public routing must distinguish their bytes from their business metadata.

The supported hierarchy is intentionally bounded:

```text
lyrics/<file>.lrc
lyrics/<category>/<file>.lrc
lyrics/<category>/<subdir>/<file>.lrc
```

Two directories below `lyrics` is the maximum. Upload, validation, Admin tree, scoped search, download/delete collection, lyric catalog, and relation management **must all enforce the same hierarchy**. It is forbidden for one surface to accept a path that another surface cannot manage.

`lyrics/default.lrc` is an internal, automatically maintained playback fallback:

- it is not user lyric content;
- it is excluded from Admin lyric counts and relation counts;
- it is excluded from Admin media-tree/search presentation;
- it cannot be selected as a normal delete/download target;
- a fallback relation does not make a track appear to have a user-managed lyric in Admin.

Same-name auto-link is fallback automation, not an authority over user decisions. It runs only after an administrator explicitly clicks the Admin auto-link control; lyric upload and catalog refresh must never trigger it. It may fill a missing relation or replace `lyrics/default.lrc`, but it **must never overwrite an explicit user-managed lyric relation**, even when that selected lyric file is temporarily unavailable. The current-relation check and replacement happen under the same database row lock so a concurrent manual link cannot be overwritten. Auto-link must scan only the supported media and lyric hierarchy; historical orphan files outside that hierarchy cannot re-enter business state through automation.

Manual association in Admin starts with one lyric and allows selecting or
unselecting multiple tracks. The encrypted catalog keeps that workflow when
tracks are paginated. Saving applies only the explicitly changed tracks in one
transaction; tracks outside the current page or filter are not implicitly unlinked.

An accepted lyric upload is successful only after the file and its managed-object registration are durable together. A failed registration/audit transaction removes the newly published file. A later cache-invalidation failure must never delete an already committed lyric.

Synchronized lyrics wrap at the existing font size. An active line that fits its
local viewport stays fully visible; a taller line must allow native scrolling
inside that viewport so its beginning and end remain accessible. Vertical lyric
scrolling must not seek or switch tracks. Audio taps and horizontal seeking,
video gestures, media bytes and encryption boundaries remain unchanged.

## 8. Catalog and cache consistency

Bounded process-local catalog generations cache expensive scans/catalog queries. Browser/API cache headers must not make mutable directory structure remain stale after a successful Admin mutation.

For mutable catalog APIs, the HTTP client revalidates while a single-process cache avoids repeated catalog work. All domain handles from one selected Store share a SQL commit generation; successful writes conservatively invalidate it, rolled-back writes do not. Managed filesystem mutation fences also clear the cache, including ambiguous/failing mutations. A fill racing a commit is not published. Scope keys separate role, media type, path and hidden visibility; deterministic ordering is applied to copied results without per-session entries. Cache hits never bypass readiness, role checks or stream authorization.

`MEDIA_CATALOG_CACHE_TTL` defaults to 300 seconds, accepts 0 to disable, and is bounded by 86400. Admission is capped at 64 entries / 8 MiB accounted payload; entries above 1 MiB bypass caching. Errors are not cached, waiting readers honor cancellation, and restart drops all cache state. Stores without an invalidation contract bypass caching. This is not cross-process cache coherence: maintenance/offline writers must close the native runtime fence first; live direct SQL or filesystem edits remain prohibited.

## 9. Playback continuity

Compatible MP3 playback is one continuous browser media session: one audio element, one `MediaSource`, and one `audio/mpeg` `SourceBuffer` in sequence mode. Each appended segment retains its media identity when a catalog refresh reorders the queue. A track boundary updates business metadata and accounting; it must not recreate the player, switch `src`, call `load()`, or introduce a second standby element.

The browser keeps a bounded playback window rather than downloading an album into an unbounded SourceBuffer. Appends are backpressured by the playback clock, old ranges are pruned after a boundary, and `QuotaExceededError` retries the same bytes silently without marking a track as failed.

All SourceBuffer appendBuffer and remove operations share one serialized queue. A network/body read interruption retries the same track at the exact byte offset, with bounded backoff and cancellation on a deliberate user switch. A waiting reader never completes a segment, skips a track, adds a runtime yellow warning, or starts a replacement player. Decoder/identity errors remain distinct and hold the current session for diagnosis; they are not mislabeled as a successful truncated read.

The player exposes stable track-local duration and time over the global MSE timeline. A seek inside the current buffer moves that timeline directly. A seek outside it restarts the same logical track with an open-ended HTTP Range request near the requested byte position, preserves playing/paused state, and resumes a transiently interrupted range from the explicit base plus delivered bytes. It must not clamp the request to the buffered edge or show a playlist failure notice for a recoverable read.

The initial continuous profile is MP3-only. Other accepted audio formats remain manually playable through the single-track fallback and are visibly skipped by automatic continuation. Video remains outside this architecture.

The complete browser and release contract is documented in [`docs/audio-continuous-stream.md`](docs/audio-continuous-stream.md) and [`docs/wiki/Playback-Continuity.md`](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Playback-Continuity).

## 10. Admin GUI contract

The Admin console order is an intentional product contract and is tested in both source and real Chromium layout:

1. Media management
2. Media sorting policy
3. Lyric relations
4. Karaoke users
5. IP security
6. WebRTC network relations
7. Nodes
8. Public ingress and transport
9. Site access state
10. Admin Key
11. Brand Logo

Dynamic modules must join this same final DOM/visual order. Reordering code must be idempotent; DOM mutation observers must not create self-triggering reorder loops.

Node management initially shows compact node summaries. Resource, certificate,
and retirement details require explicit expansion; refresh preserves each
node's manual expansion state for the current page session.
In the node list, Direct uses teal and Relay uses violet. Reachability has a
separate badge and does not determine the transport color.
Follower details may show system-wide CPU and memory from recent signed
heartbeats. Missing samples are omitted and cannot affect reachability.

### Runtime logging

Services write runtime logs to stdout and stderr. Docker manages collection and rotation. Business audit records remain with their owning services.

Web can optionally send selected operational events to an OTLP/HTTP receiver
over verified HTTPS. Export is off by default. Only Web holds the export
credentials at runtime. The built-in Nginx edge sends a limited access record
to Web over a project-private Unix datagram socket. Neither role exposes a
log reader or accepts remote log queries.

Export uses fixed event names, route categories and bounded fields. It excludes
raw service output, credentials, client identifiers and business audit records.
Requests never wait for delivery. The bounded memory queue can drop events.
Local logging and request handling continue if the receiver goes offline.
See [log export](docs/log-export.md) for configuration and delivery limits.

## Deployment version and data ownership

An installation runs one pinned release. Initialization creates only that
release's schema on empty storage. Startup rejects a different or incomplete
schema. Release code must not contain cross-version SQL migrations,
compatibility adapters, Redis conversions, file-layout conversions, or
in-place upgrade or downgrade commands.

To change releases, initialize a separate deployment using fresh storage.
The deployment owner exports required data and prepares the target schema,
Redis state, keys, and file layout outside the product. Restore prepared data
through the current business interfaces or by copying an already compatible
database and its related files. A database copy alone cannot restore external
objects, keys or other volumes. Keep the previous release and data available
until the rebuilt deployment has been verified.

## 11. Release topology

The independent `wongyiuming/FrontierCloud-Gin` repository inherits the old
`gin_dev` development and `gin_main` release history as `dev` and `main`.
The old repository is not renamed or rewritten. Only Gin artifacts deploy.

Absolute repository policy:

- Promote in order through reviewed same-repository PRs, `dev -> pre-release -> main`.
- Verify exact push CI on the PR source branch and exact tree equality after merge.
- Keep `pre-release` and `main` at their own reviewed PR merge commits until
  the next promotion into each branch. Only `dev` may fast-forward for synchronization.
- Never rewrite canonical branch history. Database selection does not change the release profile.

Use standard Docker Compose. Recreating containers at the same revision keeps
the project and volumes. A different revision requires the
[Compose rebuild procedure](docs/compose-rebuild.md) and matching data.

## 12. Supported runtime and validation

### Frontend baseline — HTML, CSS and native JavaScript

All frontend development MUST use HTML, CSS and native JavaScript. This applies
to public pages, players, Admin GUI, new views and subsequent UI changes.

Use browser-native DOM, CSS, Canvas, SVG and Web APIs for rendering, interaction
and animation. Do not introduce frontend frameworks or framework runtimes,
including React, Vue, Angular, Svelte, Solid, Next.js or Nuxt. Do not add JSX/TSX,
framework-specific component files, virtual-DOM rendering, or framework-based UI
component systems. Do not replace native browser rendering with an engine such
as Three.js.

Build-only tooling, such as the existing JavaScript obfuscator, and test-only
browser automation do not change this baseline. They must not introduce a
frontend framework into shipped browser code. A new UI feature, dependency or
visual redesign is not authorization to change this architecture boundary.

Only Gin/Go may serve business APIs. SQLite is the sole database engine for all deployment roles. Explicit alternative database selections are rejected. Preserve historical keys, IDs, passwords, tokens, node relationships when adopting existing data; preserving data formats does not authorize a Python runtime.

No Python application or illustrative application source is retained. Python is supported only as a test/script driver; tests call real Gin HTTP endpoints or inspect native source contracts, never import FastAPI/application services. No Python application, tests or Python drivers are packaged into the production Web runtime.

Karaoke password work has one non-queuing slot. Atomic Redis admission budgets
apply before captcha/password validation and cannot be bypassed by correct
captcha answers. Rejections return 429 with Retry-After; unavailable admission
fails closed. Captcha SVG outlines must not contain answer-bearing text/metadata;
OCR resistance is not assumed. Redis noeviction protects security counters and
sessions under a bounded memory limit. See docs/validation-and-promotion.md for
the complete contract. Public HTML has a fresh script CSP nonce bound to trusted
template source before user substitutions. Inline event attributes and eval are
forbidden; player DOM listeners, HTTPS direct storage, blob playback and
same-origin karaoke microphone access remain supported. Nginx preserves one CSP
and protects maintenance/errors; direct Go storage has its own restrictive
headers. TLS servers share a TLS 1.2/1.3 AEAD policy and negotiate HTTP/2.
See docs/public-security-baseline.md for verified scope, explicit compatibility
exceptions and manual DNS/no-mail tasks. These changes are not a penetration-test
certification. See docs/validation-and-promotion.md for
the exact budgets and release-scoped security evidence.

Heavy acceptance runs only on the prepared development host: five native nodes (one Master, two Direct storage nodes, two Relay storage nodes), all using embedded SQLite. No mixed Python/Go fleet or Python application acceptance remains. Hosted test CI has an explicit three-minute hard limit per parallel job, no serial test-job chains, Docker builds, fleet, real database, or real-browser jobs. A timeout is a failure, not permission to extend the limit. A separate exact-test-success-gated compilation workflow publishes public exact-SHA Web/Nginx runtime images, with parallel ten-minute jobs and no acceptance work. Fresh-install alias promotion waits for verified public component publication. Deployers pin manifest digests and validate runtime/schema/source/platform before use.
On a fresh online install, the deployment script resolves an empty revision to
the current main commit once. It checks publication before saving the SHA and
digest lock. A failed pull or proof stops installation. Raw Compose requires
an explicit SHA. Restarts use the saved revision and images without lookup.

An explicitly selected offline installation builds from one trusted Git
snapshot and its prepared dependencies with build networking disabled.
Record and reuse the local image IDs separately from GHCR releases.
The product runtime never builds images or contacts the Docker daemon.

Wiki operations guidance is maintained in the separate GitHub Wiki repository. Do not track docs/wiki in this repository.

Publication is a default-main `workflow_run` consumer of completed successful
source CI, not a dev-defined credentialed push workflow. Compile jobs are
free of package-write credentials; a separate immutable-main publisher validates bounded OCI data
and writes only the verified source SHA tag. It must not run candidate scripts,
Dockerfiles, containers or archive-extracted executables with write credentials.
Only exact publishers and main-only alias promotion receive automatic `GITHUB_TOKEN` `packages: write`; plan,
compile jobs do not. The public packages must grant
`FrontierCloud-Gin` Actions Write; public pulls remain anonymous. Repository
workflow writers are explicitly trusted to request package writes in other
workflows, so this is not an ACL preventing dev writers from replacing tags.
No personal package PAT or publisher Environment is required; previously
created unreferenced credentials/settings are not consumed or deployment triggers.
No current publication workflow uses a staging signing key or notification
Environment. External package permissions are not proved by source tests. The
historical PR5 bootstrap workflow and driver have been removed. No candidate
label or first-activation exception bypasses current reviewed main publication.
Historical release evidence remains dated under docs/audits.
Delivery dependencies are allowed only in these isolated publication workflows;
hosted test job chains and their three-minute limit remain unchanged.

The pre-release branch freezes the reviewed development tree. Repeat the
source, dependency, security, deployment and regression checks on an isolated
development host. There is no public staging deployment or CD receiver.
Production promotion requires owner confirmation after candidate acceptance.
Production deployment requires its own authorization.
Production storage retains its own state, identity, secrets and media.
Native immutable image builds are bounded to one CPU and 1 GiB with no extra
swap allowance. Production migration artifacts are built on the development
host before the cutover. See `docs/staging-cd.md`.

## 13. Regression rule

When an invariant can be encoded as a test, encode it. When it cannot be reliably observed from repository code (for example, who is allowed to create a Git ref), document it explicitly and enforce it with GitHub repository settings where available.

A regression may not be weakened merely to accommodate a new feature. Architectural changes require an explicit architecture update and corresponding test changes in the same development cycle.

## 14. Storage appliance deployment

`DEPLOYMENT_MODE=only_stroge` runs a resident Go HTTPS/file/control container
and a separate bounded Go certificate controller. Initializers exit; no Nginx, Redis, MySQL, updater, coturn, Admin GUI
or player is deployed on storage. SQL payload backups are files, not online
replicas or SQL BLOB copies. Master controls transport and allocations.
Business public HTTP is fixed at 80 and HTTPS at 443. HTTP_PORT and HTTPS_PORT
are retired and nonstandard business origins are rejected before startup.
The current storage deployment has an explicit network profile,
STORAGE_TRANSPORT=direct|relay. Direct defaults to and requires HTTPS 443 for
browser media/Range and Master traffic. Relay uses an authenticated communication
high port (default 8443), without idle 80/443 listeners. HTTP-01 temporarily
binds host 80 during validation and releases it after success, failure or
cancellation. Changing this deployment profile requires a fenced endpoint
transition. The separate resource policy must not reconfigure listeners,
certificates, firewall or the node control endpoint, and Direct can become effective only after its
required public capability is verified. See [public ingress](docs/public-ingress.md).
 UDP STUN defaults to 3478 and runs inside the
existing Go process: one packet loop, a 513-byte receive buffer, a small kernel
queue, at most ten datagrams/second including malformed requests. Binding only;
no TURN, relay forwarding or per-packet goroutines. Diagnostic failure must not
stop or degrade the successful HTTPS/media/heartbeat service.

Master supplies its own STUN address and every active, paired downstream storage
hostname, with custom UDP ports from signed heartbeat facts (legacy default
3478). Browser ICE diagnostics are strictly serial: one node/one live peer at a
time, close before advancing, three-second timeout, 250 ms inter-node yield,
and a cooldown of at least 30 seconds after the complete round. Same-origin
tabs share a non-queued Web Lock where supported; older browsers serialize per
page. No fan-out, overlapping timers, four-node truncation or parallel probe
workers. Reports retain the existing maximum eight observed addresses.

An address supplied by a browser is a client declaration, including when it
matches the HTTP peer address. Historical declarations keep that status.
Verified observations require a fresh session-bound observation of the UDP
source by the serving node. Storage reports must use the paired node control
channel, with the reporting identity taken from the authenticated relationship.
The signed request nonce protects transport replay. It does not establish
which browser initiated a STUN transaction. Neither client declarations nor
HTTP address matches authorize an IP ban.

All product components are built and run through Docker/Compose. Do not install
host executables, users, systemd units or invoke systemctl for product services.
Enabling TLS requires automatic certificate control in a Compose container using the same Go image,
a 0.20 CPU/128 MiB/no-swap limit, read-only rootfs and dropped capabilities.
Its exiting initializer touches only explicit volume mount roots. No host PID,
privileged mode, service-manager access, Docker socket or arbitrary commands exist.
The default Linux temporary mode uses host networking and only NET_BIND_SERVICE: no Docker 80 publication persists after
the Go listener closes. Host networking shares only the network namespace; it
does not authorize host process/filesystem/service management. Business uses a private bridge challenge service, reached through Nginx on
public 80. No user-managed webroot or optional manual certificate mode exists.
User-owned external CI/CD integration is outside the business product boundary
and may use systemd; the business GUI does not manage those host services.
Certificate TLS/control state uses project-scoped persistent Docker volumes;
container recreation must not replace the volume directory mounted by Web.
Container UID 0/GID 10001 can publish TLS for the Web's read-only group mount;
ACME account and job journal remain root-private. It is not a storage business
service. Hostname/approved CA and public paths are fixed in local Compose.
The active upstream Master observes certificate lifecycle state through existing
relationship authentication. AdminGUI provides status and authenticated,
audited certificate/key downloads; it cannot upload, configure paths, request
renewal or disable automatic renewal. Storage key exports are encrypted to the
requesting browser so Master can relay opaque data without reading the key.
Certificate accounts remain private to their originating node. Renewal uses a
mature ACME library's scheduling, retries, storage locks and ARI when available.
Published complete generations occupy a separate volume from private account
state. Edge reload performs fixed local validation and reload only; no business
process receives host service control or Docker access. First issuance failure
keeps a diagnosable controller running without plaintext business fallback.
Storage HTTP-01 binds public 80 only during validation; an occupied port produces
a clear failure without displacing another application. Relay retains its
high-port communication endpoint; Direct retains public HTTPS 443.
See [automatic TLS audit and replacement contract](docs/automatic-tls-audit.md).

### Automatic TLS for public IP identities

`SERVER_NAME` accepts a DNS name or a bare public IPv4/IPv6 identity. DNS names
retain their DNS validation contract; an IP requires no DNS record. IPs select
the approved CA's `shortlived` profile automatically, validate IP SANs with full
TLS verification, and use the same private account/cache, atomic publication,
serving proof, recovery and read-only Admin lifecycle as DNS identities. Reject
non-public IPs, zones, bracketed literals, URLs, ports and IP certificates with
more than seven days of total validity. Endpoint URL formatting remains
separate from this certificate identity input.

IP renewal uses ARI when available, a five-minute maintenance check and an
earlier half-lifetime fallback window. Temporary HTTP-01 port conflicts fail
closed, preserve an existing valid serving pair and retry without displacing
another application. Independent projects keep separate accounts and private
certificates. HTTP-01 ingress belongs to this deployment; unrelated projects
must not create competing automatic challenge listeners. A separately hosted
application with a static certificate remains its operator's renewal responsibility.
No external challenge router, webroot, shared private certificate or host-service
control becomes a new product prerequisite. See the focused
[IP and shared-host contract](docs/storage-certificate-control.md#public-ip-identities-and-shared-hosts).

The persisted role discriminator `Follower` remains in protocol-v2/SQL to
preserve node IDs, references and transactional recovery. It is not a supported
independent business deployment or another business authority. Do not globally
rewrite persisted roles or reinitialize an owned disk to rename the product.
See [storage appliance operations](docs/storage-appliance.md).

See [candidate acceptance](docs/staging-cd.md) for development isolation,
required evidence and public-network limits.

## Fresh-start configuration baseline

The deployment script supplies FRONTIERCLOUD_REVISION to Compose. It selects
a published commit online or the trusted source snapshot offline. Direct
use of the repository Compose files requires the full 40-character published
commit SHA. For HTTPS also set TLS_ENABLED=true and SERVER_NAME. Fresh
HTTP startup creates a standalone instance without Master promotion.
Certificate paths and the ACME webroot are managed by the application. A valid DNS or public-IP identity and reachable standard
validation/listening ports are prerequisites; DNS resolution is required only
for DNS identities. Fresh installations never require prepared certificates.
Go obtains, validates and renews certificates; bootstrap exposes no plaintext
business while waiting for issuance. Published HTTPS must be verified before
reporting TLS ready or generating a five-minute storage pairing package.

In the business Compose project only Nginx and Web share the `web_edge`
volume. Web serves HTTP on `/run/frontiercloud-edge/web.sock`. Nginx mounts
the volume read-only and terminates public TLS. Only requests received on
that listener can use the built-in edge's trust. They still require a valid
client IP and a single HTTPS forwarding assertion for secure operations.
External TCP proxies require their own explicit ingress CIDRs. A private
address or the general client-IP trust list does not confer this authority.
Standalone TCP listeners and storage TLS remain separate.

Master public HTTP(S) is IPv4 by default. The opt-in dual-stack deployment
publishes TCP 80 and 443 through the same Nginx edge and a separate IPv6-capable
bridge. IPv6 reaches that edge natively so client-IP policy sees the original
address. Web and its peers retain the IPv4 application network and existing
control endpoints. Storage appliances and STUN retain their own bindings
and routing. Both families serve the same TLS identity and ACME lifecycle.

Only immutable-main workflow code, after successful current-main source CI and
both verified exact-SHA publication jobs, may advance `latest`. Candidate
dev code cannot advance it. Alias promotion executes no candidate code and uses
one repository-wide serialization lock with current-head/attempt checks before
each write. Registry tags are not atomic across components: installs overlapping
promotion should retry after publication completes or pin the exact SHA.
Reviewed upgrades, CD, rollback, schema and provenance checks still use exact
source/digest evidence. Defaults must not permit pull failure to trigger a build,
change database identity, migrate existing data or replace generated secrets.


### Native resource observations

Internal retirement inventory uses fixed `data`, `media` and `recordings` namespaces. The latter two borrow the actual rooted handles of the native services, so configurable mounts are not replaced by defaults under DataRoot. A default child is omitted from the data walk only when its inode matches that native root; its pinned identity is checked before/after scan pages. Unused default subtrees remain visible as unmanaged residual data. A single scanner slot, bounded pages/depth/path lengths, exact relationship binding, process incarnation and five-minute expiry apply across all three scopes. Every request uses the existing HTTPS/raw-HMAC/nonce control authentication and requires the active upstream Master.

Expected managed presence resolves at native roots. The Master independently checks every scope transcript and combines it with fresh SQL retirement ledgers; missing native-scope support yields an incomplete check. Per-scope filesystem total/free values are observations, may share one filesystem and must not be added into a capacity promise. No write probe or reservation is inferred. Observations do not freeze concurrent writers and are never migration-start, managed-delete or final node-revocation grants. Native workers/scanners must be cancelled and joined before the services close their borrowed roots. Independent retire apply still requires a final durable fence and reconciliation; a completed diagnostic report cannot substitute for it.


Retained native-state inventory exceptions require native observations: known zero-byte coordination inodes must pass an exclusive nonwaiting OS lease probe with inode/size/mtime checks, and the built-in default lyric must match its canonical bytes. Deleted-recording lease candidates require the local member's SQL tombstone and version digest plus the native idle probe; SQL classification is repeated after the probe and a changed candidate invalidates the session. Unknown, active, nonempty, foreign or malformed material stays blocking. Retained entries remain in physical observation totals and are reported separately. Probes release their leases before returning, so these facts do not replace the durable, held fence required by final retirement.


### Final retirement admission

Retirement first records a persistent `retiring` relationship and denies normal
work using that relationship. An independent per-data-root OS request lease joins
already authenticated internal HTTP requests.
Final peer completion holds its exclusive request lease and both native resource
mutation barriers while rechecking the SQL ledger and native filesystem. A
previous successful preflight is never accepted as the final proof. Pending
transactions, reads and unknown material remain blocking.

Only the narrowly authenticated retirement receipt channel remains usable after
revocation, so a lost acknowledgement can reconcile the same tombstone without
restoring normal credentials. Identity reset cannot bypass an unfinished fence.
Completed history, identities and recovery materials remain retained; business
retirement never stops containers or removes volumes, certificates or disks.

## Certificate lifecycle and local intervention

The Master controller waits for the lifetime of the edge watcher on the shared
published volume before attempting the public serving handshake. No address
or port is exempted. A node operator may request renewal through the agent's
private local socket, using the configured identity and automatic issuance
path. Web and the shared status socket cannot request renewal. Success requires
a new managed fingerprint verified at the advertised HTTPS endpoint.
