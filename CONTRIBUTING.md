# Contributing to FrontierCloud

## Repository topology

The long-lived branches are `dev -> pre-release -> main`. Promote through
reviewed same-repository PRs with successful push CI for the exact source
commit and an identical tree after merge. Freeze the candidate for review.
Advance `pre-release` and `main` only by merging their respective PRs.
After a release, leave `pre-release` at the reviewed `dev` PR merge.
Never force-push or commit directly to a promotion target.

## Change discipline

1. Read `ARCHITECTURE.md` before changing a cross-cutting subsystem.
2. Start from `dev`. Follow the [branch synchronization procedure](docs/validation-and-promotion.md#promotion-and-deployment-are-separate) when bringing a reviewed merge back to `dev`. Never rewrite branch history.
3. Change the smallest coherent surface. Do not revive retired compatibility/product features to make a test pass.
   If a request would materially increase implementation, validation, or
   maintenance cost, explain the expected cost and what scope can be
   simplified to the owner before starting that work. Prefer the same
   business flow for all roles and transports. Follow the fixed-version rule in
   ARCHITECTURE.md. Changes must never add an upgrade path from an older release.
4. Add or strengthen regression coverage for every bug fix and every new invariant.
5. Run the bounded source CI checks and native acceptance on the development host. A narrow unit test is not release evidence; heavyweight acceptance must never be added to hosted CI.
6. After development acceptance and exact-source CI, submit the candidate
   for review. Run the [freeze checks](docs/staging-cd.md) on the development
   host. Use configured automatic review within quota. Obtain explicit release
   confirmation before the main merge. Production deployment is separate.

## Documentation ownership

Keep top-level documentation intentionally separated:

- `README.md` is the concise product entry point, shortest startup path, and documentation map.
- `ARCHITECTURE.md` owns cross-cutting invariants and prohibited design drift.
- `CONTRIBUTING.md` owns repository, testing, review, and release procedure.
- The separate [GitHub Wiki](https://github.com/wongyiuming/FrontierCloud-Gin/wiki) owns operator/subsystem guidance; docs/wiki must not be Git-tracked. docs/ holds focused engineering contracts and audit evidence.

Do not copy a full architecture or operations manual back into the README. When behavior changes, update the narrowest authoritative document and link to it from the entry point only when discovery would otherwise suffer.

## Regression policy

Prefer executable protection over prose:

- Business invariants belong in unit/runtime tests.
- Browser behavior and Admin layout belong in Chromium acceptance tests when practical.
- Master/storage behavior belongs in federation tests when it crosses node boundaries.
- Nginx/Compose/release assumptions belong in source/deployment contract tests.
- A rule that cannot be reliably asserted from the repository (for example, **never create a new Git branch**) must be documented here and in the Wiki instead of being implied by convention.

Never weaken an existing regression merely to make a new implementation pass. If an invariant genuinely changes, update the architecture documentation and the test in the same change and explain why.

## Non-negotiable architecture boundaries

- Frontend code MUST remain HTML, CSS and native JavaScript across public pages, players and Admin GUI. Do not introduce frontend frameworks, framework-based components or rendering engines in place of native browser APIs. Follow the [frontend baseline](ARCHITECTURE.md#frontend-baseline--html-css-and-native-javascript) when adding dependencies or redesigning UI; build/test tooling is not permission to change the shipped frontend stack.
- A cluster has one business Master. storage nodes are resource nodes, not independent business authorities.
- Online installs use published images. Failed pulls must stop. Only explicit offline installation may compile from a prepared source kit. Certificate control uses its private persistent volumes. Product containers have no Docker socket, host PID or privileged mode.
- Master-owned business state (lyrics, lyric relations, playback/business facts, users, audit facts) must not silently migrate to storage nodes.
- One managed media object is complete and belongs to exactly one storage member. Do not split one logical object across storage members.
- Compute Worker is retired. Do not add worker slots, compute scheduling, worker UI, or worker product configuration back without an explicit architecture decision.
- Product runtime changes that add burst or sustained high-load computation are rejected. Do not add transcoding, compression, inference, bulk transformation, process execution, executor offload, or compute-heavy runtime dependencies. This is a one-core service boundary, not a tunable CPU budget.
- Development-host acceptance runs the Web container with one CPU. A compute-caused test timeout fails the build; failure handling stops the Web fixture before cleanup. After business tests, CPU must fall below 20% of one core for five consecutive one-second samples within 30 seconds. The threshold detects failure to recover and does not authorize compute-heavy work below it.
- Managed paths are changed only through FrontierCloud transactions. Do not rename/move/delete managed files directly on disk as a substitute for metadata updates.
- Folder rename is a rename inside the same parent, not a general move API. Cross-member rename must remain rollback-capable. Master rename is the exclusive path mutation; upload reservation, delete, hide/unhide, and priority changes must participate in the same mutation-fence protocol.
- Lyrics support at most two directory levels below `lyrics`: `lyrics/<category>/<subdir>/<file>.lrc`. Every upload, catalog, tree, search, download, and delete surface must enforce the same boundary.
- `lyrics/default.lrc` is an internal playback fallback. It is not user content and must not appear in Admin lists/counts/search or be exposed as a normal mutable object.
- Same-name lyric auto-link is manual fallback automation: only the explicit Admin control may trigger it. Upload/refresh paths must not invoke it; it may replace missing/default fallback state but **must never overwrite an explicit user-managed lyric relation**, even if that selected lyric file is temporarily unavailable.
- Admin module order is intentional and protected by regression tests. Do not reorder modules incidentally while changing a module.

## Validation workflow

Hosted **test CI** is limited to lightweight source, policy and JavaScript
checks. Parallel test jobs have a three-minute budget. `scripts/check_ci_budget.py`
rejects heavyweight acceptance and serial test-job chains. Do not raise the
budget or use background jobs to evade it.

After the reviewed main push passes CI, `publish-images.yml` verifies the source,
compiles missing components in parallel without package-write credentials
(ten minutes per job), publishes verified components (three minutes per job)
and promotes the verified main aliases (three minutes). These delivery
dependencies do not allow serial test chains or acceptance in compilation jobs.
Only publish and alias jobs receive `GITHUB_TOKEN` with `packages: write`.
They never execute candidate code. Public packages must grant this repository
Actions Write and allow anonymous pulls. Workflow writers remain trusted.
Confirm external permissions and record actual publication proofs separately.
The PR5 bootstrap workflow and external CD are retired.
See [image delivery](docs/public-image-delivery.md).

Run native unit and race tests, actual SQLite business and Gin API tests,
fresh installation, restart and recreation on the development host. Keep
Python for `scripts/` and `tests/` drivers. Application tests target Gin HTTP
or native source. Do not import `app`, `main`, FastAPI or SQLAlchemy, or
restore the Python application or updater.

The `scripts/test-native-matrix.sh` fixture runs five SQLite nodes with one
Master, two Direct and two Relay. Run this fixture, Chromium and fault injection
only on the isolated development host. Use one revision throughout the fixture.
Check that recreation preserves node identities and data. Keep legacy data and
token test vectors independent of Python runtime support.

## Release evidence

Report discovered, executed, passed and skipped tests separately. A class-level
skip can hide several HTTP cases; a successful Go unit run may omit external
Redis/Engine/fleet gates. Preserve legacy-case replacement ledgers and never
claim assertion-equivalence from matching total counts. See
[validation scopes and promotion](docs/validation-and-promotion.md).

Review `dev` into `pre-release`, freeze the candidate and repeat the
[candidate checks](docs/staging-cd.md) on the development host. Resolve
blockers on `dev` and repeat the freeze. There is no public staging service.
Record unverified public-network behavior, remaining risks and rollback
steps. Obtain explicit release confirmation before merging the frozen
`pre-release` PR into `main`. At each transition, require the latest push CI
run for the exact source branch and SHA to pass. Verify the merged tree
matches the reviewed tree and the target branch's push checks pass.

Tag the accepted main commit and publish the release notes. Verify the
published Web and Nginx digests and record the matching raw Compose file
checksums. Deployment requires separate authorization. To change releases,
use a [fresh project and matching data](docs/compose-rebuild.md).
In-place upgrades, schema migrations and fleet release synchronization are retired.

### Startup-default regression gate

Follow the [README procedure](README.md). Verify that a blank revision on
fresh online installation resolves main once and a restart never reselects
it. Test explicit selection and incomplete publication. Prepare the offline
kit from committed source, then test local compilation on an isolated host
with no cached images. Check local image IDs and persistent state on restart.

Render both original Compose files directly as well. Test missing and empty
`FRONTIERCLOUD_REVISION` as failures in raw Compose. For each fresh project
using published images, check the raw YAML checksum, use the full
40-character commit for the GHCR tags and generate `compose.override.yaml`
with `docker compose config --lock-image-digests -o compose.override.yaml`.
Check `docker compose config --images` against the published Web digest on
all nodes and Nginx on the Master. Record Redis and coturn pins on the Master.
Keep the base YAML and lock together for all commands. Verify SQLite, persistent
initialization, ports, project identity, absence of local builds and recreation
with the same data.

Run a fresh HTTPS startup on the development host with one CPU and isolated
networks, addresses and volumes using ports 80/443. Do not use random public
ports to bypass startup validation. Isolated candidate builds
can exercise startup before publication. Record their provenance separately.
Verify that the alias publisher rejects dev, stale main, incomplete publisher
jobs, digest drift and partial proof before writes. Only verified main
publication may update `latest`. Always install the locked release.
