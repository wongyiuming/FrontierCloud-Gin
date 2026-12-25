# Validation scopes and native promotion

## Source inventory is not executed acceptance

Python `unittest discover -s tests -p 'test_*.py'` discovers only unittest cases,
not all files under tests/ and not Go tests under internal/ or cmd/. JS smoke
scripts and real Chromium scripts have independent entry points. A setUpClass
skip can suppress an entire class while producing one skip record. Inventory,
executed passes, skips and unselected external gates must be reported separately.

On the 2026-10-07 source, discovery found 83 cases, ran 77 successfully, and
skipped the six-case GinHTTPTests class for absent native fixtures. It did NOT
prove backend regression. The source also had 144 Go test files / 304 top-level
test functions plus subtests, five JS smoke scripts and separate browser/fleet
gates. Counts evolve and must not be summed into a fictional pass total.

## Development acceptance

Keep heavyweight work off hosted CI. Use the authorized development host,
isolated fixtures, verified private-CA HTTPS and SQLite fixtures. Execute
heavy gates serially with a host-wide lock, memory headroom and explicit resource
caps. Do not use production data or target URLs in fixture smoke tests.

Required scopes are:

| Entry point | Scope |
|---|---|
| scripts/test-ci-source.sh | Lightweight policy/source checks and the JS smoke entry points listed by the script; <= 3 minutes |
| scripts/test-native-api.sh | Python black-box driver against actual Gin binaries using SQLite; must execute GinHTTPTests |
| scripts/test-go-business.sh | Actual SQLite/Redis business, auth/API, observation, native drain, Nginx and Go race checks |
| scripts/test-go-deployment.sh | Actual Compose selection, commands, permissions and immutable image identity |
| scripts/test-native-default.sh | Fresh default bootstrap/restart, native processes, persistent identities and upstream address changes |
| scripts/test-native-matrix.sh | Five Go nodes using SQLite: one Master, two Direct, two Relay |
| scripts/test-browser-security.sh | Encrypted uploads, playback, revocation, security boundaries and maintenance in Chromium |
| scripts/test-admin-priority.sh | Encrypted priority ordering, pagination, conflicts, touch and navigation |
| scripts/test-audio-netem.sh | Sealed playback under delay, jitter, loss, connection reset and transient authorization failure |
| tests/browser_ui_regression.py and tests/*browser.mjs | Real Chromium UI, cache, continuous playback and disconnect recovery |
| tests/player_touch_seek_browser.py | Native touch seeking over short/wrapped lyrics and the player background, vertical lyric scrolling, mouse and control ownership at phone/tablet/desktop sizes |

See [private browser acceptance](private-browser-acceptance.md) for setup,
isolation, fault conditions and cleanup.

Run the focused touch regression on the development host with its installed
Playwright Python and Chromium: `python tests/player_touch_seek_browser.py
--output /private/new-touch-evidence`. It loads the shipped audio markup, CSS,
player and lyric scripts with a decoded generated audio fixture; catalog/network
startup is isolated. The evidence records actual CDP touch coordinates, pointer
events, media time and asset hashes. It does not replace the HTTP, encryption or
fleet gates. Mouse dragging alone is not evidence of touchscreen seeking.

An unconfigured `go test ./...` can skip Redis/Engine/fleet acceptance. Its green
exit is not proof those gates ran. Save JSON test events and classify all skips;
selected mandatory integration tests must have explicit pass events. A nested
table, assertion count or mocked service is not equivalent to a real HTTP or
browser acceptance run. Historical logs are evidence for their recorded source,
not proof of a new candidate.

## Regression retirement discipline

Python application tests were retired in a6d1587; external Python test drivers
remain supported and target Gin. The old main baseline 7e7b53b has 82 Python test
files / 552 test definitions (547 class methods and five module-level pytest
functions). Compared with the original native release,
67 test files / 477 method definitions were removed. That is a deletion count,
not 477 retired business requirements or evidence of equivalent Go coverage.

Keep a frozen legacy-case ledger with original identifiers, replacement test
locations and review status. Family-level mapping is useful navigation but must
not be labeled assertion-equivalence. Distinguish a retired runtime detail from
a retained business invariant. Newly discovered missing invariants require
executable native regressions, not restored runnable FastAPI tests.

[The frozen ledger](legacy-test-ledger.csv) contains all 552 original identifiers,
including retained names. Four cache contracts have reviewed, explicitly adapted
native replacements; five audio-profile rows retain reviewed original assertions.
Three playback transaction contracts use native SQLite fault tests for
commit isolation, expired event replacement and cleanup scheduling.
The remaining 540 rows are pending assertion review, not certified equivalent.
Do not overwrite reviewed rows by regenerating the CSV. Use
`python scripts/test_inventory.py` to inspect current definitions and
`python scripts/test_inventory.py --legacy-csv` only to generate a fresh comparison
outside the maintained ledger. `scripts/check_test_evidence.py` validates Go JSON
events and rejects missing/skipped mandatory `--require package::TestName` gates.

The five former module-level audio-profile tests were absent from unittest
execution despite existing in tests/. They now run as unittest methods with
their original assertions. Those five rows are reviewed separately from the
four adapted cache contracts. The dated 2026-10-08 repair had 95 discoverable unittest cases:
89 lightweight passes and six real-binary HTTP cases, which run separately for
each database. No module-level pytest functions remain in the selected suite.
That repair recorded 147 Go test files / 317 top-level Test functions. These
are historical counts; run the inventory script for the current source rather
than treating old totals as current coverage.

The catalog-cache hit/invalidation guarantee is restored by native cache tests
and black-box Gin visibility checks. Account admission, captcha response secrecy
and non-queuing password work have native tests. These targeted repairs do not
alone certify all historical cases as equivalent.

Navigation for reviewing remaining historical assertions (not equivalence proof):

| Retained business family | Native regression entry points |
|---|---|
| Upload lifecycle, cleanup, reservation | internal/media/upload_test.go, master_upload_test.go; internal/store/business/media_upload_test.go |
| Folder rename, stable identity, durable rollback | internal/media/rename_test.go, global_rename_test.go; internal/store/business/media_rename_test.go |
| Priority, playback facts, visibility | internal/store/business/repository_test.go; internal/media/catalog_cache_test.go; tests/test_gin_http.py |
| Lyrics hierarchy, explicit/default relationships, auto-link | internal/media/lyrics_test.go, lyrics_admin_test.go; internal/store/business/lyrics_test.go |
| Account/CSRF, recording/quota and adoption | internal/httpapi/karaoke_accounts_test.go, recordings_account_test.go; internal/recording/*_test.go |
| IP/security and transactions | internal/security/service_test.go; internal/store/business/security_test.go; internal/httpapi/security_test.go |
| Nodes, Direct/Relay transport and relationship control | internal/httpapi/node_cluster_test.go, nodes_admin_test.go; internal/node/*_test.go |
| Backup recovery and schema/data integrity | internal/backup/*_test.go; internal/store/business/*_test.go |

The catalog rollback fault test runs against an isolated SQLite store.

## Promotion and deployment are separate

1. Start work on `dev` in `wongyiuming/FrontierCloud-Gin`. Never force-push.
2. Validate the fixed source/tree on the development host. Commit coherent fixes
   separately and preserve complete gate evidence, including skips and limits.
3. When authorized, push the source branch and require successful exact-source hosted CI.
   Hosted tests remain lightweight with three-minute parallel jobs. Main-only
   trusted publication builds Web and Nginx after successful reviewed source CI,
   with bounded compilation and separate credential-isolated publishing.
4. Promote `dev` to `pre-release` by same-repository PR after successful checks.
   Repeat [candidate acceptance](staging-cd.md) on the frozen tree. Resolve
   blockers on `dev`, refreeze and retest. After explicit release confirmation,
   promote `pre-release` to `main` by a separate PR. At each step, require the
   latest push CI for the exact source branch and SHA to pass before merging.
   After merging, verify tree equality and the target branch's push checks.
5. Keep each target at its own PR merge commit until the next reviewed PR
   into that branch. The [promotion check](../.github/workflows/docker.yml)
   matches the pushed SHA to exactly one PR merged into that target. Moving
   `pre-release` to the `main` merge fails this check even with identical trees.
   Only `dev` may fast-forward to the verified candidate or release merge.
   If `dev` contains new work outside that merge, leave it unchanged.
6. Production requires separate authorization. On each host use the
   [published Compose instructions](../README.md) for a fresh installation
   or the [rebuild procedure](compose-rebuild.md) for an existing deployment.
   Check image digests, data and schema before allowing writes. A missing
   release image stops deployment. Keep the previous database for rollback.
7. Verify HTTPS, relationships and representative managed reads. Retain recovery
   evidence without moving any branches during deployment.

## Security and runtime bounds

Web builders use Go 1.26.12, including the HTTP/2 and os.Root security
fixes missing from 1.26.0. Dependency upgrades require a new binary build; changing
only an image label or OS package does not replace the embedded standard library.

Karaoke credential admission is atomic in Redis: 60 accepted requests per minute
globally, 20 per IP/action, 10 per normalized account/action, independent of
captcha correctness. Captcha creation allows 200 globally and 20 per IP per
minute. Fixed-window rejected requests neither create keys nor extend TTLs.
Redis errors fail closed. One password calculation may run; a busy slot returns
429 immediately rather than accumulating an unbounded queue. Clients receive
Retry-After. Captcha SVG uses outlines, not answer-bearing text; it is not claimed
to resist OCR and never substitutes for hard admission budgets.

Default Redis uses 128 MiB maxmemory, noeviction and a 256 MiB container cap.
Noeviction preserves security counters/session validity instead of silently
evicting them to admit more guesses; write refusal fails closed. Do not flush
sessions, rotate keys or purge data to remediate resource pressure.

Primary security references: [Go HTTP/2 advisory](https://pkg.go.dev/vuln/GO-2026-4918)
and [os.Root advisory](https://pkg.go.dev/vuln/GO-2026-4970).
