# Go-only runtime and validation

## Supported combinations

Only Gin/Go serves the backend and certificate controller. SQLite is the only database engine. Python deployment is
prohibited. The retired application tree app/, main.py, updater/server.py and
updater/release_evidence.py, including illustrative code, are removed. The unused
Python migration package marker is removed; Go migration code and schema assets
are preserved. Production runtime excludes Python tests/drivers and their dependencies.
Tests/scripts may use Python to drive real Gin or inspect native contracts.

Preserving existing serialized keys, tokens, password hashes, media IDs,
backup data and node relationships is mandatory. Go legacy-data vectors are
not Python application interoperability acceptance.

## Replacement coverage

The table groups native Go tests, Python-driven Gin HTTP checks and the
five-node browser matrix by subject. The [case ledger](legacy-test-ledger.csv)
records review status and replacement assertions for the 552 original Python
definitions. Check each row before claiming equivalent coverage. Some native
tests skip unless explicitly configured. See
[execution scopes and promotion](validation-and-promotion.md) and the
[dated repair audit](audits/2026-10-08-native-repairs.md).

| Retired target area | Native behavior coverage |
| --- | --- |
| Database/schema/transactions/audit | internal/store/business, internal/store/sqlite, migrations |
| Admin key/auth/session/CSRF/security | internal/admin, internal/security, internal/httpapi |
| Media upload/delete/rename/visibility/priority | internal/media, internal/store/business, internal/httpapi |
| Lyrics/manual/auto link/default fallback | internal/media/lyrics*, internal/httpapi/lyrics_admin* |
| Catalog/playback/Range/download/brand | internal/media, internal/sealedtree, internal/brand, internal/httpapi |
| Karaoke users/quota/recording lifecycle | internal/recording, internal/store/business, internal/httpapi |
| Pair/role/heartbeat/resource transport | internal/node, five-node native matrix |
| Protocol/token/capabilities | internal/protocol, protocol/v2/vectors |
| Image provenance | tests/test_registry_images.py, tests/test_trusted_native_publish.py |
| Fresh startup and same-revision recreation | scripts/test-native-default.sh, scripts/test-native-matrix.sh |
| HTTP black-box in Python | tests/test_gin_http.py, native SQLite processes |
| Browser/UI/continuous audio | retained Python UI contracts, JS smoke, isolated real Chromium |

The HTTP driver starts its own native binary, fresh temporary data/secrets and
loopback listener. It accepts no production target URL. scripts/test-native-api.sh
uses disposable Redis for SQLite acceptance.
Full Go tests include transaction rollback, media mutation races, persisted
identity, security and transport failures rather than substituting source-string
assertions for runtime behavior.

## Development-host gates

Use an isolated Linux development host. Run the business suite before
the deployment check because it builds the Go test image used by that check.

```bash
bash scripts/test-native-api.sh
bash scripts/test-go-business.sh
bash scripts/test-go-deployment.sh
```

Follow [private browser acceptance](private-browser-acceptance.md) to prepare
exact-revision images and run the fresh startup, browser, fleet and network
checks. The fleet pairs two Direct and two Relay storage nodes with one
Master. Each uses private-CA HTTPS and fresh SQLite state. The matrix tests
encrypted transfers, offline grants, recovery and Master Web recreation
at the same revision. Changing versions requires a separate
[Compose rebuild](compose-rebuild.md) with independently verified backups.

Hosted test CI only runs scripts/test-ci-source.sh and bounded metadata promotion
checks, with parallel jobs capped at three minutes and no serial dependency
chain. It does not build Docker, run a database/fleet/browser/race acceptance,
install FastAPI, or evade limits through background work.
The separately authorized image compilation workflow waits for exact test CI
success and publishes public runtime images, with ten-minute parallel jobs and
no acceptance tests. See [image delivery](public-image-delivery.md).

## Documentation and release scope

Wiki guidance is maintained in the separate
[GitHub Wiki](https://github.com/wongyiuming/FrontierCloud-Gin/wiki); docs/wiki is
untracked/ignored. The prior reconstruction evidence is retained as an explicitly
[historical audit](audits/go-reconstruction-through-2026-10-05.md), not current
operator instructions.

Promote through same-repository pull requests from `dev` to `pre-release`
and then to `main`. Freeze and review the candidate, verify the exact source
in CI and obtain release confirmation before the final merge. Production
deployment requires separate authorization.
