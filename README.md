# FrontierCloud

FrontierCloud is a self-hosted media browsing, continuous-audio playback, karaoke, cluster storage and administration system. Go (Gin) provides the default business/control plane with SQLite, the sole supported database. Python is used only for test and operational scripts; the retired application and display references have been removed. Browser JavaScript, Nginx, Redis and coturn retain their existing roles.

The core product model is deliberately small: one business Master owns business truth, storage nodes provide storage capacity, and every managed media object has one complete physical owner.

This independent repository is `FrontierCloud-Gin`, with Go-only `dev` and
`main` branches inherited from the old native reconstruction. Deploy an exact published image revision. Releases require exact-source proof.

## Current capabilities

- Music and video catalogs backed by managed media storage.
- MP3 continuous playback through one browser `MediaSource` / `SourceBuffer` session.
- Bounded playback-clock buffering, silent interrupted-read recovery, and HTTP Range repositioning for seeks beyond the current buffer.
- Bounded catalog caching with SQL-commit and managed-file mutation invalidation.
- Synchronized/fullscreen lyrics, explicit lyric relations, and non-destructive same-name auto-link.
- Karaoke entry from media playback, guest preview, account recordings, and storage quota.
- Master/storage storage placement using Local, Direct, or Relay transport, plus
  optional [private S3 storage](docs/s3-storage.md) with direct browser transfers.
- Transactional upload, visibility, priority, same-parent folder rename, and recovery-aware deletion.
- [Browser media encryption](docs/browser-media-encryption.md), explicit per-selection
  storage modes, session-scoped key envelopes and authenticated streaming decryption.
- [Abandoned-upload recovery](docs/upload-lifecycle.md): expiry triggers physical
  reconciliation, never blind deletion; live streams and complete files are protected.
- Node health, certificate and retirement controls, plus encrypted log archives.

## Quick start

For a fresh HTTPS node, point public DNS at this host or use the host's public IP.
Set the image revision and hostname in `.env`:

```dotenv
FRONTIERCLOUD_REVISION=<published-full-SHA>
TLS_ENABLED=true
SERVER_NAME=4399.com
```

`SERVER_NAME` also accepts a bare public IPv4 or IPv6 address. IP certificates
use Let’s Encrypt's 160-hour `shortlived` profile and renew automatically;
the existing DNS certificate policy is unchanged. See the
[automatic TLS contract](docs/storage-certificate-control.md) for identity,
port ownership and renewal behavior.

```bash
docker compose up -d --wait
```

Defaults include SQLite, `./data`, generated persistent secrets and ports
80/443/3478. Use the [Compose rebuild procedure](docs/compose-rebuild.md)
to change releases. Compiled images are available in
[public Packages](https://github.com/wongyiuming/FrontierCloud-Gin/packages).
See [image delivery](docs/public-image-delivery.md) for immutable digest checks,
local development builds and release gates. The default stack has no build
instructions; failed image pulls stop startup. The initializer creates
`data/media` and persistent runtime secrets automatically.

For first Admin access, read the existing key from the running deployment:

```bash
# Run in this deployment's Compose directory.
docker compose exec -T web cat /run/frontiercloud-secrets/admin_key
```

Use this deployment's own Compose directory and persistent secrets.

[Native deployment](protocol/v2/native-deployment.md) documents the supported
SQLite deployment. Historical Python cluster
volumes remain fenced until a separately verified offline adoption/migration;
do not apply this quick start to an existing cluster.

Preserving an existing storage identity and media requires the separate
[offline storage handover](docs/storage-appliance.md), not
reinitialization or re-pairing.

TLS_ENABLED=true always enables automatic certificate management. Nginx
remains the business HTTPS entry; Storage uses Go HTTPS directly. Failed first
issuance exposes no plaintext business. Admin shows certificate lifecycle facts
and offers authenticated, audited downloads of each node's certificate/key pair;
there are no upload, path, manual renewal or automatic-renewal toggle controls.
Storage exports are encrypted to a fresh browser key before crossing the Master.

Fresh storage deployments use `.env.storage.example` and
`docker-compose.storage.yaml` alone. After preparing that deployment's `.env`,
run `docker compose -f docker-compose.storage.yaml up -d --wait`.
STORAGE_TRANSPORT=direct` uses public HTTPS 443. Relay deployments explicitly set
`STORAGE_TRANSPORT=relay`, `STORAGE_PORT=8443` and the corresponding HTTPS endpoint;
8443 carries authenticated Master communication without idle listeners on 80/443.
Both storage types temporarily bind 80 for HTTP-01 and release it after validation.
The fresh pairing package is generated only after verified HTTPS is ready.
Storage STUN uses UDP 3478 by default; browser probes visit all paired storage
nodes serially. See [storage appliance operations](docs/storage-appliance.md)
before touching an existing owned disk.

Detailed configuration, generated-secret recovery, first Admin access, role initialization, and persistent-volume guidance live in [Deployment and Configuration](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Deployment-and-Configuration).

The [public security baseline](docs/public-security-baseline.md) documents
nonce-based CSP, TLS/HTTP/2, crawler privacy, real reporting contacts and
manual DNS/no-mail hardening. Its real browser/TLS checks run on the development
host, not in the three-minute GitHub CI.

## Documentation map

The three top-level documents have separate jobs:

- **README.md** — product entry point, capability summary, shortest startup path, and navigation.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — authority, storage, mutation, playback, security, and release invariants that implementation must preserve.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — repository topology, change discipline, required checks, and promotion procedure.

Start with the [current capability and boundary overview](docs/current-capabilities.md).
Operational and subsystem detail belongs in the separate GitHub Wiki (not tracked in this repository):

- [Wiki home](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Home)
- [Deployment and configuration](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Deployment-and-Configuration)
- [Operations and troubleshooting](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Operations-and-Troubleshooting)
- [Cluster and resource model](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Cluster-and-Resource-Model)
- [Media and storage](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Media-and-Storage)
- [Playback continuity](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Playback-Continuity)
- [Engineering and CI](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Engineering-and-CI)
- [Release and database migrations](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Release-and-Database-Migrations)
- [Command reference](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Command-Reference)
- [Audit and validation](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Audit-and-Validation)

The published GitHub Wiki is available at [github.com/wongyiuming/FrontierCloud-Gin/wiki](https://github.com/wongyiuming/FrontierCloud-Gin/wiki).

Development-host acceptance uses five Go nodes (one Master, two Direct, two Relay) using SQLite. Hosted test CI stays within three minutes. A separate, success-gated image compilation workflow has ten-minute parallel component jobs; neither workflow runs fleet, database or browser acceptance.

## Repository delivery

The only promotion path is same-repository `dev -> main` in FrontierCloud-Gin. Only Go artifacts are deployable. Do not create additional branches. Each promotion must
be same-repository, reviewed and backed by exact source CI; synchronize its
implementation branch after merge. Database selection never changes release profile.

Read [ARCHITECTURE.md](ARCHITECTURE.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before changing cross-cutting behavior.

Maintainers use the separate [image delivery](docs/public-image-delivery.md)
and [staging status](docs/staging-cd.md) for publication permissions,
exact-source CI and the staging boundary. The external CD receiver remains
retired. Isolated RN staging was reauthorized on 2026-10-15 and must normally be
stopped so production Relay can temporarily use port 80 for certificate renewal.
An authorization or retained Compose file is not evidence of a running staging
environment or successful acceptance. Production upgrades remain separate actions.

See [validation scopes and promotion](docs/validation-and-promotion.md) for the
distinction between source CI, executable regression and production deployment.
The [2026-10-08 repair audit](docs/audits/2026-10-08-native-repairs.md) records
security/cache fixes, actual verification and remaining release gates.
