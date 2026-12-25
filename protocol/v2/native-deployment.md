# Go-only deployment

## Deployment inputs

Create a fresh project directory outside the source checkout or offline kit.
Copy the [Master example](../../.env.example) or
[storage example](../../.env.storage.example) to `.env`. Set
`TLS_ENABLED=true` and use a DNS name or bare public IP for `SERVER_NAME`.
Storage also needs `STORAGE_ENDPOINT`. Follow the [storage profiles](../../docs/storage-appliance.md#fresh-installation)
for Direct or Relay.

For an online installation, run `python3 /path/to/checkout/scripts/deploy.py`
from this directory. Add `--storage` on storage nodes. A blank
`FRONTIERCLOUD_REVISION` selects the current `main` commit once. Use a full
40-character lowercase published commit SHA to select a specific revision.
For a prepared [offline source kit](../../docs/public-image-delivery.md#offline-source-kit)
run `python3 /path/to/kit/scripts/deploy.py --offline`, adding `--storage`
on storage nodes. The revision must be blank or match the kit.

The script saves the SHA in `.env` and starts the node with `compose.yaml`
and `compose.override.yaml`. Repeating the same command uses the existing
lock and installed images. Keep both files and the project name unchanged.
Use `docker compose` for diagnostics in this directory with no `COMPOSE_FILE`
override. The [fixed v1.0.0 installer](../../README.md) uses the same
filenames with a standard digest override. Manage it directly with Compose.

For direct use of the [Master file](../../docker-compose.yaml) or
[storage file](../../docker-compose.storage.yaml) with repository filenames,
set `FRONTIERCLOUD_REVISION` explicitly to the matching published commit.

[Generate and verify the image lock](../../docs/compose-rebuild.md#image-selection)
before starting with repository filenames. Replace `docker compose` in all
examples below with `docker compose -f docker-compose.yaml -f compose.override.yaml`
for the Master or `docker compose -f docker-compose.storage.yaml -f compose.override.yaml`
for storage. A lone `-f` omits the lock.

## Host requirements

- Use Python 3.12 or later for `scripts/deploy.py`. Online installation
  needs access to GitHub, GHCR and, for a Master, Docker Hub. Offline
  source builds need the complete kit and space for the build inputs,
  extracted source and local images. Automatic TLS still requires network
  access for issuance, serving checks and renewal.
- Use a dedicated Linux amd64 host per node, rootful Docker Engine and a
  Compose plugin supporting `config --lock-image-digests`, optional `env_file`,
  `start_interval` and Master `gw_priority`. Verify the merged configuration
  with `docker compose config --quiet`.
- Both projects run `host-port-monitor` as root in the host network with
  `NET_ADMIN`. It installs IPv4 and IPv6 raw PREROUTING rules for host-wide
  bans and observation. It needs readable TCP/UDP socket tables for both
  families, compatible `iptables` and `ip6tables` Docker NAT chains and NFLOG
  group 57010. The Master waits up to 15 seconds for a fresh healthy host
  address report during startup. Missing or unsupported rules can prevent
  startup even with IPv4-only published ports.
- Prefer one node per host. The monitor shares fixed host chains across
  projects, and a source ban can affect SSH and unrelated services. Check
  management access, existing firewall rules and independent console access
  before starting. Reserve TCP 80 for validation and renewal.
- Initializers use root permissions to prepare data, secrets and certificate
  volumes. Use a dedicated writable data directory supporting Linux ownership
  and permissions. Web runs as UID/GID 10001 with a read-only root filesystem,
  no capabilities and no Docker socket. Storage also uses a host-network
  certificate agent. See [automatic TLS](../../docs/storage-certificate-control.md).

## Master startup

Reserve TCP 80/443 for Nginx. Web uses UDP 3478 and coturn uses TCP 3478
by default. `WEBRTC_STUN_PORT` selects their published port. Redis runs
inside Compose. The node must reach its advertised HTTPS origin. On empty
storage, HTTPS bootstrap creates an encrypted Master with a 1 GiB local
allocation. Keep additional
space for the 1 GiB physical reserve and application data.

For a new manual Compose installation only, after checking the locked digests,
pull and start the project. Both installers already perform startup.

```sh
docker compose pull
docker compose up -d --no-build --pull never --wait --wait-timeout 600
```

On the running Master, check HTTPS readiness before retrieving the Admin key.

```sh
docker compose exec -T web /app/frontiercloud certificate-ready
docker compose exec -T web cat /run/frontiercloud-secrets/admin_key
```

Read the key in a private terminal. Open `/api/v1/media/admin/login` on the
Master's management HTTPS origin, which defaults to `https://<SERVER_NAME>`.
The login page requires TLS. Changing revisions requires a [separate deployment
and verified restore](../../docs/compose-rebuild.md).

## Database selection is durable configuration

Before the first native database writer, the data root stores a fsynced
`.native-store` binding under a retained cross-process lease inode. The binding
fingerprints the absolute SQLite path. A subsequent different selection fails before opening/initializing an
empty database. If an older vault exists without a binding, native admission
must first decrypt the identity in the selected *existing* store. Missing or
unrelated identity, unknown binding bytes and symlinks fail closed.

Keep SQLite paths stable. Intentional migration requires a verified offline
transfer. A failed first connection may leave a binding to the selected store.

## Evidence and remaining boundary

`scripts/test-go-deployment.sh` checks the rendered Master Compose model and
runs deployment tests. It does not start production services. The [private
acceptance fleet](../../docs/private-browser-acceptance.md) uses a Master,
two Direct nodes and two Relay nodes with isolated networks, synthetic host
status and private test certificates. These checks cannot verify host firewall
behavior, public DNS, NAT loopback or public certificate issuance.

On the development host, `FRONTIERCLOUD_IMAGE_SOURCE=local bash scripts/build-native-images.sh "$(git rev-parse HEAD)"`
builds the committed sources into local `frontiercloud-go-*` names. Use the
test overlays for those names. The published Compose files select GHCR images.

## Native role restart provenance

Fresh encrypted bootstrap writes a private `.native-runtime` receipt before
promoting the initial identity. Startup checks this receipt against the node
ID and `.native-store` fingerprint and records admission again after service
initialization and recovery. Missing, foreign, malformed and non-regular
receipts block cluster startup. Preserve the entire data root and the matching
vault. A copy of media and recordings alone cannot establish native provenance.

Nginx workers retain their own UID and use the fixed native media group 10001.
Private recording directories allow group traversal. Only hash/size-verified
published native recordings become mode 0640. Secrets, operation intents,
leases and incomplete upload stages remain private. Recording byte locations
are internal and require the established account/capability authorization.

Native SQLite writers create/repair the exact selected database inode to mode
0600 before opening SQL. WAL/SHM inherit private database permissions. Read-only
backup inspection does not chmod or otherwise mutate an authoritative file.
