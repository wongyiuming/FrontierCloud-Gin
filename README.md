# FrontierCloud-Gin

FrontierCloud is self-hosted media software with a web catalog, continuous MP3
playback, lyrics, karaoke, personal recordings and storage nodes. One Master
owns business state. Each managed object has one storage owner. The application
runs on Go (Gin) and SQLite with a native HTML, CSS and JavaScript client.

## Fresh installation

Use **one fresh Linux amd64 host per role** with a local, rootful Docker Engine,
the Docker Compose plugin, Bash, curl, grep, timeout, sha256sum and a working CA trust
store. The commands below use [Compose image locking](https://docs.docker.com/reference/cli/docker/compose/config/).
The development check used Docker 29.1.3 and Compose 2.40.3.
Online installation needs access to GitHub, its API, raw.githubusercontent.com
and GHCR. The site also pulls Redis and coturn from Docker Hub.

| Choose | What starts | Inbound ports |
| --- | --- | --- |
| `site` (default) | Master with Nginx, Web, Redis and coturn. A fresh HTTPS site starts with 1 GiB of local allocation. | TCP 80, 443 and 3478, UDP 3478 |
| `direct` | Storage serving authorized browser reads over HTTPS | TCP 80 during certificate validation, TCP 443, UDP 3478 |
| `relay` | Storage reached through the Master | TCP 80 during certificate validation, TCP 8443 from the Master, UDP 3478 |

**Before pasting** use a public IPv4 address or a DNS name pointing at this host.
The block uses IPv4 bindings. The host must be able to reach its advertised
HTTPS endpoint. Reserve port 80 for HTTP-01, including future renewals.
See [IPv6 and certificate configuration](docs/storage-certificate-control.md)
for other network layouts.

The host security service runs with host networking and `NET_ADMIN`. It reads
Docker's IPv4 and IPv6 NAT rules and applies IP blocking on the host. Check
[host firewall requirements](protocol/v2/native-deployment.md#host-requirements) before installing.
Use a dedicated host with no existing FrontierCloud project, volumes or data.
For an existing installation follow [rebuild and rollback](docs/compose-rebuild.md).

### Paste this whole block into an interactive Bash session

Use a writable directory with local Docker access and no exported Compose or
FrontierCloud settings. The default installer needs Git and Python 3.12+.
It selects the current `main` commit **once**, checks the published images,
pulls by digest and saves the SHA and image lock before starting. If
publication is still in progress, retry the Python command from the new
directory after publication. An unavailable registry stops installation.

```bash
(
  set -euo pipefail
  umask 077
  read -rp 'Role (site / direct / relay) [site]: ' role </dev/tty
  role=${role:-site}
  read -rp 'Public DNS name or IPv4 address (no scheme or port): ' host </dev/tty
  [[ $host =~ ^[a-zA-Z0-9.-]+$ ]] || { echo 'Enter a hostname or IPv4 address.' >&2; exit 1; }
  case "$role" in
    site) args=() ;;
    direct|relay) args=(--storage) ;;
    *) echo 'Choose site, direct or relay.' >&2; exit 1 ;;
  esac
  mkdir "frontiercloud-$role"
  cd "frontiercloud-$role"
  git clone --depth 1 --branch main https://github.com/wongyiuming/FrontierCloud-Gin.git source
  printf 'FRONTIERCLOUD_REVISION=\nTLS_ENABLED=true\nSERVER_NAME=%s\n' "$host" >.env
  case "$role" in
    direct) printf 'STORAGE_TRANSPORT=direct\nSTORAGE_PORT=443\nSTORAGE_ENDPOINT=https://%s\n' "$host" >>.env ;;
    relay)  printf 'STORAGE_TRANSPORT=relay\nSTORAGE_PORT=8443\nSTORAGE_ENDPOINT=https://%s:8443\n' "$host" >>.env ;;
  esac
  python3 source/scripts/deploy.py "${args[@]}"
  docker compose ps
)
```

To select a published commit yourself, use the [project setup guide](docs/compose-rebuild.md#image-selection).
For storage joining an existing Master, use its saved 40-character SHA to
avoid mismatched releases. After installation, use the same Python command
from the project directory. Restarts check the lock and reuse local images.
If the first install stops while publishing the files, keep the project
directory and `.frontiercloud-install` intact. Rerun the same command to finish
publishing the selected revision. If an existing installation has lost its
lock, restore its matching files from backup before restarting.
Only the installer resolves a blank revision. Running the repository's
Compose files directly still requires an explicit commit.

### Offline source installation

Prepare a kit **before disconnecting**, using a clean checkout of the
desired commit on Linux amd64 with Git, Python 3.12+, Docker, Buildx and
Compose. From the checkout root run the following command.

```bash
python3 scripts/deploy.py --prepare-offline ../kit
```

Transfer the whole trusted kit including hidden files. On a Linux amd64
target with Python 3.12+, Docker, Buildx and Compose, start beside `kit`.
This example starts a fresh HTTP standalone instance on an isolated host.
It can serve the catalog. An encrypted Master, Admin login and paired
storage require HTTPS. Public certificate issuance and renewal require
external connectivity. See [offline setup and storage](docs/public-image-delivery.md#offline-source-kit).

```bash
(
  set -euo pipefail
  umask 077
  mkdir frontiercloud-site
  cd frontiercloud-site
  printf 'FRONTIERCLOUD_REVISION=\nTLS_ENABLED=false\nSERVER_NAME=localhost\n' >.env
  python3 ../kit/scripts/deploy.py --offline
)
```

Blank selects the kit's committed snapshot. The installer verifies both
archives and builds Web and Nginx on the target with networking disabled
for build steps. Keep the resulting images with the project. Source
alone lacks the Go modules, base images and other build dependencies.

### Fixed [v1.0.0](https://github.com/wongyiuming/FrontierCloud-Gin/releases/tag/v1.0.0) installation

<details>
<summary>Install the original release without Git, Python or a source checkout</summary>

Start in a writable directory with access to the local Docker daemon and no
exported Compose or FrontierCloud settings. Select the role and enter the
public name when prompted. The block downloads the matching Compose file
from the published Git commit, checks it, locks image digests and pulls the
images before starting services. Each role uses its own directory.

```bash
(
  set -euo pipefail
  umask 077
  read -rp 'Role (site / direct / relay) [site]: ' role </dev/tty
  role=${role:-site}
  read -rp 'Public DNS name or IPv4 address (no scheme or port): ' host </dev/tty
  [[ $host =~ ^[a-zA-Z0-9.-]+$ ]] || { echo 'Enter a hostname or IPv4 address.' >&2; exit 1; }

  rev=b404ad47aaa6a0b582945643a7169aa3344f936b
  base="https://raw.githubusercontent.com/wongyiuming/FrontierCloud-Gin/$rev"
  case "$role" in
    site)
      file=docker-compose.yaml
      checksum=81a43e22abd261a0ec951b7b1afe795e5274002a235ebb25cd2e543fed88f5da
      ;;
    direct|relay)
      file=docker-compose.storage.yaml
      checksum=ae341541178066a874a0ec3a2e1851161a732e335eed09bb87ad748dc5ebde71
      ;;
    *) echo 'Choose site, direct or relay.' >&2; exit 1 ;;
  esac

  mkdir "frontiercloud-$role"
  cd "frontiercloud-$role"
  curl -fsSL "$base/$file" -o compose.yaml
  printf '%s  compose.yaml\n' "$checksum" | sha256sum -c -
  printf 'FRONTIERCLOUD_REVISION=%s\nTLS_ENABLED=true\nSERVER_NAME=%s\n' "$rev" "$host" >.env
  case "$role" in
    direct) printf 'STORAGE_TRANSPORT=direct\nSTORAGE_PORT=443\nSTORAGE_ENDPOINT=https://%s\n' "$host" >>.env ;;
    relay)  printf 'STORAGE_TRANSPORT=relay\nSTORAGE_PORT=8443\nSTORAGE_ENDPOINT=https://%s:8443\n' "$host" >>.env ;;
  esac

  docker compose config --lock-image-digests -o compose.override.yaml
  images=$(docker compose config --images)
  grep -Fx "ghcr.io/wongyiuming/frontiercloud-gin-web:$rev@sha256:1e8bbc3c57dbf94037e8ee453bb4da44c835b2376f84392acf7a5f3b2efa4070" <<<"$images"
  if [[ $role == site ]]; then
    grep -Fx "ghcr.io/wongyiuming/frontiercloud-gin-nginx:$rev@sha256:b04b9a98c2d7856a7278b5c4155fe58e09b1b6bdd806318aad58c1d21cf987c4" <<<"$images"
  fi
  docker compose pull
  docker compose up -d --no-build --pull never --wait --wait-timeout 600
  timeout 120 bash -c 'until docker compose exec -T web /app/frontiercloud certificate-ready </dev/null 2>/dev/null; do sleep 3; done' || {
    docker compose exec -T web /app/frontiercloud certificate-status </dev/null
    echo 'HTTPS verification pending. Check the certificate and service logs.' >&2
    exit 1
  }
  docker compose ps
)
```

</details>

### First access on HTTPS

The block runs in a subshell. From the original directory, enter the project
you just created. Keep `compose.yaml`, `compose.override.yaml`, `.env`, the data
directory and Docker volumes together. Compose reads both YAML files by default.
Using `-f compose.yaml` alone skips the image lock.

**Site** — open `https://YOUR_HOST/` and verify the catalog loads. Sign in at
`/api/v1/media/admin/login` with the key shown by the following command.
Run it in a private terminal. Never paste the key into a ticket or public log.

```bash
cd frontiercloud-site
docker compose exec -T web cat /run/frontiercloud-secrets/admin_key </dev/null
```

**Storage** — enter `frontiercloud-direct` or `frontiercloud-relay`. A storage
node has no Admin site. On a fresh, unpaired node run the following command
after HTTPS is ready. Use the five-minute pairing package in the Master's
Admin interface, then enable storage and assign capacity.

```bash
docker compose exec -T web /app/frontiercloud storage-pair </dev/null
```

Verify an actual upload to the selected owner, guest playback and a seek.
See [storage operations](docs/storage-appliance.md) for pairing and diagnostics.

### If startup stops

- **No configuration file** — enter the new project directory. Verify that
  `compose.yaml` exists and the download and checksum completed.
- **Missing revision or failed pull** — check `.env`, registry access,
  local Docker permissions and the [published image contract](docs/public-image-delivery.md).
  `FRONTIERCLOUD_REVISION` is the full published commit, not the release name.
  Keep the lock file. Never substitute a local build for a failed pull.
- **Readiness timeout** — inspect `docker compose ps -a` and
  `docker compose logs --tail=80 certificate-agent host-port-monitor web`.
  For the site also check `docker compose logs --tail=80 nginx`. Check DNS,
  ports, the serving certificate and host firewall status before retrying.
  If a new certificate is required, see [operator renewal](docs/storage-certificate-control.md#operator-renewal).
  Run `docker compose exec -T certificate-agent /app/frontiercloud certificate-renew`
  on the affected node only. Each forced issuance consumes CA quota.
  Only the local storage-pair command prints a pairing package. Keep its output private.
  Keep the initialized data and secrets. Do not run `down -v`.

For a stopped manual v1.0.0 deployment, use `docker compose up -d --no-build --pull never --wait --wait-timeout 600`
from its project directory. To change versions use a separate, freshly prepared project.

## Documentation

Docker keeps local logs. To send selected Web and Nginx events to a collector,
see [Optional OTLP log export](docs/log-export.md). Export is off by default.

- [Current capabilities](docs/current-capabilities.md) · [Deployment](protocol/v2/native-deployment.md) · [Storage](docs/storage-appliance.md)
- [Public ingress](docs/public-ingress.md) · [Security](docs/public-security-baseline.md) · [Certificates](docs/storage-certificate-control.md)
- [Continuous audio](docs/audio-continuous-stream.md) · [Browser media encryption](docs/browser-media-encryption.md) · [Upload recovery](docs/upload-lifecycle.md)
- [Architecture](ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md) · [Candidate checks](docs/staging-cd.md) · [Validation](docs/validation-and-promotion.md)
- [Wiki](https://github.com/wongyiuming/FrontierCloud-Gin/wiki) · [Playback continuity](https://github.com/wongyiuming/FrontierCloud-Gin/wiki/Playback-Continuity)

The release path is `dev -> pre-release -> main`. Use the frozen candidate for
review and run full acceptance on isolated development hosts. Publishing a
release does not deploy it.
