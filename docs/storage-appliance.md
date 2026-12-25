# Storage appliance (`only_stroge`)

The Compose file sets the storage-only mode to `only_stroge`. Keep that spelling.
Storage has no independent site or Admin GUI.

## Resident components

Use the storage base file and its image lock in a separate project.
The Go HTTPS service, host port monitor and certificate agent remain running.
`secrets-init`, `media-init` and
`certificate-init` run once and exit. Storage requires no Nginx, Redis,
coturn, updater or Docker socket.
Embedded SQLite stores local identity, permissions, quotas and durable
file-operation journals. Keep the Go listener available after pairing for
signed uploads, Range reads, heartbeats and policy changes.

## Fresh installation

Review the [host requirements](../protocol/v2/native-deployment.md#host-requirements).
Create an empty project directory outside the checkout or kit. Copy
[the storage example](../.env.storage.example) into it as `.env`.
Keep `TLS_ENABLED=true` and set the endpoint for the selected profile.
Replace the example host in every value. `SERVER_NAME` is a bare public IP or DNS
name. Use brackets for IPv6 in the URL only. The HTTPS endpoint must match the
host and port and have no trailing slash, path, credentials, query or fragment.

| Setting | Direct | Relay |
|---|---|---|
| `SERVER_NAME` | `storage.example.com` | `storage.example.com` |
| `STORAGE_TRANSPORT` | `direct` | `relay` |
| `STORAGE_PORT` | `443` | `8443` |
| `STORAGE_ENDPOINT` | `https://storage.example.com` | `https://storage.example.com:8443` |

The YAML defaults to Direct and port 443. For Relay, set the port explicitly
in the range 1024–65535 and include it in the endpoint. The Master must reach
either endpoint. Direct also serves browsers. Relay publishes its configured
TCP port on all IPv4 interfaces by default. Restrict access according to the
deployment's network policy. Both profiles serve UDP STUN on 3478 by default.

Reserve public TCP 80 for [automatic TLS](storage-certificate-control.md).
The certificate agent temporarily binds 80 during HTTP-01 issuance and renewal.
It must also reach the advertised HTTPS endpoint. Relay leaves 443 unused.

### Script installation

From the new directory, run one of these commands.

| Source | Command |
| --- | --- |
| Published Web image | `python3 /path/to/checkout/scripts/deploy.py --storage` |
| [Offline source kit](public-image-delivery.md#offline-source-kit) | `python3 /path/to/kit/scripts/deploy.py --offline --storage` |

Use the Master's saved 40-character commit SHA in `FRONTIERCLOUD_REVISION`
to install the same revision. If you leave it blank, online installation
selects the current `main` commit and offline installation uses the kit's
commit. An explicit offline revision must match the kit. The script writes
the resolved revision to `.env` and starts the project with `compose.yaml`
and `compose.override.yaml`. Repeat the command to reuse the saved lock.
Offline builds still require reachable TLS validation and renewal endpoints
when starting the service.

### Fixed v1.0.0 and manual Compose

The [fixed v1.0.0 installer](../README.md) creates `frontiercloud-direct` or
`frontiercloud-relay` with its own `.env` and standard Compose digest lock.
Use `docker compose` directly in that project.

For a fresh installation using repository filenames, place the matching
`docker-compose.storage.yaml` beside `.env`. Set `FRONTIERCLOUD_REVISION`
to the exact published commit and
[generate and verify the image lock](compose-rebuild.md#image-selection)
using `file=docker-compose.storage.yaml`. Use both files for startup.

```sh
docker compose -f docker-compose.storage.yaml -f compose.override.yaml config --quiet
docker compose -f docker-compose.storage.yaml -f compose.override.yaml pull
docker compose -f docker-compose.storage.yaml -f compose.override.yaml up -d --no-build --pull never --wait --wait-timeout 600
```

## Pairing

For the `compose.yaml` layout, run these commands inside the storage project.
With repository filenames, replace `docker compose` on every line with
`docker compose -f docker-compose.storage.yaml -f compose.override.yaml`.

```sh
docker compose exec -T web /app/frontiercloud certificate-ready
docker compose exec -T web /app/frontiercloud storage-pair
```

Run the last command privately after the readiness checks succeed. It issues a
five-minute, single-use JSON package. A fresh unpaired node also emits a package
to Web logs after HTTPS verification. Restrict access to those logs. Import a
valid package in Master Admin, enable storage and assign capacity. If the
package expires, request another one. An already paired node returns no new
package. Inspect its state with the following command.

```sh
docker compose exec -T web /app/frontiercloud storage-status
```

Fresh encrypted Direct storage defaults its resource origin to its endpoint.
After the signed readiness exchange, verify the applied transport and writable
destination in Master Admin. Check an actual upload and playback before use.

## Existing data: do not use fresh installation as migration

Master ownership depends on stable node and object IDs. Preserve data roots,
SQLite state, secrets and the Master database together. Deleting a relationship,
resetting identity or pairing a new node cannot reattach existing media.
Avoid `docker compose down -v` and direct SQL deletion.

Startup rejects changing a fixed identity's endpoint through configuration
alone. For a same-identity endpoint change, back up both nodes and stop writers.
The offline `storage-endpoint` command runs on storage configured with the new
endpoint. The Master uses `storage-rebind` to verify a signed identity challenge
at the new HTTPS address and update its existing relationship. Both commands
require maintenance and the local `--confirm-node-id`, `--previous-endpoint`
and `--endpoint` values. The Master also requires `--relationship`. Keep the
original identities and keys. Neither command reopens maintenance. If a step
fails, keep writes closed until the matching endpoint and relationship have
been verified or the original snapshot has been restored.

To take an empty node out of service, disable allocation in Admin and use
[safe retirement](node-safe-retirement.md) while the peer is reachable and the
inventory is supported. The sealed catalog currently blocks final retirement.
In that case preserve the relationship and all volumes and record the node as
disabled and offline.

See [first automatic TLS migration](automatic-tls-migration.md).
