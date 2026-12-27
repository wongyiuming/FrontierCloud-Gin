# Rebuild a Compose deployment

Use fresh project storage and one [source revision](public-image-delivery.md)
across the Master and all storage nodes. Review the [host requirements](../protocol/v2/native-deployment.md#host-requirements)
before starting a project. Use separate hosts when the original and replacement
would share ports or host firewall rules.

Start the Master before storage nodes. New storage requests can carry an IP
policy digest that older Masters reject. Keep traffic closed until every node
runs the same revision and has synchronized its policy. For rollback, stop
storage nodes first, stop the Master and restore the matched set together.

## Image selection

### Fresh project with the deployment script

Create a separate empty directory on each host, outside the checkout or kit.
Copy the [Master example](../.env.example) or
[storage example](../.env.storage.example) there as `.env`. Set `SERVER_NAME`,
keep `TLS_ENABLED=true` and configure the
[storage endpoint and profile](storage-appliance.md#fresh-installation) on
storage nodes. Use a new project name and an empty data directory. Leave
`FRONTIERCLOUD_REVISION` unset in the shell. Run **one** command from the
directory containing `.env`, substituting the actual checkout or kit path.

| Installation | Master | Direct or Relay |
| --- | --- | --- |
| Published images | `python3 /path/to/checkout/scripts/deploy.py` | `python3 /path/to/checkout/scripts/deploy.py --storage` |
| [Offline source kit](public-image-delivery.md#offline-source-kit) | `python3 /path/to/kit/scripts/deploy.py --offline` | `python3 /path/to/kit/scripts/deploy.py --offline --storage` |

For online installation, a blank `FRONTIERCLOUD_REVISION` in `.env` resolves
the current `main` commit once. If publication is incomplete, wait for the
images or choose a published commit explicitly. To select a commit, enter
its full 40-character lowercase SHA. Use the Master's saved SHA when adding
a storage node so that a later change to `main` cannot split the fleet.
Offline installation takes the kit revision. An explicit SHA must match it.

The script writes the selected SHA to `.env`, installs `compose.yaml` and
`compose.override.yaml`, then starts the project. The override records the
base file hash and local image IDs. Online installations also pin registry
digests. Keep these files and the matching images together.

### Restart a locked project

Run the same script command in the original project directory. It checks
the saved revision, base file and installed images and starts with
`--no-build --pull never`. A restart never follows `main`. If TLS issuance
is still pending, inspect `docker compose exec -T web /app/frontiercloud certificate-status`
and retry with the same lock after correcting reachability. If the lock or
images are missing, recover the original files and images before startup.
Never clear the saved SHA or regenerate a lock to change versions.

### Fixed v1.0.0 and manual Compose

The [fixed v1.0.0 installer](../README.md) also uses `compose.yaml` and
`compose.override.yaml`. Its lock is a standard Compose digest override.
Continue using Docker Compose directly for that installation. The Python
script requires its own lock metadata.

If you keep the original repository filenames, set `FRONTIERCLOUD_REVISION`
to the published 40-character main commit SHA in the new project's `.env`.
Use the matching base file and a Compose plugin with `--lock-image-digests`.
Generate a new lock only in a fresh project. Preserve the original lock for
rollback.

```sh
# Choose docker-compose.storage.yaml instead for Direct or Relay.
file=docker-compose.yaml
docker compose -f "$file" config --lock-image-digests -o compose.override.yaml
docker compose -f "$file" -f compose.override.yaml config --images
```

For published images, check the resolved Web digest against the release record
on every node. On the Master also verify Nginx and record Redis and coturn.
Stop if a digest is missing or disagrees. The commit tag selects a version
and the generated override pins each service separately. Use both files for
**every** subsequent command, including pull, startup, diagnostics, backup
and recovery.

| Project directory | Command prefix |
|---|---|
| Deployment script or fixed v1.0.0 installer | `docker compose` |
| Repository Master | `docker compose -f docker-compose.yaml -f compose.override.yaml` |
| Repository Direct or Relay | `docker compose -f docker-compose.storage.yaml -f compose.override.yaml` |

The examples below use the `compose.yaml` layout without a `COMPOSE_FILE`
override. Using only `-f compose.yaml` bypasses the lock. Substitute the
matching prefix above for repository filenames.

## Restore and rollback

1. Record the existing project name, locked images, topology and durable mounts.
   Stop writers and take an independently restorable copy of the data. Preserve
   the base YAML, `compose.override.yaml`, `.env`, SQLite and its related files,
   media, lyrics, recordings, logs, secrets, certificates, identity, Redis state
   where needed, and external objects.
2. Prepare the data outside the application for the target release. A raw
   database copy can be used only when its schema and the associated data
   match the new release exactly. Resolve SQL, Redis and file conflicts before
   restoring. Keep the original deployment available for rollback.
3. Bring up the fresh Master and storage projects with their standard Compose
   files. Restore content through supported business interfaces. For a state
   restore, stop all writers first and verify the original identities, keys
   and physical volume bindings. The encrypted Master tree and storage owner
   locks authenticate the device and inode. Copying the same file bytes to
   new inodes can prevent startup. See the [tree recovery constraints](encrypted-native-tree.md).
4. Verify data counts and access, node identities, public ingress, playback,
   uploads, lyrics, karaoke, IP policy and log retrieval before serving users.

If verification fails, stop writes to the replacement. Restore the previous
Compose files, settings, pinned images and matching data snapshot together.
Verify the original identities, TLS, permissions and playback before resuming
writes. Never run older binaries against incompatible storage.

## Master Web connection

Use the matching Compose file, Web and Nginx images together. The private
`web_edge` volume contains only the running listener. Exclude it from data
backups and never share it across projects. The directory belongs to UID and
GID 10001 with mode 0750. Only Web writes the socket, with mode 0660. Nginx
connects through its read-only mount. No internal address registration is
required after Web or Nginx recreation.

If Nginx returns 502, check `docker compose ps`, both service logs and
`docker compose exec web stat /run/frontiercloud-edge/web.sock`. Check the
two containers have the same project volume. A second Web process cannot
take the active socket. Stop duplicate writers before restarting the service.
If HTTPS login succeeds but the media tree returns 403, check the matching
edge configuration, Host, client IP and forwarded protocol. Do not expand
trust to the Docker address pool. Verify an actual upload, guest playback
and authorized Range read before reopening writes.

## Identify SQL differences before restoring

Startup checks the schema generation and required tables and indexes.
The Web log may show only an error category. To diagnose a mismatch, run
`SELECT generation FROM frontiercloud_schema WHERE singleton=1;` on a
read-only copy and compare it with the target release's schema. Check column
order, types, defaults, nullability, primary keys, constraints and index definitions.

Use the old database copy as the data source and an initialized target database
as the reference. SQLite's `.schema TABLE` and `PRAGMA table_xinfo('TABLE');`
show their respective definitions. Copy rows with explicit destination columns
and resolve required fields and conflicts outside the product. After importing,
run `PRAGMA integrity_check;` and `PRAGMA foreign_key_check;` on the prepared copy.
