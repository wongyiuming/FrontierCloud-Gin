# Rebuild a Compose deployment

Use fresh project storage and one [published revision](public-image-delivery.md)
across the Master and all storage nodes. Review the [host requirements](../protocol/v2/native-deployment.md#host-requirements)
before starting a project. Use separate hosts when the original and replacement
would share ports or host firewall rules.

## Image selection

The [README installer](../README.md) downloads the selected YAML as
`compose.yaml` and generates `compose.override.yaml`. Keep both with `.env`
in the project directory. Use plain `docker compose` there without setting
`COMPOSE_FILE`. Supplying only `-f compose.yaml` skips the digest lock.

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

Check the resolved Web digest against the release record on every node. On
the Master also verify Nginx and record Redis and coturn. Stop if a digest is
missing or disagrees. The commit tag selects a version and the generated
override pins each service separately. Use both files for **every** subsequent
command, including pull, startup, diagnostics, backup and recovery.

| Project directory | Command prefix |
|---|---|
| README installation | `docker compose` |
| Repository Master | `docker compose -f docker-compose.yaml -f compose.override.yaml` |
| Repository Direct or Relay | `docker compose -f docker-compose.storage.yaml -f compose.override.yaml` |

The examples below use the README layout. Substitute the matching prefix
above for repository filenames.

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
   files. Restore through supported business interfaces, or stop the target
   writers and copy back the prepared database and its related state.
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

Startup lists the detected version and schema mismatches in the Web container log.
It reports missing tables and indexes, missing and unexpected columns and columns
with different type, default, nullability or primary key. For a differing table
definition with matching columns, compare its DDL and constraints.

Use the old database copy as the data source and an initialized target database
as the reference. SQLite's `.schema TABLE` and `PRAGMA table_xinfo('TABLE');`
show their respective definitions. Copy rows with explicit destination columns
and resolve required fields and conflicts outside the product. After importing,
run `PRAGMA integrity_check;` and `PRAGMA foreign_key_check;` on the prepared copy.
