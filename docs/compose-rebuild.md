# Rebuild a Compose deployment

Use fresh project storage and pin one exact image revision for the Master and
every storage node. Use the same Compose files as a new installation.

1. Record the existing project, images, node topology and durable mounts. Stop
   writers and take an independently restorable copy of the data. Preserve
   SQLite and its related files, media, lyrics, recordings, log data, keys,
   certificates, configuration, Redis state where needed, and external objects.
2. Prepare the data outside the application for the target release. A raw
   database copy can be used only when its schema and the associated data
   match the new release exactly. Resolve SQL, Redis and file conflicts before
   restoring. Keep the original deployment available for rollback.
3. Bring up the fresh Master and storage projects with their standard Compose
   files. Restore through supported business interfaces, or stop the target
   writers and copy back the prepared database and its related state.
4. Verify data counts and access, node identities, public ingress, playback,
   uploads, lyrics, karaoke, IP policy and log retrieval before serving users.

For rollback, restore the previous pinned deployment and its original data.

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
