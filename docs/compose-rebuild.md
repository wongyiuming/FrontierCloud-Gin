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
