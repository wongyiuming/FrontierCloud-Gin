# Native offline maintenance fence

The native fence drains participating Go processes sharing one **local**
`DATA_ROOT`. Remote nodes, direct SQL clients and writers using a different
data directory need separate isolation. A successful check grants no
permission to replace SQL or media. Use Admin maintenance for a public
maintenance page while keeping Admin reachable.

## Operator commands

Use an initialized project. From the [README installation](../../README.md)
directory, keep `compose.yaml`, `compose.override.yaml` and `.env` together.
For the original repository filenames use the [matching Compose prefix](../../docs/compose-rebuild.md).
Run a one-off Web command with the existing image and mounts. The serving
process can exit during the drain and interrupt an interactive session in
its container.

```sh
docker compose run --rm --no-deps --pull never web maintenance enter --wait-seconds 30 &&
docker compose run --rm --no-deps --pull never web maintenance status --wait-seconds 30
```

Check the report before proceeding. Once the offline work is complete and
all writers are accounted for, reopen the native gate and verify the project.

```sh
docker compose run --rm --no-deps --pull never web maintenance resume --wait-seconds 30 &&
docker compose up -d --no-build --pull never --wait --wait-timeout 600 &&
docker compose ps
```

The optional wait is 1–300 seconds. A successful command emits a JSON report
with `enabled`, `native_quiescent`, `scope`, `pending_gates` and
`restore_ready=false`. The optional `database` field contains logical
diagnostics. No report exposes identity keys or business rows.
Diagnostics reject missing stores, unknown roles and unsupported generations.
They never initialize a schema. SQLite inspection uses `mode=ro`, which cannot
create a missing database or admit SQL writes.

`status` with an open fence reports no quiescence or database snapshot. With a
closed fence it waits for exclusive native lifecycle ownership before inspecting
SQL. `resume` checks the existing store while stopped, durably removes the fence
and permits **normal native startup**. It does not restart a container itself.
It preserves pending durable intents so normal recovery can run.
`logical_idle=false` never permits discarding an upload or reservation.
A bootstrap-owned fence or a pending owner import or tree recovery hold
blocks the operator's `resume`. Do not delete the marker or hold files.

`native_quiescent` describes a check under an exclusive lease. The command
releases that lease on exit. After `resume` a runtime can already be starting.
Any offline operation must hold its own lease throughout publication.

## Drain and failure behavior

The persistent `.native-maintenance-control.lock` file serializes operator
commands. Native processes share `.native-runtime.lock` throughout their
lifecycle. Offline checks require exclusive ownership. Never unlink or
replace a lock file to break a live lease. This can create two independent
lock inodes. The leases cover local filesystems. They provide no assurance
of network-volume locking or exclusive ownership across hosts.

`enter` writes and syncs `.frontiercloud-native-maintenance`, including its
directory, **before** waiting for running native processes. The exact marker
content is `frontiercloud-native-maintenance-v1` followed by a newline. Root
operator-created private gate files inherit the local data-volume owner's UID
and GID so the normal application account can observe and lock them.

Native processes check this marker before initialization or schema mutation,
before each HTTP admission, and periodically during their lifecycle. A closed
or unsafe marker cancels the runtime context. HTTP requests, startup recovery,
security publication, global delete, and recording workers are drained.
Handlers and background workers finish cleanup before service resources close
and the lifecycle lease is released. A handler that ignores cancellation keeps
the offline command waiting rather than producing a false successful proof.
The `init-secrets` and `init-media` commands acquire the same
lifecycle lease.

After the marker is durable, a drain timeout, cancellation, inspection failure
or process crash leaves the fence closed. OS process death releases leases.
An invalid marker, symlink or unexpected lock type fails closed. The command
does not erase malformed state to repair it. If reopening cannot be durably
acknowledged, it attempts to reinstate the fence and reports failure.
Treat a failed command as inconclusive and recheck status. Never remove
the marker automatically in a health check or restart loop.

In the Master project, Nginx reads the same data directory. Its native fence
takes precedence over manual maintenance exemptions for Admin, static assets,
health, metrics and selected node control routes. Only the internal maintenance
page remains available to render the 503 response. While the Go HTTP layer
is draining it also refuses new admissions with 503, `Cache-Control: no-store`
and `Retry-After: 5`. A stopped listener cannot answer requests.

## Scope of the report

The SQL snapshot counts unresolved media mutation, upload, placement, recording,
account, reserved storage and worker lease states without changing them.
`rename_done` entries appear separately as `completed_native_renames`.
The count cannot establish physical manifest validity. The native fence
does not isolate all writers, remap identities and relationships, publish
a recovered database and filesystem atomically, or change node roles.

Changing releases requires a [fresh deployment](../../docs/compose-rebuild.md).
Keep each release's locked images and matching data together for rollback.
The Python runtime and in-place upgrades are retired.

## Completed native rename history

`drain-rename-history` is a separate, destructive history cleanup operation.
It is unnecessary for normal startup, restart or release changes. Before
using it, preserve a recoverable snapshot, stop all writers and verify the
native fence is closed and the store reports `logical_idle=true`. Set
`NODE_ID` to the exact current local node ID.

```sh
docker compose run --rm --no-deps --pull never web drain-rename-history \
  --confirm-node-id "${NODE_ID:?Set the verified current local node ID}" --wait-seconds 300
```

This command refuses pending mutations, malformed/duplicate-key manifests,
missing exact successful rename audits, symlinks, staging and physical recovery
markers. It removes only completed `rename_done` SQL history in one audited
transaction, retaining original success audits, media bytes, IDs and counters.
JSON is compared semantically without allowing unknown or
lossy fields. All native lease files remain in place. Replay drains zero rows. The fence stays closed on either outcome.

Terminal Follower recording/owner tombstones are retained to reject old upload
capabilities. `deleted` is not a pending operation. A successful report
still has `python_rollback_ready=false` and `restore_ready=false`.
