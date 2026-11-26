# Storage appliance (`only_stroge`)

This is the new storage-only product mode; the spelling `only_stroge` is the
deployment contract. It does not serve an independent site or Admin GUI.

## Resident components

Use `docker-compose.storage.yaml` alone, not as an overlay on business Compose.
The native Go HTTPS/file/control service and bounded Go certificate controller
remain resident. `secrets-init`, `media-init` and `certificate-init` run once
and exit. There is no Nginx, Redis,
MySQL, coturn, updater, Docker socket or version synchronization on storage.
SQLite is an embedded library for local identity, permissions, quotas and
durable file-operation journals; it is not a database container or a copy of
the Master's business database.

An Nginx-only appliance cannot implement the signed-capability, quota and
transaction-recovery protocol. The Go listener must remain available after
pairing for uploads, Range reads, heartbeats and policy changes. Idle work is
bounded; storage has no player, login, captcha, karaoke manager, business
security publisher or business-backup builder.

## Fresh installation

1. Copy the reviewed revision's storage Compose file and environment example.
2. Set the domain and endpoint in the deployment's own .env.
3. Allow HTTP-01 on public TCP 80, then start the storage project with
   docker compose -f docker-compose.storage.yaml up -d --wait.
4. After verified HTTPS is ready, retrieve the five-minute pairing package using
   docker compose -f docker-compose.storage.yaml exec -T web /app/frontiercloud storage-pair.
5. Set storage enablement and capacity in Master Admin. Direct/Relay depends on
   the verified deployment transport and endpoint.

On fresh volumes, Compose prepares encrypted storage before starting Web.
A Direct appliance defaults its resource origin to its verified HTTPS storage
endpoint. The Master requests the paired profile automatically and applies it
after the signed readiness exchange. An online Direct node becomes eligible
for log archiving after that exchange. Enable log archiving explicitly in Admin.

Direct Storage HTTPS is fixed at 443. Relay Storage uses a high communication
port, default 8443 (1024–65535), matching STORAGE_ENDPOINT. STORAGE_TRANSPORT
defaults to direct. The native bounded STUN responder uses UDP 3478 independently.
Go occupies public 80 only during bounded HTTP-01 validation and releases it
after success, failure or cancellation; Relay never opens public 443. A port
conflict is diagnosed and retried rather than stealing another application's
listener. TLS failure never opens plaintext business.
For a new unpaired node, startup also emits a package. If it expires, run
`docker compose -f docker-compose.storage.yaml exec -T web /app/frontiercloud storage-pair`.
Restarting a paired node preserves its identity and does not emit another
package. The mandatory [Compose certificate controller](storage-certificate-control.md)
publishes complete TLS generations for hot loading without restarting media.
Pairing begins only after actual HTTPS readiness, giving a fresh five-minute
credential rather than consuming its lifetime while waiting for issuance.

## Existing data: do not use fresh installation as migration

Deleting a Master relationship, regenerating node secrets or pairing a fresh
NodeID does **not** reattach existing media metadata. Master ownership refers
to stable node IDs and object IDs, not just disk paths. Preserve data roots,
SQLite state, secrets and the Master database together. Never use `down -v`,
`reset-identity` or direct SQL deletion as a migration shortcut.

Startup rejects silently changing a fixed identity's endpoint. The offline
`storage-endpoint` / `storage-rebind` commands provide an explicit endpoint
handover under closed maintenance gates, retaining IDs, signing keys, pairing
credentials, object IDs and capacity policy. The Master must verify a signed
identity challenge over certificate-verified HTTPS at the new endpoint before
rebinding its exact existing relationship. Both commands reject pending work,
identity/relationship races and write audit records in the same SQL transaction.
They never reopen maintenance automatically or regenerate identities.

This handover requires full offline backups of both endpoints, stopping all
writers and preserving the existing secrets/data mounts. It is not a fresh
pairing flow. A failed second step leaves the old relationship and data intact;
retry the exact handover or restore the offline snapshot while fenced. Do not
resume the Master until the storage is healthy and its endpoint/key proof passes.
Production use requires a validated release and an operator-reviewed mount plan.
For deliberately emptied nodes, revoke their empty relationships through Master
Admin before removing their projects; old revocation tombstones are retained.

## Retired RN preproduction

The owner retired the RN preproduction Master and external CD on 2026-10-11.
Production Storage and unrelated applications remain. No live staging gate is
available until a new independent preproduction IP is provisioned. Do not infer
an available staging site or recreate its deleted business data. Production
Storage migration remains a separate operation with preserved identity/media.
See [first automatic TLS migration](automatic-tls-migration.md).
