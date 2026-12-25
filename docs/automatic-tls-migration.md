# Automatic TLS first migration and recovery

Use the [Master or storage Compose configuration](../protocol/v2/native-deployment.md)
for the published revision. Set `TLS_ENABLED=true` and supply the node's DNS name
or bare public IP in `SERVER_NAME`. Omit the scheme, port, IPv6 brackets and zone.
[Storage](storage-appliance.md#fresh-installation) also requires an HTTPS endpoint
and a port matching its transport.

HTTP-01 needs public TCP 80 for initial issuance and future renewals. Master
Nginx keeps 80/443 published and forwards challenges to its private controller.
Direct and Relay only bind host 80 during validation. The controller verifies
the advertised HTTPS endpoint, so the node must be able to reach that address.
On a Master, [startup with the image lock](compose-rebuild.md#image-selection)
checks the Nginx TLS handshake and managed leaf fingerprint at both loopback
and the advertised address. Check
DNS, NAT loopback and any intermediate TLS proxy if local HTTPS works but
serving verification fails. See [TLS diagnostics](storage-certificate-control.md#diagnostics).

## Existing deployment boundary

Changing releases requires a [separate deployment and restore](compose-rebuild.md).
Before changing topology, drain uploads, streams and mutations, stop writers and
take a cold backup of databases, media, runtime secrets, node identities,
relationships, Compose files, `.env`, image digests and certificate volumes.
The `maintenance` command covers only native processes sharing the data root.
Account separately for remote writes. Keep the old deployment intact and avoid
`docker compose down -v`.

Restore certificate state only when prepared for the target release, or let
the new controller obtain a certificate. Run one controller per deployment.
Verify the served identity before reopening traffic.

## Restore and relocation

Back up the complete private account/cache, published generations and business
data with restrictive permissions. Restore them before starting one controller.
Same-identity, still-valid cached certificates resume without reissuance after
container recreation. A new DNS name or IP requires new authorization. Moving
machines requires the identity's validation and serving traffic to reach the
new machine. Update DNS for DNS identities. The CA makes the final decision.
Expired, wrong-identity, corrupt or mismatched material fails verification.
Damaged published material is restored from a verified private cache without
reissuing the identity. A corrupt lifecycle record is preserved under a private
recovery name and replaced with a five-minute cooldown. A new fingerprint
requires a fresh handshake before serving verification can succeed.
Keep recovery data outside cache/temporary cleanup paths. Protect archives as
private keys. Physical host reboot and a real production-CA migration remain
separate operational checks from local mock-CA tests.

Public IP certificates use the automatic `shortlived` profile. Keep the old
endpoint and relationship until the new IP SAN and actual HTTPS entrance
are verified through the [storage handover](storage-appliance.md#existing-data-do-not-use-fresh-installation-as-migration).
A certificate alone cannot change the endpoint, identity or role.
See [port ownership](storage-certificate-control.md#public-ip-identities-and-shared-hosts).
