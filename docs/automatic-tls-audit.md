# Automatic TLS implementation audit

The original review compared release `c35501f18497cec2a1a3a7f5785d733e8e976dfc`
and development `836599f7fa4f5d38034a0999eee9db05f9cc2a8f`. This records design
decisions. See [automatic node TLS](storage-certificate-control.md) for current
operations and [TLS migration](automatic-tls-migration.md) for recovery.

## Historical starting implementation

The old business deployment required pre-existing certificates and exposed
Web to Nginx on a private TCP listener. Storage expected external certificate
files and issued pairing credentials before confirming HTTPS readiness.
An optional controller shared private account state with published generations.
These limitations motivated separate certificate volumes, an automatic
controller and verification of the certificate actually served. The current
Master uses a [private edge socket](compose-rebuild.md#master-web-connection).

## Accepted replacement contract

- `TLS_ENABLED` selects TLS. When true, certificate lifecycle management is
  mandatory for both deployment types. No alternate manual mode, upload, path
  selector, renewal button, or automatic-renewal toggle remains.
- Certificate paths, the CA, cache and control socket are internal details.
- Business publishes TCP 80/443. Direct Storage uses TCP 443. Relay Storage
  requires an explicit high port in Compose, for example 8443. Both storage
  profiles hold TCP 80 only during HTTP-01 validation. Web serves UDP STUN
  on all nodes and the Master also publishes TCP STUN through coturn.
- Storage retains Go TLS termination and online certificate rotation. Business
  retains Nginx. Only the edge may execute fixed local configuration validation
  and reload commands. No host service installation or Web Docker access.
- Certificate accounts/private state and published complete TLS generations
  reside in separate persistent volumes. HTTP bootstrap serves challenge and
  restricted health routes only. Failed renewal retains the last valid generation.
- Admin shows controller, certificate and serving status. Authenticated,
  audited exports use uncached responses. The Master relays encrypted storage
  certificate exports to the requesting browser.
- Preserve identities, authentication, databases, media and certificate
  accounts during a [rebuild](compose-rebuild.md). Endpoint changes require
  an identity-preserving handover and Master relationship rebind.

## Acceptance scope

`scripts/test-native-matrix.sh` uses a private CA and five isolated nodes.
`scripts/test-storage-certificate-containers.sh` exercises controller and
serving behavior with test ACME infrastructure. Neither proves public CA
issuance or host firewall compatibility. Follow the [candidate freeze
procedure](staging-cd.md) for development-host acceptance and exact-source CI.

## Library review

The inspected [CertMagic v0.25.6 source](https://github.com/caddyserver/certmagic/tree/v0.25.6)
provides persistent ACME storage locks, account handling, asynchronous retries,
automatic renewal and ARI scheduling. The application remains responsible for
validating and publishing generations, verifying the served identity and
restricting edge privileges.
