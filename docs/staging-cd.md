# Candidate freeze and local acceptance

The long-lived branches are `dev -> pre-release -> main`. There is no
separate public staging service, update receiver or automatic deployment.

1. Fix regressions in separate commits on dev. Record the exact SHA, runtime,
   resource limits, input fixtures, network conditions and failed or skipped
   assertions for each [acceptance scope](validation-and-promotion.md).
2. After development acceptance and successful push CI, review a same-repository
   PR from `dev` into `pre-release`. Verify the push checks on the resulting
   merge commit and freeze that tree. Repeat the source,
   dependency, security, fresh installation, recreation and regression checks
   using independent data, credentials and network namespaces on the development
   host. Keep fault injection away from production services and host SSH.
3. Return blockers to dev and repeat the freeze. Require successful exact-source
   CI and identical trees at both transitions. Record public-network gaps and
   a rollback owner. Obtain explicit release confirmation before merging the
   reviewed `pre-release` PR into `main`. Keep `pre-release` at the candidate
   merge until the next reviewed PR from `dev`. Follow the
   [branch synchronization procedure](validation-and-promotion.md#promotion-and-deployment-are-separate).
4. Tag the accepted main commit, publish release notes and verify the published
   image digests. Deployment is a separate operator action.

Private tests cannot establish real NAT behavior, inter-region reliability,
carrier filtering, public DNS propagation or public CA issuance and renewal.
Record simulated faults separately. Before deploying, preserve the prior
Compose configuration, pinned digests, verified database and media backup,
identity and keys. If readiness, authorization, playback or identity checks
fail, stop writes and follow the [rebuild procedure](compose-rebuild.md)
with the matching previous snapshot. A different schema requires restoration
of its matching data. Never start an older binary against an incompatible store.
