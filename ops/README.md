# Native development operations

Run acceptance on a dedicated Linux development host with disposable projects,
generated test identities and independent SQLite data. Keep production
addresses, credentials and media out of the fixtures.

1. Check the [validation scopes](../docs/validation-and-promotion.md) and
   use the [private browser setup](../docs/private-browser-acceptance.md)
   to prepare the exact revision, local images and host lock.
2. Run `bash ops/dev_candidate_acceptance.sh` from the repository root for
   the Gin API, business, Compose and five-node checks. Run the remaining
   browser and network checks listed in the validation guide separately.
3. Record the revision, each executed check, skips and remaining risks for
   [candidate review](../docs/staging-cd.md).

The development CD service and timer are retired. Removing repository
files leaves any previously installed host units unchanged. Handle those
units separately when decommissioning an old development host.

For a version change, follow the [Compose rebuild procedure](../docs/compose-rebuild.md).
