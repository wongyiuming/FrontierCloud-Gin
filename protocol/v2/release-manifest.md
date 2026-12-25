# Native release image contract

The reviewed source follows `dev -> pre-release -> main`. The main publisher
produces Web and Nginx for `linux/amd64` at one commit. Each proof binds the
image manifest and config digests to the component, source revision and
database generation. Both images carry `frontiercloud.schema-generation`.
Web also carries `frontiercloud.release-manifest-version=1`.

The Web image contains `/app/frontiercloud` and `/app/frontiercloud-host-security`.
The former runs Web, the initializers and the certificate agent in separate
Compose services. The latter runs the host monitor. The host-side `fc` CLI,
update daemon, fleet release manifest and peer release control API are retired.

Use the [published commit, original Compose YAML and GHCR digests](../../docs/public-image-delivery.md)
for the selected release. The Master uses both images. Direct and Relay use
only Web. Keep the generated digest lock with the base YAML and `.env`.
A different release requires a [fresh Compose project](../../docs/compose-rebuild.md).
