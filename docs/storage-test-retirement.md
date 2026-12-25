# Retired release execution and replacement coverage

Each deployment runs one pinned version. The online updater, host installation
and upgrade commands, peer release RPCs and signed CD receiver have retired.
Historical acceptance reports cover only the revisions they identify.

| Current check | Evidence |
| --- | --- |
| `tests/test_registry_images.py` and `tests/test_trusted_native_publish.py` | Web and Nginx image identity and publication checks |
| `scripts/test-go-deployment.sh` | Rendered SQLite Compose configuration and service commands |
| `scripts/test-native-default.sh` | Fresh startup and preservation of state across recreation |
| `scripts/test-native-matrix.sh` | Browser playback through one Master and four stores, outage recovery and same-revision Master Web recreation |
| `internal/sitecontrol` | Manual site maintenance and runtime fencing |
| `scripts/test-storage-certificate-containers.sh` | Storage certificate handling in isolated containers |

Follow [private browser acceptance](private-browser-acceptance.md) for the
five-node setup. Report passes and skips separately for each
[validation scope](validation-and-promotion.md). Rehearse the
[Compose rebuild and rollback procedure](compose-rebuild.md) separately
before replacing an existing deployment.
