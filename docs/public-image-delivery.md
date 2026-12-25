# Public native image delivery

The main workflow publishes `linux/amd64` Web and Nginx images built from
one reviewed commit. Web includes the native application, host monitor
and certificate agent. Publication never deploys a project.

## Online selection

Follow the [fresh project instructions](compose-rebuild.md#image-selection)
to prepare `.env` in an empty directory. From that directory run
`python3 /path/to/checkout/scripts/deploy.py` for a Master or
`python3 /path/to/checkout/scripts/deploy.py --storage` for Direct or Relay.

On first installation a blank `FRONTIERCLOUD_REVISION` resolves GitHub's
`main` ref once. A full 40-character lowercase commit SHA selects that
revision directly. The installer retrieves the Compose file and checks
the required public Web and Nginx images for the selected revision.
Storage requires only Web. If a new commit is still awaiting publication,
retry after publication or specify a known published SHA. A failed lookup
never switches to another revision or a source build.

The installer verifies the Compose digest resolution against the registry
evidence before pulling. It saves the selected SHA in `.env`, writes
`compose.yaml` and records the locked images in `compose.override.yaml`.
Further runs use these files and check local image IDs without tracking
`main`. Preserve the entire project for a same-revision restart.

## Offline source kit

Use a trusted, clean Git checkout at the intended commit on a connected
Linux amd64 machine with Git, Python 3.12+, Docker Engine, Buildx and Compose.
Choose a new destination outside the checkout with an existing writable
parent directory. Check that `git status --short` is empty and
`git rev-parse HEAD` shows the intended commit. Run from the checkout root.

```sh
python3 scripts/deploy.py --prepare-offline /path/to/kit
```

The kit contains committed source, deployment scripts, environment examples,
build dependencies and infrastructure images. Transfer the whole directory
through a trusted channel, including its manifest and archives.
The archive hashes detect corruption. Verify the origin of the kit before
executing its scripts.

Use a Linux amd64 target with Python 3.12+, Docker Engine, Buildx, Compose
and the local Docker builder. Create an empty project directory. Copy the kit's
`.env.example` or `.env.storage.example` into it as `.env`, configure the
node and leave `FRONTIERCLOUD_REVISION` blank or set it to the exact kit
SHA. In this project directory run one of the following commands.

| Role | Command |
| --- | --- |
| Master | `python3 /path/to/kit/scripts/deploy.py --offline` |
| Direct or Relay | `python3 /path/to/kit/scripts/deploy.py --offline --storage` |

The target verifies the archives, loads the supplied inputs and compiles
the selected services locally with networking disabled for build steps.
The resulting project locks local image IDs. Preserve these images for
restart and rollback. A build from the same source can produce different
image bytes from the published release.

The kit supports building without a package registry. On a completely
isolated network, the README HTTP example starts in standalone mode without
Master promotion, secure Admin login or storage pairing. Starting HTTPS
still requires access to the certificate authority, public HTTP-01
validation and the node's advertised HTTPS endpoint. See
[certificate control](storage-certificate-control.md) for renewal requirements.

## v1.0.0 installation inputs

Use `FRONTIERCLOUD_REVISION=b404ad47aaa6a0b582945643a7169aa3344f936b`
in `.env` for every role. The [fixed v1.0.0 installer](../README.md) saves one raw
file from that commit as `compose.yaml` and checks its SHA-256 before use.

| Role | Original YAML | SHA-256 of the downloaded bytes |
| --- | --- | --- |
| Master | [docker-compose.yaml](https://raw.githubusercontent.com/wongyiuming/FrontierCloud-Gin/b404ad47aaa6a0b582945643a7169aa3344f936b/docker-compose.yaml) | `81a43e22abd261a0ec951b7b1afe795e5274002a235ebb25cd2e543fed88f5da` |
| Direct or Relay | [docker-compose.storage.yaml](https://raw.githubusercontent.com/wongyiuming/FrontierCloud-Gin/b404ad47aaa6a0b582945643a7169aa3344f936b/docker-compose.storage.yaml) | `ae341541178066a874a0ec3a2e1851161a732e335eed09bb87ad748dc5ebde71` |

| Role | GHCR image | Manifest digest |
| --- | --- | --- |
| All | `ghcr.io/wongyiuming/frontiercloud-gin-web` | `sha256:1e8bbc3c57dbf94037e8ee453bb4da44c835b2376f84392acf7a5f3b2efa4070` |
| Master only | `ghcr.io/wongyiuming/frontiercloud-gin-nginx` | `sha256:b04b9a98c2d7856a7278b5c4155fe58e09b1b6bdd806318aad58c1d21cf987c4` |

In the fresh project, run `docker compose config --lock-image-digests -o compose.override.yaml`.
Check `docker compose config --images` for the expected commit tag and digest
of each applicable image before pulling. Record the resolved Redis and
coturn images on the Master as well. Stop if a digest is missing or differs.
Keep both YAML files with `.env` for every command. Using `-f compose.yaml`
alone bypasses the lock. Preserve the original pins on restart and rollback.

## Reviewed source and CI

The reviewed path is dev -> pre-release -> main in this repository. Release proof
requires exact-source successful CI and equality of reviewed and merged Git trees.
The main publication workflow runs only after successful source CI.
The trusted plan verifies the source run number/attempt, current main head and
anonymous exact-version registry evidence. Candidate code never executes with
package-write credentials.

Compilation uses parallel jobs with ten-minute hard limits, no acceptance work,
no registry credentials and no writable shared build cache. Go builders are
patch-pinned. The separate three-minute publishers validate bounded OCI archives,
platform/config/source/schema labels and descriptors before publishing. Existing
verified exact-version bytes are reused. Only proven manifest absence permits
creation. Network, authentication and integrity failures stop publication.

Only exact publish and main-alias jobs receive automatic `GITHUB_TOKEN`
`packages: write`. Each package must grant this repository Actions Write and
allow anonymous pulls. Personal PATs and a publisher Environment are unnecessary.
Repository workflow writers remain trusted. An authorized workflow writer
can still replace registry tags.

## Immutable selection and aliases

Exact 40-character commit tags are discovery references. Online installations
pin manifest digests after verifying image/config digests, Linux platform, source revision,
database generation and Web release contract. Tag text alone is not proof.

The `publish-latest` job validates both successful exact component publication
jobs in the current workflow attempt, rechecks reviewed main proof and public
image bytes, then promotes the verified manifests to `latest`. It never
builds or runs candidate code. The installer uses the published commit and
locked digests. Never substitute `latest` when a pinned pull fails.

The historical PR5 bootstrap workflow and external CD are retired. Perform
[candidate acceptance](staging-cd.md) on the development host. Obtain release
confirmation before promotion to main. Deployment is a separate operator action.

## Development and production

`scripts/build-native-images.sh` prepares Web and optionally Nginx for
development. Its `local` mode builds an exact committed revision for isolated
acceptance. Online deployment uses published images without host compilation.
Only an explicit [offline source kit](#offline-source-kit) selects a local
deployment build. Use a [fresh Compose project](compose-rebuild.md) to
change versions.
