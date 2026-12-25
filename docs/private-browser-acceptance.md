# Private browser acceptance

Use a dedicated Linux development host with local Docker Engine, Compose v2
supporting `!override`, Bash, Git, Python 3.11+, OpenSSL, curl with HTTP/2
and root access to the disposable bind directories. Keep the test tree clean.
Allow for image layers, Go build caches and more than 1 GiB free on the
filesystem holding the media at all times. A small tmpfs can make a healthy
node legitimately refuse uploads. The browser projects use `/var/tmp`.

Run from the repository root. Hold the host's acceptance lock for this
sequence. Use a fresh working tree for the frozen candidate. No deployed
Compose project, SSH key, node address, Admin token or media library is needed.

```bash
set -euo pipefail
exec 9>/run/lock/frontiercloud-acceptance.lock
flock -n 9
test -z "$(git status --porcelain)"
export FRONTIERCLOUD_REVISION=$(git rev-parse HEAD)
export FRONTIERCLOUD_TEST_BROWSER_IMAGE=frontiercloud-browser:local
export FRONTIERCLOUD_TEST_NETEM_IMAGE="$FRONTIERCLOUD_TEST_BROWSER_IMAGE"
docker build -t "$FRONTIERCLOUD_TEST_BROWSER_IMAGE" - < tests/browser.Dockerfile
FRONTIERCLOUD_IMAGE_SOURCE=local bash scripts/build-native-images.sh "$FRONTIERCLOUD_REVISION"
export FRONTIERCLOUD_TEST_LOCAL_IMAGES=1
docker pull redis:7.4.11-alpine
docker pull coturn/coturn:4.17.2-r0-alpine
bash scripts/test-native-default.sh
bash scripts/test-browser-security.sh
bash scripts/test-native-matrix.sh
bash scripts/test-admin-priority.sh
FRONTIERCLOUD_TEST_AUDIO_QUEUE=1 bash scripts/test-browser-security.sh
FRONTIERCLOUD_TEST_LONG_AUDIO=1 bash scripts/test-browser-security.sh
bash scripts/test-audio-netem.sh
```

The image reuse option requires both local image labels to match the exact
revision. The runner builds its test observer from the checkout. On a small
host, compile it once using the same Go version as `go.mod`, Linux,
`CGO_ENABLED=0 go test -c -p=1 -o /private/path/certificate.test ./internal/certmanager`
and set `FRONTIERCLOUD_TEST_CERTIFICATE_BINARY` to that absolute path.
Keep the binary outside the tree. Rebuild it for every candidate.

## Interpreting the results

- The Compose projects use private bridges, temporary trust stores, blank
  SQLite databases, generated identities and silent inputs. They do not
  publish host ports. A test status writer replaces the host firewall
  monitor. This does not exercise host firewall management.
- The browser checks actual decrypted bytes across a chunk boundary, seek,
  subsequent playback and user isolation. For a deleted file, require a
  fresh key denial and no readable bytes. A streaming response may already
  have sent Range headers. The single-node check covers refusal of recording
  upload without a Direct owner.
- The matrix pairs four separate stores through Admin, assigns each upload,
  verifies placement, recreates the Master Web container and checks that all
  four storage containers, identities and policies survive. Cold reads after
  a deliberate stop must obtain a grant before the selected owner restarts.
  Recovery must retain the original page, transport and owner. This is a
  same-revision recreation. It does not establish cross-version compatibility.
  The same fleet must offer a Direct recording destination. Verify account
  upload, replay and downloaded recording contents after deleting the lyric.
- The long-audio case uploads two silent 320 kb/s MP3 files larger than
  32 MiB. It seeks only inside appended audio and checks retained ranges,
  pruning and automatic transitions. Neither complete retention nor
  uninterrupted playback during an unlimited outage is expected. The worker
  retains at most 32 MiB of ciphertext for up to five minutes per entry.
- The network test uses an empty Docker network namespace. Only its temporary
  holder configures its own loopback queue. The browser has no network
  administration capability. The test requires Linux netem, simulates 25 ms
  delay with 10 ms variation and 1% loss, and requires observed drops. It
  also interrupts one encrypted response and returns a transient key error.
  Record the actual packet counters with the results. A host without netem
  cannot provide this evidence. Never target a host interface.
- Save the exit status, assertion output, tool versions, source SHA, image
  IDs and skipped cases. Check the final cleanup message. If cleanup fails,
  inspect only the named project and its bind owners before removal. Never
  prune other projects. Keep credentials, generated keys and raw traces out
  of Git. See [candidate freeze](staging-cd.md) for external coverage and
  rollback limits.
