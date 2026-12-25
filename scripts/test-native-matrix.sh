#!/usr/bin/env bash
# Five fresh SQLite nodes. Only the parent shell has access to Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
for selector in FRONTIERCLOUD_TEST_NATIVE_MIGRATIONS FRONTIERCLOUD_TEST_NATIVE_MIGRATION_CASE \
    FRONTIERCLOUD_TEST_NATIVE_MIGRATION_WAIT_CLEANUP FRONTIERCLOUD_TEST_MEDIA_BROWSER \
    FRONTIERCLOUD_TEST_ENCRYPTED_QUEUE_BROWSER FRONTIERCLOUD_TEST_NATIVE_MATRIX_IMAGE_PREFIX; do
  if [[ -n "${!selector:-}" ]]; then
    echo "Unsupported legacy matrix selector $selector. No acceptance test was run." >&2
    exit 1
  fi
done
[[ "${FRONTIERCLOUD_TEST_NATIVE_MATRIX_MASTER:-go-sqlite}" == go-sqlite ]]
export FRONTIERCLOUD_REVISION="${FRONTIERCLOUD_REVISION:-$(git rev-parse HEAD)}"
export FRONTIERCLOUD_TEST_STORAGE_FLEET=1
exec bash scripts/test-browser-security.sh
