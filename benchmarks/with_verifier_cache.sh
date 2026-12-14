#!/usr/bin/env bash
# Run one sequential verification batch. The batch still invokes orca-build
# for each verifier, preserving per-command resource control and timings.
set -eu
if [ "$#" -eq 0 ]; then
  echo 'Usage: bash benchmarks/with_verifier_cache.sh COMMAND [ARG ...]' >&2
  exit 2
fi
batch=$(mktemp -d "${TMPDIR:-/tmp}/bytebase-verifiers.XXXXXXXX")
cleanup_verifier_batch() {
  rm -rf -- "$batch"
}
trap cleanup_verifier_batch EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
export BB_LICENSE_FIXTURE_DIR="$batch/licensed"
export BB_WEB_DESCRIPTOR_DIR="$batch/web"
"$@"
