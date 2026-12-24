#!/usr/bin/env bash
# The awsign image smoke (smoke/README.md). Run from the repository root on
# the gate's container host:  AWSIGN_SMOKE_ARTIFACTS=<new dir> smoke/run.sh
set -euo pipefail
: "${AWSIGN_SMOKE_ARTIFACTS:?set AWSIGN_SMOKE_ARTIFACTS to a new artifact directory}"
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT

# Python 3.13 and the locked environment, with the browser group.
uv python install 3.13
uv sync --frozen --python 3.13 --group browser
uv run --frozen --no-sync playwright install --with-deps chromium

# The CoreDNS release the repository's CI pins, for the registry's DNS zone.
curl --fail --silent --show-error --location --output "$tools/coredns.tgz" \
  https://github.com/coredns/coredns/releases/download/v1.12.0/coredns_1.12.0_linux_amd64.tgz
echo "c835bd5e9ba9a98df9631e5a3f0effc60f03ccb9c687c91ae2c85ebf7ab1fc34  $tools/coredns.tgz" | sha256sum --check
tar -xzf "$tools/coredns.tgz" -C "$tools" coredns

export APPROVAL_TEST_COREDNS_BINARY="$tools/coredns"
export AWID_RATE_LIMIT_BACKEND=redis
exec uv run --frozen --no-sync python smoke/smoke.py
