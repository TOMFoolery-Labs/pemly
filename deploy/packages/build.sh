#!/bin/bash
# Build the .deb, .rpm and pacman packages into dist/. Needs only Docker.
#
#   deploy/packages/build.sh            # for this machine's architecture
#   deploy/packages/build.sh arm64      # or amd64; another architecture is much slower
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

VERSION="${VERSION:-$(sed -n "s/^VERSION = '\(.*\)'$/\1/p" pkife/settings/base.py)}"
[[ -n "${VERSION}" ]] || { echo "Could not read VERSION from pkife/settings/base.py" >&2; exit 1; }

platform=()
[[ -n "${1:-}" ]] && platform=(--platform "linux/$1")

docker buildx build ${platform[@]+"${platform[@]}"} \
    --file deploy/packages/Dockerfile \
    --build-arg "VERSION=${VERSION}" \
    --output type=local,dest=dist .
ls -lh dist
