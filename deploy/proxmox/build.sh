#!/bin/bash
# Build the Proxmox container template into dist/, from the .deb that is already there.
# Needs only Docker.
#
#   deploy/packages/build.sh && deploy/proxmox/build.sh    # add arm64 or amd64 to both for another architecture
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

VERSION="${VERSION:-$(sed -n "s/^VERSION = '\(.*\)'$/\1/p" pkife/settings/base.py)}"
[[ -n "${VERSION}" ]] || { echo "Could not read VERSION from pkife/settings/base.py" >&2; exit 1; }
compgen -G "dist/pemly_${VERSION}-1_${1:-*}.deb" >/dev/null || { echo "Run deploy/packages/build.sh first" >&2; exit 1; }

platform=()
[[ -n "${1:-}" ]] && platform=(--platform "linux/$1")

docker buildx build ${platform[@]+"${platform[@]}"} \
    --file deploy/proxmox/Dockerfile \
    --build-context packages=dist \
    --build-arg "VERSION=${VERSION}" \
    --output type=local,dest=dist .
ls -lh dist
