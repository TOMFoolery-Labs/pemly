#!/bin/bash
# Install a package on a real distribution, booted with systemd in a container, and use it.
#
#   deploy/packages/test/run.sh debian:13 dist/pemly_*_amd64.deb
#
# Set KEEP=1 to leave the container running afterwards.
set -euo pipefail

IMAGE="$1"
PACKAGE="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME="pemly-package-test-$$"

case "${PACKAGE}" in
    *.deb) BOOT="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus >/dev/null" ;;
    *.rpm) BOOT="dnf install -y -q systemd" ;;
    *)     BOOT="true" ;;
esac

cleanup() { [[ -n "${KEEP:-}" ]] || docker rm -f "${NAME}" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "${NAME}" --privileged --cgroupns=private --tmpfs /run \
    ${PLATFORM:+--platform "${PLATFORM}"} \
    -v "${PACKAGE}:/package/$(basename "${PACKAGE}"):ro" -v "${HERE}:/test:ro" \
    "${IMAGE}" sh -c "${BOOT} && exec /sbin/init" >/dev/null

echo "Booting ${IMAGE}..."
for attempt in $(seq 1 180); do
    state="$(docker exec "${NAME}" systemctl is-system-running 2>/dev/null || true)"
    [[ "${state}" == running || "${state}" == degraded ]] && break
    [[ "${attempt}" -lt 180 ]] || { docker logs "${NAME}" | tail -n 30; echo "Did not boot"; exit 1; }
    sleep 1
done

docker exec "${NAME}" bash /test/inside.sh "/package/$(basename "${PACKAGE}")" || {
    docker exec "${NAME}" journalctl --no-pager -n 60 -u pemly -u nginx -u apache2 -u httpd -u caddy || true
    exit 1
}
