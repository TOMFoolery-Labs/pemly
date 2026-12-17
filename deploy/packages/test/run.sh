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
# Includes downloading systemd, which a slow mirror can drag out.
for attempt in $(seq 1 420); do
    state="$(docker exec "${NAME}" systemctl is-system-running 2>/dev/null || true)"
    [[ "${state}" == running || "${state}" == degraded ]] && break
    if [[ "${attempt}" -eq 420 ]]; then
        echo "Did not boot. State: ${state:-none}. Running:"
        docker top "${NAME}" || true
        docker logs "${NAME}" 2>&1 | tail -n 30
        docker exec "${NAME}" systemctl list-jobs --no-pager || true
        exit 1
    fi
    sleep 1
done

docker exec "${NAME}" bash /test/inside.sh "/package/$(basename "${PACKAGE}")" || {
    docker exec "${NAME}" journalctl --no-pager -n 60 -u pemly -u nginx -u apache2 -u httpd -u caddy || true
    exit 1
}
