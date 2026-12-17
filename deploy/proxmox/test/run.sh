#!/bin/bash
# Start two unprivileged LXC containers from the template, the way Proxmox does, and use them.
#
#   deploy/proxmox/test/run.sh dist/pemly-proxmox_*_amd64.tar.zst
#
# As root on Linux with lxc installed it runs directly. Otherwise it uses Docker, where
# AppArmor is not in effect.
set -euo pipefail

TEMPLATE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ${EUID} -ne 0 ]] || ! command -v lxc-start >/dev/null; then
    exec docker run --rm --privileged --cgroupns=private -v "${TEMPLATE}:/template/$(basename "${TEMPLATE}"):ro" \
        -v "${HERE}:/test:ro" debian:13 bash -c '
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            lxc uidmap dnsmasq-base iptables iproute2 zstd curl openssl ca-certificates >/dev/null
        /usr/libexec/lxc/lxc-net start
        exec bash /test/run.sh "$1"' _ "/template/$(basename "${TEMPLATE}")"
fi

DOMAIN=pki.example.test
WORK="$(mktemp -d)"
# The container's root user has to be able to reach its files.
chmod 0755 "${WORK}"
ONE="pemly-one-$$"
TWO="pemly-two-$$"
CURRENT=""

step() { echo; echo "=== $*"; }
fail() { echo "TEST FAILED: $*" >&2; exit 1; }
# With the environment of a login, not this script's.
inside() { local name="$1"; shift; lxc-attach -P "${WORK}" -n "${name}" --clear-env -- "$@"; }

cleanup() {
    local status=$?
    if [[ ${status} -ne 0 ]]; then
        if [[ -n "${CURRENT}" ]]; then
            inside "${CURRENT}" systemctl --failed --no-pager || true
            inside "${CURRENT}" journalctl --no-pager -n 100 || true
        fi
        tail -n 30 "${WORK}"/*.log || true
    fi
    lxc-stop -P "${WORK}" -n "${ONE}" -k 2>/dev/null || true
    lxc-stop -P "${WORK}" -n "${TWO}" -k 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

# -----------------------------------------------------------------------------
step "The template holds nothing secret, or left over from Docker"
tar --zstd -tf "${TEMPLATE}" > "${WORK}/files"
for pattern in '^\./etc/ssh/ssh_host_' '^\./etc/ssl/private/.' '^\./etc/pemly/pemly\.env' '^\./etc/pemly/tls/.' \
    '^\./etc/pemly/proxy/' '^\./var/lib/dbus/machine-id' '^\./var/lib/systemd/random-seed' '^\./root/\.ssh/.' \
    '/policy-rc\.d$' '^\./\.dockerenv' '/docker-'; do
    ! grep -E "${pattern}" "${WORK}/files" || fail "the template contains the files above"
done
tar --zstd -xOf "${TEMPLATE}" ./etc/machine-id | cmp - /dev/null || fail "the template has a machine ID"
tar --zstd -xOf "${TEMPLATE}" ./etc/shadow | awk -F: '$2 !~ /^[!*]/ {print; bad = 1} END {exit bad}' || fail "an account has a password"
grep -qE '^13(\.|$)' <<<"$(tar --zstd -xOf "${TEMPLATE}" ./etc/debian_version)" || fail "Proxmox would not recognize this as Debian 13"

# -----------------------------------------------------------------------------
step "Start two containers"
grep -q '^root:100000:65536' /etc/subuid || echo root:100000:65536 >> /etc/subuid
grep -q '^root:100000:65536' /etc/subgid || echo root:100000:65536 >> /etc/subgid

# What Proxmox does for an unprivileged container with nesting, its default.
create() {
    local name="$1" root="${WORK}/$1/rootfs"
    mkdir -p "${root}"
    chown 100000:100000 "${root}"
    chmod 0755 "${WORK}/${name}"
    lxc-usernsexec -m u:0:100000:65536 -m g:0:100000:65536 -- \
        tar xpf - --zstd --numeric-owner --xattrs --xattrs-include=security.capability --exclude './dev/*' -C "${root}" < "${TEMPLATE}"
    printf 'auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "${root}/etc/network/interfaces"
    # These two make it a first boot, with the presets that Proxmox adds.
    rm "${root}/etc/machine-id"
    printf '%s\n' 'enable container-getty@.service' 'disable getty@.service' 'disable sys-kernel-config.mount' \
        'disable sys-kernel-debug.mount' 'disable systemd-networkd.service' > "${root}/etc/systemd/system-preset/00-pve.preset"
    echo "${DOMAIN%%.*}" > "${root}/etc/hostname"
    printf '127.0.0.1 localhost\n127.0.1.1 %s %s\n' "${DOMAIN}" "${DOMAIN%%.*}" > "${root}/etc/hosts"
    cat > "${WORK}/${name}/config" <<EOF
lxc.include = /usr/share/lxc/config/common.conf
lxc.include = /usr/share/lxc/config/userns.conf
lxc.include = /usr/share/lxc/config/nesting.conf
lxc.idmap = u 0 100000 65536
lxc.idmap = g 0 100000 65536
lxc.apparmor.profile = generated
lxc.apparmor.allow_nesting = 1
lxc.rootfs.path = dir:${root}
lxc.uts.name = ${DOMAIN%%.*}
lxc.net.0.type = veth
lxc.net.0.link = lxcbr0
lxc.net.0.flags = up
lxc.net.0.name = eth0
EOF
}

start() {
    local name="$1" state=""
    CURRENT="${name}"
    lxc-start -P "${WORK}" -n "${name}" -o "${WORK}/${name}.log" -l WARN
    for _ in $(seq 1 120); do
        state="$(inside "${name}" systemctl is-system-running 2>/dev/null || true)"
        [[ "${state}" != running && "${state}" != degraded ]] || break
        sleep 1
    done
    [[ "${state}" == running ]] || fail "${name} did not start cleanly: ${state:-no answer}"
    ADDRESS="$(inside "${name}" ip -4 -o addr show eth0 | awk '{sub("/.*", "", $4); print $4}')"
    [[ -n "${ADDRESS}" ]] || fail "${name} got no address from DHCP"
    echo "${name} is running at ${ADDRESS}"
}

create "${TWO}"
start "${TWO}"
create "${ONE}"
start "${ONE}"

step "They share no secrets"
for path in /etc/machine-id /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key \
    /etc/ssl/private/ssl-cert-snakeoil.key; do
    for name in "${ONE}" "${TWO}"; do
        inside "${name}" test -s "${path}" || fail "${name} has no ${path}"
    done
    [[ "$(inside "${ONE}" sha256sum "${path}")" != "$(inside "${TWO}" sha256sum "${path}")" ]] || fail "both have the same ${path}"
done
lxc-stop -P "${WORK}" -n "${TWO}" -k

step "The first start did not enable services that were off"
inside "${ONE}" systemctl list-unit-files --state=enabled --no-legend --no-pager | awk '{print "disable " $1}' > "${WORK}/enabled"
inside "${ONE}" cat /etc/systemd/system-preset/50-pemly-template.preset | grep -v getty@ > "${WORK}/off"
! grep -xFf "${WORK}/off" "${WORK}/enabled" || fail "the services above were enabled"

step "Nothing but SSH is reachable before setup"
inside "${ONE}" ss -Hltn
! inside "${ONE}" ss -Hltn | awk '{print $4}' | grep -vE '^(127\.0\.0\.1|\[::1\]):|:22$' || fail "the ports above are open"
grep -q 'pemly setup --proxy nginx' <<<"$(inside "${ONE}" bash -lc true)" || fail "logging in does not say what to do"

# -----------------------------------------------------------------------------
step "Set up"
inside "${ONE}" pemly setup --domain "${DOMAIN}" --proxy nginx | tee "${WORK}/setup.out"
PASSWORD="$(sed -n 's/^  password: //p' "${WORK}/setup.out")"
[[ -n "${PASSWORD}" ]] || fail "no administrator password was shown"
[[ -z "$(inside "${ONE}" bash -lc true)" ]] || fail "logging in still says to set it up"

# From outside the container, the way a browser would.
log_in() {
    local jar="${WORK}/cookies" token status url="https://${DOMAIN}/accounts/login/"
    local curl=(curl -sSk --noproxy '*' --resolve "${DOMAIN}:443:${ADDRESS}" -b "${jar}" -c "${jar}")
    rm -f "${jar}"
    "${curl[@]}" -f "${url}" >/dev/null
    token="$(awk '$6 == "csrftoken" {print $7}' "${jar}")"
    status="$("${curl[@]}" -o /dev/null -w '%{http_code}' -e "${url}" --data-urlencode "username=admin" \
        --data-urlencode "password=${PASSWORD}" --data-urlencode "csrfmiddlewaretoken=${token}" "${url}")"
    [[ "${status}" == 302 ]] || fail "login returned HTTP ${status}"
    grep -q sessionid "${jar}" || fail "login did not start a session"
}
inside "${ONE}" pemly check
log_in
inside "${ONE}" systemctl start pemly-expiry-warnings.service

step "It comes back after a restart"
lxc-stop -P "${WORK}" -n "${ONE}"
start "${ONE}"
inside "${ONE}" pemly check
log_in

echo
echo "All template tests passed."
