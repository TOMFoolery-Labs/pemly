# shellcheck shell=bash
# Shared by the setup-*.sh scripts next to it, which add one Pemly site to a proxy that is
# already installed. They never edit existing configuration, and undo their change if the
# proxy does not accept it.
#
# Each script sets PROXY and defines:
#   prepare    check the proxy is usable, and set TARGET to the site file to write
#   validate   test the whole configuration, and that it includes TARGET
# and may define:
#   enable     make the proxy use TARGET
#   rollback   undo prepare and enable
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE=/etc/pemly/pemly.env
SELF_SIGNED_DIR=/etc/pemly/proxy

DOMAIN=""
LISTEN=""
CERT=""
KEY=""
PRINT=false
ALLOW_SELINUX=false
SERVICE=""
TARGET=""

info() { echo "$*" >&2; }
die()  { echo "Error: $*" >&2; exit 1; }

enable()   { :; }
rollback() { :; }

usage() {
    cat <<EOF
Serve Pemly over HTTPS through ${PROXY}.

Usage: $(basename "$0") [options]

  --cert FILE    Certificate to use, with any intermediates after it
  --key FILE     Its private key
                 (default: a temporary self-signed certificate)
  --print        Show the configuration without changing anything
  --domain NAME  Host name       (default: from ${ENV_FILE})
  --listen ADDR  Pemly's address (default: from ${ENV_FILE})
  --allow-selinux-connect
                 Let web servers make network connections, if SELinux forbids it.
                 Affects every site on this server.
EOF
    extra_usage
}
extra_usage() { :; }
extra_option() { return 1; }

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --cert|--key|--domain|--listen)
                [[ -n "${2:-}" ]] || die "$1 needs a value"
                case "$1" in
                    --cert)   CERT="$2" ;;
                    --key)    KEY="$2" ;;
                    --domain) DOMAIN="$2" ;;
                    --listen) LISTEN="$2" ;;
                esac
                shift 2 ;;
            --print)                 PRINT=true; shift ;;
            --allow-selinux-connect) ALLOW_SELINUX=true; shift ;;
            -h|--help)               usage; exit 0 ;;
            *) extra_option "$1" || die "Unknown option $1 (try --help)"; shift ;;
        esac
    done
}

setting() {
    [[ -r "${ENV_FILE}" ]] || return 0
    sed -n "s/^$1=//p" "${ENV_FILE}" | tail -n 1 | tr -d "'\""
}

load_settings() {
    DOMAIN="${DOMAIN:-$(setting PEMLY_DOMAIN)}"
    LISTEN="${LISTEN:-$(setting PEMLY_LISTEN)}"
    LISTEN="${LISTEN:-127.0.0.1:8000}"
    [[ -n "${DOMAIN}" ]] || die "Run 'pemly setup' first, or give --domain."
    [[ "${DOMAIN}" =~ ^[A-Za-z0-9.-]+$ ]] || die "'${DOMAIN}' is not a host name."
    # Listening on every address still means connecting to this machine.
    LISTEN="${LISTEN/#0.0.0.0:/127.0.0.1:}"
    LISTEN="${LISTEN/#\[::\]:/[::1]:}"
    [[ "${LISTEN}" =~ ^([0-9.]+|\[[0-9A-Fa-f:]+\]):([0-9]{1,5})$ ]] && ((BASH_REMATCH[2] < 65536)) || die "'${LISTEN}' is not address:port."

    [[ -z "${CERT}" && -z "${KEY}" ]] || [[ -n "${CERT}" && -n "${KEY}" ]] || die "Give --cert and --key together."
    if [[ -n "${CERT}" ]]; then
        local file
        for file in "${CERT}" "${KEY}"; do
            [[ "${file}" == /* ]] || file="${PWD}/${file}"
            [[ "${file}" =~ ^[A-Za-z0-9_./@+-]+$ ]] || die "Use a path without spaces or special characters: ${file}"
            [[ "${PRINT}" == true || -f "${file}" ]] || die "${file} does not exist."
        done
        [[ "${CERT}" == /* ]] || CERT="${PWD}/${CERT}"
        [[ "${KEY}" == /* ]]  || KEY="${PWD}/${KEY}"
    fi
}

# Fill in the example, whose values are valid ones to be replaced.
render() {
    local ipv6=()
    # Listening on IPv6 stops nginx from starting where it is disabled.
    [[ -e /proc/net/if_inet6 ]] || ipv6=(-e '/listen \[::\]/d')
    sed -e '/^# Change the host name/d' -e '/^# Pemly behind/d' -e '/^# Needs the/d' \
        -e "s|pki\.example\.com|${DOMAIN}|g" \
        -e "s|127\.0\.0\.1:8000|${LISTEN}|g" \
        -e "s|${SELF_SIGNED_DIR}/selfsigned\.crt|${CERT:-${SELF_SIGNED_DIR}/selfsigned.crt}|g" \
        -e "s|${SELF_SIGNED_DIR}/selfsigned\.key|${KEY:-${SELF_SIGNED_DIR}/selfsigned.key}|g" \
        ${ipv6[@]+"${ipv6[@]}"} "$1"
}

checksum() { sha256sum | cut -d' ' -f1; }

# The first line records a checksum of the rest, to tell whether anybody edited the file.
stamp() {
    local body
    body="$(cat)"
    echo "# Written by $(basename "$0"). Edit freely: it will not overwrite your changes. sha256:$(echo "${body}" | checksum)"
    echo "${body}"
}

unedited() {
    [[ "$(head -n 1 "$1")" == "# Written by "*"sha256:$(tail -n +2 "$1" | checksum)" ]]
}

make_self_signed() {
    [[ -z "${CERT}" ]] || return 0
    if [[ -e "${SELF_SIGNED_DIR}/selfsigned.crt" && -e "${SELF_SIGNED_DIR}/selfsigned.key" ]]; then
        return 0
    fi
    install -d -m 0755 "${SELF_SIGNED_DIR}"
    rm -f "${SELF_SIGNED_DIR}/selfsigned.crt" "${SELF_SIGNED_DIR}/selfsigned.key"
    /usr/lib/pemly/bin/pemly-python /usr/lib/pemly/self_signed.py "${DOMAIN}" \
        "${SELF_SIGNED_DIR}/selfsigned.crt" "${SELF_SIGNED_DIR}/selfsigned.key"
    info "Made a temporary self-signed certificate. Browsers will warn about it."
}

# SELinux stops web servers from connecting to other services, Pemly included.
check_selinux() {
    command -v getenforce >/dev/null && [[ "$(getenforce)" == Enforcing ]] || return 0
    [[ "$(stat -c %C "$(command -v "$1")")" == *:httpd_exec_t:* ]] || return 0
    [[ "$(getsebool httpd_can_network_connect)" == *"--> on" ]] && return 0
    if [[ "${ALLOW_SELINUX}" != true ]]; then
        die "SELinux does not let ${PROXY} connect to Pemly. Allowing it applies to every site
on this server. To do that, run this again with --allow-selinux-connect, which runs:
    setsebool -P httpd_can_network_connect on"
    fi
    setsebool -P httpd_can_network_connect on
    info "Allowed web servers to make network connections in SELinux."
}

check_firewall() {
    command -v firewall-cmd >/dev/null && firewall-cmd --state &>/dev/null || return 0
    firewall-cmd --query-service=https &>/dev/null && return 0
    info "The firewall blocks HTTPS from other machines. To allow it:"
    info "    firewall-cmd --permanent --add-service=http --add-service=https && firewall-cmd --reload"
}

# Configuration tests do not always open the certificate (Apache's does not), and a proxy
# that fails to load one can exit, taking every other site down with it.
check_certificate() {
    [[ -n "${CERT}" ]] || return 0
    /usr/lib/pemly/bin/pemly-python -I -c '
import ssl, sys
try:
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(sys.argv[1], sys.argv[2], password=lambda: "")
except (OSError, ValueError) as exc:
    sys.exit(str(exc))
' "${CERT}" "${KEY}" || die "${CERT} and ${KEY} are not a usable PEM certificate and its unencrypted key."
}

# Some changes need a restart; a script sets this when it makes one.
NEEDS_RESTART=false
WAS_ACTIVE=false

apply() {
    systemctl enable --quiet "${SERVICE}"
    if [[ "${WAS_ACTIVE}" == true && "${NEEDS_RESTART}" == false ]]; then
        systemctl reload "${SERVICE}"
    else
        systemctl restart "${SERVICE}"
    fi || die "${PROXY} did not start. See: journalctl -u ${SERVICE}"
    # A reload reports success before the proxy has read its new configuration.
    sleep 2
    systemctl is-active --quiet "${SERVICE}" || die "${PROXY} stopped after the change. See: journalctl -u ${SERVICE}"
}

# Restores everything if the script stops for any reason before finishing.
PREVIOUS=""
WROTE=false
undo() {
    local status=$?
    trap - EXIT
    if [[ ${status} -ne 0 ]]; then
        if [[ "${WROTE}" == true ]]; then
            if [[ -n "${PREVIOUS}" ]]; then
                cat "${PREVIOUS}" > "${TARGET}"
            else
                rm -f "${TARGET}"
            fi
        fi
        rollback
        if [[ "${WROTE}" == true ]]; then
            if [[ "${WAS_ACTIVE}" == true ]]; then
                systemctl reload-or-restart "${SERVICE}" || info "${PROXY} is not running. See: journalctl -u ${SERVICE}"
            fi
            info "Undid the change. ${PROXY} is configured as it was before."
        fi
    fi
    [[ -z "${PREVIOUS}" ]] || rm -f "${PREVIOUS}"
    exit "${status}"
}

main() {
    parse_args "$@"
    load_settings
    if [[ "${PRINT}" == true ]]; then
        site
        exit 0
    fi
    [[ ${EUID} -eq 0 ]] || die "Run this as root (sudo), or use --print."
    [[ -x /usr/lib/pemly/bin/pemly-python ]] || die "Pemly is not installed."
    [[ -d /run/systemd/system ]] || die "systemd is not running. Use --print and configure ${PROXY} yourself."

    check_certificate
    trap undo EXIT
    prepare
    if systemctl is-active --quiet "${SERVICE}"; then WAS_ACTIVE=true; fi
    if [[ -e "${TARGET}" ]]; then
        unedited "${TARGET}" || die "${TARGET} has been edited, so it was left alone.
Use --print to see what this script would write."
        PREVIOUS="$(mktemp)"
        cat "${TARGET}" > "${PREVIOUS}"
    fi
    make_self_signed

    WROTE=true
    site | stamp > "${TARGET}"
    chmod 0644 "${TARGET}"
    enable
    validate
    apply

    info "${PROXY} now serves Pemly at https://${DOMAIN} (configured in ${TARGET})."
    check_firewall
    info "To check it: pemly check"
}
