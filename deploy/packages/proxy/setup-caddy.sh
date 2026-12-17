#!/bin/bash
# Serve Pemly over HTTPS through a Caddy that is already installed. See --help.
PROXY=Caddy
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"
SERVICE=caddy

CADDYFILE=/etc/caddy/Caddyfile
IMPORT="import /etc/caddy/conf.d/*.caddy"
ACME=false
ADD_IMPORT=false
ADDED_IMPORT=false

extra_usage() {
    cat <<EOF
  --acme         Get a certificate from Let's Encrypt. Needs a public host name, and
                 port 80 or 443 reachable from the internet
  --add-import   Add this line to ${CADDYFILE} if it imports no directory yet:
                     ${IMPORT}
EOF
}

extra_option() {
    case "$1" in
        --acme)       ACME=true ;;
        --add-import) ADD_IMPORT=true ;;
        *) return 1 ;;
    esac
}

site() {
    local tls="tls internal"
    [[ -z "${CERT}" ]] || tls="tls ${CERT} ${KEY}"
    if [[ "${ACME}" == true ]]; then
        [[ -z "${CERT}" ]] || die "Use either --acme or --cert."
        tls=""
    fi
    # Only the configuration: the comments in the example explain what --help does.
    render "${HERE}/caddy.example" | sed -e '/^#/d' -e '/./,$!d' \
        | if [[ -n "${tls}" ]]; then sed "s|tls internal|${tls}|"; else sed '/tls internal/d'; fi
}

# Caddy has its own CA for "tls internal", so no self-signed certificate is needed.
make_self_signed() { :; }

# As the user the service runs as, which also proves it can read the certificate's key.
caddy_validate() {
    runuser -u caddy -- env HOME=/var/lib/caddy caddy validate --config "${CADDYFILE}" --adapter caddyfile 2>&1
}

require_valid() {
    local output
    output="$(caddy_validate)" || { tail -n 3 <<<"${output}" >&2; die "$1"; }
}

import_glob() {
    sed -nE 's/^import[[:space:]]+([^[:space:]]*\*[^[:space:]]*)[[:space:]]*$/\1/p' "${CADDYFILE}" | head -n 1
}

prepare() {
    command -v caddy >/dev/null || die "Caddy is not installed. Install it with your package manager first."
    [[ -f "${CADDYFILE}" ]] || die "${CADDYFILE} does not exist."
    require_valid "The current Caddy configuration has errors. Fix those first."

    if [[ -n "${CERT}" ]] && ! runuser -u caddy -- test -r "${KEY}"; then
        die "Caddy runs as the user 'caddy', which cannot read ${KEY}.
Copy the certificate and key somewhere it can, for example:
    install -m 0644 ${CERT} /etc/caddy/pemly.crt
    install -m 0640 -g caddy ${KEY} /etc/caddy/pemly.key"
    fi

    local glob
    glob="$(import_glob)"
    if [[ -z "${glob}" && "${ADD_IMPORT}" != true ]]; then
        die "${CADDYFILE} does not import a directory, so there is nowhere to add a site.
Add this line at the end of it, or run this again with --add-import to have it added:
    ${IMPORT}"
    fi
    check_selinux caddy

    if [[ -z "${glob}" ]]; then
        install -d -m 0755 /etc/caddy/conf.d
        ADDED_IMPORT=true
        printf '\n%s\n' "${IMPORT}" >> "${CADDYFILE}"
        glob="$(import_glob)"
    fi
    # "conf.d/*.caddy" becomes /etc/caddy/conf.d/pemly.caddy
    [[ "${glob}" == /* ]] || glob="/etc/caddy/${glob}"
    TARGET="${glob/\*/pemly}"
    [[ -d "$(dirname "${TARGET}")" ]] || install -d -m 0755 "$(dirname "${TARGET}")"
}

rollback() {
    # Remove exactly the two lines added above, at the end of the file.
    if [[ "${ADDED_IMPORT}" == true && "$(tail -n 1 "${CADDYFILE}")" == "${IMPORT}" ]]; then
        local original
        original="$(mktemp)"
        head -n -2 "${CADDYFILE}" > "${original}"
        cat "${original}" > "${CADDYFILE}"
        rm -f "${original}"
    fi
}

validate() {
    require_valid "Caddy did not accept the configuration."
}

main "$@"
