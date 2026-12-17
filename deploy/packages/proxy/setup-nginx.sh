#!/bin/bash
# Serve Pemly over HTTPS through an nginx that is already installed. See --help.
PROXY=nginx
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"
SERVICE=nginx

LINK=""
MADE_LINK=false

site() { render "${HERE}/nginx.conf.example"; }

prepare() {
    command -v nginx >/dev/null || die "nginx is not installed. Install it with your package manager first."
    nginx -t -q || die "The current nginx configuration has errors. Fix those first."
    if [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]]; then
        TARGET=/etc/nginx/sites-available/pemly.conf
        LINK=/etc/nginx/sites-enabled/pemly.conf
    else
        # -T prints every file nginx reads, and the include lines in them.
        local config
        config="$(nginx -T 2>/dev/null)"
        grep -Eq '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf;' <<<"${config}" || die "nginx does not read /etc/nginx/conf.d here.
Add this line inside the http { } block of /etc/nginx/nginx.conf, then run this again:
    include /etc/nginx/conf.d/*.conf;"
        install -d -m 0755 /etc/nginx/conf.d
        TARGET=/etc/nginx/conf.d/pemly.conf
    fi
    check_selinux nginx
}

enable() {
    if [[ -n "${LINK}" && ! -e "${LINK}" ]]; then
        ln -s "${TARGET}" "${LINK}"
        MADE_LINK=true
    fi
}

rollback() {
    if [[ "${MADE_LINK}" == true ]]; then rm -f "${LINK}"; fi
}

validate() {
    nginx -t -q || die "nginx did not accept the configuration."
}

main "$@"
