#!/bin/bash
# Serve Pemly over HTTPS through an Apache that is already installed. See --help.
PROXY=Apache
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

MODULES=(ssl proxy proxy_http headers)
APACHE=""
ENABLED_MODULES=()
ENABLED_SITE=false

site() { render "${HERE}/apache.conf.example"; }

missing_modules() {
    local loaded module
    loaded="$("${APACHE}" -M 2>/dev/null)"
    for module in "${MODULES[@]}"; do
        grep -q "^ *${module}_module " <<<"${loaded}" || echo "${module}"
    done
}

prepare() {
    if command -v a2ensite >/dev/null; then
        APACHE=apache2ctl SERVICE=apache2
        TARGET=/etc/apache2/sites-available/pemly.conf
    elif command -v httpd >/dev/null; then
        APACHE=httpd SERVICE=httpd
        # Red Hat's default HTTPS site needs a certificate this unit makes on first start.
        if systemctl cat httpd-init.service &>/dev/null; then
            systemctl start httpd-init.service
        fi
    else
        die "Apache is not installed. Install it with your package manager first."
    fi
    "${APACHE}" -t &>/dev/null || { "${APACHE}" -t || true; die "The current Apache configuration has errors. Fix those first."; }

    local missing
    mapfile -t missing < <(missing_modules)
    if [[ "${APACHE}" == httpd ]]; then
        if [[ ${#missing[@]} -gt 0 ]]; then
            die "Apache is missing these modules: ${missing[*]}
On Red Hat systems: dnf install mod_ssl
On Arch, uncomment their LoadModule lines (and socache_shmcb) in /etc/httpd/conf/httpd.conf, and add: Listen 443"
        fi
        # Apache has no way to list its include lines, so read the main file.
        grep -Eiq '^[[:space:]]*Include(Optional)?[[:space:]]+"?(/etc/httpd/)?conf\.d/\*\.conf' /etc/httpd/conf/httpd.conf || die "Apache does not read /etc/httpd/conf.d here.
Add this line to /etc/httpd/conf/httpd.conf, then run this again:
    IncludeOptional conf.d/*.conf"
        install -d -m 0755 /etc/httpd/conf.d
        TARGET=/etc/httpd/conf.d/pemly.conf
        check_selinux httpd
    elif [[ ${#missing[@]} -gt 0 ]]; then
        ENABLED_MODULES=("${missing[@]}")
        NEEDS_RESTART=true  # a reload does not open a new module's port
        a2enmod --quiet "${missing[@]}" >/dev/null
        info "Enabled Apache modules: ${missing[*]}"
    fi
}

enable() {
    if [[ "${APACHE}" == apache2ctl && ! -e /etc/apache2/sites-enabled/pemly.conf ]]; then
        ENABLED_SITE=true
        a2ensite --quiet pemly >/dev/null
    fi
}

rollback() {
    if [[ "${ENABLED_SITE}" == true ]]; then rm -f /etc/apache2/sites-enabled/pemly.conf; fi
    if [[ ${#ENABLED_MODULES[@]} -gt 0 ]]; then
        a2dismod --quiet --force "${ENABLED_MODULES[@]}" >/dev/null || true
    fi
}

validate() {
    "${APACHE}" -t &>/dev/null || { "${APACHE}" -t || true; die "Apache did not accept the configuration."; }
}

main "$@"
