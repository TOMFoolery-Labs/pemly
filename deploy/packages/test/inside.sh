#!/bin/bash
# The test itself. Runs as root inside the container that run.sh boots.
set -euo pipefail

PACKAGE="$1"
DOMAIN=pki.example.test
ENV_FILE=/etc/pemly/pemly.env
PROXY=/usr/share/pemly/proxy
export DEBIAN_FRONTEND=noninteractive

step() { echo; echo "=== $*"; }
fail() { echo "TEST FAILED: $*" >&2; exit 1; }
# Runs a command that must fail, and whose output must mention something.
refuses() {
    local expected="$1" output; shift
    if output="$("$@" 2>&1)"; then fail "should have been refused: $*"; fi
    grep -qF -- "${expected}" <<<"${output}" || fail "expected '${expected}' from '$*', got: ${output}"
}

case "${PACKAGE}" in
    *.deb) FAMILY=debian ;;
    *.rpm) FAMILY=rhel ;;
    *)     FAMILY=arch ;;
esac

install_package() {
    case "${FAMILY}" in
        debian) apt-get install -y -qq --reinstall --allow-downgrades "${PACKAGE}" ;;
        rhel)   if rpm -q pemly >/dev/null; then rpm -U --force "${PACKAGE}"; else dnf install -y -q "${PACKAGE}"; fi ;;
        arch)   pacman -U --noconfirm "${PACKAGE}" ;;
    esac
}
install() {
    case "${FAMILY}" in
        debian) apt-get install -y -qq "$@" >/dev/null ;;
        rhel)   dnf install -y -q "$@" >/dev/null ;;
        arch)   pacman -S --noconfirm --needed "$@" >/dev/null ;;
    esac
}

echo "127.0.0.1 ${DOMAIN}" >> /etc/hosts
[[ "${FAMILY}" != arch ]] || pacman -Syu --noconfirm --needed diffutils >/dev/null
[[ "${FAMILY}" != rhel ]] || dnf install -y -q epel-release diffutils iproute openssl >/dev/null

# -----------------------------------------------------------------------------
step "Install"
install_package
id pemly
! systemctl is-active --quiet pemly || fail "started before it was configured"
refuses "not set up yet" pemly check
refuses "is not a host name" pemly setup --domain 'bad name'
refuses "No running PostgreSQL" pemly setup --domain "${DOMAIN}"
[[ ! -e "${ENV_FILE}" ]] || fail "wrote a configuration although setup failed"

step "Set up with a local PostgreSQL"
case "${FAMILY}" in
    debian) install postgresql curl; systemctl start postgresql ;;
    rhel)
        if [[ "$(rpm -E %rhel)" == 9 ]]; then
            install postgresql-server
            postgresql-setup --initdb >/dev/null && systemctl start postgresql
            refuses "is too old" pemly setup --domain "${DOMAIN}"
            systemctl stop postgresql && rm -rf /var/lib/pgsql/data
            dnf remove -y -q postgresql-server >/dev/null
            dnf module reset -y -q postgresql >/dev/null
            dnf module enable -y -q postgresql:16 >/dev/null
        fi
        install postgresql-server
        postgresql-setup --initdb >/dev/null && systemctl enable --now postgresql ;;
    arch) install postgresql; runuser -u postgres -- initdb -D /var/lib/postgres/data >/dev/null; systemctl enable --now postgresql ;;
esac
pemly setup --domain "${DOMAIN}" | tee /tmp/setup.log
PASSWORD="$(sed -n 's/^  password: //p' /tmp/setup.log)"
[[ -n "${PASSWORD}" ]] || fail "no administrator password was shown"
[[ "$(stat -c '%a %U %G' "${ENV_FILE}")" == "640 root pemly" ]] || fail "wrong permissions on ${ENV_FILE}"
systemctl is-enabled pemly pemly-expiry-warnings.timer
! ss -Hltn 2>/dev/null | grep ':8000' | grep -v '127.0.0.1:8000' || fail "listens on more than localhost"
systemctl start pemly-expiry-warnings.service

step "Setting up again changes nothing"
BEFORE="$(checksum() { sha256sum "${ENV_FILE}"; }; checksum)"
pemly setup --domain "${DOMAIN}" | tee /tmp/again.log
! grep -q password: /tmp/again.log || fail "created a second administrator"
refuses "already set up for" pemly setup --domain other.example.test
[[ "${BEFORE}" == "$(sha256sum "${ENV_FILE}")" ]] || fail "setup changed ${ENV_FILE}"

step "Without a proxy, check says so"
refuses "Nothing answers HTTPS" pemly check

# -----------------------------------------------------------------------------
# Logs in through the proxy, the way a browser would.
log_in() {
    local jar=/tmp/cookies token status
    rm -f "${jar}"
    curl -fsSk -c "${jar}" "https://${DOMAIN}/accounts/login/" >/dev/null
    token="$(awk '$6 == "csrftoken" {print $7}' "${jar}")"
    status="$(curl -sk -b "${jar}" -c "${jar}" -o /dev/null -w '%{http_code}' -e "https://${DOMAIN}/accounts/login/" \
        --data-urlencode "username=admin" --data-urlencode "password=${PASSWORD}" \
        --data-urlencode "csrfmiddlewaretoken=${token}" "https://${DOMAIN}/accounts/login/")"
    [[ "${status}" == 302 ]] || fail "login returned HTTP ${status}"
    grep -q sessionid "${jar}" || fail "login did not start a session"
}

# OCSP requests are base64 in the URL, where a slash arrives as %2F. Any answer from Pemly
# (here an OCSP error, which is still HTTP 200) shows that the proxy let it through.
encoded_slash() {
    local direct proxied path="/ocsp/00000000-0000-0000-0000-000000000000/MEIw%2FQDA%2B"
    direct="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${DOMAIN}" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:8000${path}")"
    curl -sk -D /tmp/headers -o /dev/null "https://${DOMAIN}${path}"
    proxied="$(awk 'NR == 1 {print $2}' /tmp/headers)"
    [[ "${direct}" == "${proxied}" ]] || fail "encoded slash: Pemly answers ${direct}, the proxy ${proxied}"
    grep -qi '^x-frame-options: DENY' /tmp/headers || fail "an encoded slash did not reach Pemly"
}

# Revocation data stays on plain HTTP, where certificates say it is. Everything else is sent
# to HTTPS. There is no CA yet, so Pemly answers 404 for the list: what matters is that it
# is Pemly answering, not the proxy redirecting.
plain_http() {
    local path status
    for path in /crl/ /ca/00000000-0000-0000-0000-000000000000/crl/ "/ocsp/00000000-0000-0000-0000-000000000000/MEIw%2FQDA%2B"; do
        status="$(curl -s -o /dev/null -w '%{http_code}' "http://${DOMAIN}${path}")"
        [[ "${status}" == 404 || "${status}" == 200 ]] || fail "http://${DOMAIN}${path} returned ${status}, not Pemly's answer"
    done
    [[ "$(curl -s "http://${DOMAIN}/crl/")" == "No CA configured" ]] || fail "the CRL address is not answered by Pemly over plain HTTP"
    for path in / /accounts/login/ /ca/ /crl/x /acme/; do
        status="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "http://${DOMAIN}${path}")"
        [[ "${status}" == 30?" https://${DOMAIN}"* ]] || fail "http://${DOMAIN}${path} was not sent to HTTPS: ${status}"
    done
    grep -q "served over plain http://" <<<"$(pemly check)" || fail "pemly check does not see the CRL over plain HTTP"
}

test_proxy() {
    local name="$1" service="$2" site="$3" script="${PROXY}/setup-$1.sh"; shift 3
    step "Proxy: ${name}"
    "${script}" --print > /tmp/printed
    grep -q "${DOMAIN}" /tmp/printed || fail "--print does not show the site"
    [[ ! -e "${site}" ]] || fail "--print wrote ${site}"
    "${script}" "$@"
    sleep 2
    pemly check
    log_in
    encoded_slash
    plain_http

    # Again, when it is already set up
    "${script}" "$@"
    sleep 1
    pemly check >/dev/null

    # A change that the proxy rejects is undone
    cp "${site}" /tmp/good
    echo "not a certificate" > /etc/ssl/bad.pem
    chmod 0644 /etc/ssl/bad.pem
    refuses "not a usable PEM certificate" "${script}" --cert /etc/ssl/bad.pem --key /etc/ssl/bad.pem
    refuses "is not address:port" "${script}" "$@" --listen 127.0.0.1:99999
    local example; example="$(ls "${PROXY}/${name}"*.example)"
    cp "${example}" /tmp/example
    echo "nonsense {{" >> "${example}"
    refuses "Undid the change" "${script}" "$@"
    cp /tmp/example "${example}"
    cmp "${site}" /tmp/good || fail "a rejected change was not undone"
    pemly check >/dev/null

    # So is one that passes the proxy's own test but stops it from running
    mkdir -p "/run/systemd/system/${service}.service.d"
    # shellcheck disable=SC2016  # systemd expands MAINPID, not this script
    printf '[Service]\nExecReload=\nExecReload=/bin/kill -KILL $MAINPID\nRestart=no\n' \
        > "/run/systemd/system/${service}.service.d/break.conf"
    systemctl daemon-reload
    refuses "Undid the change" "${script}" "$@" --listen 127.0.0.1:8001
    rm -r "/run/systemd/system/${service}.service.d"
    systemctl daemon-reload
    cmp "${site}" /tmp/good || fail "a change that stopped the proxy was not undone"
    pemly check >/dev/null || fail "${name} was not brought back"

    # Edits are kept
    echo "# edited" >> "${site}"
    refuses "has been edited" "${script}" "$@"
    grep -q "# edited" "${site}" || fail "an edit was overwritten"

    systemctl disable --now --quiet "${service}"
    rm -f "${site}" "/etc/nginx/sites-enabled/pemly.conf" "/etc/apache2/sites-enabled/pemly.conf"
}

# Each proxy's package has to be told to use a directory where it does not by default.
install nginx
if [[ "${FAMILY}" == arch ]]; then
    refuses "include /etc/nginx/conf.d" "${PROXY}/setup-nginx.sh"
    sed -i 's|^http {|http {\n    include /etc/nginx/conf.d/*.conf;|' /etc/nginx/nginx.conf
fi
NGINX_SITE=/etc/nginx/conf.d/pemly.conf
[[ ! -d /etc/nginx/sites-available ]] || NGINX_SITE=/etc/nginx/sites-available/pemly.conf
test_proxy nginx nginx "${NGINX_SITE}"

case "${FAMILY}" in
    debian) install apache2; test_proxy apache apache2 /etc/apache2/sites-available/pemly.conf ;;
    rhel)
        install httpd
        refuses "dnf install mod_ssl" "${PROXY}/setup-apache.sh"
        install mod_ssl
        test_proxy apache httpd /etc/httpd/conf.d/pemly.conf ;;
    arch)
        install apache
        refuses "uncomment their LoadModule" "${PROXY}/setup-apache.sh"
        sed -Ei 's/^#(LoadModule (ssl|proxy|proxy_http|socache_shmcb|headers)_module )/\1/' /etc/httpd/conf/httpd.conf
        refuses "IncludeOptional conf.d" "${PROXY}/setup-apache.sh"
        printf 'Listen 443\nIncludeOptional conf.d/*.conf\n' >> /etc/httpd/conf/httpd.conf
        test_proxy apache httpd /etc/httpd/conf.d/pemly.conf ;;
esac

test_caddy() {
    install caddy
    if ! grep -Eq '^import .*\*' /etc/caddy/Caddyfile; then
        cp /etc/caddy/Caddyfile /tmp/Caddyfile
        refuses "--add-import" "${PROXY}/setup-caddy.sh"
        cmp /etc/caddy/Caddyfile /tmp/Caddyfile || fail "changed the Caddyfile without being asked"
        CADDY_SITE=/etc/caddy/conf.d/pemly.caddy
    else
        glob="$(sed -nE 's/^import +//p' /etc/caddy/Caddyfile | grep '\*' | head -n 1)"
        [[ "${glob}" == /* ]] || glob="/etc/caddy/${glob}"
        CADDY_SITE="${glob/\*/pemly}"
    fi
    test_proxy caddy caddy "${CADDY_SITE}" --add-import
}
if [[ "${FAMILY}" == debian ]] && ! apt-cache show caddy &>/dev/null; then
    step "Proxy: caddy is not packaged here, skipped"
else
    test_caddy
fi

if [[ "${FAMILY}" == debian ]]; then
    step "Proxy: HAProxy example"
    install haproxy
    cat /etc/pemly/proxy/selfsigned.crt /etc/pemly/proxy/selfsigned.key > /etc/haproxy/pemly.pem
    sed "s/pki.example.com/${DOMAIN}/" "${PROXY}/haproxy.cfg.example" >> /etc/haproxy/haproxy.cfg
    haproxy -c -f /etc/haproxy/haproxy.cfg
    systemctl restart haproxy
    sleep 1
    pemly check && log_in && encoded_slash && plain_http
    systemctl disable --now --quiet haproxy

    step "Proxy: Traefik example"
    # The same version the Docker setup uses. Not packaged by Debian.
    release="https://github.com/traefik/traefik/releases/download/v3.3.7"
    archive="traefik_v3.3.7_linux_$(dpkg --print-architecture).tar.gz"
    curl -fsSLo "/tmp/${archive}" "${release}/${archive}"
    curl -fsSL "${release}/traefik_v3.3.7_checksums.txt" | grep -F "${archive}" | sed 's|\./||' > /tmp/traefik.sum
    (cd /tmp && sha256sum -c traefik.sum && tar -xzf "${archive}" traefik)
    mkdir -p /etc/traefik/dynamic
    sed "s/pki.example.com/${DOMAIN}/" "${PROXY}/traefik.yml.example" > /etc/traefik/dynamic/pemly.yml
    systemd-run --quiet --unit traefik /tmp/traefik --providers.file.directory=/etc/traefik/dynamic \
        --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 \
        --entrypoints.web.http.redirections.entrypoint.to=websecure \
        --entrypoints.web.http.redirections.entrypoint.priority=1
    sleep 3
    pemly check && log_in && encoded_slash && plain_http
    systemctl stop traefik
fi

# -----------------------------------------------------------------------------
step "A proxy with the wrong headers is reported"
cat > "/etc/nginx/conf.d/wrong.conf" <<EOF
server {
    listen 443 ssl;
    server_name ${DOMAIN};
    ssl_certificate /etc/pemly/proxy/selfsigned.crt;
    ssl_certificate_key /etc/pemly/proxy/selfsigned.key;
    location / { proxy_pass http://127.0.0.1:8000; }
}
EOF
systemctl restart nginx
sleep 1
pemly check > /tmp/wrong.log 2>&1 && fail "check accepted wrong headers"
cat /tmp/wrong.log
grep -q "must set X-Forwarded-Proto" /tmp/wrong.log || fail "missed X-Forwarded-Proto"
grep -q "can forge the address" /tmp/wrong.log || fail "missed the forged address"
grep -q "pass on the original" /tmp/wrong.log || fail "missed the Host header"
rm /etc/nginx/conf.d/wrong.conf

step "Pemly issues its own web certificate"
pemly manage shell <<'PYTHON' >/dev/null
from django.contrib.auth.models import User
from django.test import Client
client = Client(HTTP_HOST='localhost', HTTP_X_FORWARDED_PROTO='https')
client.force_login(User.objects.get(username='admin'), backend='accounts.backends.ThrottledModelBackend')
client.post('/ca/setup/', {
    'name': 'Root', 'common_name': 'Test Root', 'organization': 'Test', 'organizational_unit': 'IT',
    'country': 'US', 'state': 'Minnesota', 'locality': 'Minneapolis',
    'key_algorithm': 'rsa', 'key_size': 2048, 'validity_years': 10, 'key_backend': 'database',
})
PYTHON
pemly issue-cert
"${PROXY}/setup-nginx.sh" --cert /etc/pemly/tls/tls.crt --key /etc/pemly/tls/tls.key
sleep 1
pemly manage shell -c "from core.models import CertificateAuthority as C; print(C.objects.get().certificate_pem)" \
    | sed -n '/BEGIN/,/END/p' > /tmp/root.pem
# Has come back empty once, for no reason the log showed. Say so plainly if it does again.
[[ -s /tmp/root.pem ]] || { pemly manage shell -c "from core.models import CertificateAuthority as C; print(C.objects.count())" || true; fail "could not read the root certificate out of Pemly"; }
curl -fsS --cacert /tmp/root.pem "https://${DOMAIN}/healthz"; echo

step "The certificate says where its revocation list is, and the list is there"
CRL_URL="$(openssl x509 -in /etc/pemly/tls/tls.crt -noout -text | sed -n 's/^ *URI:\(http:.*\/crl\/\)$/\1/p' | head -n 1)"
[[ "${CRL_URL}" == "http://${DOMAIN}/ca/"*"/crl/" ]] || fail "the certificate has no CRL address: ${CRL_URL}"
curl -fsS -o /tmp/ca.crl "${CRL_URL}"
openssl crl -inform DER -in /tmp/ca.crl -CAfile /tmp/root.pem -noout
grep -q "X509v3 CRL Number" <<<"$(openssl crl -inform DER -in /tmp/ca.crl -noout -text)" || fail "the CRL has no number"
grep -q "served over plain http://" <<<"$(pemly check)" || fail "pemly check does not see the CRL over plain HTTP"

step "Upgrade keeps it running"
OLD_PID="$(systemctl show -P MainPID pemly)"
install_package
systemctl is-active pemly pemly-expiry-warnings.timer
[[ "${OLD_PID}" != "$(systemctl show -P MainPID pemly)" ]] || fail "still running the old version"
sleep 2
pemly check && log_in
[[ "${BEFORE}" == "$(sha256sum "${ENV_FILE}")" ]] || fail "upgrading changed ${ENV_FILE}"

step "Setup refuses a database whose key is lost"
mv "${ENV_FILE}" /tmp/pemly.env
refuses "original ENCRYPTION_KEY" pemly setup --domain "${DOMAIN}"
[[ ! -e "${ENV_FILE}" ]] || fail "replaced the encryption key"
mv /tmp/pemly.env "${ENV_FILE}"

step "Removing keeps the keys"
case "${FAMILY}" in
    debian) apt-get purge -y -qq pemly ;;
    rhel)   dnf remove -y -q pemly ;;
    arch)   pacman -R --noconfirm pemly ;;
esac
[[ "${BEFORE}" == "$(sha256sum "${ENV_FILE}")" ]] || fail "removal touched ${ENV_FILE}"
! systemctl is-active --quiet pemly || fail "still running after removal"
[[ ! -e /usr/lib/pemly ]] || { find /usr/lib/pemly | head; fail "files were left in /usr/lib/pemly"; }

echo
echo "All package tests passed."
