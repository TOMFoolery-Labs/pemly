#!/bin/bash
# Get certificates from Pemly with real ACME clients: certbot, acme.sh and Caddy.
#
#   tests/acme/clients/run.sh            # builds the image first
#   IMAGE=pemly:test tests/acme/clients/run.sh
#
# Everything runs in Docker, on a network of its own. Set KEEP=1 to leave it running.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

HERE=tests/acme/clients
RUN="pemly-acme-$$"
NET="${RUN}"
WORK="$(mktemp -d)"
chmod 0755 "${WORK}"
mkdir "${WORK}/records" "${WORK}/out"
chmod 0777 "${WORK}/records" "${WORK}/out"

step() { echo; echo "=== $*"; }
fail() { echo "TEST FAILED: $*" >&2; exit 1; }

cleanup() {
    local status=$?
    if [[ ${status} -ne 0 ]]; then
        echo "--- Pemly's log"
        docker logs "${RUN}-pemly" 2>&1 | tail -n 60 || true
    fi
    if [[ -z "${KEEP:-}" ]]; then
        docker ps -aq --filter "name=${RUN}-" | xargs -r docker rm -f >/dev/null 2>&1 || true
        docker network rm "${NET}" >/dev/null 2>&1 || true
        rm -rf "${WORK}"
    fi
}
trap cleanup EXIT

# Fetched first, and more than once if need be: a registry that times out is not a failed test.
for image in postgres:16-alpine certbot/certbot neilpang/acme.sh caddy:2 curlimages/curl alpine/openssl; do
    for attempt in 1 2 3; do
        docker image inspect "${image}" >/dev/null 2>&1 && break
        docker pull --quiet "${image}" >/dev/null && break
        [[ "${attempt}" -lt 3 ]] || fail "could not download ${image}"
        sleep 10
    done
done

if [[ -z "${IMAGE:-}" ]]; then
    IMAGE=pemly:acme-clients
    step "Build Pemly"
    docker build --quiet --file deploy/docker/Dockerfile --tag "${IMAGE}" . >/dev/null
fi

# -----------------------------------------------------------------------------
step "Start Pemly"
docker network create "${NET}" >/dev/null

# The DNS server that Pemly will ask. Docker still resolves the containers' own names.
docker run -d --name "${RUN}-dns" --network "${NET}" --user 0 --entrypoint python \
    -v "${PWD}/${HERE}/txt_server.py:/txt_server.py:ro" -v "${WORK}/records:/records" "${IMAGE}" \
    /txt_server.py /records >/dev/null
DNS="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${RUN}-dns")"

docker run -d --name "${RUN}-db" --network "${NET}" --network-alias db \
    -e POSTGRES_USER=pemly -e POSTGRES_PASSWORD=test -e POSTGRES_DB=pemly postgres:16-alpine >/dev/null

# Plain HTTP, as behind a proxy that has already dealt with TLS. Clients accept that from a
# name ending in .internal.
docker run -d --name "${RUN}-pemly" --network "${NET}" --network-alias pemly.internal --dns "${DNS}" \
    -e DATABASE_URL=postgres://pemly:test@db:5432/pemly \
    -e DJANGO_SECRET_KEY=client-tests-only-not-a-secret-0123456789abcdef \
    -e ENCRYPTION_KEY=dGVzdGluZ2VuY3J5cHRpb25rZXkxMjM0NTY3ODkwMTI= \
    -e DJANGO_ALLOWED_HOSTS=pemly.internal,localhost \
    -e SECURE_SSL_REDIRECT=false -e USE_X_FORWARDED_PROTO=false \
    "${IMAGE}" >/dev/null

for attempt in $(seq 1 90); do
    if docker exec "${RUN}-pemly" python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz', timeout=3)" 2>/dev/null; then
        break
    fi
    [[ "${attempt}" -lt 90 ]] || fail "Pemly did not start"
    sleep 1
done

manage() { docker exec -i "${RUN}-pemly" python manage.py shell < "${HERE}/$1" 2>&1; }
field() { python3 -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]], end="")' "$1" "$2"; }

docker exec "${RUN}-dns" true 2>/dev/null || { docker logs "${RUN}-dns"; fail "the DNS server did not start"; }

SEED="$(manage seed.py | sed -n 's/^SEED //p')"
[[ -n "${SEED}" ]] || fail "could not set up the CA"
SERVER="http://pemly.internal:8000/acme/$(field "${SEED}" ca)/directory"
KID="$(field "${SEED}" kid)"
SECRET="$(field "${SEED}" secret)"
field "${SEED}" root > "${WORK}/out/root.pem"
echo "ACME directory: ${SERVER}"

# Runs a client container that Pemly can reach under the given name.
client() {
    local name="$1"; shift
    docker run --rm --name "${RUN}-${name%%.*}" --network "${NET}" --network-alias "${name}" \
        -v "${WORK}/out:/out" -v "${WORK}/records:/records" \
        -e SERVER="${SERVER}" -e KID="${KID}" -e SECRET="${SECRET}" "$@"
}

# Checks a certificate against the root, and that it is for the name.
verify() {
    local file="$1" name="$2"
    docker run --rm -v "${WORK}/out:/out:ro" --entrypoint sh alpine/openssl -c "
        awk '/BEGIN/{n++} n==1' /out/${file} > /tmp/leaf.pem
        awk '/BEGIN/{n++} n>1' /out/${file} > /tmp/chain.pem
        openssl verify -CAfile /out/root.pem -untrusted /tmp/chain.pem -verify_hostname '${name}' /tmp/leaf.pem
    " || fail "${file} is not a valid certificate for ${name}"
}

# -----------------------------------------------------------------------------
step "certbot: get, renew and revoke a certificate, proving control over HTTP"
# shellcheck disable=SC2016  # the variables are for the shell inside the container
client certbot.acme.test --entrypoint sh certbot/certbot -c '
    set -e
    common="--server $SERVER --non-interactive --agree-tos --register-unsafely-without-email"
    certbot certonly $common --eab-kid "$KID" --eab-hmac-key "$SECRET" --standalone -d certbot.acme.test
    cp /etc/letsencrypt/live/certbot.acme.test/fullchain.pem /out/certbot.pem
    certbot renew --force-renewal --no-random-sleep-on-renew --server "$SERVER"
    cp /etc/letsencrypt/live/certbot.acme.test/fullchain.pem /out/certbot-renewed.pem
    if cmp -s /out/certbot.pem /out/certbot-renewed.pem; then echo "renewing gave the same certificate"; exit 1; fi
    certbot revoke --server "$SERVER" --non-interactive --cert-name certbot.acme.test --reason superseded --no-delete-after-revoke

    echo "--- a name the enrollment key does not allow"
    if certbot certonly $common --standalone -d payroll.other.test; then echo "was issued"; exit 1; fi
' 2>&1 | tee "${WORK}/certbot.log"
grep -q "may not get certificates for" "${WORK}/certbot.log" || fail "certbot was not told why the name was refused"
verify certbot.pem certbot.acme.test

step "certbot: a wildcard, proving control through DNS"
# shellcheck disable=SC2016
client wild.acme.test --entrypoint sh certbot/certbot -c '
    set -e
    printf "#!/bin/sh\necho \"\$CERTBOT_VALIDATION\" > \"/records/_acme-challenge.\$CERTBOT_DOMAIN\"\n" > /auth.sh
    chmod +x /auth.sh
    certbot certonly --server "$SERVER" --non-interactive --agree-tos --register-unsafely-without-email \
        --eab-kid "$KID" --eab-hmac-key "$SECRET" --manual --preferred-challenges dns --manual-auth-hook /auth.sh \
        -d "*.wild.acme.test" --cert-name wild
    cp /etc/letsencrypt/live/wild/fullchain.pem /out/wild.pem
' 2>&1 | tail -n 6
verify wild.pem anything.wild.acme.test

step "certbot: registering without an enrollment key is refused"
if client nokey.acme.test certbot/certbot certonly --server "${SERVER}" --non-interactive --agree-tos \
    --register-unsafely-without-email --standalone -d nokey.acme.test > "${WORK}/nokey.log" 2>&1; then
    fail "registered without an enrollment key"
fi
tail -n 3 "${WORK}/nokey.log"

# -----------------------------------------------------------------------------
step "acme.sh: an elliptic-curve account and certificate"
# shellcheck disable=SC2016
client acmesh.acme.test neilpang/acme.sh sh -c '
    set -e
    acme.sh --register-account --server "$SERVER" --eab-kid "$KID" --eab-hmac-key "$SECRET" >/dev/null
    acme.sh --issue --server "$SERVER" --standalone -d acmesh.acme.test --keylength ec-384 \
        --fullchain-file /out/acmesh.pem
' 2>&1 | tail -n 8
verify acmesh.pem acmesh.acme.test

# -----------------------------------------------------------------------------
step "Caddy: a web server that gets its own certificate"
cat > "${WORK}/out/Caddyfile" <<EOF
{
    acme_ca ${SERVER}
    acme_eab {
        key_id ${KID}
        mac_key ${SECRET}
    }
    skip_install_trust
}
caddy.acme.test {
    respond "served by Caddy"
}
EOF
docker run -d --name "${RUN}-caddy" --network "${NET}" --network-alias caddy.acme.test \
    -v "${WORK}/out/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2 >/dev/null
for attempt in $(seq 1 60); do
    page="$(docker run --rm --network "${NET}" -v "${WORK}/out:/out:ro" curlimages/curl -fsS --cacert /out/root.pem \
        https://caddy.acme.test/ 2>/dev/null || true)"
    if [[ "${page}" == *"served by Caddy"* ]]; then
        echo "https://caddy.acme.test is trusted through the test root"
        break
    fi
    if [[ "${attempt}" -eq 60 ]]; then
        docker logs "${RUN}-caddy" 2>&1 | tail -n 30
        fail "Caddy did not get a certificate"
    fi
    sleep 2
done

# -----------------------------------------------------------------------------
step "What Pemly recorded"
COUNT="$(manage count.py | sed -n 's/^COUNT //p')"
echo "${COUNT}"
python3 - "${COUNT}" <<'PYTHON' || fail "Pemly's records do not match what the clients did"
import json, sys
found = json.loads(sys.argv[1])
expected = {
    # certbot (HTTP), certbot (DNS), acme.sh and Caddy. The two refused clients left nothing.
    'accounts': 4,
    # certbot twice, the wildcard, acme.sh and Caddy
    'certificates': 5,
    'revoked': 1,
    'renewals': 1,
    'names': ['*.wild.acme.test', 'acmesh.acme.test', 'caddy.acme.test', 'certbot.acme.test'],
    'audited': 5,
}
wrong = {key: (found.get(key), value) for key, value in expected.items() if found.get(key) != value}
if wrong:
    sys.exit(f"found, expected: {wrong}")
PYTHON

echo
echo "All client tests passed."
