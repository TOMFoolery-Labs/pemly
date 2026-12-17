# Deploying Pemly

Pemly ships as a Docker Compose stack. The host needs Docker and nothing else -
no Python, Node, nginx, certbot or PostgreSQL installation.

```
        :80/:443
           │
      ┌────▼─────┐
      │ traefik  │  TLS termination and the only ingress
      └────┬─────┘
           │  http, X-Forwarded-Proto: https
      ┌────▼─────┐
      │   app    │  gunicorn + Django; no published host port
      └────┬─────┘
      ┌────▼─────┐
      │    db    │  internal network, no route to the internet
      └──────────┘
```

One design point worth knowing:

- **The app is always behind TLS termination.** `USE_X_FORWARDED_PROTO` is on in
  every mode, so `SECURE_SSL_REDIRECT` and secure cookies can stay enabled
  without the redirect-to-nowhere that an HTTP-only install used to produce.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/TOMFoolery-Labs/pemly/main/deploy/install.sh | sudo bash
```

Options: `--domain <fqdn>`, `--tls <mode>`, `--external-db`, `--dir <path>`,
`--ref <tag>`, `--upgrade`, `--uninstall`, `--non-interactive`.

Or, from a checkout:

```bash
cd deploy/docker
./bootstrap.sh init --domain pki.example.com
./bootstrap.sh up
```

### The generated .env

`bootstrap.sh init` writes `deploy/docker/.env` with a Django secret key, a
Fernet encryption key and a database password.

> **Back this file up.** `ENCRYPTION_KEY` decrypts every CA and certificate
> private key in the database. It cannot be regenerated or recovered. A database
> backup without it is worthless.

### First login

```bash
./bootstrap.sh logs app | grep -A4 'first administrator'
```

The password is printed once, on the first start of an empty install. Set
`PEMLY_ADMIN_USERNAME` / `PEMLY_ADMIN_PASSWORD` in `.env` beforehand to choose
your own. Once any user exists the bootstrap is a no-op, so restarts never reset
a password.

## Upgrades

```bash
curl -fsSL https://raw.githubusercontent.com/TOMFoolery-Labs/pemly/main/deploy/install.sh | sudo bash -s -- --upgrade
```

This updates the checkout in `/opt/pemly` and restarts the stack. `.env`, the
database and the certificate volume are untouched; migrations run in the app
entrypoint. Until a release is tagged there is no image on ghcr.io to pull, so
the upgrade rebuilds the image from the checkout - several minutes.

Updating a checkout by hand takes one non-obvious step. `install.sh` clones with
`--depth 1`, which implies `--single-branch`, and a fetch that names a branch
explicitly writes only `FETCH_HEAD`: there is no `origin/main` ref to check out,
and `git checkout -f origin/main` fails with `pathspec ... did not match`. The
tree then stays where it was and the rebuild faithfully rebuilds the old code.

```bash
sudo -i                        # /opt/pemly is root-owned and 0700
cd /opt/pemly
git fetch --depth 1 origin main
git checkout -f FETCH_HEAD     # not origin/main
cd deploy/docker
./bootstrap.sh upgrade
```

## TLS

### Self-signed (default)

Nothing to configure. Traefik serves its built-in certificate, so the login page
works over HTTPS on first boot. Browsers warn until you replace it.

### Your own certificate

```bash
./bootstrap.sh install-cert /path/cert.pem /path/key.pem
```

Copies the pair into the shared certs volume and restarts the proxy. Use the
full chain in `cert.pem` if an intermediate is involved.

### Issued by Pemly itself

Best answer for an air-gapped site: the appliance is already a CA.

```bash
./bootstrap.sh issue-cert                      # uses PEMLY_DOMAIN
./bootstrap.sh issue-cert --alt-name pki.internal --ip 10.0.0.5
```

Requires a CA to have been set up in the web UI first. The certificate is
recorded like any other issued certificate, so it shows up in the UI and can be
renewed or revoked normally. Clients that already trust the CA - via the trust
portal - trust the web UI with no extra step.

### ACME DNS-01

For a public domain on a host with no inbound port 80. DNS-01 proves control by
writing a TXT record, so it needs only outbound access to the ACME directory and
your DNS provider's API.

```bash
./bootstrap.sh init --tls acme-dns \
    --domain pki.example.com \
    --acme-email admin@example.com \
    --acme-provider cloudflare
```

Then put the provider's credentials in `deploy/docker/.env.dns`:

```bash
CF_DNS_API_TOKEN=...
```

That file is mounted only into the proxy, so Traefik never sees the Django secret
key or the database password.

Traefik bundles [lego](https://go-acme.github.io/lego/dns/), so roughly 150
providers work with the stock image - no custom build. On a network with no
public zone at all, `rfc2136` talks to internal BIND or Windows DNS directly:

```bash
RFC2136_NAMESERVER=ns1.internal.example.com:53
RFC2136_TSIG_ALGORITHM=hmac-sha256.
RFC2136_TSIG_KEY=pemly-acme
RFC2136_TSIG_SECRET=...
```

Test against staging first to avoid rate limits:

```bash
PEMLY_ACME_CA_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory
```

### A note on reloading

Traefik's file provider watches its *configuration* directory, but the
certificate files that configuration points at are only read when the
configuration loads. A certificate dropped in afterwards is invisible until the
proxy restarts. `install-cert` and `issue-cert` do the restart for you; if you
place files by hand, run `docker compose restart traefik`.

## Keeping CA keys in an HSM or KMS

By default a CA's private key is encrypted in the database with `ENCRYPTION_KEY`, so
anyone with both the database and `.env` has the key. An HSM or KMS holds it instead
and signs on request; Pemly stores only a reference.

Connect AWS KMS under Settings > CA Key Storage, or set up either store in `.env` and run
`docker compose up -d`. The settings page shows its status, and it then appears as a choice
when you create a CA. Pemly can generate the key there, or use one you made, given its key
ID or ARN.

Worth knowing before you choose:

- **It is decided when the CA is created.** An existing CA cannot be moved. Create a
  new intermediate with its key in the store and issue from that instead.
- **The key cannot be exported**, so Pemly's backups do not contain it, and air-gapping
  does not apply. Back the key up with the HSM's own tools.
- **Deleting a CA in Pemly leaves its key in place** unless you tick the box to delete it,
  which is offered for AWS KMS keys that Pemly generated. AWS then waits 30 days, during
  which you can cancel in its console. Remove any other key from the store yourself.
- **OCSP signing keys stay in the database.** They sign every status response, and can
  only vouch for revocation status, not issue certificates.

### HSM (PKCS#11)

```bash
PEMLY_PKCS11_MODULE=/opt/hsm/libpkcs11.so
PEMLY_PKCS11_TOKEN_LABEL=pemly
PEMLY_PKCS11_PIN=...          # or PEMLY_PKCS11_PIN_FILE=/run/secrets/hsm_pin
```

The vendor's module has to be available inside the app container. Put it, and any
configuration it needs, in `deploy/docker/compose.hsm.yml`, and add that file to the end of
`COMPOSE_FILE` in `.env`:

```yaml
services:
  app:
    volumes:
      - /opt/hsm:/opt/hsm:ro
```

The image is Debian-based, so use the vendor's Debian or glibc build. The HSM user
needs to be able to sign and, if Pemly is to generate keys, to create key pairs. RSA
keys sign with `CKM_RSA_PKCS` and ECDSA keys with `CKM_ECDSA`.

### AWS KMS

A Super Admin can enter the region and access key under Settings > CA Key Storage, with no
restart. Leave the access key blank if the server has an AWS role. The secret is encrypted
with `ENCRYPTION_KEY`, every change is in the audit log, and Pemly warns before a change that
would cut off a CA already using KMS.

To keep it out of the web interface, set it in `.env` instead. That takes precedence and
locks the form:

```bash
PEMLY_AWS_KMS_REGION=us-east-1
AWS_ACCESS_KEY_ID=...         # not needed with an instance or task role
AWS_SECRET_ACCESS_KEY=...
```

Pemly needs `kms:GetPublicKey` and `kms:Sign` on the CA keys, `kms:ListKeys` for the status
check, and `kms:CreateKey` plus `kms:TagResource` only if it is to generate them. Add
`kms:ScheduleKeyDeletion` only if you want to delete keys from Pemly. An existing key must
be asymmetric with usage `SIGN_VERIFY`.

## External database

```bash
./bootstrap.sh init --domain pki.example.com --external-db
```

Then set `DATABASE_URL` in `.env`. This removes the bundled `db` service and its
volume entirely. Needs Docker Compose 2.24+ for the `!reset` tag.

## Air-gapped installs

On a connected machine:

```bash
docker pull ghcr.io/tomfoolery-labs/pemly:latest
docker save ghcr.io/tomfoolery-labs/pemly:latest | gzip > pemly-image.tgz
docker pull traefik:v3.3   && docker save traefik:v3.3   | gzip > traefik.tgz
docker pull postgres:16-alpine && docker save postgres:16-alpine | gzip > postgres.tgz
```

On the target, load the images and use the deploy tarball from the release page:

```bash
gunzip -c pemly-image.tgz | docker load
gunzip -c traefik.tgz     | docker load
gunzip -c postgres.tgz    | docker load
tar -xzf pemly-deploy-v*.tar.gz && cd docker
./bootstrap.sh init --domain pki.internal
./bootstrap.sh up
```

Use the self-signed default, then `issue-cert` once the CA exists.

## Backups

The database volume is the only durable state - all key material lives in it,
encrypted.

```bash
cd deploy/docker
docker compose exec -T db pg_dump -U pemly --no-owner --no-acl pemly | gzip > pemly-$(date +%F).sql.gz
cp .env pemly-env-$(date +%F).bak     # ENCRYPTION_KEY lives here
```

Store the `.env` copy separately from the dump and treat it as a secret. Restore:

```bash
gunzip -c pemly-2026-01-01.sql.gz | docker compose exec -T db psql -U pemly -d pemly
```

## Migrating from a systemd installation

```bash
sudo bash deploy/migrate-from-systemd.sh
```

It dumps the existing database, stops `pemly` and `nginx`, archives
`/opt/pemly` rather than deleting it, installs the container stack carrying the
**original** `DJANGO_SECRET_KEY` and `ENCRYPTION_KEY` across, restores the dump,
and then verifies that every stored CA private key still decrypts. It refuses to
start if it cannot find an `ENCRYPTION_KEY` in the old `.env`.

The old tree and the dump are both left in place; remove them once you are
satisfied.

## Troubleshooting

**`docker compose config` complains about `POSTGRES_PASSWORD`** - `.env` is
missing or was not generated. Run `./bootstrap.sh init --domain <fqdn>`.

**Browser warns about the certificate** - expected on the self-signed default.
Install a real one, or distribute your CA through the trust portal.

**A CA will not sign and its key is in an HSM or KMS** - Settings > CA Key Storage
shows whether Pemly can reach the store, and the error if it cannot.

**ACME fails with a DNS timeout** - the challenge record is not visible to the
public resolvers Traefik queries. Check `PEMLY_ACME_DNS_RESOLVERS`, and confirm
your provider credentials have write access to the zone.

**ACME fails with `zone could not be found`** - either the provider credentials
do not cover the zone, or the network is redirecting outbound port 53 to an
internal resolver, so Traefik sees the internal zone instead of the public one.
To tell which, ask a public resolver about the internal zone:

```bash
dig @1.1.1.1 internal.example.com SOA
```

If your internal DNS server's name comes back, queries are being redirected.
Either exempt this host from the redirect (UDP and TCP), or set these in `.env`
to use resolvers on other ports:

```bash
PEMLY_ACME_DNS_RESOLVERS=9.9.9.9:9953,208.67.222.222:5353
PEMLY_ACME_DNS_SKIP_AUTHORITATIVE_CHECK=true
```

Then run `docker compose up -d`. The second setting is needed because Traefik
otherwise looks for the challenge record on the zone's own nameservers, which is
always port 53. With it set, Traefik looks on the resolvers above instead.

**Checking what is actually served:**

```bash
curl -kI https://localhost/
echo | openssl s_client -connect localhost:443 -servername pki.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates
```
