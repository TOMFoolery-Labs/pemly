# Deploying Pemly

There are three ways to run Pemly:

| | Docker | [Linux packages](#linux-packages) | [Proxmox template](#proxmox) |
|---|---|---|---|
| You need | Docker | PostgreSQL 14+ and a reverse proxy | Proxmox VE |
| HTTPS | Included (Traefik) | Your own nginx, Apache, Caddy or other proxy | Included (nginx) |
| Choose it when | You want everything set up for you | You cannot run Docker, or already have a database and proxy | You run Proxmox |

Everything up to [Linux packages](#linux-packages) is about Docker. The Docker host needs
Docker and nothing else - no Python, Node, nginx, certbot or PostgreSQL installation.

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

Save it straight away: an upgrade replaces the container and its logs. If it is lost, set
a new one with `docker compose exec app python manage.py changepassword admin`.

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

Every CA has a private key that signs its certificates. Pemly can keep it in one of
three places:

| Key storage | Set up in | Use it when |
|---|---|---|
| Pemly database (default) | Nothing to do | Testing, or when protecting the server and `.env` is enough |
| AWS KMS | Settings page or `.env` | You have an AWS account and want keys nobody can copy |
| HSM (PKCS#11) | `.env` | You own an HSM, or a policy requires one |

In the database the key is encrypted with `ENCRYPTION_KEY`, so anyone with both the
database and `.env` has the key. An HSM or KMS holds it instead and signs on request;
Pemly stores only a reference.

Worth knowing before you choose:

- **It is decided when the CA is created.** An existing CA cannot be moved. Create a
  new intermediate with its key in the store and issue from that instead.
- **The key cannot be exported**, so Pemly's backups do not contain it, and air-gapping
  does not apply. A restored CA works only while its key still exists in the store. Back up
  an HSM with its own tools.
- **OCSP signing keys stay in the database.** They sign every status response, and can
  only vouch for revocation status, not issue certificates.

### AWS KMS

**1. Give Pemly limited access to AWS.** Never use your root account's access key: it
controls the whole account and cannot be restricted. A script creates an IAM user that can
only do what Pemly needs:

1. In Pemly, as a Super Admin, open **Settings > CA Key Storage** and expand **Need an access
   key?** to copy the script. It is also [in the repository](../templates/settings/aws_kms_setup.sh).
2. Sign in to the AWS console as an administrator, pick the region that will hold the CA keys
   and open **CloudShell**.
3. Paste the script. It prints the region, access key ID and secret access key.

If Pemly runs on an EC2 instance, change `FOR` at the top to `ec2-role`. The script then
creates a role, so there is no access key to look after.

To replace the access key later, run the script again. It makes a second key and shows how to
delete the first once Pemly uses the new one.

The permissions, if you would rather set them up yourself from the policy in the script:

| Permission | Needed for | Limited to |
|---|---|---|
| `kms:ListKeys` | The connection check | One region |
| `kms:GetPublicKey`, `kms:Sign` | Every CA whose key is in KMS | Signing keys in that region |
| `kms:CreateKey`, `kms:TagResource` | Letting Pemly generate keys | Signing keys, and the tag `CreatedBy=pemly` |
| `kms:ScheduleKeyDeletion` | Deleting a key along with its CA (optional) | Signing keys, with the full 30-day wait |

Keys that encrypt other data in the account are out of reach. If you only use keys you made
yourself, remove the `CreateSigningKeys`, `LabelThem` and `DeleteThem` statements, and list
those keys' ARNs as the `Resource` of `SignWithThem`.

**2. Connect Pemly.** As a Super Admin, open **Settings > CA Key Storage**, enter the region
and the user's access key ID and secret, then choose **Test Connection** and **Save
Connection**. With an AWS role, leave the access key ID and secret blank. No restart is
needed.

The secret is encrypted with `ENCRYPTION_KEY` and never shown again, and every change is in
the audit log. Pemly will not save settings that fail, or that would cut off a CA already
using KMS, unless you confirm.

**3. Create a CA.** Choose **AWS KMS** under Key Storage. Pemly generates the key, unless you
enter the ARN, key ID or alias of one you made. That key must be asymmetric with usage
`SIGN_VERIFY`. AWS charges for each key every month until it is deleted.

**Deleting a key.** Deleting a CA in Pemly leaves its key in AWS unless you tick **Also
schedule this key for deletion in AWS**. The box appears only for keys Pemly generated that no
other CA uses. AWS waits 30 days, during which you can cancel in its console. After that the
CA cannot be recovered, even from a backup. Remove any other key in the AWS console.

**Setting it up in `.env` instead** keeps it out of the web interface. It takes precedence and
hides the form. Run `docker compose up -d` afterwards:

```bash
PEMLY_AWS_KMS_REGION=us-east-1
AWS_ACCESS_KEY_ID=...         # not needed with an instance or task role
AWS_SECRET_ACCESS_KEY=...
```

### HSM (PKCS#11)

An HSM can only be set up on the server, because Pemly loads and runs the vendor's
library.

**1. Make the vendor's module available inside the app container.** Put it, and any
configuration it needs, in `deploy/docker/compose.hsm.yml`:

```yaml
services:
  app:
    volumes:
      - /opt/hsm:/opt/hsm:ro
```

The image is Debian-based, so use the vendor's Debian or glibc build.

**2. Configure it in `.env`.** Add the new file to the end of the existing `COMPOSE_FILE` line:

```bash
COMPOSE_FILE=compose.yml:compose.hsm.yml
PEMLY_PKCS11_MODULE=/opt/hsm/libpkcs11.so
PEMLY_PKCS11_TOKEN_LABEL=pemly
PEMLY_PKCS11_PIN=...          # or PEMLY_PKCS11_PIN_FILE=/run/secrets/hsm_pin
```

The HSM user needs to be able to sign and, if Pemly is to generate keys, to create key
pairs. RSA keys sign with `CKM_RSA_PKCS` and ECDSA keys with `CKM_ECDSA`.

**3. Restart and check.** Run `docker compose up -d`, then look for **Connected** under
Settings > CA Key Storage.

**4. Create a CA.** Choose **HSM (PKCS#11)** under Key Storage. Pemly generates the key, unless
you enter the key ID of an existing one. Deleting the CA leaves the key in the HSM; remove
it with the vendor's tools.

## ACME server

Pemly can act as an ACME server, the protocol Let's Encrypt uses, so that servers get and renew
their own certificates with certbot, Caddy, acme.sh, cert-manager and similar clients. (This is
separate from [ACME DNS-01](#acme-dns-01) above, where Pemly's own website gets a certificate
*from* Let's Encrypt.)

A client is issued a certificate only if it has both:

- **An enrollment key** that you created, which limits it to certain names.
- **Proof that it controls each name**, which Pemly checks itself.

### Set it up

Everything is on the **ACME** page, for Administrators and Super Admins.

1. **Turn it on for a CA**, and choose how long its certificates are valid (90 days by default).
   Use an intermediate CA if you can: if something goes wrong you can revoke it without replacing
   the root on every device.
2. **Create an enrollment key.** List the names it may get certificates for, one per line:
   `www.example.com` for that name only, or `*.corp.example.com` for every name under
   `corp.example.com`, wildcard certificates included.
3. **Copy what it shows**: the directory URL, the key ID and the secret, with ready-made commands
   for certbot, Caddy and acme.sh. The secret is shown once.

Each machine then needs to:

- **Trust your root CA**, or its client refuses to talk to Pemly. Install it from the CA's trust
  page.
- **Be reachable from the Pemly server on port 80**, where Pemly checks the name. For a wildcard,
  or a machine Pemly cannot reach, use the client's DNS method: Pemly then looks up a TXT record,
  using the DNS servers that the Pemly server itself uses.

For example, with certbot:

```bash
sudo certbot certonly --standalone \
  --server https://pki.example.com/acme/<CA id>/directory \
  --eab-kid <key ID> --eab-hmac-key <secret> \
  -d web1.corp.example.com
```

Other clients need the same three values. They call the key ID and secret an "external account
binding", or EAB.

### What to expect

- **Certificates appear with all the others**, under Certificates, owned by whoever created the
  enrollment key. That person gets their expiry warnings. A certificate that has been renewed
  no longer triggers a warning, so a warning means a client has stopped renewing.
- **Everything is in the audit log**: settings, keys, each client that registers, and each
  certificate, with the client's address.
- **To cut a client off**, revoke it or its enrollment key on the ACME page. It can then no
  longer get or renew certificates. The certificates it already has stay valid until you revoke
  them under Certificates.
- **Only the public key comes from the client.** The names are the ones Pemly checked, and Pemly
  sets everything else in the certificate. They are for web servers (server authentication).
- **Every request proves control again.** Nothing is remembered from an earlier certificate.

### Security

Checking a name makes Pemly connect to a machine that the client names. To keep that from being
used to reach anything else, Pemly:

- connects only on ports 80 and 443, and only for names the enrollment key allows
- never connects to an address on its own machine, or to link-local addresses, where cloud
  platforms serve credentials
- follows a redirect only to the same name, such as the usual one from HTTP to HTTPS
- never passes on what the machine answered

To keep it away from further networks, such as a management network, set this in the
environment (`.env` with Docker, `/etc/pemly/pemly.env` with the Linux packages) and restart:

```bash
PEMLY_ACME_SERVER_BLOCKED_NETWORKS=10.0.9.0/24,192.168.50.0/24
```

A client may make 60 orders an hour, and 30 clients an hour may register with one enrollment
key. `PEMLY_ACME_SERVER_ORDERS_PER_HOUR` and `PEMLY_ACME_SERVER_REGISTRATIONS_PER_HOUR` change that.

### Not supported

The `tls-alpn-01` check, certificates for IP addresses, and renewal hints (ARI). Clients that
only offer `tls-alpn-01` need to be told to use HTTP or DNS.

## Revocation

Revoking a certificate in Pemly only has an effect on clients that check. Pemly gives them two
ways to:

- **A revocation list (CRL)** for each CA, signed by it and reissued at least daily. Every
  certificate says where its issuer's list is, with no setup:
  `http://<your domain>/ca/<CA id>/crl/`.
- **OCSP**, which answers for one certificate at a time. Turn it on per CA, on the CA's OCSP
  page: generate the signing certificate, then save the built-in responder URL. Certificates
  issued after that carry it.

Both are served over **plain HTTP** on purpose. They are signed, so nothing is lost, and a
client cannot check a certificate over a connection that needs that certificate. Strict
clients, Windows among them, do not fetch a CRL over HTTPS at all. Everything else on port 80
is still redirected to HTTPS.

Worth knowing:

- **Only new certificates get the address.** Ones issued before version 0.14 have none, and need
  reissuing to get it. ACME clients pick it up at their next renewal.
- **Your proxy has to let those paths through on port 80.** The Docker setup and the examples
  in `/usr/share/pemly/proxy` do. After upgrading an install that used a setup script, run the
  script again with the same options. `pemly check` tells you whether it works.
- **Many browsers do not check private CAs at all.** Revocation matters most for servers, VPNs,
  Windows, and anything told to check strictly.
- **To publish the list somewhere else**, set `PEMLY_CRL_BASE_URL`, for example to a web server
  that mirrors it. `PEMLY_CRL_BASE_URL=none` leaves the address out of certificates.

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
encrypted, except for CA keys held in an HSM or AWS KMS, which no Pemly backup contains.

```bash
cd deploy/docker
docker compose exec -T db pg_dump -U pemly --no-owner --no-acl pemly | gzip > pemly-$(date +%F).sql.gz
cp .env pemly-env-$(date +%F).bak     # ENCRYPTION_KEY lives here
```

Store the `.env` copy separately from the dump and treat it as a secret. Restore:

```bash
gunzip -c pemly-2026-01-01.sql.gz | docker compose exec -T db psql -U pemly -d pemly
```

## Linux packages

For Debian 12+, Ubuntu 22.04+, Red Hat Enterprise Linux 9+ (and Rocky, Alma and similar) and
Arch, on x86-64 and 64-bit ARM. The package includes its own Python, so it does not depend
on the distribution's version. You provide PostgreSQL 14 or newer and a reverse proxy.

### Install

**1. Install PostgreSQL**, unless you have a server elsewhere.

```bash
# Debian, Ubuntu
sudo apt install postgresql

# Red Hat and relatives
sudo dnf module enable postgresql:16      # version 9 only: its default, 13, is too old
sudo dnf install postgresql-server
sudo postgresql-setup --initdb
sudo systemctl enable --now postgresql

# Arch
sudo pacman -S postgresql
sudo -u postgres initdb -D /var/lib/postgres/data
sudo systemctl enable --now postgresql
```

**2. Install Pemly.** Download the package for your system from the
[releases page](https://github.com/TOMFoolery-Labs/pemly/releases), then:

```bash
sha256sum --check --ignore-missing SHA256SUMS

sudo apt install ./pemly_*.deb            # Debian, Ubuntu
sudo dnf install ./pemly-*.rpm            # Red Hat and relatives
sudo pacman -U pemly-*.pkg.tar.zst        # Arch
```

**3. Set it up.** This writes `/etc/pemly/pemly.env`, creates the database, starts Pemly and
shows the administrator's password once:

```bash
sudo pemly setup --domain pki.example.com
```

Add `--proxy nginx` (or `apache` or `caddy`) to also run that proxy's
[setup script](#reverse-proxy). For a database on another server, add `--database-url -` and enter its
`postgres://user:password@host/name` address when asked.

> **Back up `/etc/pemly/pemly.env`.** It holds `ENCRYPTION_KEY`, which decrypts every private
> key in the database and cannot be regenerated. Removing the package never deletes it.

**4. Put a reverse proxy in front.** Pemly listens on `127.0.0.1:8000` without encryption,
and you cannot log in until a proxy serves it over HTTPS.

**5. Check it.** This visits the public address and explains anything the proxy gets wrong:

```bash
sudo pemly check
```

### Reverse proxy

Use any proxy you like. `/usr/share/pemly/proxy` has an example for nginx, Apache, Caddy,
HAProxy and Traefik. For the first three there is also an optional script, which configures a
proxy you have already installed:

```bash
sudo /usr/share/pemly/proxy/setup-nginx.sh --cert /path/cert.pem --key /path/key.pem
```

Without `--cert` and `--key` it uses a temporary self-signed certificate. The script adds one
file for Pemly and reloads the proxy. If the proxy does not accept the change, the script
undoes it. It does not edit your other configuration or overwrite a file you have changed.
`--print` shows the configuration without changing anything, and `--help` lists every option.

- **Apache on Debian and Ubuntu:** the script also enables the modules it needs.
- **Caddy:** `--acme` gets a Let's Encrypt certificate. If your Caddyfile does not import a
  directory, `--add-import` adds the line for that.
- **Red Hat and relatives:** SELinux stops web servers from connecting to Pemly. The script
  tells you so, and `--allow-selinux-connect` allows it, for every site on the server.

Any other proxy has to:

| Do this | Otherwise |
|---|---|
| Pass on the original `Host` header | Pemly rejects requests and forms |
| Set `X-Forwarded-Proto` to `https` | The login page redirects forever |
| Set `X-Forwarded-For` to the visitor's address, or append it | The audit log records the wrong address, or one the visitor made up |
| Leave encoded slashes (`%2F`) in URLs alone | Some OCSP requests fail |
| Serve `/crl/`, `/ca/<id>/crl/` and `/ocsp/` over plain HTTP on port 80, without redirecting them to HTTPS | Clients that check [revocation](#revocation) cannot, and may refuse your certificates |

**A proxy on another machine:** use `pemly setup --listen 10.0.0.5:8000`, or change
`PEMLY_LISTEN` later. The connection is not encrypted and Pemly trusts whatever connects, so
firewall the port so that only the proxy can reach it.

**Two proxies in a row**, such as a load balancer and then nginx: the audit log records the
address that the last one sees, which is the first proxy's. Configure the last one to pass on
the visitor's real address, for example with nginx's `real_ip` module.

### A web certificate from Pemly's own CA

Once you have created a CA, Pemly can issue the certificate for its own website:

```bash
sudo pemly issue-cert
sudo /usr/share/pemly/proxy/setup-nginx.sh --cert /etc/pemly/tls/tls.crt --key /etc/pemly/tls/tls.key
```

It is valid for 397 days. To renew it, run `pemly issue-cert` again and reload the proxy.

### Day to day

| Task | Command |
|---|---|
| See the logs | `journalctl -u pemly` |
| Apply changes to `/etc/pemly/pemly.env` | `sudo systemctl restart pemly` |
| Set a new password | `sudo pemly manage changepassword admin` |
| Run any other management command | `sudo pemly manage ...` |
| Upgrade | Install the newer package. Pemly restarts and updates its database |
| Back up the database | `sudo -u postgres pg_dump --no-owner --no-acl pemly \| gzip > pemly.sql.gz` |

Expiry warnings are sent daily by `pemly-expiry-warnings.timer`, once email is set up in
Settings.

[CA keys in an HSM or AWS KMS](#keeping-ca-keys-in-an-hsm-or-kms) work as described above,
except that the settings go in `/etc/pemly/pemly.env` and the HSM's library needs no container
volume. The `pemly` user must be able to read the library and its configuration.

### Building the packages

```bash
make packages                                                    # needs only Docker
deploy/packages/test/run.sh debian:13 dist/pemly_*.deb           # install and use one
```

The bundled Python and its checksums are pinned in `deploy/packages/Dockerfile`. Security fixes
for Python reach these installations only through a new Pemly release.

## Proxmox

A container template: Debian 13 with Pemly, PostgreSQL and nginx installed. Each container
makes its own keys and passwords, so the template itself holds no secrets.

**1. Download the template.** In Proxmox, open a storage that holds container templates, then
**CT Templates > Download from URL**. Use the address of `pemly-proxmox_*_amd64.tar.zst` from the
[releases page](https://github.com/TOMFoolery-Labs/pemly/releases) (`arm64` on ARM hosts). To
verify it, choose SHA-256 and paste its line from `SHA256SUMS`, without the file name.

**2. Create a container** from it with **Create CT**:

- **Hostname:** the full name people will use, such as `pki.example.com`.
- **Unprivileged container** and **Nesting:** leave both ticked. Debian's services need nesting.
- **Disk and memory:** 8 GB and 2 GB are a reasonable start.
- **Network:** a fixed address, or a DHCP reservation. Point the host name to it in DNS.

**3. Set it up.** Start the container, open its **Console**, log in as `root` with the password
you chose, and run:

```bash
pemly setup --proxy nginx
```

It asks for the host name and shows the administrator's password once. You can then log in at
`https://` and that name. Browsers warn about the temporary certificate until you replace it
with [your own](#reverse-proxy) or [one from Pemly](#a-web-certificate-from-pemlys-own-ca).

From here on it is an ordinary Debian server with the [Linux package](#linux-packages)
installed, and everything in that section applies. In particular:

- **Upgrade Pemly** by installing the newer `.deb` inside the container. Do not replace the
  container with a newer template: the database is in it.
- **Upgrade Debian** with `apt update && apt upgrade`. This is not automatic.
- **Proxmox backups of this container contain both the database and `ENCRYPTION_KEY`**, which is
  everything needed to read your CA keys. Encrypt them and restrict who can restore them. The
  same goes for snapshots and clones.

To build the template, run `make proxmox-template`, which needs only Docker. To test it, run
`deploy/proxmox/test/run.sh dist/pemly-proxmox_*.tar.zst`.

## Migrating from a systemd installation

This is for the installer used before version 0.11, not for the Linux packages.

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
shows whether Pemly can reach the store, and the error if it cannot. For AWS KMS, also check
in the AWS console that the key is enabled and not pending deletion.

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
