# PEMLY - Certificate Manager

Run a private certificate authority without a PKI specialist. Pemly is a Django web application for building your own CA, issuing and revoking certificates, and controlling who may do so.

## Features

- **Role-Based Access Control (RBAC)** - 5 user roles with granular permissions and approval workflows
- **Hierarchical CA Structure** - Create root CAs and intermediate CAs with path length constraints
- **Certificate Authority Management** - Create and manage root and intermediate CAs with air-gap support
- **Certificate Issuance** - Issue certificates with server-side key generation or sign existing CSRs
- **Certificate Approval Workflow** - Certificate Requesters submit CSRs for Manager approval
- **Email Notifications** - Configurable notifications for certificate events and expiration warnings
- **Certificate Types** - Support for Server TLS, Client Authentication, Email Protection (S/MIME), Document Signing, and User Authentication (Smart Card/PIV) certificates
- **Subject Alternative Names** - Add DNS names, IP addresses, and email addresses to certificates
- **Certificate Revocation** - Revoke certificates with reason codes and automatic CRL updates
- **Certificate Renewal** - One-click certificate renewal with flexible key management options
- **Certificate Archive** - Archive revoked certificates to keep certificate lists clean
- **CRL Distribution** - A signed revocation list per CA, whose address is written into every certificate it issues
- **OCSP Responder** - Built-in OCSP responder for real-time certificate status checking
- **ACME Server** - Servers get and renew their own certificates with certbot, Caddy, acme.sh or cert-manager, limited by enrollment keys you control
- **Trust Portal** - Public mobile-friendly page for distributing CA certificates to devices
- **Certificate Profiles** - Reusable templates for certificate issuance
- **HSM and AWS KMS Support** - Keep CA private keys in an HSM or AWS KMS, where they cannot be copied
- **Air-Gap Support** - Export/remove/restore CA private keys for offline storage
- **Backup & Restore** - Full database and certificate backup/restore functionality
- **Audit Logging** - Complete audit trail of all operations
- **REST API** - Comprehensive REST API for programmatic certificate management with API key authentication
- **Modern UI** - Clean, responsive interface built with Tailwind CSS
- **Security** - Private keys encrypted at rest using Fernet (AES-128-CBC)

## Tech Stack

- **Backend:** Django 5.x, Python 3.11+
- **Frontend:** Django Templates, Tailwind CSS
- **Database:** SQLite (development), PostgreSQL (production)
- **Certificate signing:** Python [cryptography](https://cryptography.io/), with CA keys in the database, an HSM (PKCS#11) or AWS KMS

## Project Structure

```
pemly/
├── accounts/              # User management and authentication
│   ├── models.py          # UserProfile with RBAC roles
│   ├── forms.py           # User creation/edit forms
│   └── views.py           # Login, logout, user management views
├── core/                  # Main application
│   ├── models.py          # CA, Certificate, PendingCertificateRequest, AuditLog
│   ├── forms.py           # Certificate request forms
│   ├── issuance.py        # Issues certificates for approved requests
│   ├── permissions.py     # RBAC permission mixins
│   ├── signing/           # Certificate signing, and CA keys in an HSM or AWS KMS
│   ├── services/          # Service layer
│   │   ├── backup.py      # Backup and restore
│   │   ├── email.py       # Email notification service
│   │   └── ocsp.py        # OCSP responses
│   ├── management/        # Django management commands
│   │   └── commands/
│   │       ├── check_proxy.py
│   │       ├── create_first_admin.py
│   │       ├── issue_web_cert.py
│   │       └── send_expiration_warnings.py
│   ├── templatetags/      # Custom template tags
│   │   └── core_tags.py
│   └── views/             # Dashboard, CA, Certificates, Approvals, Audit views
│       ├── approvals.py   # Certificate approval workflow
│       ├── ca.py
│       ├── certificates.py
│       ├── key_storage.py # AWS KMS connection settings
│       ├── settings.py    # Settings and email configuration
│       └── ...
├── deploy/                # Deployment
│   ├── install.sh         # One-command installer (installs Docker, starts the stack)
│   ├── migrate-from-systemd.sh
│   ├── packages/          # .deb, .rpm and pacman packages, and proxy setup scripts
│   └── docker/
│       ├── Dockerfile
│       ├── bootstrap.sh   # Secret generation, TLS mode, lifecycle commands
│       ├── compose.yml    # traefik + app + postgres
│       ├── compose.acme-dns.yml   # ACME DNS-01 overlay
│       ├── compose.external-db.yml
│       ├── compose.dev.yml
│       ├── entrypoint.sh
│       └── traefik/dynamic/
├── pkife/
│   └── settings/          # Split settings (base/dev/prod)
├── templates/             # Django templates
│   ├── accounts/          # User management UI
│   ├── approvals/         # Certificate request approval UI
│   ├── audit/
│   ├── ca/
│   ├── certificates/
│   ├── components/
│   ├── dashboard/
│   ├── emails/            # Email notification templates
│   └── settings/          # Settings page UI
├── static/
│   └── css/               # Tailwind CSS (input + compiled output)
```

All CA and certificate material is stored encrypted in PostgreSQL, not on the
filesystem - the database volume is the only durable state.

## Server Installation

Deploy on a Linux server with a single command:

```bash
curl -fsSL https://raw.githubusercontent.com/TOMFoolery-Labs/pemly/main/deploy/install.sh | sudo bash
```

This installs Docker if it is missing, generates secrets, and starts the stack:
Traefik terminating TLS in front of the app, and
PostgreSQL. Nothing else is installed on the host - no Python, Node, nginx or
certbot.

The site serves HTTPS immediately using a self-signed certificate. Find the
generated administrator password with:

```bash
/opt/pemly/deploy/docker/bootstrap.sh logs app | grep -A4 'first administrator'
```

To upgrade:

```bash
curl -fsSL https://raw.githubusercontent.com/TOMFoolery-Labs/pemly/main/deploy/install.sh | sudo bash -s -- --upgrade
```

This updates the code, refreshes the image and restarts; migrations run
automatically. Your `.env`, database and certificates are untouched.
`bootstrap.sh upgrade` on its own only refreshes the image - it does not update
the checkout it builds from.

### Without Docker

There are packages for Debian, Ubuntu, Red Hat and Arch on the
[releases page](https://github.com/TOMFoolery-Labs/pemly/releases). You provide PostgreSQL and a
reverse proxy such as nginx:

```bash
sudo apt install ./pemly_*.deb
sudo pemly setup --domain pki.example.com
sudo /usr/share/pemly/proxy/setup-nginx.sh      # optional; also for Apache and Caddy
sudo pemly check
```

See [Linux packages](deploy/README.md#linux-packages).

For Proxmox there is a container template with Pemly, PostgreSQL and nginx already installed.
See [Proxmox](deploy/README.md#proxmox).

### More

See [deploy/README.md](deploy/README.md) for TLS options, air-gapped installs,
external databases, and migrating from an older systemd installation.

## Local Development

### Prerequisites

- Python 3.11+
- Node.js (for Tailwind CSS compilation)

### 1. Clone and Set Up Python Environment

```bash
git clone https://github.com/TOMFoolery-Labs/pemly.git
cd pemly
python -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt   # runtime + test tooling, hash-pinned
```

### 2. Install Node Dependencies (for Tailwind)

```bash
npm install
```

### 3. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` and set the following:

```bash
# Generate a Django secret key
#Run: python -c 'from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())'
DJANGO_SECRET_KEY=your-secret-key-here

# Generate encryption key for private keys at rest
# Run: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
ENCRYPTION_KEY=your-fernet-key-here
```

### 4. Initialize Database

```bash
python manage.py migrate
python manage.py createsuperuser
```

### 5. Build Tailwind CSS

```bash
npm run tailwind:build
```

### 6. Run Django Development Server

```bash
python manage.py runserver
```

Visit http://localhost:8000 and log in with your superuser credentials.

## Running the Stack

The deployment is three containers: Traefik terminating TLS, the Django app, and
PostgreSQL. `deploy/docker/bootstrap.sh` drives
all of it.

```
        :80/:443
           │
      ┌────▼─────┐   TLS termination: self-signed, your own certificate,
      │ traefik  │   ACME DNS-01, or one Pemly issues itself
      └────┬─────┘
           │ http, X-Forwarded-Proto: https
      ┌────▼─────┐
      │   app    │   gunicorn + Django, no published host port
      └────┬─────┘
           │
      ┌────▼─────┐
      │    db    │   internal network only, no internet access
      └──────────┘
```

### First start

```bash
cd deploy/docker
./bootstrap.sh init --domain pki.example.com
./bootstrap.sh up
```

`init` generates `DJANGO_SECRET_KEY`, a Fernet `ENCRYPTION_KEY` and a database
password into `deploy/docker/.env`. **Keep that file.** `ENCRYPTION_KEY` decrypts
every stored CA and certificate private key and cannot be regenerated.

The first start creates an administrator and prints a one-time password:

```bash
./bootstrap.sh logs app | grep -A4 'first administrator'
```

### TLS

| Mode | When to use it | How |
|------|----------------|-----|
| self-signed | Default; works instantly with no configuration | nothing to do |
| your own certificate | Corporate CA, or a certificate you already hold | `./bootstrap.sh install-cert cert.pem key.pem` |
| Pemly issues it | Air-gapped; Pemly is already a CA | `./bootstrap.sh issue-cert` |
| ACME DNS-01 | Public domain, no inbound port 80 | `./bootstrap.sh init --tls acme-dns ...` |

DNS-01 is the challenge that works without inbound connectivity or a public A
record - it only needs outbound access to the ACME directory and your DNS
provider's API. Traefik bundles lego, so around 150 providers work with the
stock image, `rfc2136` included for internal BIND and Windows DNS.

The app always sits behind TLS termination and always receives
`X-Forwarded-Proto: https`, so `SECURE_SSL_REDIRECT` and secure cookies stay on
in every mode.

### Everyday commands

```bash
make up            # start
make down          # stop
make logs          # follow app logs
make shell         # shell in the app container
make migrate       # run migrations
make test          # run the suite against the live source tree
make issue-cert    # issue the web certificate from Pemly's own CA
./deploy/docker/bootstrap.sh upgrade   # refresh the image and restart
```

### Local container development

```bash
make dev-build
```

Runs the builder stage with the source tree mounted, Django's autoreloader, debug
mode, and PostgreSQL exposed on localhost:5432.

### More

[deploy/README.md](deploy/README.md) covers external databases, air-gapped
installs, backups, and migrating from an older systemd installation.

## Development

### Dependencies

`requirements.in` and `requirements-dev.in` list what we depend on;
`requirements.txt` and `requirements-dev.txt` are compiled locks with exact
versions and hashes, and they are the only thing anything installs. The image
installs the runtime lock with `--require-hashes`, so a package whose contents
change under a version we already pinned fails the build instead of shipping.

Add or bump a dependency by editing the `.in` file and running:

```bash
make lock          # needs uv: pip install uv
```

Commit both generated `.txt` files. Never hand-edit them.

### Tailwind CSS

For development with live CSS reloading:

```bash
npm run tailwind:watch
```

For production build (minified):

```bash
npm run tailwind:prod
```

### Django Admin

Access Django admin at http://localhost:8000/admin/ for troubleshooting and low-level data inspection.

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DJANGO_SECRET_KEY` | Django secret key | Required |
| `DJANGO_SETTINGS_MODULE` | Settings file to use; this decides debug mode | `pkife.settings.development` for `manage.py`, `pkife.settings.production` in the image |
| `DJANGO_ALLOWED_HOSTS` | Allowed hosts | `localhost,127.0.0.1` |
| `DATABASE_URL` | Database connection URL (production settings only; development always uses SQLite) | `sqlite:///db.sqlite3` |
| `ENCRYPTION_KEY` | Fernet key for encrypting private keys | Required |
| `PEMLY_PKCS11_MODULE`, `PEMLY_PKCS11_TOKEN_LABEL`, `PEMLY_PKCS11_PIN` (or `_PIN_FILE`) | Offer an HSM for CA keys | Empty |
| `PEMLY_AWS_KMS_REGION` | Offer AWS KMS for CA keys. Overrides and locks the web settings | Empty |
| `USE_X_FORWARDED_PROTO` | Trust the proxy's protocol header | `true` (prod) |
| `SECURE_SSL_REDIRECT` | Redirect HTTP to HTTPS | `true` (prod) |
| `PEMLY_DOMAIN` | Hostname the site is served on; used by compose | Required |
| `PEMLY_ADMIN_USERNAME` / `PEMLY_ADMIN_PASSWORD` | First-run administrator. Password is generated and logged once if unset | `admin` / generated |

### Settings Files

- `pkife/settings/base.py` - Common settings
- `pkife/settings/development.py` - Development settings (DEBUG=True, SQLite)
- `pkife/settings/production.py` - Production settings (DEBUG=False, PostgreSQL)

## Usage

### Initial Setup

1. Log in with your superuser account
2. You'll be redirected to the CA Setup wizard
3. Fill in your organization details and key parameters
4. Click "Create Certificate Authority"

Decide where the CA's private key should live first, because it cannot be moved later.

### CA Key Storage

A CA's private key is kept encrypted in Pemly's database by default. To keep it in AWS KMS instead:

1. In AWS, create an IAM user for Pemly with limited KMS permissions (not a root access key)
2. As a Super Admin, go to **Settings > CA Key Storage** and enter the region, access key ID and secret
3. Click **Test Connection**, then **Save Connection**
4. Choose **AWS KMS** under Key Storage when you create a CA

An HSM is set up on the server instead. See [Keeping CA keys in an HSM or KMS](deploy/README.md#keeping-ca-keys-in-an-hsm-or-kms) for the AWS policy to use, HSM setup and deleting keys.

### Issuing Certificates

1. Navigate to Certificates > Issue Certificate
2. Choose generation method:
   - **Generate key pair on server** - PEMLY generates the private key
   - **Sign existing CSR** - Paste a CSR from elsewhere
3. Fill in certificate details (common name, SANs, validity)
4. Click "Issue Certificate"
5. Download the certificate files

### Deployment Bundles

PEMLY automatically generates deployment-ready certificate bundles for common web servers and applications:

- **Nginx Bundle** - Certificate + intermediate chain (ready for `ssl_certificate` directive)
- **Apache Bundle** - Certificate + intermediate chain (ready for `SSLCertificateFile` directive)
- **HAProxy/All-in-One** - Private key + certificate + chain in a single PEM file
- **PKCS#12 (.p12)** - Binary format for Windows IIS, Java keystores, and browsers (also includes the root CA). You choose a password when you download it. For a Mac, iPhone or older Windows, pick that option on the download page, or the import fails with a wrong password error

These bundles include any intermediate CA certificates and are ready to deploy without additional configuration.

### REST API

PEMLY provides a comprehensive REST API for programmatic certificate management, enabling automation and integration with your infrastructure.

#### API Documentation

Interactive API documentation is available at `/api/docs/` (Swagger UI) after starting the server. The OpenAPI schema is available at `/api/schema/`.

#### Authentication

The API uses API key authentication. To use the API:

1. Log in to PEMLY web interface
2. Navigate to your user profile or API Keys section
3. Click "Create API Key"
4. Give it a descriptive name and optional expiration date
5. Copy the API key (shown only once)

Include the API key in the Authorization header:

```bash
Authorization: ApiKey pemly_<prefix>_<secret>
```

#### Quick Start

**Create an API key:**
```bash
curl -X POST https://pemly.example.com/api/v1/api-keys/ \
  -H "Authorization: ApiKey pemly_abc123_..." \
  -H "Content-Type: application/json" \
  -d '{"name": "My API Key", "expires_at": null}'
```

**List certificate authorities:**
```bash
curl https://pemly.example.com/api/v1/cas/ \
  -H "Authorization: ApiKey pemly_abc123_..."
```

**Issue a certificate:**
```bash
curl -X POST https://pemly.example.com/api/v1/certificates/ \
  -H "Authorization: ApiKey pemly_abc123_..." \
  -H "Content-Type: application/json" \
  -d '{
    "ca": "<ca-uuid>",
    "common_name": "app.example.com",
    "type": "server_tls",
    "key_algorithm": "rsa",
    "key_size": 2048,
    "validity_days": 365,
    "san_dns_names": ["www.example.com", "api.example.com"]
  }'
```

**List certificates:**
```bash
curl https://pemly.example.com/api/v1/certificates/ \
  -H "Authorization: ApiKey pemly_abc123_..."
```

**Get certificate details:**
```bash
curl https://pemly.example.com/api/v1/certificates/<cert-id>/ \
  -H "Authorization: ApiKey pemly_abc123_..."
```

**Revoke a certificate:**
```bash
curl -X POST https://pemly.example.com/api/v1/certificates/<cert-id>/revoke/ \
  -H "Authorization: ApiKey pemly_abc123_..." \
  -H "Content-Type: application/json" \
  -d '{"reason": "key_compromise"}'
```

**Download certificate:**
```bash
curl "https://pemly.example.com/api/v1/certificates/<cert-id>/download/?output_format=pem" \
  -H "Authorization: ApiKey pemly_abc123_..."
```

#### API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/certificates/` | GET | List all certificates |
| `/api/v1/certificates/` | POST | Issue a new certificate |
| `/api/v1/certificates/<id>/` | GET | Get certificate details |
| `/api/v1/certificates/<id>/revoke/` | POST | Revoke a certificate |
| `/api/v1/certificates/<id>/download/` | GET | Download certificate as JSON (`output_format=pem` or `chain`) |
| `/api/v1/cas/` | GET | List certificate authorities |
| `/api/v1/cas/<id>/` | GET | Get CA details |
| `/api/v1/requests/` | GET | List certificate requests |
| `/api/v1/requests/` | POST | Submit a certificate request |
| `/api/v1/requests/<id>/` | GET | Get request details |
| `/api/v1/requests/<id>/approve/` | POST | Approve a pending request |
| `/api/v1/requests/<id>/reject/` | POST | Reject a pending request |
| `/api/v1/api-keys/` | GET | List your API keys |
| `/api/v1/api-keys/` | POST | Create a new API key |
| `/api/v1/api-keys/<id>/` | DELETE | Delete an API key |

#### Permissions

API requests respect the same role-based access control as the web interface:
- **Certificate Requesters** - Can request certificates, view own certificates
- **Certificate Managers** - Can issue, revoke, and approve certificates
- **Administrators** - Full access to certificates and CAs
- **Super Admins** - Full system access

### Certificate Types

PEMLY supports five types of certificates, each optimized for specific use cases:

#### Server TLS
For securing web servers and internal HTTPS services.

**Use cases:**
- Internal web applications
- API endpoints
- Microservices communication (mTLS)
- Development/staging environments

**Configuration:**
- Common Name: Server hostname (e.g., `app.internal.company.com`)
- SANs: Additional DNS names or IP addresses

#### Client Authentication
For authenticating users and devices to services.

**Use cases:**
- VPN client authentication
- WiFi (802.1X) authentication
- API client certificates
- Device authentication

**Configuration:**
- Common Name: Username or device identifier
- SANs: Email addresses or additional identifiers, in the DNS Names box

#### Email Protection (S/MIME)
For signing and encrypting email messages.

**Use cases:**
- Secure internal email communications
- Email signing for legal/HR/finance departments
- Compliance requirements (HIPAA, SOX)
- Executive communications

**Configuration:**
- Common Name: User's full name (e.g., `John Smith`)
- Organization: Your company name
- SANs: User's email address(es), one per line in the DNS Names box

**Client Setup:**
- **Outlook:** Settings > Account Settings > Change > More Settings > Security > Import certificate
- **Thunderbird:** Preferences > Privacy & Security > Certificates > Manage Certificates
- **Apple Mail:** Import certificate into Keychain, configure in Mail preferences

**Important:** Recipients must import your CA certificate to verify signatures. For external partners, this may be impractical - S/MIME works best for internal communications.

#### Document Signing
For digitally signing PDF documents and files.

**Use cases:**
- Internal contract signing
- PDF document workflows
- Approval processes
- Audit trail for documents

**Configuration:**
- Common Name: Signer's full name or role (e.g., `Jane Doe` or `Finance Approver`)
- Organization: Your company name

**Client Setup:**
- **Adobe Acrobat:** Preferences > Signatures > Identities & Trusted Certificates > Import certificate
- **PDF signing tools:** Import certificate and CA certificate into trust store
- **Linux (pdfsig):** Add CA to system trust store

**Important:** Document signatures are most useful for internal workflows. External partners will see "Unknown Issuer" warnings unless they import your CA certificate.

#### User Authentication (Smart Card/PIV)
For strong authentication using hardware tokens and smart cards.

**Use cases:**
- YubiKey authentication
- PIV/CAC cards for government/defense
- Hardware-backed VPN authentication
- Physical access control systems
- Privileged access management (PAM)

**Configuration:**
- Common Name: User's full name or username (e.g., `john.doe` or `John Doe`)
- Organization: Your company name

**Client Setup:**
- **Windows:** Deploy the CA certificate via Group Policy, then import the user certificate to the smart card or YubiKey using certutil or vendor tools
- **YubiKey:** Use YubiKey Manager or `ykman` CLI to import certificate
- **Smart Cards:** Use manufacturer's tools to write certificate to card
- **macOS:** Import CA to System Keychain, user cert to smart card via Keychain Access

**Active Directory:** Pemly cannot add a User Principal Name (UPN) to a certificate, and drops one found in a CSR. Windows domain logon that identifies users by UPN therefore does not work with these certificates.

**Hardware Requirements:**
- Smart card reader (USB or built-in)
- Smart card, YubiKey, or other PIV-compatible token
- Properly configured PKI infrastructure

**Important:** User authentication certificates work perfectly with private CAs when deployed via GPO/MDM. They provide much stronger security than password-only authentication and are ideal for high-security environments.

### Revoking Certificates

1. Navigate to the certificate detail page
2. Click "Revoke"
3. Select a revocation reason
4. Confirm revocation

The CRL is automatically refreshed to include the newly revoked certificate.

### Renewing Certificates

PEMLY provides one-click certificate renewal to simplify certificate lifecycle management.

1. Navigate to the certificate detail page (active or revoked)
2. Click "Renew"
3. Review the pre-filled certificate details (editable)
4. Choose key management option:
   - **Generate new key pair** (Recommended) - Creates a new private/public key pair
   - **Reuse existing key** - Uses the same private key from the original certificate
5. Choose revocation option:
   - **Revoke old certificate** (Recommended, default) - Automatically revokes the old certificate with reason "Superseded"
   - **Keep old certificate active** - Maintains both certificates (for blue/green deployments)
6. Click "Renew Certificate"

**Renewal Features:**
- **Flexible timing** - Renew anytime, not just before expiration
- **Early renewal warning** - Alerts if renewing more than 30 days before expiry
- **Fresh validity period** - New certificate validity starts from issuance date, not from old certificate's expiration
- **Renewal chain tracking** - Full audit trail linking renewed certificates to originals
- **Works with revoked certificates** - Re-issue certificates that were revoked
- **Auto-revoke old certificate** - Optionally revoke the old certificate for security (default: enabled)
- **Pre-filled form** - All certificate details auto-populated from original

**Best Practices:**
- Generate new key pairs for renewals unless you have specific compatibility requirements
- Enable auto-revoke to prevent old certificates from being used after renewal
- Plan renewals 30-60 days before expiration to allow time for deployment
- Use renewal for certificate updates (changing SANs, validity period, etc.)

### Archiving Certificates

Once a certificate is revoked, you can archive it to keep your certificate lists clean while preserving all data for audit and CRL purposes.

1. Navigate to a revoked certificate's detail page
2. Click "Archive"
3. Confirm the archive action

**Archive behavior:**
- Only revoked certificates can be archived
- Archived certificates are hidden from the main certificate list by default
- Add `?show_archived=true` to the URL to view archived certificates
- Archived certificates remain in CRLs and are included in backups
- Certificates can be unarchived at any time
- All archive/unarchive actions are logged to the audit trail

### Hierarchical Certificate Authority

PEMLY supports multi-tier CA hierarchies for enterprise PKI deployments.

**Creating an Intermediate CA:**

1. Navigate to your root CA's detail page
2. Click "Create Intermediate CA"
3. Choose creation method:
   - **Generate New Intermediate** - PEMLY creates the private key and signs the certificate
   - **Generate CSR Only** - For external signing (air-gapped root CA scenario)
4. Fill in intermediate CA details
5. Set path length constraint (0 = can only sign end-entity certificates)
6. Click "Create Intermediate CA"

**CA Hierarchy Features:**
- Root CAs can sign intermediate CAs
- Intermediate CAs can sign end-entity certificates
- Path length constraints enforce hierarchy depth
- Full certificate chain provided for all issued certificates
- Each CA level maintains its own CRL

**Air-Gapped Intermediate Creation:**

For maximum security, you can create an intermediate CA CSR and have it signed by an offline root CA:

1. Generate CSR for intermediate CA in PEMLY
2. Download the CSR file
3. Sign the CSR with your air-gapped root CA
4. Import the signed certificate back into PEMLY
5. The intermediate CA is now active and can issue certificates

### Certificate Revocation Lists (CRL)

PEMLY automatically generates and caches CRLs for each Certificate Authority.

**CRL Features:**
- Automatic generation when certificates are revoked
- 24-hour validity period with 6-hour cache
- Served in DER format
- RFC 5280 compliant

**Accessing CRLs:**

Each CA has a dedicated CRL endpoint:
```
https://your-pemly-instance/ca/<ca-id>/crl/
```

Pemly does not write this URL into the certificates it issues, so clients that should check the CRL need to be given it.

The CRL is refreshed whenever a certificate is revoked, and when it is requested after the 6-hour cache expires.

### OCSP Responder

PEMLY includes a built-in OCSP (Online Certificate Status Protocol) responder for real-time certificate status checking.

**Configuring OCSP:**

1. Navigate to a CA's detail page
2. Click "OCSP Configuration"
3. Click "Generate OCSP Certificate"
4. Set the OCSP responder URL (e.g., `https://your-pemly-instance/ocsp/<ca-id>/`)
5. Save settings

**OCSP Features:**
- RFC 6960 compliant OCSP responder
- Delegated OCSP signing certificate
- Support for both GET and POST requests
- Real-time revocation status checking
- No authentication required (public endpoint)

**OCSP Endpoint:**
```
https://your-pemly-instance/ocsp/<ca-id>/
```

Once the responder URL is saved, certificates issued by that CA include it automatically. Certificates issued earlier do not have it.

**Testing OCSP:**

```bash
# Check certificate status via OCSP
openssl ocsp \
  -issuer ca.crt \
  -cert certificate.crt \
  -url https://your-pemly-instance/ocsp/<ca-id>/ \
  -text
```

### Trust Portal

PEMLY includes a public trust portal that makes it easy to distribute CA certificates to end-user devices like phones, tablets, and computers.

**Features:**
- Mobile-friendly responsive design
- Device detection with platform-specific installation instructions
- QR code generation for easy sharing from desktop to mobile
- Certificate fingerprint display for verification
- Multiple download formats (DER and PEM)

**Accessing the Trust Portal:**

Each CA has a dedicated trust portal at:
```
https://your-pemly-instance/trust/<ca-id>/
```

No authentication is required - the trust portal is public by design to allow easy distribution of CA certificates.

**From the Web Interface:**

1. Navigate to a CA's detail page
2. Find the "Trust Portal" card in the sidebar
3. Copy the URL to share, or click "Open Portal" to view it

**Download Formats:**

| Format | Extension | Best For |
|--------|-----------|----------|
| DER | `.cer` | iOS, Android, Windows (universal) |
| PEM | `.crt` | Linux, macOS, servers |
| Full Chain | `.crt` | When intermediate CAs need to be included |

**Platform Installation:**

The trust portal provides step-by-step instructions for each platform:

- **iOS/iPadOS** - Download, install profile, enable trust in Settings
- **Android** - Download, install via Security settings
- **macOS** - Import to Keychain Access, set trust level
- **Windows** - Install to Trusted Root Certification Authorities store
- **Linux** - Copy to ca-certificates directory and update trust store

**Sharing to Mobile:**

When viewing the trust portal on a desktop browser, a QR code is displayed that mobile users can scan to open the same page on their device.

## Email Notifications

PEMLY includes a comprehensive email notification system to keep users informed about certificate lifecycle events and expiration warnings.

### Supported Email Backends

Configure one of the following email backends in Settings:

- **SMTP** - Standard SMTP server (Gmail, Office365, etc.)
- **SendGrid** - SendGrid API integration
- **Mailgun** - Mailgun API integration
- **AWS SES** - Amazon Simple Email Service

### Configuration

1. Navigate to **Settings > Email Notifications**
2. Enable email notifications
3. Select your email backend
4. Configure from email address and display name
5. Enter backend-specific credentials:
   - **SMTP**: Host, port, username, password, TLS/SSL settings
   - **SendGrid**: API key
   - **Mailgun**: API key, domain, region
   - **AWS SES**: Access key ID, secret access key, region
6. Choose which notifications to enable (all enabled by default):
   - New certificate request submitted (to managers)
   - Certificate request approved (to requester)
   - Certificate request rejected (to requester)
   - Certificate revoked (to owner)
   - Certificate expiration warnings
7. Click **Send Test Email** to verify configuration
8. Click **Save Settings**

**Note:** All credentials are encrypted at rest using the same Fernet encryption key that protects private keys.

### Notification Types

| Event | Recipients | Description |
|-------|-----------|-------------|
| **Request Submitted** | Managers (Super Admin, Administrator, Certificate Manager) | Notifies managers when a new certificate request needs review |
| **Request Approved** | Original requester | Notifies requester when their certificate request is approved and certificate is issued |
| **Request Rejected** | Original requester | Notifies requester when their certificate request is rejected with the rejection reason |
| **Certificate Revoked** | Certificate owner | Notifies the certificate owner when their certificate is revoked |
| **Expiration Warning** | Certificate owner | Automatic warnings sent at 30, 14, and 7 days before certificate expiration |

### Email Templates

All emails use professional HTML templates with plain text fallback for maximum compatibility. Each email includes:

- Clear subject line indicating the event
- Certificate details (common name, serial number, etc.)
- Action buttons linking to relevant pages
- Guidance on next steps

### Expiration Warnings

Certificate expiration warnings are sent by a management command. The Linux packages run it daily. With Docker, set up a daily job to run it.

**Manual execution:** (with Docker, put `docker compose exec app` in front)

```bash
# Check for expiring certificates and send warnings
python manage.py send_expiration_warnings

# Dry run (see what would be sent without sending)
python manage.py send_expiration_warnings --dry-run

# Force send warnings even if already sent for this threshold
python manage.py send_expiration_warnings --force
```

**Run it daily at 9 AM:**

```bash
sudo crontab -e
# Add:
0 9 * * * cd /opt/pemly/deploy/docker && docker compose exec -T app python manage.py send_expiration_warnings
```

Change the path if Pemly is installed elsewhere. From a local checkout without Docker, run `python manage.py send_expiration_warnings` in the virtual environment instead.

**Warning Behavior:**

- Warnings are sent at 30, 14, and 7 days before expiration
- Each warning is sent only once per certificate per threshold
- Warnings are tracked in the database to prevent duplicates
- If multiple thresholds apply, only the most urgent warning is sent per run

### Error Handling

Email failures are handled gracefully and never interrupt PKI workflows:

- All email operations are wrapped in try/except blocks
- Failures are logged but don't prevent certificate issuance, approval, or revocation
- Email delivery status is not displayed to users (check logs for troubleshooting)
- Test email feature provides immediate feedback on configuration issues

### SMTP Configuration Examples

**Gmail:**

```
SMTP Host: smtp.gmail.com
SMTP Port: 587
Username: your-email@gmail.com
Password: App-specific password (not your Gmail password)
Use TLS: ✓ Checked
Use SSL: ☐ Unchecked
```

**Office 365:**

```
SMTP Host: smtp.office365.com
SMTP Port: 587
Username: your-email@yourdomain.com
Password: Your password
Use TLS: ✓ Checked
Use SSL: ☐ Unchecked
```

**Note:** For Gmail, you must generate an [App Password](https://support.google.com/accounts/answer/185833) instead of using your regular password.

## Role-Based Access Control (RBAC)

PEMLY implements a comprehensive RBAC system with 5 distinct roles:

### User Roles

| Role | Permissions |
|------|-------------|
| **Super Admin** | Full system access including user management. Maximum of 2 per system. |
| **Administrator** | Full access to CAs, certificates, profiles, and most settings. Cannot manage users, delete CAs, or change the AWS KMS connection. |
| **Certificate Manager** | Issue/revoke certificates, approve/reject requests, view audit logs. Cannot manage CAs or system settings. |
| **Certificate Requester** | Submit certificate requests (CSRs) for approval, view only own certificates. |
| **Auditor** | Read-only access to certificates, CAs, and audit logs. Cannot modify anything. |

### Certificate Approval Workflow

**For Certificate Requesters:**

1. Generate a private key and CSR locally:
   ```bash
   openssl genrsa -out private.key 2048
   openssl req -new -key private.key -out request.csr -subj "/CN=example.com/O=My Organization"
   ```
2. Navigate to Approvals > Request Certificate
3. Paste the CSR and fill in certificate details
4. Submit for approval
5. Wait for a Certificate Manager to review
6. Download the signed certificate once approved

**For Certificate Managers:**

1. View pending requests in the Approvals queue (badge shows count)
2. Click on a request to view details and validate the CSR
3. Approve to issue the certificate, or Reject with a reason
4. All approvals are audited with reviewer identity

### User Management

Super Admins can manage users via the Users menu:

- Create new users and assign roles
- Edit user details and change roles (with Super Admin limit enforcement)
- Delete users (cannot delete the last Super Admin)
- All user management actions are logged to the audit trail

### Separation of Duties

- Users cannot approve their own certificate requests
- Super Admin limit (2 maximum) enforced at system level
- Certificate Requesters only see their own certificates (database-level filtering)

## Security Notes

- Private keys are encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256)
- CA private keys can be held in an HSM or AWS KMS instead, so that neither the database nor the server ever has them. Connect AWS KMS with a limited IAM user or role, never a root access key
- The encryption key is stored in environment variables, not in the database
- All certificate operations are logged to the audit trail
- For production, enable HTTPS and configure secure session cookies

## API Architecture

Certificates are built and signed in-process by `core/signing`. `issuer.py` defines the
certificate profiles; `backends.py` chooses where a CA's private key lives:

| Key storage | Where signing happens | Exportable |
|-------------|-----------------------|------------|
| Database (default) | In the app, with a key decrypted in memory | Yes |
| HSM (PKCS#11) | Inside the HSM | No |
| AWS KMS | Inside KMS | No |

To add another store, implement `KeyBackend` in `core/signing/base.py` and register it.

## Roadmap

**Completed:**
- Certificate Authority hierarchy (Root + Intermediate CAs)
- Air-gap support (export/remove/restore private keys)
- Certificate profiles/templates
- Certificate revocation with CRL generation and distribution
- Certificate renewal with flexible key management
- Certificate archive functionality for revoked certificates
- OCSP (Online Certificate Status Protocol) responder
- Backup and restore functionality
- Docker deployment
- Role-based access control (RBAC) with 5 user roles
- Certificate approval workflow for separation of duties
- Email notifications for certificate events and expiration warnings
- CA keys in an HSM or AWS KMS
- REST API for automation with API key authentication

**Planned:**
- Automated certificate lifecycle management
- Certificate auto-renewal with policy-based triggers

## License

Licensed under the GNU Affero General Public License v3.0. See `LICENSE`.
