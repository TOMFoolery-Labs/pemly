#!/bin/bash
# Entrypoint for the Pemly app container.
set -euo pipefail

log() { echo "[pemly-entrypoint] $*"; }

# -----------------------------------------------------------------------------
# Wait for the database
# -----------------------------------------------------------------------------
# compose already gates on the db healthcheck, but an external DATABASE_URL has no
# such gate, and Postgres accepts connections slightly before it accepts queries.
if [[ "${DATABASE_URL:-}" == postgres* ]]; then
    log "Waiting for PostgreSQL..."
    for attempt in $(seq 1 60); do
        if python -c "
import os, sys
import psycopg
try:
    psycopg.connect(os.environ['DATABASE_URL'], connect_timeout=3).close()
except Exception:
    sys.exit(1)
" 2>/dev/null; then
            log "PostgreSQL is ready"
            break
        fi
        if [[ "${attempt}" -eq 60 ]]; then
            log "ERROR: PostgreSQL did not become ready within 60s"
            exit 1
        fi
        sleep 1
    done
fi

# -----------------------------------------------------------------------------
# Migrations
# -----------------------------------------------------------------------------
log "Running database migrations..."
python manage.py migrate --noinput

# -----------------------------------------------------------------------------
# First-run administrator
# -----------------------------------------------------------------------------
# Only ever runs on a genuinely empty install. Once any user exists this is a no-op,
# so it cannot reset a password or resurrect a deleted account on later restarts.
if [[ "${PEMLY_CREATE_ADMIN:-true}" == "true" ]]; then
    python manage.py create_first_admin
fi

log "Starting: $*"
exec "$@"
