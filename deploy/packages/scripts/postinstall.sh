#!/bin/sh
# Runs after installing or upgrading, on every distribution.
set -e

if ! getent group pemly >/dev/null; then
    groupadd --system pemly
fi
if ! getent passwd pemly >/dev/null; then
    useradd --system --gid pemly --home-dir /var/lib/pemly --no-create-home \
        --shell /usr/sbin/nologin --comment "Pemly certificate manager" pemly
fi

install -d -m 0755 /etc/pemly
install -d -m 0750 -o pemly -g pemly /etc/pemly/tls
install -d -m 0750 -o pemly -g pemly /var/lib/pemly

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # Only restarts what is already running, which migrates the database after an upgrade.
    systemctl try-restart pemly.service || echo "Pemly did not restart. See: journalctl -u pemly" >&2
fi

if [ ! -e /etc/pemly/pemly.env ]; then
    echo "Pemly is installed. To configure and start it: pemly setup --domain pki.example.com"
fi
