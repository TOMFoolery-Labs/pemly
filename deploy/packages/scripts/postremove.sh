#!/bin/sh
# /etc/pemly/pemly.env and the database are left in place even on purge: together they hold
# every private key, and ENCRYPTION_KEY cannot be regenerated.
set -e

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

case "$1" in
    remove|purge|0|[0-9]*.*)
        if [ -e /etc/pemly/pemly.env ]; then
            echo "Kept /etc/pemly/pemly.env and the database. Delete them yourself if you no longer need the CA keys."
        fi ;;
esac
