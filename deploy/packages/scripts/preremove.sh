#!/bin/sh
# Also runs when upgrading, where the service must keep running: dpkg then passes
# "upgrade" and rpm passes 1. pacman only runs this on a real removal.
set -e

case "$1" in
    upgrade|failed-upgrade|deconfigure|1) exit 0 ;;
esac

if [ -d /run/systemd/system ]; then
    systemctl disable --now --quiet pemly.service pemly-expiry-warnings.timer || true
fi
