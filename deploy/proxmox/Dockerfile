# syntax=docker/dockerfile:1
# Builds the Proxmox container template: Debian with PostgreSQL, nginx and the Pemly package
# installed, but not set up. Run through build.sh.
#
# Every container made from the template starts with the same files, so nothing secret may be
# in it. test/run.sh checks that.
FROM debian:13 AS rootfs

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Undo what makes this a Docker image: no services at install time, no package cache.
RUN rm -f /usr/sbin/policy-rc.d /etc/apt/apt.conf.d/docker-* /etc/dpkg/dpkg.cfg.d/docker-*

# The network packages are ones that Proxmox knows how to configure.
RUN apt-get update \
    && apt-get dist-upgrade -y \
    && apt-get install -y --no-install-recommends \
        systemd-sysv dbus libpam-systemd ifupdown isc-dhcp-client iproute2 iputils-ping netbase \
        openssh-server ca-certificates curl cron logrotate less nano bash-completion man-db \
        postgresql nginx

COPY --from=packages pemly_*.deb /tmp/packages/
COPY deploy/proxmox/files/pemly-hint.sh /etc/profile.d/pemly-hint.sh
COPY deploy/proxmox/files/postgresql-certificate.conf /etc/systemd/system/postgresql@.service.d/certificate.conf
COPY deploy/proxmox/files/ssh-host-keys.conf /etc/systemd/system/ssh.service.d/host-keys.conf

ARG VERSION
RUN apt-get install -y --no-install-recommends "/tmp/packages/pemly_${VERSION}-1_$(dpkg --print-architecture).deb" \
    # Otherwise visitors see nginx's welcome page until Pemly is set up.
    && rm /etc/nginx/sites-enabled/default \
    && echo 'LANG=C.UTF-8' > /etc/default/locale \
    && chmod 0644 /etc/profile.d/pemly-hint.sh /etc/systemd/system/*.service.d/*.conf \
    # The host's kernel is not the container's to configure, so these can only fail.
    && systemctl mask sys-kernel-config.mount sys-kernel-debug.mount systemd-modules-load.service \
    # Proxmox makes the container's first start a "first boot", when systemd enables every
    # installed service that no preset disables, such as PostgreSQL's archiving. List the ones
    # that are off here, rather than all, because installing packages also follows presets.
    && mkdir -p /etc/systemd/system-preset \
    && systemctl list-unit-files --state=disabled --no-legend --no-pager | awk '{print "disable " $1}' \
        > /etc/systemd/system-preset/50-pemly-template.preset \
    && grep -q '^disable pg_receivewal@.service' /etc/systemd/system-preset/50-pemly-template.preset \
    && apt-get clean \
    # Each container makes its own of these when it first starts.
    && rm -f /etc/ssh/ssh_host_* /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem \
    && rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed && : > /etc/machine-id \
    && find /var/log -type f -delete \
    && rm -rf /tmp/* /var/tmp/* /var/lib/apt/lists/* /var/cache/debconf/*-old /root/.cache

FROM debian:13 AS pack
RUN apt-get update && apt-get install -y --no-install-recommends zstd
ARG VERSION
# Extended attributes hold file capabilities, which ping needs.
RUN --mount=type=bind,from=rootfs,target=/rootfs \
    mkdir /out \
    && tar --numeric-owner --xattrs --xattrs-include=security.capability --sort=name -C /rootfs \
        --exclude='./dev/*' --exclude='./proc/*' --exclude='./sys/*' --exclude='./run/*' --exclude=./.dockerenv -cf - . \
        | zstd -T0 -19 -q -o "/out/pemly-proxmox_${VERSION}_$(dpkg --print-architecture).tar.zst"

FROM scratch
COPY --from=pack /out/ /
