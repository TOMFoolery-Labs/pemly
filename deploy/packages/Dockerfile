# syntax=docker/dockerfile:1
# Builds the Linux packages. Run through build.sh, from the repository root.

# To update the bundled Python, change the version and both checksums. They are published
# with each release at https://github.com/astral-sh/python-build-standalone/releases
FROM scratch AS python-amd64
ADD --checksum=sha256:482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad \
    https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz /python.tar.gz

FROM scratch AS python-arm64
ADD --checksum=sha256:377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20 \
    https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz /python.tar.gz

FROM scratch AS nfpm-amd64
ADD --checksum=sha256:494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15 \
    https://github.com/goreleaser/nfpm/releases/download/v2.49.2/nfpm_2.49.2_Linux_x86_64.tar.gz /nfpm.tar.gz

FROM scratch AS nfpm-arm64
ADD --checksum=sha256:c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde \
    https://github.com/goreleaser/nfpm/releases/download/v2.49.2/nfpm_2.49.2_Linux_arm64.tar.gz /nfpm.tar.gz

FROM python-${TARGETARCH} AS python
FROM nfpm-${TARGETARCH} AS nfpm

# The CSS is the same on every architecture, so build it on the native one.
FROM --platform=$BUILDPLATFORM node:22-slim AS css
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY tailwind.config.js ./
COPY static/ ./static/
COPY templates/ ./templates/
RUN npm run tailwind:prod

# The oldest glibc we support decides which prebuilt wheels pip picks. Moving this to a
# newer base would build packages that do not start on Red Hat 9.
FROM almalinux:9 AS build
ARG TARGETARCH
ARG VERSION
WORKDIR /build
COPY --from=python /python.tar.gz /tmp/
COPY --from=nfpm /nfpm.tar.gz /tmp/
COPY requirements.txt ./
RUN mkdir -p /out/usr/lib/pemly/app /dist \
    && tar -xzf /tmp/python.tar.gz -C /out/usr/lib/pemly \
    && tar -xzf /tmp/nfpm.tar.gz -C /usr/local/bin nfpm \
    && PY=/out/usr/lib/pemly/python \
    && $PY/bin/python3 -m pip install --no-cache-dir --no-compile --only-binary :all: --require-hashes -r requirements.txt \
    && $PY/bin/python3 -m pip uninstall --yes pip \
    # Installed scripts have this build's path in them and are not used. Nor are the parts
    # of Python for building extensions, testing and graphical programs.
    && find $PY/bin -type f ! -name 'python3.12' -delete \
    && find $PY/bin -type l ! -name 'python3' -delete \
    && rm -rf $PY/include $PY/share $PY/lib/pkgconfig $PY/lib/tcl* $PY/lib/tk* $PY/lib/itcl* $PY/lib/thread* \
        $PY/lib/libtcl* $PY/lib/libtk* $PY/lib/python3.12/config-* \
        $PY/lib/python3.12/test $PY/lib/python3.12/idlelib $PY/lib/python3.12/tkinter \
        $PY/lib/python3.12/turtledemo $PY/lib/python3.12/ensurepip \
        $PY/lib/python3.12/lib-dynload/_tkinter*

COPY manage.py /out/usr/lib/pemly/app/
COPY accounts/ /out/usr/lib/pemly/app/accounts/
COPY acme/ /out/usr/lib/pemly/app/acme/
COPY core/ /out/usr/lib/pemly/app/core/
COPY pkife/ /out/usr/lib/pemly/app/pkife/
COPY templates/ /out/usr/lib/pemly/app/templates/
COPY --from=css /src/static/ /out/usr/lib/pemly/app/static/
COPY deploy/packages/pemly_cli.py deploy/packages/self_signed.py deploy/packages/gunicorn.conf.py /out/usr/lib/pemly/
COPY deploy/packages/bin/pemly-python /out/usr/lib/pemly/bin/
COPY LICENSE /out/
# These values exist only for this command; `pemly setup` generates the real ones.
# Bytecode is compiled here because the service cannot write to /usr, and without
# timestamps because unpacking changes them.
RUN cd /out/usr/lib/pemly \
    && rm -f app/core/tests.py app/accounts/tests.py \
    && DJANGO_SETTINGS_MODULE=pkife.settings.production DJANGO_SECRET_KEY=build-time-only \
       ENCRYPTION_KEY=build-time-only python/bin/python3 app/manage.py collectstatic --noinput \
    && find . -name __pycache__ -prune -exec rm -rf {} + \
    && python/bin/python3 -m compileall -q -j 0 --invalidation-mode unchecked-hash \
       -s /out -p / /out/usr/lib/pemly/python/lib/python3.12 /out/usr/lib/pemly/app \
    && chmod -R u=rwX,go=rX . && chmod 0755 bin/pemly-python

COPY deploy/packages/ /packages/
RUN for format in deb rpm archlinux; do \
        ARCH=$TARGETARCH VERSION=$VERSION nfpm package --config /packages/nfpm.yaml --packager $format --target /dist/ || exit 1; \
    done

FROM scratch
COPY --from=build /dist/ /
