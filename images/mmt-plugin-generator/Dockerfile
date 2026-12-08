# syntax=docker/dockerfile:1
#
# mmt-plugin-generator — generate, build and test mmt-dpi protocol plugins.
#
# Packages the Montimage `mmt-plugin` CLI (Python, release wheel) together with
# everything `mmt-plugin doctor` / `build` / `test` need: gcc, clang, make,
# pkg-config and mmt-dpi installed in /opt/mmt. mmt-dpi is the exact version
# the other secAnoD images are built against (v1.11.0 = d9775bf2), so a plugin
# built here loads in mmt-image's mmt-probe.
#
# Stages (all ubuntu:24.04, like images/mmt-image):
#   fetch   downloads and verifies the mmt-dpi .deb and the mmt-plugin wheel
#   venv    installs the wheel + hash-pinned deps into /opt/mmt-plugin
#   runtime toolchain + mmt-dpi + the venv, behind a single entrypoint

# ---------------------------------------------------------------------------
# Stage 1: fetch + verify release artifacts
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS fetch

ARG DEBIAN_FRONTEND=noninteractive

# mmt-dpi: the v1.11.0 release package (commit d9775bf2), the same ref
# images/mmt-image and images/rule-generator build from source. Chain of
# trust: SHA256SUMS is checked against the hash pinned here, then the .deb
# against its line in SHA256SUMS. A different tag needs a new
# MMT_DPI_SHA256SUMS_SHA256.
ARG MMT_DPI_VERSION=1.11.0
ARG MMT_DPI_COMMIT=d9775bf2bfac8f617ff764c8a1db2c6f98e388f6
ARG MMT_DPI_SHA256SUMS_SHA256=ca4c55c8cdc872b7bf4ee98eda68a893ab6ef9a4562c33e9ed10dd8fc3f1ab76

# mmt-plugin: the v0.2.0 release wheel, checked against its pinned sha256.
ARG MMT_PLUGIN_VERSION=0.2.0
ARG MMT_PLUGIN_WHEEL_SHA256=d292ffd5f2761e9eeaff425b483c30ec24c9b817b3aadf560ed5cac3fb07fb2e

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /dl

# curl retries every failure (this network stalls long-lived connections
# intermittently; see images/mmt-image/Dockerfile).
RUN set -eu; \
    CURL="curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 20"; \
    case "$(dpkg --print-architecture)" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "no mmt-dpi package for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    short="$(echo "${MMT_DPI_COMMIT}" | cut -c1-8)"; \
    deb="mmt-dpi_${MMT_DPI_VERSION}_${short}_ubuntu-24.04_${arch}.deb"; \
    base="https://github.com/Montimage/mmt-dpi/releases/download/v${MMT_DPI_VERSION}"; \
    $CURL -o SHA256SUMS "${base}/SHA256SUMS"; \
    echo "${MMT_DPI_SHA256SUMS_SHA256}  SHA256SUMS" | sha256sum -c -; \
    awk -v f="${deb}" '$2 == f' SHA256SUMS > deb.sha256; \
    [ "$(wc -l < deb.sha256)" -eq 1 ] || { echo "${deb} not listed exactly once in SHA256SUMS" >&2; exit 1; }; \
    $CURL -o "${deb}" "${base}/${deb}"; \
    sha256sum -c deb.sha256; \
    mv "${deb}" mmt-dpi.deb; \
    whl="mmt_plugin-${MMT_PLUGIN_VERSION}-py3-none-any.whl"; \
    $CURL -o "${whl}" \
        "https://github.com/Montimage/mmt-plugin-generator/releases/download/v${MMT_PLUGIN_VERSION}/${whl}"; \
    echo "${MMT_PLUGIN_WHEEL_SHA256}  ${whl}" | sha256sum -c -

# ---------------------------------------------------------------------------
# Stage 2: Python venv with the wheel and its hash-pinned dependencies
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS venv

ARG DEBIAN_FRONTEND=noninteractive
ARG MMT_PLUGIN_VERSION=0.2.0

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# requirements.txt = `uv export` of upstream's uv.lock at v0.2.0 (jinja2 +
# markupsafe, with hashes). The venv uses /usr/bin/python3, which the runtime
# stage also has, so it can be copied across as is.
COPY requirements.txt /tmp/requirements.txt
COPY --from=fetch /dl/mmt_plugin-${MMT_PLUGIN_VERSION}-py3-none-any.whl /tmp/
RUN python3 -m venv /opt/mmt-plugin \
    && /opt/mmt-plugin/bin/pip install --no-cache-dir --retries 5 --timeout 60 \
        --require-hashes -r /tmp/requirements.txt \
    && /opt/mmt-plugin/bin/pip install --no-cache-dir --no-index --no-deps \
        "/tmp/mmt_plugin-${MMT_PLUGIN_VERSION}-py3-none-any.whl" \
    && /opt/mmt-plugin/bin/mmt-plugin --version

# ---------------------------------------------------------------------------
# Stage 3: runtime
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive
ARG MMT_DPI_VERSION=1.11.0
ARG MMT_DPI_COMMIT=d9775bf2bfac8f617ff764c8a1db2c6f98e388f6

LABEL org.opencontainers.image.title="mmt-plugin-generator" \
      org.opencontainers.image.description="Montimage mmt-plugin 0.2.0: generate, build and test mmt-dpi protocol plugins (gcc, clang, mmt-dpi 1.11.0 in /opt/mmt)" \
      org.opencontainers.image.source="https://github.com/montimage-projects/secanod" \
      org.opencontainers.image.vendor="Montimage"

# Toolchain mmt-plugin drives: C compilers, make, pkg-config (finds mmt-dpi
# through /usr/share/pkgconfig/mmt-dpi.pc from the package) and python3 for
# the venv.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        gcc clang make pkg-config libc6-dev python3 \
        ca-certificates tini \
    && rm -rf /var/lib/apt/lists/*

# Install mmt-dpi from the verified package, then fail the build unless both
# dpkg and pkg-config report exactly the aligned version.
COPY --from=fetch /dl/mmt-dpi.deb /tmp/mmt-dpi.deb
RUN apt-get update \
    && apt-get install -y --no-install-recommends /tmp/mmt-dpi.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/mmt-dpi.deb \
    && ldconfig \
    && short="$(echo "${MMT_DPI_COMMIT}" | cut -c1-8)" \
    && v="$(dpkg-query -W -f='${Version}' mmt-dpi)" \
    && { [ "$v" = "${MMT_DPI_VERSION}-${short}" ] || { echo "mmt-dpi is $v, expected ${MMT_DPI_VERSION}-${short}" >&2; exit 1; }; } \
    && pc="$(pkg-config --modversion mmt-dpi)" \
    && { [ "$pc" = "${MMT_DPI_VERSION}" ] || { echo "pkg-config reports mmt-dpi $pc, expected ${MMT_DPI_VERSION}" >&2; exit 1; }; } \
    && [ -f /opt/mmt/dpi/include/mmt_log.h ] \
    && [ -f /opt/mmt/plugins/libmmt_tcpip.so ]

COPY --from=venv /opt/mmt-plugin /opt/mmt-plugin
RUN ln -s /opt/mmt-plugin/bin/mmt-plugin /usr/local/bin/mmt-plugin \
    && mmt-plugin --version

# MMT_BASE: the SDK prefix. MMT_PLUGIN_SDK_PROFILE: the header profile
# generated code targets — pinned to the bundled mmt-dpi version.
ENV MMT_BASE=/opt/mmt \
    MMT_PLUGIN_SDK_PROFILE=${MMT_DPI_VERSION}

# Default I/O mount points for `docker run -v ...`. Projects are created and
# built in the working directory, /data/output.
RUN mkdir -p /data/input /data/output
VOLUME ["/data/input", "/data/output"]
WORKDIR /data/output

COPY entrypoint.sh /usr/local/bin/mmt-plugin-generator
RUN chmod +x /usr/local/bin/mmt-plugin-generator

# tini reaps zombies and forwards signals cleanly; the wrapper is the service.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/mmt-plugin-generator"]
CMD ["--help"]
