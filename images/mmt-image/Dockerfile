# syntax=docker/dockerfile:1
#
# mmt-image — a self-contained MMT capture & detection service.
#
# Builds the Montimage MMT toolchain from source (mmt-dpi -> mmt-security ->
# mmt-probe) on Ubuntu 24.04 and packages it behind a single-command wrapper
# that runs mmt-probe over an offline PCAP and emits reports to a file (or any
# other channel mmt-probe supports).
#
# Multi-stage: a "builder" compiles everything into /opt/mmt; the runtime
# image carries only /opt/mmt plus the shared libraries mmt-probe links.

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS builder

ARG DEBIAN_FRONTEND=noninteractive

# Git refs default to the secAnoD aligned MMT version set, shared by every
# image under images/ (mmt-plugin-generator installs the same mmt-dpi release,
# rule-generator builds the same mmt-dpi + mmt-security commits), so plugins
# and rules produced by the generators load in this probe:
#   mmt-dpi      v1.11.0 = d9775bf2bfac8f617ff764c8a1db2c6f98e388f6
#   mmt-security Montimage/mmt-security main at a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff
#   mmt-probe    main
# They stay overridable so a build can be pinned to a branch, tag or commit.
# Each module is fetched with `git fetch <ref>` rather than
# `git clone --branch`, because the pins are commits and `--branch` only
# accepts named refs.
#
# Change the DPI/security pins only together with the other images: do NOT
# float mmt-dpi to "main". Some mmt-dpi refs (e.g. v1.10.x) moved the
# application/content classification helpers out of libmmt_core into
# libmmt_tcpip, which probe does not link (it only does so in STATIC_LINK
# mode), and probe then fails to link with undefined references to
# get_application_class_by_protocol_id / get_content_class_by_content_flags.
# The pinned v1.11.0 links cleanly against probe main.
ARG MMT_DPI_REF=d9775bf2bfac8f617ff764c8a1db2c6f98e388f6
ARG MMT_SECURITY_REF=a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff
ARG MMT_PROBE_REPO=https://github.com/montimage/mmt-probe.git
ARG MMT_PROBE_REF=main

# mmt-probe output/feature modules to compile in. The default set needs NO
# third-party source libraries (hiredis / librdkafka / mongo-c / paho), so the
# build is fast and reliable. uuid-dev is a core build dependency of current
# mmt-probe security STIX support. KAFKA_MODULE installs the other build
# dependencies documented by mmt-probe only when requested; REDIS_MODULE /
# MONGODB_MODULE / MQTT_MODULE still need their build deps added below (see
# mmt-probe/script/install-from-source.sh).
ARG MMT_PROBE_MODULES="SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE"

# Build dependencies for mmt-dpi + mmt-security + mmt-probe core, plus the
# optional dependencies of the requested probe modules.
RUN set -eu; \
    extra_deps=""; \
    case " ${MMT_PROBE_MODULES} " in *" KAFKA_MODULE "*) extra_deps="${extra_deps} libsasl2-dev libssl-dev" ;; esac; \
    apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates \
        build-essential gcc g++ cpp make \
        libpcap-dev libxml2-dev libconfuse-dev libnghttp2-dev uuid-dev \
        ${extra_deps} \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# librdkafka is needed only by KAFKA_MODULE. Follow the version pinned by
# mmt-probe/script/install-from-source.sh and stage its runtime shared library
# for the final image. The directory exists even when the module is disabled so
# the runtime COPY below remains unconditional and the default build is unchanged.
RUN mkdir -p /opt/mmt-runtime-extras/lib \
    && if case " ${MMT_PROBE_MODULES} " in *" KAFKA_MODULE "*) true ;; *) false ;; esac; then \
         git init librdkafka \
         && git -C librdkafka remote add origin https://github.com/edenhill/librdkafka.git \
         && git -C librdkafka fetch --depth 1 origin v1.8.2 \
         && git -C librdkafka checkout --detach FETCH_HEAD \
         && cd librdkafka \
         && ./configure --prefix=/usr/local \
         && make -j "$(nproc)" \
         && make install \
         && cp -a /usr/local/lib/librdkafka.so* /opt/mmt-runtime-extras/lib/; \
       fi

# --- mmt-dpi (must be built first: provides libmmt_core + generated headers) ---
# git fetch is wrapped in a retry loop: this network has intermittent
# packet loss on long-lived outbound connections (confirmed via live TCP
# socket inspection - an established connection silently stalls mid-transfer,
# not destination-specific), so an occasional single attempt hangs/resets.
RUN git init mmt-dpi \
    && git -C mmt-dpi remote add origin https://github.com/montimage/mmt-dpi.git \
    && ( for i in 1 2 3 4 5; do \
           git -C mmt-dpi fetch --depth 1 origin "${MMT_DPI_REF}" && exit 0; \
           echo "mmt-dpi fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C mmt-dpi checkout --detach FETCH_HEAD \
    && make -C mmt-dpi/sdk -j "$(nproc)" \
    && make -C mmt-dpi/sdk install \
    && ldconfig

# --- mmt-security (needs mmt-dpi headers; must build single-threaded) ---
RUN git init mmt-security \
    && git -C mmt-security remote add origin https://github.com/montimage/mmt-security.git \
    && ( for i in 1 2 3 4 5; do \
           git -C mmt-security fetch --depth 1 origin "${MMT_SECURITY_REF}" && exit 0; \
           echo "mmt-security fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C mmt-security checkout --detach FETCH_HEAD \
    && make -C mmt-security clean-all \
    && make -C mmt-security -j1 \
    && make -C mmt-security install \
    && ldconfig

# --- mmt-probe (built last; links mmt-dpi + mmt-security) ---
RUN git init mmt-probe \
    && git -C mmt-probe remote add origin "${MMT_PROBE_REPO}" \
    && ( for i in 1 2 3 4 5; do \
           git -C mmt-probe fetch --depth 1 origin "${MMT_PROBE_REF}" && exit 0; \
           echo "mmt-probe fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C mmt-probe checkout --detach FETCH_HEAD \
    && make -C mmt-probe -j "$(nproc)" ${MMT_PROBE_MODULES} compile \
    && make -C mmt-probe ${MMT_PROBE_MODULES} install \
    && ldconfig

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive
ARG MMT_PROBE_MODULES="SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE"

LABEL org.opencontainers.image.title="mmt-image" \
      org.opencontainers.image.description="Montimage MMT (mmt-dpi + mmt-security + mmt-probe) offline PCAP analysis service" \
      org.opencontainers.image.source="https://github.com/montimage-projects/secanod" \
      org.opencontainers.image.vendor="Montimage"

# Runtime shared libraries that mmt-probe links against (the *-dev packages
# from the builder are not needed here — only the runtime .so packages).
# libsasl2-2 is added only when librdkafka was built for KAFKA_MODULE.
RUN set -eu; \
    extra_deps=""; \
    case " ${MMT_PROBE_MODULES} " in *" KAFKA_MODULE "*) extra_deps="libsasl2-2" ;; esac; \
    apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8t64 libxml2 libconfuse2 \
        ca-certificates tini \
        ${extra_deps} \
    && rm -rf /var/lib/apt/lists/*

# Bring across the compiled MMT toolchain and its ldconfig registration.
# The mmt-probe binary lives at /opt/mmt/probe/bin/probe; `make install`
# normally symlinks it to /usr/bin/mmt-probe, but that symlink sits outside
# /opt/mmt so we recreate it here. Optional module libraries staged by the
# builder are empty in the default build.
COPY --from=builder /opt/mmt /opt/mmt
COPY --from=builder /opt/mmt-runtime-extras/ /opt/mmt-runtime-extras/
COPY --from=builder /etc/ld.so.conf.d/mmt-dpi.conf /etc/ld.so.conf.d/mmt-dpi.conf
RUN if ls /opt/mmt-runtime-extras/lib/*.so* >/dev/null 2>&1; then \
        cp -a /opt/mmt-runtime-extras/lib/*.so* /usr/local/lib/; \
    fi \
    && ln -sf /opt/mmt/probe/bin/probe /usr/bin/mmt-probe \
    && ldconfig

# Security analysis on by default: mmt-probe's bundled config ships with
# `security.enable = false`, so the probe would run no rules and raise no
# alerts. Set it in the config (not in the wrapper) so it also applies to
# `--raw` runs such as live capture. Only the `enable` line inside the
# `security { ... }` block is changed; the build fails unless exactly that one
# line changed. Opt out per run with `-X security.enable=false`.
RUN conf=/opt/mmt/probe/mmt-probe.conf \
    && cp "$conf" /tmp/mmt-probe.conf.orig \
    && sed -i '/^security *{/,/^}/ s/^\( *enable *= *\)false/\1true/' "$conf" \
    && sed -n '/^security *{/,/^}/p' "$conf" | grep -qE '^ *enable *= *true' \
    && [ "$(diff /tmp/mmt-probe.conf.orig "$conf" | grep -c '^>')" = 1 ] \
    || { echo "mmt-probe.conf: failed to set security.enable = true" >&2; exit 1; } \
    && rm /tmp/mmt-probe.conf.orig

# Belt-and-suspenders so libraries resolve even if ld.so cache is bypassed.
ENV LD_LIBRARY_PATH=/opt/mmt/dpi/lib:/opt/mmt/security/lib

# Default I/O mount points for `docker run -v ...`.
RUN mkdir -p /data/input /data/output
VOLUME ["/data/input", "/data/output"]

COPY entrypoint.sh /usr/local/bin/mmt-image
RUN chmod +x /usr/local/bin/mmt-image

# tini reaps zombies and forwards signals cleanly; the wrapper is the service.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/mmt-image"]
CMD ["--help"]
