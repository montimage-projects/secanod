# syntax=docker/dockerfile:1
#
# rule-generator — SecRuleGen (`secrulegen` 0.2.0): LLM-driven generation and
# review of mmt-security rules, run headless.
#
# Reproduces the stages of the upstream SecRuleGen Dockerfile
# (montimage-projects/security-rule-generator, tag v0.2.0) on the secAnoD
# conventions: ubuntu:24.04 for every stage we write, retries around every
# network fetch, tini + one entrypoint, OCI labels, /data volumes. The MMT
# refs are the secAnoD aligned set, identical to images/mmt-image, so a rule
# compiled here loads in mmt-image's mmt-probe:
#   mmt-dpi      v1.11.0 = d9775bf2bfac8f617ff764c8a1db2c6f98e388f6
#   mmt-security a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff (Montimage/mmt-security main)
#
# The image holds no API key and no default model: the model and its endpoint
# are given at run time (--model / --base-url or SECRULEGEN_* variables).
#
# Stages:
#   docker-cli  upstream Docker CLI binaries (see below why)
#   source      SecRuleGen source at the pinned tag commit
#   mmt-dpi     mmt-dpi built from source into /opt/mmt
#   secrulegen  the secrulegen venv, installed from upstream's uv.lock
#   runtime     everything the skills' preflight needs, behind one entrypoint

# Docker CLI + compose plugin, copied from the official Docker CLI image exactly
# as upstream SecRuleGen does. It comes from Docker Hub, the registry ubuntu
# already comes from (no extra registry). The CLI is only used when the
# operator mounts a Docker socket (see README); Ubuntu's
# docker.io package would pull in a whole daemon and an older compose. The
# upstream image is pinned by version and multi-arch manifest digest; the
# runtime stage checks the binary versions it copies out of it.
ARG DOCKER_CLI_VERSION=29.10.1
ARG DOCKER_CLI_BUILD=c48360f
ARG DOCKER_CLI_IMAGE_DIGEST=sha256:f65e9c50deb9606383e317aabf6ea5336a5e81721ff038de7ec988b998a6336c
ARG DOCKER_COMPOSE_VERSION=5.8.1
FROM docker:${DOCKER_CLI_VERSION}-cli@${DOCKER_CLI_IMAGE_DIGEST} AS docker-cli

# ---------------------------------------------------------------------------
# Stage: SecRuleGen source at the pinned tag
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS source

ARG DEBIAN_FRONTEND=noninteractive
# montimage-projects/security-rule-generator v0.2.0 and the commit it points to.
# The build fails if the tag does not resolve to this commit.
ARG SECRULEGEN_REPO=https://github.com/montimage-projects/security-rule-generator.git
ARG SECRULEGEN_TAG=v0.2.0
ARG SECRULEGEN_COMMIT=cd143da412a765c8e9439fe66156773220c2b948

RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# git fetch is wrapped in a retry loop: this network has intermittent packet
# loss on long-lived outbound connections (see images/mmt-image/Dockerfile).
RUN git init -q /src \
    && git -C /src remote add origin "${SECRULEGEN_REPO}" \
    && ( for i in 1 2 3 4 5; do \
           git -C /src fetch --depth 1 origin "refs/tags/${SECRULEGEN_TAG}" && exit 0; \
           echo "secrulegen fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C /src checkout -q --detach FETCH_HEAD \
    && got="$(git -C /src rev-parse HEAD)" \
    && { [ "$got" = "${SECRULEGEN_COMMIT}" ] || { echo "tag ${SECRULEGEN_TAG} is $got, expected ${SECRULEGEN_COMMIT}" >&2; exit 1; }; } \
    && rm -rf /src/.git

# ---------------------------------------------------------------------------
# Stage: mmt-dpi, built from the aligned commit (upstream's build flags)
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS mmt-dpi

ARG DEBIAN_FRONTEND=noninteractive
# Montimage/mmt-dpi v1.11.0 (same ref as images/mmt-image)
ARG MMT_DPI_REF=d9775bf2bfac8f617ff764c8a1db2c6f98e388f6

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git ca-certificates libxml2-dev libpcap-dev libnghttp2-dev \
    && rm -rf /var/lib/apt/lists/*

# MMT_BASE is left at its default (/opt/mmt): the install then also writes
# /etc/ld.so.conf.d/mmt-dpi.conf, as on an ordinary Linux host.
RUN git init -q /usr/src/mmt-dpi \
    && git -C /usr/src/mmt-dpi remote add origin https://github.com/Montimage/mmt-dpi.git \
    && ( for i in 1 2 3 4 5; do \
           git -C /usr/src/mmt-dpi fetch --depth 1 origin "${MMT_DPI_REF}" && exit 0; \
           echo "mmt-dpi fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C /usr/src/mmt-dpi checkout -q --detach FETCH_HEAD \
    && make -C /usr/src/mmt-dpi/sdk ARCH=linux ENABLESEC=1 -j"$(nproc)" \
    && make -C /usr/src/mmt-dpi/sdk ARCH=linux ENABLESEC=1 install

# ---------------------------------------------------------------------------
# Stage: secrulegen, installed from the lock file
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ubuntu:24.04 AS secrulegen

ARG DEBIAN_FRONTEND=noninteractive
ARG BUILDARCH
ARG TARGETARCH
# uv, the version upstream builds with. Downloaded from its GitHub release and
# checked against the pinned sha256 for the build architecture, instead of
# copying it from the ghcr.io/astral-sh/uv image as upstream does (avoids an
# extra registry). The stage runs on the build platform: the Rust glibc build
# of uv crashes under QEMU user emulation. uv still installs the target
# platform's wheels through --python-platform; the venv's /usr/bin/python3
# symlink is valid in the target Ubuntu image, which has the same Python
# version on amd64 and arm64.
ARG UV_VERSION=0.13.9
ARG UV_SHA256_AMD64=a7fbaff2b9a271d85c1bdb540941090fd1ce011797b4abeb48e4dcd39c2471d5
ARG UV_SHA256_ARM64=0797542018e541a9288855df555c8077eed06f7a47d206362030480e8ecc9f3d

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
        amd64) target=uv-x86_64-unknown-linux-gnu; sum="${UV_SHA256_AMD64}" ;; \
        arm64) target=uv-aarch64-unknown-linux-gnu; sum="${UV_SHA256_ARM64}" ;; \
        *) echo "no pinned uv for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    mkdir -p /tmp/uv; \
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 20 \
        -o "/tmp/uv/${target}.tar.gz" \
        "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${target}.tar.gz"; \
    echo "${sum}  /tmp/uv/${target}.tar.gz" | sha256sum -c -; \
    tar -xzf "/tmp/uv/${target}.tar.gz" -C /usr/local/bin --strip-components=1 "${target}/uv"; \
    rm -rf /tmp/uv; \
    uv --version

WORKDIR /src
COPY --from=source /src/pyproject.toml /src/uv.lock /src/README.md /src/LICENSE ./
COPY --from=source /src/src ./src
COPY --from=source /src/skills ./skills
# UV_HTTP_RETRIES / UV_HTTP_TIMEOUT: survive the flaky network on PyPI fetches.
ENV UV_PROJECT_ENVIRONMENT=/opt/secrulegen \
    UV_PYTHON=/usr/bin/python3 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_HTTP_RETRIES=5 \
    UV_HTTP_TIMEOUT=60
RUN set -eu; \
    case "${TARGETARCH}" in \
        amd64) python_platform=x86_64-unknown-linux-gnu; soarch=x86_64; wrongarch=aarch64 ;; \
        arm64) python_platform=aarch64-unknown-linux-gnu; soarch=aarch64; wrongarch=x86_64 ;; \
        *) echo "no python platform for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    uv sync --locked --no-dev --no-editable --no-build --python-platform "${python_platform}"; \
    find /opt/secrulegen -type f -name "*${soarch}-linux-gnu.so" | grep -q .; \
    if find /opt/secrulegen -type f -name "*${wrongarch}-linux-gnu.so" | grep -q .; then \
        echo "found ${wrongarch} extension in a ${TARGETARCH} venv" >&2; exit 1; \
    fi; \
    if [ "${BUILDARCH}" = "${TARGETARCH}" ]; then /opt/secrulegen/bin/secrulegen --help >/dev/null; fi

# ---------------------------------------------------------------------------
# Stage: runtime
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive
# Montimage/mmt-security main on 2026-11-25 (same ref as images/mmt-image)
ARG MMT_SECURITY_REF=a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff
# montimage-projects/cyberlab v1.4.0
ARG CYBERLAB_REF=530002fb06a2e2e9a97321b844fa69be19646858
ARG AGENT_UID=1000
ARG DOCKER_CLI_VERSION
ARG DOCKER_CLI_BUILD
ARG DOCKER_COMPOSE_VERSION

LABEL org.opencontainers.image.title="rule-generator" \
      org.opencontainers.image.description="SecRuleGen 0.2.0 (secrulegen): LLM-driven mmt-security rule generation and review, with mmt-dpi 1.11.0 + mmt-security a78a4fd; no model or key included" \
      org.opencontainers.image.source="https://github.com/montimage-projects/secanod" \
      org.opencontainers.image.vendor="Montimage"

# gcc and the -dev packages stay in the image: compile_rule runs gcc on every
# rule. linux-libc-dev stays with libc6-dev: glibc's bits/local_lim.h includes
# linux/limits.h, so runtime compilation fails without the kernel UAPI headers.
# gh is not installed: the skills use it only for optional interactive PR/issue
# creation, and this credential-less image never reaches those paths.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        build-essential git ca-certificates curl \
        libxml2-dev libxml2-utils libpcap-dev libnghttp2-dev libconfuse-dev libhiredis-dev \
        python3 python3-scapy valgrind tshark \
        tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=mmt-dpi /opt/mmt /opt/mmt
COPY --from=mmt-dpi /etc/ld.so.conf.d/mmt-dpi.conf /etc/ld.so.conf.d/mmt-dpi.conf
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY --from=secrulegen /opt/secrulegen /opt/secrulegen

RUN [ "$(docker --version)" = "Docker version ${DOCKER_CLI_VERSION}, build ${DOCKER_CLI_BUILD}" ] \
    && [ "$(docker compose version --short)" = "${DOCKER_COMPOSE_VERSION}" ]

# The agent runs as a non-root user; the skills and the tool stay owned by root, so the
# agent shell cannot change them (the file tools are denied separately, by secrulegen).
RUN ldconfig \
    && ln -s /opt/secrulegen/bin/secrulegen /usr/local/bin/secrulegen \
    && (userdel -r ubuntu 2>/dev/null || true) \
    && useradd --create-home --uid "${AGENT_UID}" --shell /bin/bash agent \
    && git config --system --add safe.directory '*'
COPY --from=source /src/skills /skills

# cyberlab, found by the skills through CYBERLAB_DIR. Its labs need a Docker daemon.
RUN git init -q /opt/cyberlab \
    && git -C /opt/cyberlab remote add origin https://github.com/montimage-projects/cyberlab.git \
    && ( for i in 1 2 3 4 5; do \
           git -C /opt/cyberlab fetch --depth 1 origin "${CYBERLAB_REF}" && exit 0; \
           echo "cyberlab fetch attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && git -C /opt/cyberlab checkout -q --detach FETCH_HEAD

# Default I/O mount points, writable by the agent user. Put run work dirs under
# /data/output (secrulegen run ... --work /data/output/<run>).
RUN mkdir -p /data/input /data/output \
    && chown agent:agent /data/output

# The mmt-security checkout the skills work in: a normal clone on branch main
# (the skills sync and branch from origin), owned by the agent, with the three
# engine binaries built against the image's mmt-dpi. The clone is retried from
# scratch on failure.
#
# `make gen_dpi` first regenerates src/dpi/mmt_dpi.h, the protocol/attribute
# name table compile_rule resolves rule names with, from the image's mmt-dpi.
# The committed table was generated with mmt-dpi 1.7.10; mmt-image's build
# (`make clean-all` + `make`) regenerates it from 1.11.0 too, so both images
# use the same table. The regenerated header stays an uncommitted change in
# the checkout (HEAD stays at MMT_SECURITY_REF); the skills stash it while
# syncing and never stage it.
USER agent
RUN ( for i in 1 2 3 4 5; do \
           rm -rf /home/agent/mmt-security; \
           git clone -q https://github.com/Montimage/mmt-security.git /home/agent/mmt-security && exit 0; \
           echo "mmt-security clone attempt $i failed, retrying in 5s..."; sleep 5; \
         done; exit 1 ) \
    && cd /home/agent/mmt-security \
    && git checkout -q -B main "${MMT_SECURITY_REF}" \
    && make gen_dpi \
    && head -1 src/dpi/mmt_dpi.h \
    && make compile_rule standalone rule_info LIBS="-ldl -lpthread -lxml2 -l:libmmt_tcpip.so -l:libmmt_core.so" \
    && test -x compile_rule && test -x mmt_sec_standalone && test -x rule_info

# compile_rule resolves the generated code against /opt/mmt/security/include.
USER root
RUN mkdir -p /opt/mmt/security/include \
    && cp /home/agent/mmt-security/src/lib/*.h /home/agent/mmt-security/src/dpi/*.h /opt/mmt/security/include/

COPY entrypoint.sh /usr/local/bin/rule-generator
RUN chmod 0755 /usr/local/bin/rule-generator

VOLUME ["/data/input", "/data/output"]

USER agent
ENV MMT_DPI_DIR=/opt/mmt/dpi \
    LD_LIBRARY_PATH=/opt/mmt/dpi/lib \
    CYBERLAB_DIR=/opt/cyberlab \
    SECRULEGEN_SKILLS_DIR=/skills \
    SECRULEGEN_CHECKOUT=/home/agent/mmt-security
WORKDIR /home/agent/mmt-security

# tini reaps zombies (the agent spawns many shell commands) and forwards
# signals cleanly; the wrapper execs secrulegen.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/rule-generator"]
CMD ["--help"]
