# syntax=docker/dockerfile:1
#
# mmt-operator — Montimage's web dashboard for MMT reports.
#
# Wraps the official upstream image (node:22-alpine, app in /opt/mmt/operator)
# pinned by tag and multi-arch index digest, and adds an entrypoint that
# renders the runtime config from environment variables (MongoDB address,
# report input, port). No credentials are added.

ARG MMT_OPERATOR_VERSION=v1.7.8
ARG MMT_OPERATOR_DIGEST=sha256:50377d79d0cf43e8605a941b323d4d0b019a7489ee7d58ce7ff0b6be48b01cd1

FROM ghcr.io/montimage/mmt-operator:${MMT_OPERATOR_VERSION}@${MMT_OPERATOR_DIGEST}

ARG MMT_OPERATOR_VERSION

LABEL org.opencontainers.image.title="mmt-operator" \
      org.opencontainers.image.description="Montimage mmt-operator ${MMT_OPERATOR_VERSION}: web dashboard for MMT reports and security alerts, stored in MongoDB" \
      org.opencontainers.image.source="https://github.com/montimage-projects/secanod" \
      org.opencontainers.image.vendor="Montimage" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${MMT_OPERATOR_VERSION}"

# Plain COPY keeps the 0755 mode recorded in git; --chmod would need BuildKit.
COPY entrypoint.sh /usr/local/bin/mmt-operator

# Reports from mmt-image (file output) are read, then deleted, from here.
VOLUME ["/data/reports"]
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/mmt-operator"]
CMD []
