# syntax=docker/dockerfile:1
# Plugin-enabled MMT builder/probe image used only by the POC rule-generator tests.
# The stock mmt-image cannot compile OCPP_EXAMPLE rules because mmt-security's
# protocol table is generated before protocol plugins are installed.

FROM ubuntu:24.04 AS builder

ARG DEBIAN_FRONTEND=noninteractive
ARG MMT_DPI_SHA=a84a6050963c0933d948f07576dc11c6626b5b1d
ARG MMT_SECURITY_SHA=a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff
ARG MMT_PROBE_SHA=fbf0c3d16f64b8e173f35f7a9c6c14754e20c58c
ARG MMT_PLUGIN_GENERATOR_SHA=220adc15b9982fdf3f4f51ee22afe4fa3a32bbf1

RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates curl \
        build-essential gcc g++ cpp make \
        libpcap-dev libxml2-dev libconfuse-dev libnghttp2-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN git clone https://github.com/Montimage/mmt-dpi.git mmt-dpi \
    && git -C mmt-dpi checkout "${MMT_DPI_SHA}" \
    && make -C mmt-dpi/sdk -j "$(nproc)" \
    && make -C mmt-dpi/sdk install \
    && ldconfig

# Build the OCPP example protocol plugin from the pinned public plugin-generator
# example and install it before mmt-security generates its protocol table.
RUN curl -fsSL "https://github.com/Montimage/mmt-plugin-generator/archive/${MMT_PLUGIN_GENERATOR_SHA}.tar.gz" -o plugin-generator.tgz \
    && tar xzf plugin-generator.tgz \
    && mv "mmt-plugin-generator-${MMT_PLUGIN_GENERATOR_SHA}" plugin-generator \
    && cd plugin-generator/examples/ocpp \
    && mkdir -p build/obj/generated build/obj/src \
    && for src in generated/*.c; do \
         obj="build/obj/generated/$(basename "${src%.c}").o"; \
         gcc -O2 -fPIC -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
             -Wall -Wextra -Werror -std=gnu11 -Igenerated -Isrc -I/opt/mmt/dpi/include \
             -c "$src" -o "$obj"; \
       done \
    && for src in src/*.c; do \
         obj="build/obj/src/$(basename "${src%.c}").o"; \
         gcc -O2 -fPIC -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
             -Wall -Wextra -Werror -std=gnu11 -Igenerated -Isrc -I/opt/mmt/dpi/include \
             -c "$src" -o "$obj"; \
       done \
    && gcc -shared -Wl,-z,relro -Wl,-z,now -Wl,-z,defs \
        build/obj/generated/*.o build/obj/src/*.o /opt/mmt/dpi/lib/libmmt_core.so \
        -o build/mmtp_ocpp_example.so \
    && cp build/mmtp_ocpp_example.so /opt/mmt/plugins/

RUN git clone https://github.com/Montimage/mmt-security.git mmt-security \
    && git -C mmt-security checkout "${MMT_SECURITY_SHA}" \
    && make -C mmt-security clean-all \
    && make -C mmt-security -j1 \
    && make -C mmt-security install \
    && ldconfig

# Compile the pinned upstream OCPP heartbeat-flood rule with the plugin-aware
# security build and install it beside the stock compiled rules.
COPY src/secanod_llm_engine/rules/templates/ocpp_heartbeat_flood.xml /tmp/230.ocpp_heartbeat_flood.xml
RUN /opt/mmt/security/bin/compile_rule /opt/mmt/security/rules/230.ocpp_heartbeat_flood.so /tmp/230.ocpp_heartbeat_flood.xml

RUN git clone https://github.com/Montimage/mmt-probe.git mmt-probe \
    && git -C mmt-probe checkout "${MMT_PROBE_SHA}" \
    && make -C mmt-probe -j "$(nproc)" SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE compile \
    && make -C mmt-probe SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE install \
    && ldconfig

FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8t64 libxml2 libconfuse2 ca-certificates tini \
        gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/mmt /opt/mmt
COPY --from=builder /etc/ld.so.conf.d/mmt-dpi.conf /etc/ld.so.conf.d/mmt-dpi.conf
RUN ln -sf /opt/mmt/probe/bin/probe /usr/bin/mmt-probe && ldconfig
ENV LD_LIBRARY_PATH=/opt/mmt/dpi/lib:/opt/mmt/security/lib
RUN useradd --system --user-group --shell /usr/sbin/nologin --no-create-home mmt \
    && mkdir -p /data/input /data/output \
    && chown -R mmt:mmt /data
VOLUME ["/data/input", "/data/output"]
COPY docker/mmt-ocpp/entrypoint.sh /usr/local/bin/mmt-image
RUN chmod +x /usr/local/bin/mmt-image
USER mmt
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/mmt-image"]
CMD ["--help"]
