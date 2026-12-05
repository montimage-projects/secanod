# mmt-image

A self-contained Docker service that bundles the Montimage **MMT** toolchain —
[`mmt-dpi`](https://github.com/montimage/mmt-dpi),
[`mmt-security`](https://github.com/montimage/mmt-security) and
[`mmt-probe`](https://github.com/montimage/mmt-probe) — behind a single command.

Give it a PCAP file; it runs `mmt-probe` (deep packet inspection + LTL rule-based
detection) over the trace and writes the resulting reports to a file (or any
other channel `mmt-probe` supports).

## Build

```bash
docker build -t mmt-image images/mmt-image
```

The image is built on `ubuntu:24.04` in two stages. The builder compiles the MMT
modules from source in the mandatory order **mmt-dpi → mmt-security → mmt-probe**
into `/opt/mmt`; the runtime stage carries only `/opt/mmt` plus the shared
libraries `mmt-probe` links.

### Build arguments

| ARG | Default | Purpose |
|-----|---------|---------|
| `MMT_DPI_REF` | `d9775bf2…` (commit, mmt-dpi v1.11.0) | git branch, tag or commit of mmt-dpi |
| `MMT_SECURITY_REF` | `a78a4fd4…` (commit on mmt-security `main`) | git branch, tag or commit of mmt-security |
| `MMT_PROBE_REPO` | `https://github.com/montimage/mmt-probe.git` | git repository URL of mmt-probe |
| `MMT_PROBE_REF` | `main` | git branch, tag or commit of mmt-probe |
| `MMT_PROBE_MODULES` | `SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE` | mmt-probe modules to compile in |

Adding `KAFKA_MODULE` also builds the mmt-probe-documented librdkafka v1.8.2 and carries its runtime library.
`uuid-dev` is always present because current upstream mmt-probe security builds compile `stix_format.c` even when `STIX_FORMAT` is off; Redis/MongoDB/MQTT still require extra dependency build steps, and runtime defaults are unchanged.

The refs default to the **secAnoD aligned MMT version set**, which all service
images share so that what the generators produce loads in this probe:

| Module | Pin |
|--------|-----|
| mmt-dpi | v1.11.0 = `d9775bf2bfac8f617ff764c8a1db2c6f98e388f6` |
| mmt-security | `a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff` (Montimage/mmt-security `main`) |
| mmt-probe | `main` |

[`mmt-plugin-generator`](../mmt-plugin-generator/README.md) installs the same
mmt-dpi release (so its `.so` plugins match this probe's mmt-dpi) and
[`rule-generator`](../rule-generator/README.md) builds the same mmt-dpi and
mmt-security commits (so its compiled rules match this probe's mmt-security).
Change the pins in all three images together.

The pins are not arbitrary: some `mmt-dpi` refs (e.g. v1.10.x) moved symbols out
of `libmmt_core` that `mmt-probe` links directly, so overriding `MMT_DPI_REF`
with an untested ref can break the probe link step. v1.11.0 links cleanly
against `mmt-probe` `main`.

The default module set needs **no** third-party source libraries, so the image
builds quickly and reliably. To enable the Redis / Kafka / MongoDB / MQTT output
channels, add the matching modules **and** their build dependencies — see
["Enabling more output channels"](#enabling-more-output-channels).

## Usage

The image's entrypoint is the `mmt-image` wrapper. Mount an input directory and
an output directory, then point it at a PCAP:

```bash
docker run --rm \
    -v "$PWD/in:/data/input:ro" \
    -v "$PWD/out:/data/output" \
    mmt-image -p /data/input/capture.pcap -o /data/output
```

`mmt-probe` writes its report files (CSV), security alerts included, into
`/data/output`. Security analysis is on by default: the image sets
`security.enable = true` in the bundled config (mmt-probe's own default is
`false`), so every run, `--raw` included, verifies the shipped rules. Add
`-X security.enable=false` to turn it off for a run. Step-by-step use
(alerts, live capture, plugins, rules):
[docs/guide.md](../../docs/guide.md).

### Options

```
mmt-image -p <pcap> [options] [-- <extra mmt-probe args>]

  -p, --pcap FILE       Input PCAP/trace file for offline analysis (required).
  -o, --output-dir DIR  Directory for report files (enables file-output).
                        Default: /data/output
  -c, --config FILE     mmt-probe config file.
                        Default: /opt/mmt/probe/mmt-probe.conf
  -l, --log FILE        Also write mmt-probe's runtime log to FILE.
  -X attr=value         Pass a config override to mmt-probe (repeatable).
  --no-file-output      Don't auto-enable file-output (when using another channel).
  --raw ...             Pass everything after verbatim to mmt-probe.
  -h, --help / -V, --version
```

`-p` always runs mmt-probe in offline mode (`-t`). For live capture use
`--raw` with mmt-probe's `-i <interface>` (guide step 4).

### Paths in the image

| Path | Content |
|------|---------|
| `/opt/mmt/probe/mmt-probe.conf` | default mmt-probe config (`security.enable = true`) |
| `/opt/mmt/plugins/` | mmt-dpi protocol plugins; every `.so` here is loaded |
| `/opt/mmt/security/rules/` | compiled mmt-security rules; every `.so` here is loaded |
| `/data/input`, `/data/output` | volumes for captures and reports |

Add a plugin or a rule by mounting the `.so` into its directory or by copying
it there in a derived image.

## How it works

- The wrapper runs `mmt-probe -c <config> -t <pcap>`. The `-t` flag forces
  `mmt-probe` into offline analysis mode.
- By default it appends `-X file-output.enable=true -X file-output.output-dir=<out>/`
  so reports land in the mounted output directory using the installed default
  config (`/opt/mmt/probe/mmt-probe.conf`) as a base.
- Every mmt-probe config attribute can be overridden on the command line with
  `-X <section>.<attr>=<value>`, so no config editing is required for common cases.

## Enabling more output channels

The channels below are configured in the mmt-probe config (or via `-X`) but are
only available if the image was built with the corresponding module. To add
them, extend the `Dockerfile` builder stage with the third-party libraries from
the upstream [`install-from-source.sh`](https://github.com/montimage/mmt-probe/blob/main/script/install-from-source.sh)
and rebuild with an extended `MMT_PROBE_MODULES`:

| Channel | Module | Extra build deps |
|---------|--------|------------------|
| file    | `PCAP_DUMP_MODULE` | *(built in)* |
| socket  | `SOCKET_MODULE`    | *(built in)* |
| redis   | `REDIS_MODULE`     | hiredis (from source) |
| kafka   | `KAFKA_MODULE`     | librdkafka + `libsasl2-dev libssl-dev` |
| mongodb | `MONGODB_MODULE`   | mongo-c-driver + `libssl-dev libsasl2-dev` |
| mqtt    | `MQTT_MODULE`      | `libpaho-mqtt-dev` |

```bash
docker build -t mmt-image \
    --build-arg MMT_PROBE_MODULES="SECURITY_MODULE PCAP_DUMP_MODULE SOCKET_MODULE QOS_MODULE REDIS_MODULE KAFKA_MODULE" \
    images/mmt-image
```

## Testing

```bash
# builds nothing — runs against an existing local tag
IMAGE=mmt-image tests/smoke-test.sh
```

The smoke test runs `mmt-probe -v`, checks the wrapper responds, and processes
`tests/sample.pcap` end-to-end with the default config. It asserts that report
files are produced and that they hold an alert of shipped rule 13 ("Data in SYN
packet"); it fails if no alert is raised. It uses `docker create`/`docker cp`
(not bind mounts) so it works identically under plain Docker and
docker-in-docker (GitLab CI).

`tests/sample.pcap` is a tiny deterministic capture (DNS, a TCP/HTTP flow and a
TCP SYN carrying data) generated by `tests/make-sample-pcap.py` (pure stdlib, no
dependencies):

```bash
python3 tests/make-sample-pcap.py tests/sample.pcap
```

## CI

Built, smoke-tested and published by both pipelines:

- **GitHub Actions** — [`.github/workflows/images.yml`](../../.github/workflows/images.yml) → GHCR
- **GitLab CI** — [`.gitlab-ci.yml`](../../.gitlab-ci.yml) → GitLab Container Registry
