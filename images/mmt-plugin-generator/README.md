# mmt-plugin-generator

A Docker service that packages the Montimage
[`mmt-plugin`](https://github.com/Montimage/mmt-plugin-generator) CLI (release
**v0.2.0**) with everything it needs to build and test mmt-dpi protocol
plugins: gcc, clang, make, pkg-config and **mmt-dpi 1.11.0** in `/opt/mmt`.

Describe a protocol in `plugin.yaml`. `mmt-plugin` validates the model,
generates the C sources, compiles `build/mmtp_<label>.so` against mmt-dpi and
runs its packet tests. The resulting `.so` is a parser plugin for mmt-dpi. It
loads in [`mmt-image`](../mmt-image/README.md)'s `mmt-probe` because both images
use the same mmt-dpi version.

> `mmt-plugin` is Python. It replaces the earlier Java plugin generator, which is
> retired.

## Build

```bash
docker build -t mmt-plugin-generator images/mmt-plugin-generator
```

Every stage is built on `ubuntu:24.04`:

1. **fetch** downloads the mmt-dpi v1.11.0 release package
   `mmt-dpi_1.11.0_d9775bf2_ubuntu-24.04_<x86_64|aarch64>.deb` and the
   `mmt_plugin-0.2.0-py3-none-any.whl` wheel and verifies both. The build fails
   on any mismatch:
   - the release's `SHA256SUMS` must match a pinned sha256, and the `.deb` must
     match its line in that file;
   - the wheel must match its pinned sha256.
2. **venv** installs the wheel into `/opt/mmt-plugin`. Its dependencies (jinja2,
   markupsafe) come from [`requirements.txt`](requirements.txt), which pins
   them by hash, and are installed with `pip --require-hashes`. That file is the
   `uv export` of upstream's `uv.lock` at v0.2.0.
3. **runtime** installs the toolchain and the mmt-dpi package. The build fails
   unless `dpkg` reports mmt-dpi `1.11.0-d9775bf2` and `pkg-config` reports
   `1.11.0`.

Every download retries on network errors: `curl --retry 5 --retry-all-errors`
and `pip --retries 5 --timeout 60`.

### Build arguments

| ARG | Default | Purpose |
|-----|---------|---------|
| `MMT_DPI_VERSION` | `1.11.0` | mmt-dpi release (tag `v<version>`) |
| `MMT_DPI_COMMIT` | `d9775bf2bfac8f617ff764c8a1db2c6f98e388f6` | commit of that release (selects the package file and is checked against the package version) |
| `MMT_DPI_SHA256SUMS_SHA256` | `ca4c55c8…` | sha256 of the release's `SHA256SUMS` |
| `MMT_PLUGIN_VERSION` | `0.2.0` | mmt-plugin release wheel |
| `MMT_PLUGIN_WHEEL_SHA256` | `d292ffd5…` | sha256 of the wheel |

The mmt-dpi version is the **secAnoD aligned MMT version set** shared with
`mmt-image` and `rule-generator` (see
[images/mmt-image/README.md](../mmt-image/README.md#build-arguments)). If you
change it, change it in all three images, update the hashes, and regenerate
`requirements.txt` when you bump `MMT_PLUGIN_VERSION`.

### Environment

| Variable | Value | Meaning |
|----------|-------|---------|
| `MMT_BASE` | `/opt/mmt` | the mmt-dpi SDK prefix that `mmt-plugin` builds against |
| `MMT_PLUGIN_SDK_PROFILE` | `1.11.0` | the SDK header profile the generated code targets |

## Usage

The entrypoint is the `mmt-plugin` CLI. Every argument goes straight to it, so
the image accepts `init`, `validate`, `generate`, `build`, `test`, `run`,
`install`, `doctor`, `scaffold` and the other subcommands. The working directory
is `/data/output`. Mount your projects there. Use `/data/input` for read-only
inputs such as pcaps or legacy PDL models.

```bash
mkdir -p work

# Create a plugin project for a protocol on UDP port 4433
docker run --rm -v "$PWD/work:/data/output" mmt-plugin-generator \
    init quick --id 960 --parent udp:dport=4433

# Generate the C sources, build work/quick/build/mmtp_quick.so and run its packet test
docker run --rm -v "$PWD/work:/data/output" mmt-plugin-generator -C quick test

# Draft packet tests and a field skeleton from a capture
docker run --rm -v "$PWD/work:/data/output" -v "$PWD/pcaps:/data/input:ro" \
    mmt-plugin-generator -C quick scaffold --from-pcap /data/input/capture.pcap --parent udp:dport=4433

# Check the toolchain, SDK, profile and plugin directories
docker run --rm mmt-plugin-generator doctor

# Print the bundled versions (mmt-plugin, mmt-dpi, gcc, clang, python3)
docker run --rm mmt-plugin-generator versions
```

The container runs as root, like `mmt-image`. To get files on a Linux host owned
by your own user, add `--user "$(id -u):$(id -g)"`.

`--json` gives machine-readable output with fixed exit codes. See the upstream
[user guide](https://github.com/Montimage/mmt-plugin-generator/blob/v0.2.0/docs/user-guide.md)
for the full command reference and the `plugin.yaml` format.

### Using a plugin in mmt-image

Copy the built `build/mmtp_<label>.so` into the directory mmt-dpi scans for
plugins, `/opt/mmt/plugins`, in `mmt-image`. You can bake it into a derived image
or mount it:

```bash
docker run --rm -v "$PWD/in:/data/input:ro" -v "$PWD/out:/data/output" \
    -v "$PWD/work/quick/build/mmtp_quick.so:/opt/mmt/plugins/mmtp_quick.so:ro" \
    mmt-image -p /data/input/capture.pcap -o /data/output
```

`doctor` warns that the default `install` prefix (`~/.local/share/mmt/plugins`)
is not scanned by mmt-dpi. That warning is expected in this image. Inside the
image, `install --system` installs into `/opt/mmt/plugins`. For mmt-image, copy
the `.so` as shown above.

## Testing

```bash
IMAGE=mmt-plugin-generator tests/smoke-test.sh
```

The smoke test:

1. checks the wrapper `--help` and `--version`, and that the bundled mmt-dpi is
   `1.11.0-d9775bf2`;
2. runs `mmt-plugin doctor`, which must pass (warnings are allowed);
3. does a full round trip in one container: `init quick`, then `-C quick test`.
   That generates the sources, compiles `mmtp_quick.so` against mmt-dpi and
   runs the packet test. The `.so` is then copied out and checked.

It moves files with `docker create`/`docker cp`, not bind mounts, and needs no
network or Docker socket. It therefore runs the same way under plain Docker and
under docker-in-docker (GitLab CI). The whole test takes a few seconds natively.

## CI

Built, smoke-tested and published by both pipelines (matrix entry
`mmt-plugin-generator`):

- **GitHub Actions**: [`.github/workflows/images.yml`](../../.github/workflows/images.yml) → GHCR
- **GitLab CI**: [`.gitlab-ci.yml`](../../.gitlab-ci.yml) → GitLab Container Registry
