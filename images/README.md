# secAnoD service images

This directory holds the containerized **services** that make up secAnoD. Each
service lives in its own subdirectory and is built and published independently
by CI.

```
images/
├── mmt-image/              # MMT capture & detection service (mmt-probe + mmt-dpi + mmt-security)
│   ├── Dockerfile
│   ├── entrypoint.sh       # single-command wrapper
│   ├── README.md
│   └── tests/
│       ├── sample.pcap
│       ├── make-sample-pcap.py
│       └── smoke-test.sh
├── mmt-plugin-generator/   # mmt-dpi protocol plugin generator (mmt-plugin 0.2.0 + mmt-dpi 1.11.0)
│   ├── Dockerfile
│   ├── entrypoint.sh       # wraps the mmt-plugin CLI
│   ├── requirements.txt    # hash-pinned Python deps of the wheel
│   ├── README.md
│   └── tests/
│       └── smoke-test.sh
├── rule-generator/         # LLM-driven mmt-security rule generator (SecRuleGen 0.2.0)
│   ├── Dockerfile
│   ├── entrypoint.sh       # wraps the secrulegen CLI
│   ├── README.md
│   └── tests/
│       └── smoke-test.sh
└── mmt-operator/           # web dashboard for MMT reports (official mmt-operator 1.7.8 image)
    ├── Dockerfile
    ├── entrypoint.sh       # renders the config from env, then starts mmt-operator
    ├── compose.yaml        # mongo + operator + one-shot mmt-image probe
    ├── README.md
    └── tests/
        └── smoke-test.sh
```

The three MMT images share one aligned MMT version set (mmt-dpi v1.11.0
`d9775bf2`, mmt-security `a78a4fd4`, mmt-probe `main`). Change it in all three
at once (see [mmt-image/README.md](mmt-image/README.md#build-arguments)).
`mmt-operator` contains none of them: it wraps the official upstream image,
pinned by digest, and only reads the probe's reports.

## Vulnerability scan

Scan a locally built image for vulnerabilities with the platform pipeline's
Trivy version and severity selection:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v trivy-cache:/root/.cache \
  aquasec/trivy:0.76.2 image \
  --scanners vuln --severity HIGH,CRITICAL <image>
```

Add `--ignore-unfixed` to count only findings with a fixed version. In the
2026-12-09 scan the remaining generator-image findings were:

- `linux-libc-dev` (Ubuntu 24.04): 39 CRITICAL and 469 HIGH, none with a fixed
  Ubuntu package. It stays because both generator images compile C at runtime
  and glibc's own `bits/local_lim.h` includes `linux/limits.h`; removing the
  package makes the plugin/rule compile step fail. These are kernel UAPI header
  CVEs: the image ships headers for compilation, not the host kernel they
  describe.
- `golang.org/x/net` v0.60.0 in rule-generator's Docker Compose v5.8.1 binary:
  one HIGH (`CVE-2026-78661`), fixed in x/net v0.62.0. Compose v5.8.1 is the
  newest upstream release and is the one bundled by the newest Docker CLI image
  (29.10.1); there is no patched upstream Compose binary yet. The plugin stays
  because cyberlab requires `docker compose`.

## Adding a new service

1. Create `images/<your-service>/` with a `Dockerfile`.
2. (Recommended) add `tests/smoke-test.sh` that takes an image tag as `$1` /
   `$IMAGE` and exits non-zero on failure.
3. Register the service in both pipelines by adding its name to the matrix:
   - `.github/workflows/images.yml` → the `image` matrix (in both the `build`
     and `merge` jobs)
   - `.gitlab-ci.yml` → the `.image_matrix` list (shared by the build and
     publish jobs)

Both CIs build every listed image for **linux/amd64 + linux/arm64**, run its
smoke test on every merge/PR, and publish a single multi-arch manifest to their
respective container registries (GHCR / GitLab Registry) on the default branch
and on `v*` tags. GitHub builds each architecture natively on a per-arch runner;
GitLab builds arm64 via QEMU emulation on the amd64 runner (its runners are
amd64-only), so its arm64 build is slower and runs only on publish.

**Building linux/amd64 on Apple Silicon.** Docker Desktop emulates amd64 with
Rosetta. mmt-dpi v1.11.0 links with `-flto=auto`, and under Rosetta gcc 13
crashes in its LTO jobserver code during the parallel `make -j` link
(`lto1: internal compiler error: in return_token`). As a result,
`docker buildx build --platform linux/amd64` of `mmt-image` and
`rule-generator` fails on a Mac. Native arm64 builds on the Mac work. Native
amd64 is expected to work too: mmt-dpi's own CI builds this commit with
`make -j$(nproc)` on x86_64. To check an amd64 image locally, build a
throwaway copy of the Dockerfile with mmt-dpi's `make … -j1`. That disables
the jobserver and builds fine, only more slowly. `mmt-plugin-generator`
installs the prebuilt mmt-dpi package and is not affected.

## Current services

The services are listed in the [root README](../README.md#services). Each
image's README is its reference: contents, build arguments, environment and
tests. How to use the services together: [docs/guide.md](../docs/guide.md).
