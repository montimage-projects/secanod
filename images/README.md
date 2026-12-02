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
└── rule-generator/         # LLM-driven mmt-security rule generator (SecRuleGen 0.2.0)
    ├── Dockerfile
    ├── entrypoint.sh       # wraps the secrulegen CLI
    ├── README.md
    └── tests/
        └── smoke-test.sh
```

All images share one aligned MMT version set (mmt-dpi v1.11.0 `d9775bf2`,
mmt-security `a78a4fd4`, mmt-probe `main`). Change it in every image at once
(see [mmt-image/README.md](mmt-image/README.md#build-arguments)).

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

## Current services

| Service | Purpose | Docs |
|---------|---------|------|
| `mmt-image` | Offline PCAP analysis via the MMT toolchain | [images/mmt-image/README.md](mmt-image/README.md) |
| `mmt-plugin-generator` | Generate, build and test mmt-dpi protocol parser plugins (`mmt-plugin`) | [images/mmt-plugin-generator/README.md](mmt-plugin-generator/README.md) |
| `rule-generator` | LLM-driven generation and review of mmt-security rules (SecRuleGen `secrulegen`) | [images/rule-generator/README.md](rule-generator/README.md) |
