# secAnoD

**AI-driven Network Anomaly and Attack Detection** — a [SECASSURED](https://secureflow.assist.ro/secassured)
security service.

secAnoD combines deep packet inspection, rule-based detection, and LLM/SLM-based
detection to identify cybersecurity incidents in monitored networks and to
produce explainable alerts for downstream response and orchestration tools.

This repository delivers secAnoD as a set of **containerized services** — each
subcomponent is packaged as a Docker image with a single, well-defined command.
You run the services you need and compose them into a detection pipeline.

> **New here?** For the full component description — C4 architecture,
> subcomponents, interfaces and data flows — see **[docs/overview.md](docs/overview.md)**.

---

## Services

Each service lives under [`images/`](images/) and is built and published
independently by CI. secAnoD is being delivered incrementally; the services
available today are listed below, and more will be added as they land.

| Service (image) | Subcomponent | Role |
|-----------------|--------------|------|
| **`mmt-image`** | mmt-probe + mmt-dpi + mmt-security | Capture & detection: DPI attribute extraction and LTL rule-based detection over PCAP/live traffic |
| **`mmt-plugin-generator`** | mmt-plugin-generator (`mmt-plugin` 0.2.0) | Offline tool: generate, build and test protocol parser plugins (`.so`) for mmt-dpi from a `plugin.yaml` model |
| **`rule-generator`** | Rule Plugin Generator (SecRuleGen 0.2.0, `secrulegen`) | LLM-driven generation and review of mmt-security rules: the rule feedback loop into the LTL rule engine |

All three images are built on one **aligned MMT version set**: mmt-dpi v1.11.0
(`d9775bf2`), mmt-security `a78a4fd4`, and mmt-probe `main`. Plugins and rules
produced by the two generators therefore load in `mmt-image`'s probe (see
[images/mmt-image/README.md](images/mmt-image/README.md#build-arguments)).

See [images/README.md](images/README.md) for the directory layout and how a new
service is added.

---

## Get started

**[docs/guide.md](docs/guide.md)** is the step-by-step deployment and user
guide: get the images, detect attacks in a capture, add a protocol plugin, add
or fix a detection rule, run them together, test, integrate and troubleshoot.

Every service ships as a Docker image with a single entrypoint command (with
`--help`) and uses the `/data/input` and `/data/output` volumes. Each image's
README is its reference (contents, build arguments, tests).

---

## CI

Both pipelines build every image under `images/*`, run its smoke test on each
change, and publish to their respective registries on `main` and `v*` tags:

| Pipeline | Config | Registry |
|----------|--------|----------|
| GitHub Actions | [`.github/workflows/images.yml`](.github/workflows/images.yml) | GHCR |
| GitLab CI | [`.gitlab-ci.yml`](.gitlab-ci.yml) | GitLab Container Registry |

Both pipelines are matrix-based, so adding a new service is a one-line change.
Pull requests / merge requests build and smoke-test images but do **not**
publish them. GHCR tags: `latest` (default branch), the branch name,
`sha-<short-sha>` and, on `v*` tags, the version. GitLab tags: `latest`, the
short commit SHA and, on tags, the tag name.

---

## Repository layout

```
.
├── README.md                 # this page
├── docs/
│   ├── guide.md              # deployment and user guide
│   └── overview.md           # secAnoD component & architecture description
├── images/                   # one directory per service image
│   ├── README.md             # the service pattern + how to add a new one
│   ├── mmt-image/            # capture & detection service
│   │   ├── Dockerfile
│   │   ├── entrypoint.sh
│   │   ├── README.md
│   │   └── tests/
│   ├── mmt-plugin-generator/ # protocol parser plugin generator (mmt-plugin)
│   └── rule-generator/       # LLM-driven rule generator (SecRuleGen)
├── .github/workflows/images.yml
└── .gitlab-ci.yml
```

New services are added as `images/<service>/` and registered in the two CI
matrices; the rest of the tooling picks them up automatically.

---

## About

- **Project:** [SECASSURED](https://secureflow.assist.ro/secassured) (Horizon Europe, GA No. 101225858)
- **Work package:** WP3 (SecDevTwin & SecDev services); contributes detection to WP4 (SecOpsTwin)
- **Developed by:** MONTIMAGE (MTI), NTNU, TECNALIA (TEC)
- **Built on:** [mmt-dpi](https://github.com/montimage/mmt-dpi) ·
  [mmt-security](https://github.com/montimage/mmt-security) ·
  [mmt-probe](https://github.com/montimage/mmt-probe)

The SECASSURED project has received funding from the European Union's Horizon
Europe research and innovation programme under grant agreement No. **101225858**.

## License

See the project consortium agreement. License to be confirmed with the
coordinator (SINTEF).
