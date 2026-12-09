# secAnoD

AI-driven network anomaly and attack detection, delivered as Docker images built on the Montimage MMT toolchain.

[![images](https://github.com/montimage-projects/secanod/actions/workflows/images.yml/badge.svg)](https://github.com/montimage-projects/secanod/actions/workflows/images.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![GHCR](https://img.shields.io/badge/ghcr.io-montimage--projects-blue?logo=docker)](https://github.com/orgs/montimage-projects/packages?repo_name=secanod)

secAnoD combines deep packet inspection, LTL rule-based detection and LLM-assisted
rule generation to detect attacks and protocol anomalies in network traffic. Each
subcomponent ships as a Docker image with one entrypoint command and the
`/data/input` and `/data/output` volumes (`/data/reports` for `mmt-operator`);
you run the ones you need.

## Quick start

Prerequisites: Docker (linux/amd64 or linux/arm64) and git. Analyse the sample
capture shipped with the repository:

```bash
git clone https://github.com/montimage-projects/secanod.git && cd secanod
docker pull ghcr.io/montimage-projects/mmt-image:latest
mkdir -p out
docker run --rm -v "$PWD/images/mmt-image/tests:/data/input:ro" -v "$PWD/out:/data/output" \
    ghcr.io/montimage-projects/mmt-image:latest -p /data/input/sample.pcap -o /data/output
grep -h '^10,' out/*.csv
```

The probe log reports `is verifying 95 rules` and `generated 1 alerts`; the grep
prints the security report of shipped rule 13:

```text
10,3,"/data/input/sample.pcap",1700000005.005000,13,"detected","evasion","Data in SYN packet.",{...}
```

To analyse your own capture, mount its directory as `/data/input` and pass
`-p /data/input/<file>.pcap`. Everything else (live capture, adding a protocol
plugin, generating or writing a rule, running them together, troubleshooting)
is in the step-by-step **[deployment and user guide](docs/guide.md)**.

## Services

| Image | Contents | Role |
|-------|----------|------|
| [`mmt-image`](images/mmt-image/README.md) | mmt-probe + mmt-dpi + mmt-security | DPI attribute extraction and LTL rule-based detection over PCAP files or live traffic; CSV reports and security alerts |
| [`mmt-plugin-generator`](images/mmt-plugin-generator/README.md) | `mmt-plugin` 0.2.0 | Offline tool: generate, build and test mmt-dpi protocol parser plugins (`.so`) from a `plugin.yaml` model |
| [`rule-generator`](images/rule-generator/README.md) | SecRuleGen 0.2.0 (`secrulegen`) | LLM-driven generation and review of mmt-security rules, plus rule compilation |
| [`mmt-operator`](images/mmt-operator/README.md) | mmt-operator 1.7.8 (official upstream image) | Web dashboard: stores `mmt-image` reports in MongoDB and shows statistics and security alerts ([compose example](images/mmt-operator/compose.yaml)) |

Images: `ghcr.io/montimage-projects/<image>:latest`, multi-arch (linux/amd64,
linux/arm64). The three MMT images are built on one aligned MMT version set
(mmt-dpi v1.11.0 `d9775bf2`, mmt-security `a78a4fd4`, mmt-probe `main`), so
plugins and rules from the two generators load in `mmt-image`'s probe
([build arguments](images/mmt-image/README.md#build-arguments)). To build the
images from source instead of pulling them, see
[guide §2](docs/guide.md#2-get-the-images).

## Components

secAnoD has nine components ([docs/overview.md §5](docs/overview.md#5-subcomponents)
describes each one). The four images above package the delivered ones.

| # | Component | Codebase | Development status | Version used in secAnoD |
|---|-----------|----------|--------------------|-------------------------|
| 1 | mmt-probe | [Montimage/mmt-probe](https://github.com/Montimage/mmt-probe) | Released | `main` branch at build time (v1.6.5, `fbf0c3d` in the current images); `mmt-image` |
| 2 | mmt-dpi | [Montimage/mmt-dpi](https://github.com/Montimage/mmt-dpi) | Released | v1.11.0 (`d9775bf2`); `mmt-image`, `mmt-plugin-generator`, `rule-generator` |
| 3 | mmt-security | [Montimage/mmt-security](https://github.com/Montimage/mmt-security) | Released | v1.2.20 (`a78a4fd4`); `mmt-image`, `rule-generator` |
| 4 | mmt-plugin-generator | [Montimage/mmt-plugin-generator](https://github.com/Montimage/mmt-plugin-generator) | Released | v0.2.0; `mmt-plugin-generator` |
| 5 | mmt-operator | [Montimage/mmt-operator](https://github.com/Montimage/mmt-operator) | Released | v1.7.8 (`0453a39`); `mmt-operator` |
| 6 | LLM Detection Engine | [montimage-projects/secanod-llm-engine](https://github.com/montimage-projects/secanod-llm-engine) (private); rule generator: [montimage-projects/security-rule-generator](https://github.com/montimage-projects/security-rule-generator) | Rule generator released; detection runtime in design | SecRuleGen v0.2.0 (`cd143da4`); `rule-generator` |
| 7 | Event Store | [montimage-projects/secanod-event-store](https://github.com/montimage-projects/secanod-event-store) (private) | In design | Not delivered yet |
| 8 | API Gateway | [montimage-projects/secanod-api-gateway](https://github.com/montimage-projects/secanod-api-gateway) (private) | In design | Not delivered yet |
| 9 | XAI Module | [montimage-projects/secanod-xai](https://github.com/montimage-projects/secanod-xai) (private) | In design | Not delivered yet |

Repositories marked (private) are not public yet.

## Configuration

`mmt-image` uses the bundled mmt-probe config; override any setting per run with
`-X <section>.<attr>=<value>` (for example `-X security.enable=false`), or pass
your own file with `-c`. Plugins and compiled rules are loaded from
`/opt/mmt/plugins/` and `/opt/mmt/security/rules/`. Options, paths and build
arguments of each image are in its README under [`images/`](images/README.md).

## Documentation

- [docs/guide.md](docs/guide.md): deployment and user guide, with a check for each step.
- [docs/overview.md](docs/overview.md): component description, C4 architecture, interfaces.
- [images/README.md](images/README.md): image layout and how to add a service.
- [CHANGELOG.md](CHANGELOG.md): notable changes.

## Repository layout

```
.
├── README.md                 # this page
├── docs/
│   ├── guide.md              # deployment and user guide
│   ├── images/               # EU emblem (funding acknowledgment)
│   └── overview.md           # secAnoD component & architecture description
├── images/                   # one directory per service image
│   ├── README.md             # the service pattern + how to add a new one
│   ├── mmt-image/            # capture & detection service
│   │   ├── Dockerfile
│   │   ├── entrypoint.sh
│   │   ├── README.md
│   │   └── tests/
│   ├── mmt-plugin-generator/ # protocol parser plugin generator (mmt-plugin)
│   ├── rule-generator/       # LLM-driven rule generator (SecRuleGen)
│   └── mmt-operator/         # web dashboard (+ compose.yaml: probe -> operator -> MongoDB)
├── .github/                  # CI workflow, issue/PR templates, Dependabot
├── .gitlab/                  # GitLab issue/MR templates
├── scripts/                  # CI scanner wrappers
├── .gitlab-ci.yml
├── CHANGELOG.md · CONTRIBUTING.md · CODE_OF_CONDUCT.md · SECURITY.md
└── LICENSE · LICENSING.md
```

## CI

GitHub Actions ([`images.yml`](.github/workflows/images.yml)) and GitLab CI
([`.gitlab-ci.yml`](.gitlab-ci.yml)) build and smoke-test every image on each
change and publish multi-arch images to GHCR and the GitLab Container Registry.
Triggers, tags and registries: [CONTRIBUTING.md](CONTRIBUTING.md#ci).

## CVE scanning

GitLab CI has a `cve_scan` stage between `build` and `publish`:

- `dependency_scan` runs OSV-Scanner recursively over the repository's
  lockfiles and manifests. Its JSON report is the job artifact
  `osv-report/osv-scanner-report.json`.
- `image_scan` builds each matrix image with the same `docker build` command as
  `build_and_test`, then scans the resulting image with Trivy before `publish`.
  It never publishes the scanned image. Its artifacts include the GitLab
  container-scanning report `trivy-report/gl-container-scanning-report.json`,
  the raw `trivy-report/trivy-results.json`, and a summary table in the job log.

Both jobs are report-only by default: findings do not fail the pipeline, but a
scanner that cannot run does fail its job. To enforce a severity policy, run a
pipeline with `CVE_FAIL_ON` set to a comma-separated subset of `UNKNOWN`,
`LOW`, `MEDIUM`, `HIGH` and `CRITICAL` (for example
`CVE_FAIL_ON=HIGH,CRITICAL`). Matching findings then fail the scan job; leave
it unset or empty for report-only scanning.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0 for this repository's content ([LICENSE](LICENSE)). Components
built into the images keep their own licenses: [LICENSING.md](LICENSING.md).

## Acknowledgment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/eu-funded-neg.png">
  <img src="docs/images/eu-funded-pos.png" alt="Funded by the European Union" width="320">
</picture>

secAnoD is developed by Montimage within the SECASSURED project.

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Cybersecurity Industrial, Technology and Research Competence Centre. Neither the European Union nor the granting authority can be held responsible for them.
