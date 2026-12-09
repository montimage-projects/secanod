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
| [`secanod-api-gateway`](services/api-gateway/README.md) | FastAPI API Gateway | Alert relay and REST API for alerts, statistics, configuration, feedback and XAI report references |
| [`secanod-event-store`](services/event-store/README.md) | FastAPI Event Store API and ingest worker | Alert, detection, baseline, window and feedback storage backed by QuestDB; one image serves the API and ingest roles |
| [`secanod-llm-engine`](services/llm-engine/README.md) | LLM Detection Engine | Event-window classification, detection publishing, baseline tooling and rule-generation harness |
| [`secanod-xai`](services/xai/README.md) | XAI Module | Evidence-based report generation and explanation of alerts and detections |

The MMT images are `ghcr.io/montimage-projects/<image>:latest`, multi-arch
(linux/amd64, linux/arm64). The three MMT builder/runtime images are built on one aligned MMT version set
(mmt-dpi v1.11.0 `d9775bf2`, mmt-security `a78a4fd4`, mmt-probe `main`), so
plugins and rules from the two generators load in `mmt-image`'s probe
([build arguments](images/mmt-image/README.md#build-arguments)). To build the
images from source instead of pulling them, see
[guide §2](docs/guide.md#2-get-the-images).

## Build and deployment on the SECASSURED platform

GitLab CI uses the shared SECASSURED security pipeline once per image. The
pipeline stages are `build` (image build), `test` (the MMT smoke tests and the
GitLab scanner templates), `security` (container scans), `report` (scan
artifacts and optional GitOps update; DefectDojo/SecObserve uploads are not
wired yet) and `publish` (the supplemental multi-arch MMT image build). Scan
jobs are allowed to fail so findings remain visible in job artifacts instead of
hiding the rest of the report.

The shared pipeline publishes images to the project GitLab Container Registry
under the `secanod-` service names. The supplemental multi-arch MMT publish job
uses `<image>-multiarch` repository names so it does not collide with the
shared component's images.

GitOps updates are wired only for the four application services. They target
`gitops/environments/${DEPLOY_ENV}/secanod-<service>/values.yaml` in the
platform GitOps repository and update the `image` path. `GITOPS_UPDATE_MODE` is
`false` by default because those GitOps entries do not exist yet. After they
are added, enable updates for a pipeline run by setting `GITOPS_UPDATE_MODE` to
`true`; `auto` restores branch-based behavior.

Open integration points:

- probe live capture needs network capabilities that the platform charts drop;
- the platform endpoint/model serving arrangement for the Engine and XAI Module is unresolved;
- the final Kafka topic names are unresolved;
- the secAnoD GitOps chart does not exist yet, including QuestDB storage for the Event Store.

## Components

secAnoD has nine components ([docs/overview.md §5](docs/overview.md#5-subcomponents)
describes each one). The MMT images package the first five; the four application
services are vendored under [`services/`](services/README.md).

| # | Component | Codebase | Development status | Version used in secAnoD |
|---|-----------|----------|--------------------|-------------------------|
| 1 | mmt-probe | [Montimage/mmt-probe](https://github.com/Montimage/mmt-probe) | Released | `main` branch at build time (v1.6.5, `fbf0c3d` in the current images); `mmt-image` |
| 2 | mmt-dpi | [Montimage/mmt-dpi](https://github.com/Montimage/mmt-dpi) | Released | v1.11.0 (`d9775bf2`); `mmt-image`, `mmt-plugin-generator`, `rule-generator` |
| 3 | mmt-security | [Montimage/mmt-security](https://github.com/Montimage/mmt-security) | Released | v1.2.20 (`a78a4fd4`); `mmt-image`, `rule-generator` |
| 4 | mmt-plugin-generator | [Montimage/mmt-plugin-generator](https://github.com/Montimage/mmt-plugin-generator) | Released | v0.2.0; `mmt-plugin-generator` |
| 5 | mmt-operator | [Montimage/mmt-operator](https://github.com/Montimage/mmt-operator) | Released | v1.7.8 (`0453a39`); `mmt-operator` |
| 6 | LLM Detection Engine | [`services/llm-engine`](services/llm-engine/) (vendored from [montimage-projects/secanod-llm-engine](https://github.com/montimage-projects/secanod-llm-engine)); rule generator: [montimage-projects/security-rule-generator](https://github.com/montimage-projects/security-rule-generator) | Rule generator released; detection runtime POC vendored | SecRuleGen v0.2.0 (`cd143da4`) and `8767eeee`; `rule-generator`, `secanod-llm-engine` |
| 7 | Event Store | [`services/event-store`](services/event-store/) (vendored from [montimage-projects/secanod-event-store](https://github.com/montimage-projects/secanod-event-store)) | POC vendored | `7c6d6628`; `secanod-event-store` |
| 8 | API Gateway | [`services/api-gateway`](services/api-gateway/) (vendored from [montimage-projects/secanod-api-gateway](https://github.com/montimage-projects/secanod-api-gateway)) | POC vendored | `73361044`; `secanod-api-gateway` |
| 9 | XAI Module | [`services/xai`](services/xai/) (vendored from [montimage-projects/secanod-xai](https://github.com/montimage-projects/secanod-xai)) | POC vendored | `0878fcf8`; `secanod-xai` |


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
├── services/                 # vendored secAnoD application services
├── scripts/vendor-service.sh # reproducible service-vendoring helper
├── .github/                  # CI workflow, issue/PR templates, Dependabot
├── .gitlab/                  # GitLab issue/MR templates
├── .gitlab-ci.yml
├── CHANGELOG.md · CONTRIBUTING.md · CODE_OF_CONDUCT.md · SECURITY.md
└── LICENSE · LICENSING.md
```

## CI

GitHub Actions ([`images.yml`](.github/workflows/images.yml)) builds and
smoke-tests the MMT images and publishes their multi-arch images to GHCR.
GitLab CI ([`.gitlab-ci.yml`](.gitlab-ci.yml)) uses the SECASSURED shared
security pipeline for every image; see
[Build and deployment on the SECASSURED platform](#build-and-deployment-on-the-secassured-platform).
GitHub triggers, tags and registries: [CONTRIBUTING.md](CONTRIBUTING.md#ci).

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
