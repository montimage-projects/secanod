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

## Using the services

Every secAnoD service follows the same conventions, so once you know one you
know them all:

- It ships as a Docker image under `images/<service>/`.
- It has a **single entrypoint command** with `--help`.
- It reads inputs from and writes outputs to mounted `/data` volumes and/or
  Kafka/REST channels (per the [interfaces](docs/overview.md#6-interfaces--apis)).
- It is built, smoke-tested and published by CI (see [CI](#how-services-are-built-and-published-ci)).

### Getting an image

Images are published on every push to `main` and on every `v*` tag. Pull a
pre-built image, or build it locally.

**Pull from GitHub Container Registry (GHCR):**

```bash
docker pull ghcr.io/montimage-projects/mmt-image:latest
```

**Pull from the GitLab Container Registry** (SECASSURED instance):

```bash
# <registry-host> is the Container Registry of this GitLab project
docker pull <registry-host>/secassured/secassured-technical-components/secanod/mmt-image:latest
```

Available tags: `latest` (default branch), the branch name, a short commit SHA
(`sha-abc1234`), and — on releases — the version (`1.2.3`).

**Build locally:**

```bash
git clone https://github.com/montimage-projects/secanod.git
cd secanod
docker build -t mmt-image images/mmt-image     # swap in any service under images/
```

---

## Quick start — `mmt-image` (offline PCAP analysis)

`mmt-image` is the first available service. It runs `mmt-probe` (embedding
`mmt-dpi` and `mmt-security`) over a capture and writes detection reports.

Mount an input directory (your captures) and an output directory (for the
reports), then point it at a `.pcap`:

```bash
mkdir -p in out
cp /path/to/capture.pcap in/

docker run --rm \
    -v "$PWD/in:/data/input:ro" \
    -v "$PWD/out:/data/output" \
    ghcr.io/montimage-projects/mmt-image:latest \
    -p /data/input/capture.pcap \
    -o /data/output \
    -l /data/output/run.log
```

- `-p` — the PCAP to analyze (offline mode).
- `-o` — directory where `mmt-probe` writes its report files (CSV).
- `-l` — (optional) also capture `mmt-probe`'s runtime log to a file.

Afterwards `out/` contains the CSV report(s) and, if requested, `run.log`:

```
out/
├── 1783665335.625120_0_data.csv       # mmt-probe report
├── 1783665335.625120_0_data.csv.sem
└── run.log
```

Reports can also be streamed to Redis / Kafka / MongoDB / socket channels via
`-X <section>.<attr>=<value>` overrides. See the full option reference, output
channels and build options in **[images/mmt-image/README.md](images/mmt-image/README.md)**.

---

## Quick start — `mmt-plugin-generator` (protocol parser plugins)

The entrypoint is the `mmt-plugin` CLI. Create a plugin project for a protocol
on UDP port 4433, then generate, build and test its `.so` against mmt-dpi
1.11.0:

```bash
mkdir -p work
docker run --rm -v "$PWD/work:/data/output" ghcr.io/montimage-projects/mmt-plugin-generator:latest \
    init quick --id 960 --parent udp:dport=4433
docker run --rm -v "$PWD/work:/data/output" ghcr.io/montimage-projects/mmt-plugin-generator:latest \
    -C quick test          # -> work/quick/build/mmtp_quick.so
```

Copy the `.so` into `/opt/mmt/plugins/` of `mmt-image` to use it in the probe.
See **[images/mmt-plugin-generator/README.md](images/mmt-plugin-generator/README.md)**.

---

## Quick start — `rule-generator` (LLM-driven mmt-security rules)

The entrypoint is the `secrulegen` CLI. The image has no model or API key built
in. Point it at your own model at run time, for example an on-premises vLLM
server:

```bash
docker run --rm ghcr.io/montimage-projects/rule-generator:latest doctor   # exit 2 without a Docker socket (expected)

mkdir -p work
docker run --rm -v "$PWD/work:/data/output" ghcr.io/montimage-projects/rule-generator:latest \
    run mmt-rule-generator CVE-2021-44228 --unattended --json \
    --model openai:<served-model> --base-url http://<vllm-host>:8000/v1 \
    --work /data/output/run1
```

Use external LLM APIs only with public data. Without the host Docker socket a
run ends at most PARTIAL. Mounting the socket gives the container root on the
host, so do that only on a dedicated test host. See
**[images/rule-generator/README.md](images/rule-generator/README.md)**.

---

## How services are built and published (CI)

Both pipelines build every image under `images/*`, run its smoke test on each
change, and publish to their respective registries on `main` and `v*` tags:

| Pipeline | Config | Registry |
|----------|--------|----------|
| GitHub Actions | [`.github/workflows/images.yml`](.github/workflows/images.yml) | GHCR |
| GitLab CI | [`.gitlab-ci.yml`](.gitlab-ci.yml) | GitLab Container Registry |

Both pipelines are matrix-based, so adding a new service is a one-line change.
Pull requests / merge requests build and smoke-test images but do **not**
publish them.

---

## Repository layout

```
.
├── README.md                 # this guide
├── docs/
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
