# rule-generator

A Docker service that packages **SecRuleGen**
([`security-rule-generator`](https://github.com/montimage-projects/security-rule-generator),
tag **v0.2.0**) and its headless CLI, `secrulegen`. It is the secAnoD
implementation of the **LLM-based Rule Plugin Generator**: an LLM agent turns an
attack description, CVE or MITRE ATT&CK id into a tested mmt-security XML rule.
It also converts Snort/Suricata rules and reviews existing rules against
false-positive or false-negative reports. Its output feeds back into
mmt-security, the LTL rule engine.

The image contains everything the skills' preflight needs: **mmt-dpi 1.11.0**
in `/opt/mmt/dpi` and an **mmt-security a78a4fd** checkout with `compile_rule`,
`mmt_sec_standalone` and `rule_info` built. It also has cyberlab v1.4.0, the six
skills in `/skills`, python3, xmllint, tshark, valgrind and the Docker CLI. The
MMT refs are the same as [`mmt-image`](../mmt-image/README.md)'s,
so a rule compiled here loads in mmt-image's `mmt-probe` (limit under
[Results and compiled rules](#results-and-compiled-rules)).

**No model and no API key are built in.** You give the model and its endpoint
at run time.

## Build

```bash
docker build -t rule-generator images/rule-generator
```

The Dockerfile reproduces the stages of SecRuleGen's own Dockerfile at v0.2.0
and follows the secAnoD image conventions: `ubuntu:24.04` for every stage it
defines, a retry around every network fetch, tini, OCI labels and `/data`
volumes.

| Stage | What it does |
|-------|--------------|
| `source` | fetches SecRuleGen at tag `v0.2.0` and fails unless the tag resolves to the pinned commit |
| `mmt-dpi` | builds mmt-dpi from source (`ENABLESEC=1`, SecRuleGen's flags) into `/opt/mmt` |
| `secrulegen` | installs `secrulegen` into `/opt/secrulegen` from upstream's `uv.lock` (`uv sync --locked`) |
| `runtime` | adds the toolchain, tshark, valgrind, cyberlab and an mmt-security clone (branch `main` at the pinned commit, name table regenerated from mmt-dpi 1.11.0) built as the non-root `agent` user |

uv is downloaded from its GitHub release and checked against a pinned sha256
for the build architecture. Upstream copies it from `ghcr.io/astral-sh/uv`;
downloading it avoids an extra registry. The install stage runs natively on the
build platform (the glibc build of uv crashes under QEMU user emulation) and uv
selects the target platform's wheels with `--python-platform`. The Docker CLI
and the compose plugin are copied from `docker:29.10.1-cli` (pinned by
multi-arch manifest digest), as upstream does. That image comes from Docker
Hub, the same registry `ubuntu` comes from; the build checks the copied
`docker` and `docker compose` versions.

### Build arguments

| ARG | Default | Purpose |
|-----|---------|---------|
| `SECRULEGEN_TAG` | `v0.2.0` | SecRuleGen release tag |
| `SECRULEGEN_COMMIT` | `cd143da412a765c8e9439fe66156773220c2b948` | commit the tag must resolve to |
| `MMT_DPI_REF` | `d9775bf2bfac8f617ff764c8a1db2c6f98e388f6` | mmt-dpi v1.11.0 |
| `MMT_SECURITY_REF` | `a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff` | mmt-security (Montimage/mmt-security `main`) |
| `CYBERLAB_REF` | `530002fb06a2e2e9a97321b844fa69be19646858` | cyberlab v1.4.0 |
| `UV_VERSION` (+ `UV_SHA256_AMD64/ARM64`) | `0.13.9` | uv used to install from the lock file |
| `DOCKER_CLI_VERSION` (+ `DOCKER_CLI_BUILD`, `DOCKER_CLI_IMAGE_DIGEST`) | `29.10.1` | Docker CLI image, pinned by version and multi-arch digest |
| `DOCKER_COMPOSE_VERSION` | `5.8.1` | compose plugin bundled in that image |
| `AGENT_UID` | `1000` | uid of the `agent` user; on a Linux host use `--build-arg AGENT_UID=$(id -u)` so it can write to mounted dirs |

`MMT_DPI_REF` and `MMT_SECURITY_REF` are the **secAnoD aligned MMT version set**
(see [images/mmt-image/README.md](../mmt-image/README.md#build-arguments)).
Change them only together with the other images.

## Usage

The entrypoint is the `secrulegen` CLI. Every argument goes straight to it:
`list`, `doctor`, `preflight`, `run`, `resume`, `eval`. The container runs as
the non-root user `agent`, and the working directory is the baked mmt-security
checkout (`SECRULEGEN_CHECKOUT=/home/agent/mmt-security`). Put each run's work
dir under `/data/output`, one directory per run.

```bash
docker run --rm rule-generator list        # the six skills
docker run --rm rule-generator doctor      # environment check, exit 2 without a Docker socket (expected)
docker run --rm rule-generator versions    # bundled secrulegen / mmt-dpi / mmt-security versions
```

### Model and data

Give `--model PROVIDER:MODEL` (or `SECRULEGEN_MODEL`) on every run and, for a
self-hosted server, `--base-url` (or `SECRULEGEN_BASE_URL`). A full `run`
command is in [docs/guide.md](../../docs/guide.md), step 6. Model settings,
environment variables and exit codes are documented upstream:
[model configuration](https://github.com/montimage-projects/security-rule-generator/blob/v0.2.0/docs/api.md#model-configuration),
[environment variables](https://github.com/montimage-projects/security-rule-generator/blob/v0.2.0/docs/api.md#environment-variables),
[statuses and exit codes](https://github.com/montimage-projects/security-rule-generator/blob/v0.2.0/docs/api.md#result-statuses-and-exit-codes).

- **On-premises vLLM or Ollama** is the setup for non-public data. Ollama on
  the Docker host is reached with
  `--add-host=host.docker.internal:host-gateway -e OLLAMA_HOST=http://host.docker.internal:11434`.
- **External APIs (e.g. Anthropic).** The prompt, tool calls and every file the
  agent reads go to the provider. Use an external API with **public data
  only**, such as a public CVE or a public rule, never with project, partner
  or customer data, captures or rules. Give the key as a read-only mounted
  file, not in the image or on the command line:
  `-v "$PWD/anthropic.key:/run/secrets/anthropic.key:ro"` and
  `--api-key-file /run/secrets/anthropic.key`.

`secrulegen preflight --model … [--base-url …]` sends one turn to the model and
checks that it answers with a tool call. Run it before a long run.

### Results and compiled rules

Files in the run's work dir land on the mounted `/data/output`. The agent may
write rule files into the checkout inside the image
(`/home/agent/mmt-security/rules/`); those stay in the container. Run without
`--rm` and `docker cp` them out, or mount your own checkout (upstream
[docs/api.md, "Container image"](https://github.com/montimage-projects/security-rule-generator/blob/v0.2.0/docs/api.md#container-image)).

`compile_rule` and `rule_info` are in `/home/agent/mmt-security`. The guide
(step 6) compiles a rule with them and loads it in `mmt-image`.

`compile_rule` resolves protocol and attribute names with mmt-security's
`src/dpi/mmt_dpi.h` table. The build regenerates it from the image's mmt-dpi
1.11.0 (`make gen_dpi`), so it is the same table `mmt-image` builds: attributes
added in 1.11.0 such as `tcp.mss` compile, and `rule_info` prints
`dpi version 1.11.0`. The regenerated header is the checkout's only
uncommitted change; the skills leave it out of their commits.

Limit: a rule on a plugin's protocol needs mmt-security rebuilt with the plugin
installed (guide step 6). The image does not do that.

### Docker socket: PARTIAL by default, root on the host when mounted

**Without the host Docker socket (the default)**, the container has the Docker
CLI but no daemon. cyberlab labs and the Snort/Suricata engine containers cannot
start. `secrulegen doctor` reports `docker` as `DEGRADED` and exits 2.
**`mmt-rule-generator` then ends at most PARTIAL**: the runner downgrades a
reported COMPLETE to `checked_status: PARTIAL`. The mmt skills test on external
or crafted traces. The Snort and Suricata skills do not work in this mode.

**Mounting the host socket** (`-v /var/run/docker.sock:/var/run/docker.sock`)
lets labs run as sibling containers and lifts that limit. It also **gives the
container, and so the LLM-driven agent, root on the host.** Do this only on a
dedicated, disposable test host. **Never** do it on a shared host and **never**
in shared CI. The secAnoD pipelines never mount it. Lab containers resolve bind
mounts on the host, so the checkout, the work dir and cyberlab must sit at the
same absolute path inside and outside the container. See upstream
[docs/api.md, "Container image"](https://github.com/montimage-projects/security-rule-generator/blob/v0.2.0/docs/api.md#container-image)
for the exact command.

**The container is the sandbox.** The agent runs shell commands with no
isolation of its own. Run one skill per container, never on a shared host. The
skills under `/skills` belong to root and cannot be changed by the agent. The
image has no push credentials and no `gh` binary; the skills' optional PR and
issue creation paths are unavailable in it.

## Testing

```bash
IMAGE=rule-generator tests/smoke-test.sh
```

The smoke test needs **no model, no LLM endpoint, no network and no Docker
socket**:

1. checks the wrapper `--help` and `versions`, that the image carries mmt-dpi
   1.11.0 and mmt-security a78a4fd, and that its environment sets no model,
   endpoint, key or token;
2. checks that `secrulegen list` shows the six skills;
3. runs `secrulegen doctor`. Every required check must be ok; the only non-ok
   items may be the expected `docker` (no socket, exit 2) and optional `gh`
   (not installed). It then runs `secrulegen preflight`, which must stop at
   "no model configured" (exit 64), and checks that `gh` is absent;
4. compiles a shipped rule (`rules/1.*.xml`) with `compile_rule … -Werror`,
   reads it back with `rule_info`, copies the `.so` out and checks it;
5. compiles a rule on `tcp.mss`, an attribute added in mmt-dpi 1.11.0, and
   checks that `rule_info` reports `dpi version 1.11.0` and that the
   regenerated `src/dpi/mmt_dpi.h` is the only change in the checkout.

It moves files with `docker create`/`docker cp`, never bind mounts, and parses
JSON inside the image. It therefore runs the same way under plain Docker and
under docker-in-docker (GitLab CI).

## CI

Built, smoke-tested and published by both pipelines (matrix entry
`rule-generator`):

- **GitHub Actions**: [`.github/workflows/images.yml`](../../.github/workflows/images.yml) → GHCR (native amd64 + arm64 runners)
- **GitLab CI**: [`.gitlab-ci.yml`](../../.gitlab-ci.yml) → GitLab Container Registry

On GitLab, the arm64 image is built under QEMU emulation in the `publish` job.
It is the heaviest of the three images: mmt-dpi and mmt-security are compiled
from source, and tshark, valgrind and build-essential are installed. Expect the
emulated arm64 build to take much longer than the native amd64 one. arm64 is
kept on purpose. If the publish job hits the runner's job timeout, raise the
timeout for this job rather than dropping arm64.
