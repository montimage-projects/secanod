# secAnoD deployment and user guide

How to deploy the secAnoD images, use them together and check each result.
Only what is specific to secAnoD is here; the tools' own docs are linked. Each
step has a goal, commands, a **Check** and a link. Commands marked "(not
tested)" were not run when the guide was verified; all others were.

## 0. What secAnoD ships today

- `mmt-image`: mmt-probe (mmt-dpi + mmt-security) over traffic; writes reports and security alerts.
- `mmt-plugin-generator`: builds mmt-dpi protocol parser plugins (`.so`) with `mmt-plugin` 0.2.0.
- `rule-generator`: generates and reviews mmt-security rules with an LLM (SecRuleGen 0.2.0); compiles rules.
- `mmt-operator`: web dashboard (mmt-operator 1.7.8) that stores `mmt-image` reports in MongoDB and shows the alerts.

The three MMT images use one aligned MMT version set: mmt-dpi v1.11.0 (`d9775bf2`),
mmt-security `a78a4fd4`, mmt-probe `main`. Plugins and rules built with the
generators therefore load in `mmt-image` (rules within the limit of step 6).
Not yet delivered: the LLM Detection
Engine, the XAI Module, the Event Store and the API Gateway. Architecture:
[overview.md](overview.md).

## 1. Prerequisites

- Docker. Images exist for linux/amd64 and linux/arm64; the guide was verified
  with Docker Desktop on an arm64 Mac.
- This repository and `python3` (demo capture, step 3).
- For `secrulegen run` only: an LLM endpoint (on-premises vLLM or Ollama, or an
  external API for public data).

```bash
git clone https://github.com/montimage-projects/secanod.git
cd secanod
export REPO="$PWD"
mkdir -p ~/secanod-demo && cd ~/secanod-demo && mkdir -p in out work rules   # later steps run here
```

## 2. Get the images

Goal: have the four images, named by `MMT_IMAGE`, `PLUGIN_IMAGE`,
`RULE_IMAGE` and `OPERATOR_IMAGE`. Pull them from GHCR:

```bash
export MMT_IMAGE=ghcr.io/montimage-projects/mmt-image:latest
export PLUGIN_IMAGE=ghcr.io/montimage-projects/mmt-plugin-generator:latest
export RULE_IMAGE=ghcr.io/montimage-projects/rule-generator:latest
export OPERATOR_IMAGE=ghcr.io/montimage-projects/mmt-operator:latest
docker pull "$MMT_IMAGE" && docker pull "$PLUGIN_IMAGE" && docker pull "$RULE_IMAGE" && docker pull "$OPERATOR_IMAGE"
```

The GitLab pipeline publishes the same images to its project's container registry;
release tags differ: `X.Y.Z` on GHCR, `vX.Y.Z` on GitLab ([CONTRIBUTING.md](../CONTRIBUTING.md#ci)).
Images are published only from `main` and `v*` tags: the generator images,
`mmt-operator` and the aligned `mmt-image` exist only once merged to `main`. If a pull fails or
the check shows other versions, build:

```bash
docker build -t mmt-image "$REPO/images/mmt-image"
docker build -t mmt-plugin-generator "$REPO/images/mmt-plugin-generator"
docker build -t rule-generator "$REPO/images/rule-generator"
docker build -t mmt-operator "$REPO/images/mmt-operator"
export MMT_IMAGE=mmt-image PLUGIN_IMAGE=mmt-plugin-generator RULE_IMAGE=rule-generator OPERATOR_IMAGE=mmt-operator
```

```bash
docker run --rm "$MMT_IMAGE" --version
docker run --rm "$PLUGIN_IMAGE" versions
docker run --rm "$RULE_IMAGE" versions
docker run --rm "$OPERATOR_IMAGE" --version
```

**Check:** `MMT-DPI 1.11.0 (d9775bf)` and `MMT-Security 1.2.20 (a78a4fd ...)`;
`mmt-dpi: 1.11.0-d9775bf2`; `secrulegen: 0.2.0`, `mmt-dpi: 1.11.0`,
`mmt-security: a78a4fd4...`; `mmt-operator 1.7.8 (0453a39)`. Build details: [images/README.md](../images/README.md).

## 3. Detect attacks in a capture

Goal: run detection on a PCAP and read the alerts. First make a two-packet
demo capture with the helpers of the smoke-test generator: a TCP SYN that
carries data (shipped rule 13) and a UDP datagram to port 4433 (steps 5-7).

```bash
python3 - "$REPO/images/mmt-image/tests/make-sample-pcap.py" in/demo.pcap <<'EOF'
import runpy, sys
m = runpy.run_path(sys.argv[1])
eth, ip, tcp, udp, A, B = (m[k] for k in ("eth", "ipv4", "tcp", "udp", "MAC_A", "MAC_B"))
m["packets"][:] = [
    eth(B, A, 0x0800, ip("10.0.0.1", "10.0.0.2", 6, tcp(50001, 80, 1, 0, 0x02, b"hello"))),
    eth(B, A, 0x0800, ip("10.0.0.1", "10.0.0.2", 17, udp(40001, 4433, b"\x01\x09\x00\x00"))),
]
sys.argv[1:] = sys.argv[2:]
m["main"]()
EOF
```

Security analysis is on by default in `mmt-image` (add
`-X security.enable=false` to turn it off for a run):

```bash
docker run --rm -v "$PWD/in:/data/input:ro" -v "$PWD/out:/data/output" \
    "$MMT_IMAGE" -p /data/input/demo.pcap -o /data/output/detect
grep -h '^10,' out/detect/*.csv
```

**Check:** `is verifying 95 rules`, `generated 1 alerts`, and one security
report (format id 10; `100,` lines are flows):
`10,3,"/data/input/demo.pcap",...,13,"detected","evasion","Data in SYN packet.",{...}`. Details:
[report format](https://github.com/montimage/mmt-probe/blob/main/docs/data-format.md#security-reports),
[wrapper options](../images/mmt-image/README.md), and all `-X` settings in the
[mmt-probe configuration](https://github.com/montimage/mmt-probe/blob/main/docs/configuration.md).

## 4. Live capture

Goal: monitor a container's traffic instead of a file. `-p` is offline only,
so use `--raw` and give mmt-probe `-i <interface>`. The default Docker
capabilities are enough.

```bash
mkdir -p out/live
docker run -d --name mmt-live -v "$PWD/out:/data/output" "$MMT_IMAGE" \
    --raw -c /opt/mmt/probe/mmt-probe.conf -i eth0 \
    -X file-output.enable=true -X file-output.output-dir=/data/output/live/
# A service sharing the probe's network namespace; here 15 s of UDP to port 4433.
docker run --rm --network container:mmt-live --entrypoint python3 "$PLUGIN_IMAGE" -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(60): s.sendto(b"\x01\x09\x00\x00", ("192.0.2.1", 4433)); time.sleep(0.25)'
docker stop mmt-live && docker logs mmt-live 2>&1 | grep 'got' && docker rm mmt-live
grep -h ',4433,' out/live/*.csv
```

**Check:** `got N packets, processed M packets` (M can be a few less than N),
and flow reports from `"eth0"` for port 4433 (a new file every `stats-period`,
5 s by default). To watch an existing container, start the probe with
`--network container:<name>`.

## 5. Add a protocol (plugin)

Goal: build a parser plugin and load it in `mmt-image`. The example is a
protocol `quick` (id 960) on UDP port 4433.

```bash
docker run --rm -v "$PWD/work:/data/output" "$PLUGIN_IMAGE" init quick --id 960 --parent udp:dport=4433
docker run --rm -v "$PWD/work:/data/output" "$PLUGIN_IMAGE" -C quick test
docker run --rm -v "$PWD/in:/data/input:ro" -v "$PWD/out:/data/output" \
    -v "$PWD/work/quick/build/mmtp_quick.so:/opt/mmt/plugins/mmtp_quick.so:ro" \
    "$MMT_IMAGE" -p /data/input/demo.pcap -o /data/output/plugin
grep -h '^100,' out/plugin/*.csv | cut -d, -f6-8
```

**Check:** `test` prints `quick/basic through udp:dport=4433 pass`; the probe
classifies the UDP flow as the plugin's protocol, `960,"99.178.376.960",...`
(without the plugin: `0,"99.178.376.0",...`). Your own protocol goes in
`work/<label>/plugin.yaml`; see the [user guide](https://github.com/Montimage/mmt-plugin-generator/blob/v0.2.0/docs/user-guide.md) and
[plugin.yaml reference](https://github.com/Montimage/mmt-plugin-generator/blob/v0.2.0/docs/plugin-yaml.md).

## 6. Add or fix a detection rule

Goal: get a rule (generated, shipped or hand-written), compile it with
`rule-generator`, and load the `.so` in `mmt-image` (step 7).

**Generate it** (not tested). No `--rm`, so `docker cp` can copy out the rule
files the agent writes into the image's mmt-security checkout:

```bash
docker run --name rulegen -v "$PWD/work:/data/output" "$RULE_IMAGE" \
    run mmt-rule-generator "<attack description, CVE or ATT&CK id>" --unattended --json \
    --model openai:<served-model> --base-url http://<vllm-host>:8000/v1 --work /data/output/run1
docker cp rulegen:/home/agent/mmt-security/rules/<id>.<name>.xml rules/
docker rm rulegen
```

The JSON result lists the rules; the report is in `work/run1`. Ollama and
external APIs (public data only), and why a run without the host Docker socket
ends at most PARTIAL: [image README](../images/rule-generator/README.md).

**Or start from a shipped rule** to fix or adapt it:

```bash
docker run --rm "$RULE_IMAGE" list
docker create --name rg "$RULE_IMAGE" >/dev/null
docker cp rg:/home/agent/mmt-security/rules/13.datainSYN.xml rules/
docker rm rg
```

**Or write one**, then compile it and read it back. This rule alerts on UDP
datagrams to port 4433:

```bash
cat > rules/1000.udp_4433.xml <<'EOF'
<beginning>
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="1000"
    type_property="ATTACK" description="UDP datagram to port 4433">
    <event value="COMPUTE" event_id="1" description="UDP to port 4433"
           boolean_expression="(udp.dest_port == 4433)"/>
    <event value="COMPUTE" event_id="2" description="IP addresses"
           boolean_expression="(ip.src != ip.dst)"/>
</property>
</beginning>
EOF
docker run --rm -v "$PWD/rules:/data/output" --entrypoint /home/agent/mmt-security/compile_rule \
    "$RULE_IMAGE" /data/output/1000.udp_4433.so /data/output/1000.udp_4433.xml
docker run --rm -v "$PWD/rules:/data/output:ro" --entrypoint /home/agent/mmt-security/rule_info \
    "$RULE_IMAGE" /data/output/1000.udp_4433.so
```

**Check:** `Encoded 1 rules from ".../1000.udp_4433.xml"`; `rule_info` shows
`Rule id: 1000` and `udp.dest_port (376.2)`. On a Linux host the container
user (uid 1000) must be able to write `rules/`: build the image with
`--build-arg AGENT_UID=$(id -u)`. Rule syntax and `compile_rule`:
mmt-security [doc/rule.md](https://github.com/montimage/mmt-security/blob/main/doc/rule.md).

`compile_rule` resolves names from mmt-security's name table, generated from
mmt-dpi 1.11.0 in both images, so 1.11.0 attributes such as `tcp.mss` work.
Limit: a plugin's protocol (e.g. `QUICK.kind`) needs mmt-security rebuilt with the plugin
installed in both images ([upstream](https://github.com/Montimage/mmt-plugin-generator/blob/v0.2.0/docs/user-guide.md#use-the-plugin-in-mmt-security-rules)).

## 7. Run the plugin and the rule together

Goal: load both into `mmt-image` and see both work.

```bash
docker run --rm -v "$PWD/in:/data/input:ro" -v "$PWD/out:/data/output" \
    -v "$PWD/work/quick/build/mmtp_quick.so:/opt/mmt/plugins/mmtp_quick.so:ro" \
    -v "$PWD/rules/1000.udp_4433.so:/opt/mmt/security/rules/1000.udp_4433.so:ro" \
    "$MMT_IMAGE" -p /data/input/demo.pcap -o /data/output/both
grep -h '^10,' out/both/*.csv | cut -d, -f5-8
grep -h '^100,' out/both/*.csv | cut -d, -f6
```

**Check:** the log says `is verifying 96 rules` (one more than in step 3), its
rule list includes `1000`, and `generated 2 alerts`. The greps print
`13,"detected","evasion","Data in SYN packet."`,
`1000,"detected","attack","UDP datagram to port 4433"` and a flow with `960`.

## 8. Visualise reports with mmt-operator

Goal: see the alerts of step 3 in mmt-operator. The
[compose example](../images/mmt-operator/compose.yaml) starts MongoDB and the
operator, then runs `mmt-image` once on a capture; the probe's reports go
through a shared volume to the operator, which stores them in MongoDB.

```bash
export COMPOSE_FILE="$REPO/images/mmt-operator/compose.yaml" INPUT_DIR="$PWD/in" PCAP=demo.pcap
docker compose up -d --wait            # mongo + operator, healthy
docker compose run --rm probe          # MMT_IMAGE on in/demo.pcap
curl -s -c out/op.cookies -o /dev/null -d 'username=admin&password=mmt2nm' http://127.0.0.1:8080/
curl -s -b out/op.cookies -G --data-urlencode 'query=[{"$match":{}}]' \
    http://127.0.0.1:8080/api/security/aggregate
```

**Check:** the probe says `generated 1 alerts`; the API returns
`{"data":[[10,3,"/data/input/demo.pcap",...,13,"detected","evasion","Data in SYN packet.",...]],...}`,
one alert per probe run (if `data` is empty, the operator has not read the
files yet: repeat after a few seconds). The dashboard is at
http://127.0.0.1:8080 (loopback only);
change the default login (admin / mmt2nm) at `/change-password`. Stop and
delete the data with `docker compose down -v`. Variables and limits:
[image README](../images/mmt-operator/README.md); the UI itself:
[mmt-operator](https://github.com/Montimage/mmt-operator#readme).

## 9. Test the images

Goal: run the smoke tests that CI runs.

```bash
IMAGE="$MMT_IMAGE" "$REPO/images/mmt-image/tests/smoke-test.sh"
IMAGE="$PLUGIN_IMAGE" "$REPO/images/mmt-plugin-generator/tests/smoke-test.sh"
IMAGE="$RULE_IMAGE" "$REPO/images/rule-generator/tests/smoke-test.sh"
IMAGE="$OPERATOR_IMAGE" "$REPO/images/mmt-operator/tests/smoke-test.sh"
```

**Check:** each ends with `smoke test PASSED for <image>`. CI runs them on
every pull/merge request and publishes only from `main` and `v*` tags:
[README, CI](../README.md#ci).

## 10. Integrate with other components

Target interfaces: [overview.md §6](overview.md#6-interfaces--apis). Today:

- An executable all-modules Compose and pytest harness is documented in [`integration/README.md`](../integration/README.md).
- `mmt-image` writes CSV reports to files. The socket output module is
  compiled in ([format](https://github.com/montimage/mmt-probe/blob/main/docs/data-format.md#security-report-through-socket)).
- Kafka output needs an image built with `KAFKA_MODULE` and librdkafka; the
  published image has neither. See ["Enabling more output channels"](../images/mmt-image/README.md#enabling-more-output-channels)
  and mmt-probe's [Kafka guide](https://github.com/montimage/mmt-probe/blob/main/docs/guide/run-with-kafka-using-mmt-containers.md).
- STIX alert output is not in mmt-probe `main` yet, so no image produces STIX.

## 11. Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| `generated 0 alerts` and no `is verifying ... rules` line | Security analysis is off: `-X security.enable=false` was given, or a custom `-c` config sets `security.enable = false`. |
| `lto1: internal compiler error` when building `mmt-image` or `rule-generator` for linux/amd64 on a Mac | gcc crashes under Rosetta in mmt-dpi's LTO link. Build on native amd64 or use the CI images; see [images/README.md](../images/README.md). |
| `secrulegen doctor` reports `docker DEGRADED`, exit 2 | Expected without the host Docker socket. All other checks must be `ok`. |
| `mmt-plugin doctor` warns about `install-dir` | Expected. mmt-dpi scans `/opt/mmt/plugins`; mount or copy the `.so` there (step 5). |
| `compile_rule`: `HALT_SEC: Error 2: Protocol <name>` (or `Attribute <p.a>`) `has not implemented yet` | Not in mmt-dpi 1.11.0's name table: a plugin's protocol (end of step 6) or a misspelled name. |
| `mmt-operator: ERROR: MongoDB at ... is not reachable` | The operator found no MongoDB at `MONGO_HOST:MONGO_PORT`. With the compose example, check `docker compose ps mongo`. |
| A plugin or rule does not load in `mmt-image` | It must be built for the probe's mmt-dpi and mmt-security versions. Compare the step 2 versions. |
