# mmt-operator

Montimage's [mmt-operator](https://github.com/Montimage/mmt-operator) v1.7.8
(`0453a39`): a web dashboard that reads the reports of `mmt-image` (mmt-probe),
stores them in MongoDB and shows traffic statistics and security alerts. This
image is the official upstream image, pinned by digest, with a wrapper that
configures it from environment variables. How to use the UI:
[upstream documentation](https://github.com/Montimage/mmt-operator#readme).

## What's inside

- Base: `ghcr.io/montimage/mmt-operator:v1.7.8@sha256:50377d79…b01cd1`
  (node:22-alpine, linux/amd64 + linux/arm64). The app is in
  `/opt/mmt/operator`; its bundled MongoDB driver is mongodb 6.16.0.
- `/usr/local/bin/mmt-operator` ([entrypoint.sh](entrypoint.sh)): renders the
  runtime config from the image's `/opt/mmt/operator/config.json` into
  `/tmp/mmt-operator/config.json`, waits for MongoDB, then runs
  `bin/www --config=<rendered file>`. It also turns off upstream's token login
  (`auth_token`), whose key is public; log in with a user and password.
- No credentials, keys or MongoDB are included. Use `mongo:8.0` (tested with
  8.0.38); the operator uses the databases `mmt-data` and `mmt-admin`.

Build arguments: `MMT_OPERATOR_VERSION` (`v1.7.8`) and `MMT_OPERATOR_DIGEST`
(the multi-arch index digest). Change both together.

## Usage

The [compose example](compose.yaml) runs MongoDB, the operator and a one-shot
`mmt-image` probe that share the report volume:

```bash
cd images/mmt-operator
mkdir -p input && cp ../mmt-image/tests/sample.pcap input/
docker compose up -d --wait                  # mongo + operator, healthy
docker compose run --rm probe                # PCAP=<file> picks another capture in input/
# dashboard: http://127.0.0.1:8080
docker compose down -v                       # stop and delete the data
```

`INPUT_DIR` changes the capture directory; `OPERATOR_IMAGE` and `MMT_IMAGE`
select locally built images; `OPERATOR_HOST_PORT` changes the host port.

| Environment | Default | Config key |
|-------------|---------|------------|
| `MONGO_HOST` | `mongo` | `database_server.host` |
| `MONGO_PORT` | `27017` | `database_server.port` |
| `MONGO_WAIT_TIMEOUT` | `60` | seconds to wait for MongoDB before failing; `0` = no wait |
| `OPERATOR_INPUT_MODE` | `file` | `input_mode` |
| `OPERATOR_DATA_FOLDER` | `/data/reports/` | `file_input.data_folder` (comma-separated list) |
| `OPERATOR_ANALYSIS_MODE` | `offline` | `probe_analysis_mode` |
| `OPERATOR_PORT` | `8080` | `port_number` |
| `OPERATOR_DELETE_DATA` | `true` | `file_input.delete_data`; only `true` works (see below) |

Options: `--print-config` (print the rendered config and exit), `--version`,
`--help`, and `-X<key>=<value>`, passed to mmt-operator, which overrides any
other config key. To start from your own config, mount it over
`/opt/mmt/operator/config.json`; the variables above still apply.

- Port: `8080/tcp` (web UI and API).
- Volume: `/data/reports`, where `mmt-image` writes its CSV reports
  (`-o` pointing at the same volume). The operator deletes each file once it
  has stored it.

## Login and exposure

The upstream default login is **admin / mmt2nm**. Change it at
`/change-password` after the first login. With v1.7.8 that page saves the new
password but never answers; reload the page and log in with the new password.
Passwords are stored unhashed in `mmt-admin.admin`, so keep MongoDB on a
private network (the compose file publishes no MongoDB port). Do not expose
the UI port publicly: the compose file binds it to `127.0.0.1` only.

## Known limitation

With `file_input.delete_data: false`, mmt-operator 1.7.8 never starts reading
the report files: that code path uses a callback API that the mongodb 6
driver removed. The wrapper therefore refuses `OPERATOR_DELETE_DATA=false`
and `-Xfile_input.delete_data=false` (exit 2). To keep the reports, give the
operator its own copy of them.

## Tests

[tests/smoke-test.sh](tests/smoke-test.sh) runs without MongoDB, network,
bind mounts or the Docker socket, so it also runs under QEMU for arm64:

```bash
docker build -t mmt-operator:ci images/mmt-operator
IMAGE=mmt-operator:ci images/mmt-operator/tests/smoke-test.sh
```

It checks the version (1.7.8 in `version.json`), the rendered config for the
default and overridden environment (and that token login is off), that node
loads the bundled mongodb driver, that `delete_data=false` is refused and that
an unreachable MongoDB fails fast. The end-to-end flow (probe → operator →
MongoDB → API) is in [guide step 8](../../docs/guide.md#8-visualise-reports-with-mmt-operator).

CI builds, smoke-tests and publishes it like the other images
([images/README.md](../README.md#adding-a-new-service)) as
`ghcr.io/montimage-projects/mmt-operator`.
