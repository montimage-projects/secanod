#!/bin/sh
#
# mmt-operator — wrapper around Montimage's mmt-operator (bin/www).
#
# Renders the runtime config from the image's /opt/mmt/operator/config.json
# with the environment overrides below, waits for MongoDB, then execs
# bin/www --config=<rendered file>. POSIX sh on purpose: the base image is
# node:22-alpine, which has no bash; JSON is handled with node.
#
# Environment (default):
#   MONGO_HOST              MongoDB host                     (mongo)
#   MONGO_PORT              MongoDB port                     (27017)
#   MONGO_WAIT_TIMEOUT      seconds to wait for MongoDB, 0 = no wait (60)
#   OPERATOR_INPUT_MODE     report input: file, socket, ...  (file)
#   OPERATOR_DATA_FOLDER    folder read in file input mode   (/data/reports/)
#   OPERATOR_ANALYSIS_MODE  probe_analysis_mode              (offline)
#   OPERATOR_PORT           HTTP port of the web UI          (8080)
#   OPERATOR_DELETE_DATA    delete report files once read; only true works (true)
#
set -eu

PROG="mmt-operator"
APP_DIR="/opt/mmt/operator"
BASE_CONFIG="${APP_DIR}/config.json"
RUNTIME_CONFIG="${OPERATOR_RUNTIME_CONFIG:-/tmp/mmt-operator/config.json}"

export MONGO_HOST="${MONGO_HOST:-mongo}"
export MONGO_PORT="${MONGO_PORT:-27017}"
export MONGO_WAIT_TIMEOUT="${MONGO_WAIT_TIMEOUT:-60}"
export OPERATOR_INPUT_MODE="${OPERATOR_INPUT_MODE:-file}"
export OPERATOR_DATA_FOLDER="${OPERATOR_DATA_FOLDER:-/data/reports/}"
export OPERATOR_ANALYSIS_MODE="${OPERATOR_ANALYSIS_MODE:-offline}"
export OPERATOR_PORT="${OPERATOR_PORT:-8080}"
export OPERATOR_DELETE_DATA="${OPERATOR_DELETE_DATA:-true}"
export BASE_CONFIG

# die <message> [exit code, default 1]
die() { echo "${PROG}: ERROR: $1" >&2; exit "${2:-1}"; }

usage() {
    cat <<EOF
${PROG} — Montimage mmt-operator web dashboard for MMT reports (secAnoD image).

Usage: docker run [-e VAR=value ...] <image> [--print-config | --version | --help] [-X<key>=<value> ...]

Renders the config from ${BASE_CONFIG} with the variables below, waits for
MongoDB and starts the web UI on port \${OPERATOR_PORT}.

  MONGO_HOST=${MONGO_HOST}  MONGO_PORT=${MONGO_PORT}  MONGO_WAIT_TIMEOUT=${MONGO_WAIT_TIMEOUT}
  OPERATOR_INPUT_MODE=${OPERATOR_INPUT_MODE}  OPERATOR_DATA_FOLDER=${OPERATOR_DATA_FOLDER}
  OPERATOR_ANALYSIS_MODE=${OPERATOR_ANALYSIS_MODE}  OPERATOR_PORT=${OPERATOR_PORT}  OPERATOR_DELETE_DATA=${OPERATOR_DELETE_DATA}

  --print-config   print the rendered config and exit
  --version        print the mmt-operator version and exit
  -X<key>=<value>  passed to mmt-operator, which overrides that config key

Default login: admin / mmt2nm. Change it at /change-password after the first
login and do not publish the port on a public interface.
EOF
}

version() {
    node -e 'const v = require(process.argv[1]); console.log("mmt-operator " + v.VERSION_NUMBER + " (" + v.VERSION_HASH + ")")' \
        "${APP_DIR}/version.json"
}

# Known upstream bug: with file_input.delete_data=false the CSV reader never
# starts (that code path uses a callback API removed in the mongodb 6 driver).
refuse_keep_data() {
    die "file_input.delete_data=false is not supported: with it mmt-operator 1.7.8 never reads the report files (known upstream bug). Keep OPERATOR_DELETE_DATA=true and give the operator its own copy of the reports." 2
}

case "${OPERATOR_DELETE_DATA}" in
    true) ;;
    false) refuse_keep_data ;;
    *) die "OPERATOR_DELETE_DATA must be true (got '${OPERATOR_DELETE_DATA}')" 2 ;;
esac

PRINT_CONFIG=0
for arg in "$@"; do
    case "${arg}" in
        -h|--help) usage; exit 0 ;;
        --version) version; exit 0 ;;
        --print-config) PRINT_CONFIG=1 ;;
        -Xfile_input.delete_data=*)
            case "${arg#*=}" in true) ;; *) refuse_keep_data ;; esac ;;
        -X*) ;;
        *) usage >&2; die "unknown argument '${arg}'" 2 ;;
    esac
done

# Render: start from the image's config, apply the environment, and turn off
# upstream's token login (its key ships in the public upstream image).
render() {
    node - <<'EOF'
const fs = require("fs");
const env = process.env;
const fail = (m) => { console.error("mmt-operator: ERROR: " + m); process.exit(2); };
const port = (name) => {
  const n = Number(env[name]);
  if (!Number.isInteger(n) || n < 1 || n > 65535) fail(name + " must be a TCP port (got '" + env[name] + "')");
  return n;
};
const c = JSON.parse(fs.readFileSync(env.BASE_CONFIG, "utf8"));
if (!env.MONGO_HOST) fail("MONGO_HOST is empty");
c.database_server = Object.assign({}, c.database_server, { host: env.MONGO_HOST, port: port("MONGO_PORT") });
c.input_mode = env.OPERATOR_INPUT_MODE;
c.probe_analysis_mode = env.OPERATOR_ANALYSIS_MODE;
c.port_number = port("OPERATOR_PORT");
const folders = env.OPERATOR_DATA_FOLDER.split(",").map((s) => s.trim()).filter(Boolean)
  .map((s) => (s.endsWith("/") ? s : s + "/"));
if (folders.length === 0) fail("OPERATOR_DATA_FOLDER is empty");
c.file_input = Object.assign({}, c.file_input, { data_folder: folders, delete_data: true });
c.auth_token = [];
process.stdout.write(JSON.stringify(c, null, 2) + "\n");
EOF
}

if [ "${PRINT_CONFIG}" = 1 ]; then
    render
    exit 0
fi

mkdir -p "$(dirname "${RUNTIME_CONFIG}")"
render > "${RUNTIME_CONFIG}"

if [ "${OPERATOR_INPUT_MODE}" = file ]; then
    for d in $(echo "${OPERATOR_DATA_FOLDER}" | tr ',' ' '); do
        mkdir -p "${d}"
    done
fi

if [ "${MONGO_WAIT_TIMEOUT}" != 0 ]; then
    echo "${PROG}: waiting up to ${MONGO_WAIT_TIMEOUT}s for MongoDB at ${MONGO_HOST}:${MONGO_PORT}"
    node - <<'EOF' || die "MongoDB at ${MONGO_HOST}:${MONGO_PORT} is not reachable after ${MONGO_WAIT_TIMEOUT}s (set MONGO_HOST/MONGO_PORT)"
const net = require("net");
const { MONGO_HOST: host, MONGO_PORT: port, MONGO_WAIT_TIMEOUT: t } = process.env;
const deadline = Date.now() + Number(t) * 1000;
(function attempt() {
  const s = net.connect({ host, port: Number(port) });
  s.setTimeout(2000);
  s.once("connect", () => { s.destroy(); process.exit(0); });
  const retry = () => { s.destroy(); if (Date.now() >= deadline) process.exit(1); setTimeout(attempt, 1000); };
  s.once("error", retry);
  s.once("timeout", retry);
})();
EOF
fi

echo "${PROG}: $(version), config ${RUNTIME_CONFIG}, web UI on port ${OPERATOR_PORT}"
exec "${APP_DIR}/bin/www" "--config=${RUNTIME_CONFIG}" "$@"
