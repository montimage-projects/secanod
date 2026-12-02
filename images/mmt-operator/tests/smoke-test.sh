#!/usr/bin/env bash
#
# Smoke test for a built mmt-operator image. Without MongoDB, network access
# or the Docker socket, it verifies that:
#   1. the wrapper --help and --version respond, and version.json says 1.7.8,
#   2. --print-config renders the expected values with the default
#      environment and with every variable overridden, and turns off
#      upstream's token login (auth_token is empty),
#   3. node loads the app's bundled mongodb driver and bin/www is present,
#   4. the wrapper refuses file_input.delete_data=false (known upstream bug),
#      both from OPERATOR_DELETE_DATA and from -X, and fails fast when MongoDB
#      is unreachable.
#
# JSON is checked inside the image with node, so the host only needs bash and
# coreutils. Every container runs with --network none and no bind mount, so the
# test behaves the same under plain Docker (GitHub runners) and
# docker-in-docker (GitLab CI, also under QEMU for arm64). Only the asserted
# keys are printed.
#
# Usage: smoke-test.sh <image-tag>
#        IMAGE=mmt-operator:ci tests/smoke-test.sh
#
set -euo pipefail

IMAGE="${1:-${IMAGE:-mmt-operator:ci}}"

pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

run() { docker run --rm --network none "$@"; }

# check_config <expected JSON subset> [docker run options...]
# Renders the config with the given options and compares the asserted keys.
check_config() {
    local expected="$1"; shift
    local rendered
    rendered="$(run "$@" "${IMAGE}" --print-config)" || fail "--print-config did not run ($*)"
    run -i -e EXPECTED="${expected}" --entrypoint node "${IMAGE}" -e '
        let s = "";
        process.stdin.on("data", (d) => (s += d)).on("end", () => {
            const c = JSON.parse(s);
            const got = {
                host: c.database_server.host, port: c.database_server.port,
                input_mode: c.input_mode, data_folder: c.file_input.data_folder,
                delete_data: c.file_input.delete_data, analysis: c.probe_analysis_mode,
                port_number: c.port_number, auth_token: c.auth_token,
            };
            const want = JSON.parse(process.env.EXPECTED);
            console.log("    " + JSON.stringify(got));
            if (JSON.stringify(got) !== JSON.stringify(want)) {
                console.error("    expected " + JSON.stringify(want));
                process.exit(1);
            }
        });' <<<"${rendered}" || fail "rendered config differs ($*)"
}

echo "==> [1/4] wrapper --help, --version, version.json"
help="$(run "${IMAGE}" --help)" || fail "wrapper --help did not run"
grep -q "web dashboard for MMT reports" <<<"${help}" || fail "wrapper --help output unexpected"
version="$(run "${IMAGE}" --version)" || fail "--version did not run"
echo "    ${version}"
[[ "${version}" == "mmt-operator 1.7.8 (0453a39)" ]] || fail "expected mmt-operator 1.7.8 (0453a39)"
vjson="$(run --entrypoint cat "${IMAGE}" /opt/mmt/operator/version.json)" || fail "version.json missing"
grep -q '"VERSION_NUMBER": *"1.7.8"' <<<"${vjson}" || fail "version.json is not 1.7.8"
pass "entrypoint responds; mmt-operator 1.7.8"

echo "==> [2/4] --print-config, default and overridden environment"
check_config '{"host":"mongo","port":27017,"input_mode":"file","data_folder":["/data/reports/"],"delete_data":true,"analysis":"offline","port_number":8080,"auth_token":[]}'
check_config '{"host":"db.example","port":27018,"input_mode":"socket","data_folder":["/in/a/","/in/b/"],"delete_data":true,"analysis":"online","port_number":9090,"auth_token":[]}' \
    -e MONGO_HOST=db.example -e MONGO_PORT=27018 -e OPERATOR_INPUT_MODE=socket \
    -e OPERATOR_DATA_FOLDER=/in/a,/in/b/ -e OPERATOR_ANALYSIS_MODE=online -e OPERATOR_PORT=9090
if run -e OPERATOR_PORT=http "${IMAGE}" --print-config >/dev/null 2>&1; then
    fail "an invalid OPERATOR_PORT was accepted"
fi
pass "config rendered from the environment; token login off; bad port rejected"

echo "==> [3/4] node loads the bundled mongodb driver"
drv="$(run --entrypoint node "${IMAGE}" -e '
    const m = require("/opt/mmt/operator/node_modules/mongodb");
    if (typeof m.MongoClient !== "function") process.exit(1);
    console.log(process.version + ", mongodb " + require("/opt/mmt/operator/node_modules/mongodb/package.json").version);')" \
    || fail "node cannot load the mongodb driver"
echo "    node ${drv}"
run --entrypoint test "${IMAGE}" -x /opt/mmt/operator/bin/www || fail "bin/www missing or not executable"
pass "mongodb driver loads; bin/www present"

echo "==> [4/4] refuses delete_data=false; fails fast without MongoDB"
# refused <label> <docker run args...>: must exit 2 with the known-bug message
refused() {
    local label="$1" rc=0 out; shift
    out="$(run "$@" 2>&1)" || rc=$?
    [[ "${rc}" -eq 2 ]] || fail "delete_data=false (${label}) exited ${rc}, expected 2"
    grep -q "delete_data=false is not supported" <<<"${out}" || fail "no clear message for ${label}"
}
refused "OPERATOR_DELETE_DATA=false" -e OPERATOR_DELETE_DATA=false "${IMAGE}"
refused "-Xfile_input.delete_data=false" "${IMAGE}" -Xfile_input.delete_data=false
rc=0
out="$(run -e MONGO_WAIT_TIMEOUT=1 "${IMAGE}" 2>&1)" || rc=$?
[[ "${rc}" -ne 0 ]] || fail "started without a reachable MongoDB"
grep -q "MongoDB at mongo:27017 is not reachable" <<<"${out}" || fail "no clear message without MongoDB"
pass "delete_data=false refused (exit 2); unreachable MongoDB reported (exit ${rc})"

echo "==> smoke test PASSED for ${IMAGE}"
