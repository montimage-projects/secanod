#!/usr/bin/env bash
#
# Smoke test for a built mmt-plugin-generator image. Verifies that:
#   1. the wrapper --help and `mmt-plugin --version` respond, and the bundled
#      mmt-dpi is the aligned 1.11.0 release,
#   2. `mmt-plugin doctor` passes (toolchain, SDK, profile, plugin dirs),
#   3. a real round trip works: `init` a tiny UDP plugin, then `test` it, which
#      generates the C sources, compiles build/mmtp_quick.so against mmt-dpi
#      and runs its packet test; the .so is copied out and checked.
#
# Data is moved with `docker create`/`docker cp` rather than host bind mounts so
# the test behaves identically under plain Docker (GitHub runners) and
# docker-in-docker (GitLab CI), where the job container and the Docker daemon do
# not share a filesystem. No network access and no Docker socket are needed.
#
# Usage: smoke-test.sh <image-tag>
#        IMAGE=mmt-plugin-generator:ci tests/smoke-test.sh
#
set -euo pipefail

IMAGE="${1:-${IMAGE:-mmt-plugin-generator:ci}}"
WORK="$(mktemp -d)"
CID=""
cleanup() { [[ -n "${CID}" ]] && docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${WORK}"; }
trap cleanup EXIT

pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

echo "==> [1/3] wrapper --help, mmt-plugin --version, bundled versions"
help="$(docker run --rm "${IMAGE}" --help)" || fail "wrapper --help did not run"
grep -q "generate, build and test mmt-dpi protocol plugins" <<<"${help}" \
    || fail "wrapper --help output unexpected"
grep -q "doctor" <<<"${help}" || fail "mmt-plugin --help (after the wrapper header) unexpected"
version="$(docker run --rm "${IMAGE}" --version)" || fail "mmt-plugin --version did not run"
echo "    ${version}"
[[ "${version}" == *"0.2.0"* ]] || fail "expected mmt-plugin 0.2.0, got: ${version}"
versions="$(docker run --rm "${IMAGE}" versions)" || fail "versions did not run"
echo "${versions}" | sed 's/^/    /'
echo "${versions}" | grep -q "^mmt-dpi: *1.11.0-d9775bf2 (pkg-config 1.11.0)" \
    || fail "bundled mmt-dpi is not 1.11.0-d9775bf2"
pass "entrypoint responds; mmt-plugin 0.2.0 with mmt-dpi 1.11.0"

echo "==> [2/3] mmt-plugin doctor"
docker run --rm "${IMAGE}" doctor || fail "mmt-plugin doctor reported a failing check"
pass "doctor passes"

echo "==> [3/3] round trip: init -> generate -> build -> packet test"
# One container runs the whole round trip in its working dir (/data/output);
# the built project is then copied out.
CID="$(docker create --entrypoint /bin/bash "${IMAGE}" -euc '
    mmt-plugin init quick --id 960 --parent udp:dport=4433
    mmt-plugin -C quick test
')"
docker start -a "${CID}" || fail "init/test round trip exited non-zero"
docker cp "${CID}:/data/output/quick" "${WORK}/quick"

so="${WORK}/quick/build/mmtp_quick.so"
[[ -s "${so}" ]] || fail "plugin was not built: ${so#"${WORK}/"} missing"
[[ "$(head -c 4 "${so}" | od -An -c | tr -d ' ')" == '177ELF' ]] \
    || fail "${so#"${WORK}/"} is not an ELF shared object"
for f in plugin.yaml plugin.lock generated/quick_mmt_plugin.c src/quick_impl.c; do
    [[ -s "${WORK}/quick/${f}" ]] || fail "expected project file quick/${f} missing"
done
grep -q "1.11.0" "${WORK}/quick/plugin.lock" \
    || fail "plugin.lock does not record SDK profile 1.11.0"
pass "built and tested quick/build/mmtp_quick.so ($(wc -c < "${so}" | tr -d ' ') bytes)"

echo "==> smoke test PASSED for ${IMAGE}"
