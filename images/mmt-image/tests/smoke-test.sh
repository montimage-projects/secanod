#!/usr/bin/env bash
#
# Smoke test for a built mmt-image. Verifies that:
#   1. the mmt-probe binary runs and reports a version,
#   2. the wrapper entrypoint responds,
#   3. the wrapper processes a real PCAP end-to-end and writes report files,
#   4. security analysis is on by default: the report holds the alert of
#      shipped rule 13 ("Data in SYN packet") for the SYN-with-data packet in
#      tests/sample.pcap. The test fails if no such alert is produced.
#
# Data is moved with `docker create`/`docker cp` rather than host bind mounts so
# the test behaves identically under plain Docker (GitHub runners) and
# docker-in-docker (GitLab CI), where the job container and the Docker daemon do
# not share a filesystem.
#
# Usage: smoke-test.sh <image-tag>
#        IMAGE=mmt-image:ci tests/smoke-test.sh
#
set -euo pipefail

IMAGE="${1:-${IMAGE:-mmt-image:ci}}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PCAP="${HERE}/sample.pcap"
WORK="$(mktemp -d)"
CID=""
cleanup() { [[ -n "${CID}" ]] && docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${WORK}"; }
trap cleanup EXIT

pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

[[ -f "${PCAP}" ]] || fail "sample pcap missing at ${PCAP}"

echo "==> [1/4] mmt-probe version"
docker run --rm --entrypoint mmt-probe "${IMAGE}" -v \
    || fail "mmt-probe -v did not run"
pass "mmt-probe binary runs"

echo "==> [2/4] wrapper --help"
docker run --rm "${IMAGE}" --help | grep -q "run mmt-probe over a PCAP" \
    || fail "wrapper --help output unexpected"
pass "wrapper entrypoint responds"

echo "==> [3/4] offline PCAP analysis -> file output"
# Create (but do not start) the container, seed the input, run it, harvest output.
CID="$(docker create "${IMAGE}" \
        -p /data/input/sample.pcap -o /data/output -l /data/output/run.log)"
docker cp "${PCAP}" "${CID}:/data/input/sample.pcap"
docker start -a "${CID}" || fail "container exited non-zero"
docker cp "${CID}:/data/output/." "${WORK}/out"

echo "    output directory contents:"
ls -la "${WORK}/out" | sed 's/^/      /'

# mmt-probe writes report files into the output dir. Require at least one
# non-empty file beyond the run log we asked for.
produced="$(find "${WORK}/out" -type f ! -name run.log | wc -l)"
[[ "${produced}" -ge 1 ]] || fail "no report files were produced in the output directory"
pass "mmt-probe produced ${produced} report file(s)"

echo "==> [4/4] security alert in the report (default config, rule 13)"
# Security reports have format id 10; field 5 is the rule id.
alerts="$(cat "${WORK}"/out/*.csv 2>/dev/null | awk -F, '$1 == 10 && $5 == 13' || true)"
if [[ -z "${alerts}" ]]; then
    { echo "    run log:"; sed 's/^/      /' "${WORK}/out/run.log"; } >&2 || true
    fail "no alert of rule 13 in the report (is security analysis enabled?)"
fi
echo "${alerts}" | cut -c1-160 | sed 's/^/    /'
pass "rule 13 raised $(wc -l <<<"${alerts}" | tr -d ' ') alert(s)"

echo "==> smoke test PASSED for ${IMAGE}"
