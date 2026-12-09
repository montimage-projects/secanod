#!/usr/bin/env bash
#
# Smoke test for a built rule-generator (SecRuleGen) image. Without any model,
# LLM endpoint, network access or Docker socket, it verifies that:
#   1. the wrapper --help and `versions` respond, and the image carries the
#      aligned MMT set (mmt-dpi 1.11.0, mmt-security a78a4fd) and no model/key,
#   2. `secrulegen list` shows the six skills,
#   3. `secrulegen doctor` finds every required dependency and reports only the
#      expected "no Docker socket" item (DEGRADED, exit 2) and missing optional
#      gh, and `preflight`
#      stops at "no model configured" (exit 64) without calling anything,
#   4. mmt-security's compile_rule builds a shipped rule with -Werror and
#      rule_info reads it back; the compiled .so is copied out and checked,
#   5. compile_rule uses the name table regenerated from the bundled mmt-dpi
#      1.11.0: a rule on `tcp.mss` (an attribute added after mmt-dpi 1.7.10,
#      the version of mmt-security's committed table) compiles with -Werror,
#      rule_info reports dpi version 1.11.0, and the regenerated
#      src/dpi/mmt_dpi.h is the only change in the mmt-security checkout.
#
# Checks that need JSON parsing run inside the image (python3 is there), so the
# host only needs bash + coreutils. Data is moved with `docker create`/`docker
# cp` rather than host bind mounts so the test behaves identically under plain
# Docker (GitHub runners) and docker-in-docker (GitLab CI), where the job
# container and the Docker daemon do not share a filesystem.
#
# Usage: smoke-test.sh <image-tag>
#        IMAGE=rule-generator:ci tests/smoke-test.sh
#
set -euo pipefail

IMAGE="${1:-${IMAGE:-rule-generator:ci}}"
WORK="$(mktemp -d)"
CID=""
cleanup() { [[ -n "${CID}" ]] && docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${WORK}"; }
trap cleanup EXIT

pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*" >&2; exit 1; }

MMT_DPI_VERSION="1.11.0"
MMT_SECURITY_REF="a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff"

echo "==> [1/5] wrapper --help, versions, no model or key baked in"
help="$(docker run --rm "${IMAGE}" --help)" || fail "wrapper --help did not run"
grep -q "SecRuleGen" <<<"${help}" || fail "wrapper --help header missing"
grep -q "doctor" <<<"${help}" || fail "secrulegen --help (after the wrapper header) unexpected"
versions="$(docker run --rm "${IMAGE}" versions)" || fail "versions did not run"
echo "${versions}" | sed 's/^/    /'
grep -q "^secrulegen: *0.2.0" <<<"${versions}" || fail "expected secrulegen 0.2.0"
grep -q "^mmt-dpi: *${MMT_DPI_VERSION} " <<<"${versions}" || fail "expected mmt-dpi ${MMT_DPI_VERSION}"
grep -q "^mmt-security: *${MMT_SECURITY_REF} " <<<"${versions}" || fail "expected mmt-security ${MMT_SECURITY_REF}"
env_out="$(docker run --rm --entrypoint env "${IMAGE}")" || fail "env did not run"
if grep -E '^(SECRULEGEN_MODEL|SECRULEGEN_BASE_URL|SECRULEGEN_API_KEY_FILE|[A-Z_]*API_KEY|[A-Z_]*TOKEN)=' <<<"${env_out}"; then
    fail "the image environment sets a model, endpoint, key or token"
fi
pass "entrypoint responds; aligned MMT set; no model/key in the image"

echo "==> [2/5] + [3/5] list, doctor, preflight (inside the image)"
docker run --rm -i --entrypoint bash "${IMAGE}" -s <<'INNER' || fail "list/doctor/preflight checks failed (see above)"
set -u
failed=0
ok()  { echo "  ✓ $*"; }
bad() { echo "  ✗ $*"; failed=1; }

n="$(secrulegen list --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
[ "$n" = 6 ] && ok "list: 6 skills" || bad "list: expected 6 skills, got $n"

doctor="$(secrulegen doctor --json)"; code=$?
secrulegen doctor | sed 's/^/    /'
printf '%s' "$doctor" | python3 -c '
import json, sys
checks = json.load(sys.stdin)["checks"]
required = [c["name"] for c in checks if c["level"] == "required" and not c["ok"]]
others = [c["name"] for c in checks if c["level"] != "required" and not c["ok"] and c["name"] not in {"docker", "gh"}]
if required: print("    required checks not ok: " + ", ".join(required))
if others: print("    unexpected non-ok checks: " + ", ".join(others))
sys.exit(1 if required or others else 0)
' && ok_checks=1 || ok_checks=0
case "$code" in
    0|2) [ "$ok_checks" = 1 ] && ok "doctor: every required dependency present; only the Docker socket and optional gh are missing (exit $code)" \
                              || bad "doctor: unexpected failing checks (exit $code)" ;;
    *)   bad "doctor exited $code (1 = a required dependency is missing)" ;;
esac

out="$(secrulegen preflight 2>&1)"; code=$?
if [ "$code" = 64 ] && printf '%s' "$out" | grep -q "no model configured"; then
    ok "preflight: stops at 'no model configured' (exit 64), nothing is called"
else
    bad "preflight: expected exit 64 'no model configured', got exit $code: $out"
fi

if command -v gh >/dev/null 2>&1; then bad "gh is installed"; else ok "gh is not installed (optional PR/issue paths are unavailable)"; fi
exit "$failed"
INNER

echo "==> [4/5] mmt-security compiles a shipped rule (-Werror)"
CID="$(docker create --entrypoint bash "${IMAGE}" -euc '
    rule="$(ls "${SECRULEGEN_CHECKOUT}"/rules/1.*.xml | head -1)"
    mkdir -p /tmp/out && cd /tmp/out
    "${SECRULEGEN_CHECKOUT}/compile_rule" /tmp/out/rule.so "${rule}" -Werror > compile.log 2>&1 \
        || { cat compile.log; exit 1; }
    cat compile.log
    if grep -qE "ERROR_SEC|HALT_SEC|warning:|error:" compile.log; then exit 1; fi
    "${SECRULEGEN_CHECKOUT}/rule_info" /tmp/out/rule.so > rule_info.txt
    cat rule_info.txt
')"
docker start -a "${CID}" || fail "compile_rule/rule_info failed"
docker cp "${CID}:/tmp/out/." "${WORK}/out"
so="${WORK}/out/rule.so"
[[ -s "${so}" ]] || fail "compiled rule missing"
[[ "$(head -c 4 "${so}" | od -An -c | tr -d ' ')" == '177ELF' ]] || fail "compiled rule is not an ELF shared object"
grep -q "Found 1 rule" "${WORK}/out/rule_info.txt" || fail "rule_info did not read the compiled rule"
grep -q "a78a4fd" "${WORK}/out/rule_info.txt" || fail "compiled rule does not record mmt-security a78a4fd"
pass "compiled rule.so ($(wc -c < "${so}" | tr -d ' ') bytes) against mmt-security a78a4fd"

echo "==> [5/5] name table from mmt-dpi ${MMT_DPI_VERSION}: a tcp.mss rule compiles"
docker rm -f "${CID}" >/dev/null 2>&1 || true
CID="$(docker create --entrypoint bash "${IMAGE}" -euc '
    cd "${SECRULEGEN_CHECKOUT}"
    head -1 src/dpi/mmt_dpi.h
    mkdir -p /tmp/out && cd /tmp/out
    cat > 1001.tcp_mss.xml <<RULE
<beginning>
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="1001"
    type_property="ATTACK" description="TCP SYN announcing MSS 1460">
    <event value="COMPUTE" event_id="1" description="TCP MSS option 1460"
           boolean_expression="(tcp.mss == 1460)"/>
    <event value="COMPUTE" event_id="2" description="IP addresses"
           boolean_expression="(ip.src != ip.dst)"/>
</property>
</beginning>
RULE
    "${SECRULEGEN_CHECKOUT}/compile_rule" /tmp/out/1001.tcp_mss.so 1001.tcp_mss.xml -Werror > compile.log 2>&1 \
        || { cat compile.log; exit 1; }
    cat compile.log
    if grep -qE "ERROR_SEC|HALT_SEC|warning:|error:" compile.log; then exit 1; fi
    "${SECRULEGEN_CHECKOUT}/rule_info" /tmp/out/1001.tcp_mss.so > rule_info.txt
    cat rule_info.txt
    cd "${SECRULEGEN_CHECKOUT}"
    changed="$(git status --porcelain --untracked-files=no)"
    [ "${changed}" = " M src/dpi/mmt_dpi.h" ] || { echo "unexpected checkout changes: ${changed:-none}"; exit 1; }
')"
docker start -a "${CID}" || fail "the tcp.mss rule did not compile (name table not regenerated from mmt-dpi ${MMT_DPI_VERSION}?)"
docker cp "${CID}:/tmp/out/." "${WORK}/mss"
[[ -s "${WORK}/mss/1001.tcp_mss.so" ]] || fail "compiled tcp.mss rule missing"
grep -q "Rule id: 1001" "${WORK}/mss/rule_info.txt" || fail "rule_info did not read the tcp.mss rule"
grep -q "tcp.mss (" "${WORK}/mss/rule_info.txt" || fail "rule_info does not list tcp.mss"
grep -q "dpi version ${MMT_DPI_VERSION} " "${WORK}/mss/rule_info.txt" \
    || fail "compiled rule does not record dpi version ${MMT_DPI_VERSION}"
pass "tcp.mss rule compiled with the mmt-dpi ${MMT_DPI_VERSION} name table"

echo "==> smoke test PASSED for ${IMAGE}"
