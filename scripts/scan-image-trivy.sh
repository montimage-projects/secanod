#!/bin/sh
# This wrapper uses docker create/cp rather than bind mounts so it also works
# with GitLab's docker-in-docker service, whose daemon shares no filesystem
# with the job container. It is POSIX sh so it can run in minimal Alpine CI images.
set -eu

IMAGE_REF="${1:?usage: scan-image-trivy.sh <image-ref> [output-dir]}"
OUTPUT_DIR="${2:-trivy-report}"
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
IMAGE_KEY=$(printf '%s' "$IMAGE_REF" | tr '/:@' '---')
TAR_FILE="$PWD/.trivy-scan-$IMAGE_KEY.tar"
SCANNER_ID=""

cleanup() {
    if [ -n "$SCANNER_ID" ]; then
        docker rm -f "$SCANNER_ID" >/dev/null 2>&1 || true
    fi
    rm -f "$TAR_FILE"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"

docker save -o "$TAR_FILE" "$IMAGE_REF"
docker pull "$TRIVY_IMAGE"

SCANNER_ID=$(docker create --entrypoint sh "$TRIVY_IMAGE" -c 'sleep infinity')
docker start "$SCANNER_ID" >/dev/null
docker exec "$SCANNER_ID" mkdir -p /scan/out /scan/cache
docker cp "$TAR_FILE" "$SCANNER_ID:/scan/$IMAGE_KEY.tar"

# One scan is reused for all reports. /scan/cache lives in this scanner
# container for the duration of the job, so the vulnerability DB is downloaded
# once even if the severity gate below needs another evaluation.
docker exec "$SCANNER_ID" trivy image \
    --input "/scan/$IMAGE_KEY.tar" \
    --cache-dir /scan/cache \
    --scanners vuln \
    --format json \
    --output /scan/out/trivy-results.json \
    --list-all-pkgs=false \
    --exit-code 0 \
    --no-progress

docker exec "$SCANNER_ID" trivy convert \
    --scanners vuln \
    --format template \
    --template @contrib/gitlab.tpl \
    --output /scan/out/gl-container-scanning-report.json \
    /scan/out/trivy-results.json

# Keep the report artifacts even if the table rendering or severity gate fails.
docker cp "$SCANNER_ID:/scan/out/." "$OUTPUT_DIR/"

echo "==> Trivy summary for $IMAGE_REF"
docker exec "$SCANNER_ID" trivy convert \
    --scanners vuln \
    --format table \
    --report summary \
    --table-mode summary \
    /scan/out/trivy-results.json

if [ -n "${CVE_FAIL_ON:-}" ]; then
    fail_on=$(printf '%s' "$CVE_FAIL_ON" | tr '[:lower:]' '[:upper:]' | tr -d ' \t')
    invalid=0
    if [ -z "$fail_on" ]; then invalid=1; fi
    old_ifs=$IFS
    IFS=','
    for severity in $fail_on; do
        case "$severity" in
            UNKNOWN|LOW|MEDIUM|HIGH|CRITICAL) ;;
            *) invalid=1 ;;
        esac
    done
    IFS=$old_ifs
    if [ "$invalid" -ne 0 ]; then
        echo "ERROR: CVE_FAIL_ON must be a comma-separated list of UNKNOWN, LOW, MEDIUM, HIGH and CRITICAL (got: $CVE_FAIL_ON)" >&2
        exit 2
    fi

    echo "==> Checking CVE_FAIL_ON=$fail_on for $IMAGE_REF"
    set +e
    docker exec "$SCANNER_ID" trivy convert \
        --scanners vuln \
        --severity "$fail_on" \
        --format json \
        --output /scan/out/trivy-fail-on.json \
        --exit-code 1 \
        /scan/out/trivy-results.json
    gate_rc=$?
    set -e

    if [ "$gate_rc" -eq 0 ]; then
        docker cp "$SCANNER_ID:/scan/out/trivy-fail-on.json" "$OUTPUT_DIR/trivy-fail-on.json"
    else
        docker cp "$SCANNER_ID:/scan/out/trivy-fail-on.json" "$OUTPUT_DIR/trivy-fail-on.json" 2>/dev/null || true
        echo "CVE_FAIL_ON gate failed for $IMAGE_REF (exit $gate_rc): matching vulnerabilities were found, or the gate evaluation failed" >&2
        exit "$gate_rc"
    fi
fi
