#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <api-gateway|event-store|llm-engine|xai> <commit-sha>" >&2
    exit 2
fi

name="$1"
sha="$2"

case "$name" in
    api-gateway) upstream_repo="secanod-api-gateway" ;;
    event-store) upstream_repo="secanod-event-store" ;;
    llm-engine) upstream_repo="secanod-llm-engine" ;;
    xai) upstream_repo="secanod-xai" ;;
    *)
        echo "unknown service '$name'" >&2
        exit 2
        ;;
esac

if ! printf '%s' "$sha" | grep -Eq '^[0-9a-f]{7,40}$'; then
    echo "commit SHA must be lowercase hexadecimal (7-40 characters): $sha" >&2
    exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="$repo_root/services/$name"
upstream_url="https://github.com/montimage-projects/${upstream_repo}.git"
tmpdir="$(mktemp -d)"
cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT

git init -q "$tmpdir/upstream"
git -C "$tmpdir/upstream" remote add origin "$upstream_url"
git -C "$tmpdir/upstream" fetch -q --depth 1 origin "$sha"
resolved_sha="$(git -C "$tmpdir/upstream" rev-parse FETCH_HEAD)"

mkdir -p "$tmpdir/tree"
git -C "$tmpdir/upstream" archive "$resolved_sha" | tar -x -C "$tmpdir/tree" \
    --exclude='.git' \
    --exclude='.github' \
    --exclude='.github/*' \
    --exclude='azure-pipelines.yml' \
    --exclude='circle.yml' \
    --exclude='Jenkinsfile'

# Drop upstream planning/design notes that are not deployment artifacts. The
# person running the refresh still has to review the new upstream diff and
# repeat the secret/data screening before committing.
rm -f     "$tmpdir/tree/architecture.md"     "$tmpdir/tree/integration-plan.md"     "$tmpdir/tree/prd.md"     "$tmpdir/tree/tasks.md"     "$tmpdir/tree/verification-plan.md"     "$tmpdir/tree/docs/decisions.md"     "$tmpdir/tree/docs/poc-report.md"     "$tmpdir/tree/docs/a4-replay-measurement.md"

mkdir -p "$repo_root/services"
new_dest="$tmpdir/service"
mv "$tmpdir/tree" "$new_dest"
if [ -d "$dest" ]; then
    rm -rf "$dest"
fi
mv "$new_dest" "$dest"

echo "vendored $name from $upstream_repo@$resolved_sha"
