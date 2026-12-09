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
rm -f \
    "$tmpdir/tree/architecture.md" \
    "$tmpdir/tree/integration-plan.md" \
    "$tmpdir/tree/prd.md" \
    "$tmpdir/tree/tasks.md" \
    "$tmpdir/tree/verification-plan.md" \
    "$tmpdir/tree/docs/decisions.md" \
    "$tmpdir/tree/docs/poc-report.md" \
    "$tmpdir/tree/docs/a4-replay-measurement.md"

python3 - "$name" "$tmpdir/tree" <<'PY'
from pathlib import Path
import re
import sys

name = sys.argv[1]
root = Path(sys.argv[2])


def read(rel):
    return (root / rel).read_text(encoding="utf-8")


def write(rel, text):
    (root / rel).write_text(text, encoding="utf-8")


def replace_exact(rel, old, new):
    text = read(rel)
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"{name}:{rel}: expected one occurrence, found {count}: {old[:100]!r}")
    write(rel, text.replace(old, new, 1))


def replace_pattern(rel, pattern, new):
    text = read(rel)
    text, count = re.subn(pattern, new, text, count=1)
    if count != 1:
        raise RuntimeError(f"{name}:{rel}: expected one match for {pattern!r}")
    write(rel, text)


def replace_status(rel, status):
    text = read(rel)
    text, count = re.subn(r"(?m)^> Status:.*\n", status + "\n", text, count=1)
    if count != 1:
        raise RuntimeError(f"{name}:{rel}: expected one status line")
    write(rel, text)


def drop_internal_sections(rel):
    text = read(rel)
    start_marker = "## Where it sits in secAnoD\n"
    end_marker = "## License\n"
    start = text.find(start_marker)
    end = text.find(end_marker, start if start >= 0 else 0)
    if start < 0 or end < 0:
        raise RuntimeError(f"{name}:{rel}: internal section markers missing")
    write(rel, text[:start] + text[end:])


if name == "api-gateway":
    replace_status(
        "README.md",
        "> Status: proof-of-concept implementation. Fixtures are synthetic or derived from public data.",
    )
    replace_pattern(
        "README.md",
        r"(?m)^The front door of secAnoD\..*$",
        "The front door of secAnoD. It is a FastAPI service that exposes REST APIs for alerts, statistics and configuration, shows alerts and XAI reports to the Security Operator, holds the allowlist configuration, and is the egress point for STIX alerts with priority (Critical / High / Medium / Low) to secAISOAR.",
    )
    replace_exact(
        "README.md",
        "The measured run, including the bounded-memory load check, and its comparison with the documented D1.1 budget are in `docs/a4-replay-measurement.md`.",
        "The measurement is reproducible with `scripts/measure-a4-replay.sh`.",
    )
    replace_pattern(
        "README.md",
        r" Deployment in the \S+ dev cluster is outside the scope of this chart validation\.",
        "",
    )
    replace_pattern(
        "README.md",
        r"(?m)^(  --set config\.kafka\.bootstrap=)\S+",
        r"\1broker:9092",
    )
    replace_pattern(
        "README.md",
        r"(?m)^(  --set config\.event_store\.url=)\S+",
        r"\1http://event-store:8000",
    )
    replace_pattern(
        "deploy/helm/secanod-api-gateway/templates/NOTES.txt",
        r" [A-Z]+ cluster deployment is outside this chart's local validation scope\.",
        "",
    )
    drop_internal_sections("README.md")
elif name == "event-store":
    replace_pattern(
        "README.md",
        r"(?m)^Status: .*$",
        "Status: proof-of-concept implementation. Fixtures are synthetic or derived from public data.",
    )
    replace_exact(
        "README.md",
        "Creates the schema v1 tables of architecture.md §4, including",
        "Creates the schema v1 tables, including",
    )
    replace_exact(
        "README.md",
        "interface named in `architecture.md` —",
        "interface —",
    )
    replace_exact(
        "Dockerfile",
        "FROM python:3.12-slim\n",
        "FROM ghcr.io/astral-sh/uv:0.12.10@sha256:2bb3ebca0a796a155094a27773d290c4b074572e6107f171d88d086682fd2500 AS uvbin\n\nFROM python:3.12-slim\n",
    )
    replace_exact(
        "Dockerfile",
        "RUN pip install --no-cache-dir uv==0.12.10",
        "COPY --from=uvbin /uv /uvx /bin/",
    )
    replace_pattern(
        "docs/backup-restore.md",
        r"(?m)^The Helm chart follows the QuestDB conventions documented in `architecture\.md`[^\n]*$",
        "The Helm chart uses the `questdb/questdb` image, REST, PostgreSQL-wire and ILP ports, and persistent volumes on the deploying organisation's premises.",
    )
    replace_pattern(
        "README.md",
        r"(?ms)(## Repository rules\n\n)[^\n]+\n",
        r"\1Do not commit use-case data or credentials. Fixtures are synthetic; sensitive use-case data is processed on-premises only.\n",
    )
elif name == "llm-engine":
    replace_status(
        "README.md",
        "> Status: proof-of-concept implementation with contracts, fixtures, golden dataset v0, rule-generation harness, tests and benchmark report. Fixtures are synthetic or derived from public data.",
    )
    drop_internal_sections("README.md")
    replace_exact(
        "README.md",
        "following the integration-plan\nenvelope and topic contract.",
        "following the envelope and topic contract in `schemas/`.",
    )
    replace_exact(
        "README.md",
        "report for the registered model; see `docs/poc-report.md` for details.",
        "report for the registered model.",
    )
    replace_exact("README.md", " [FACT: Arch § 5.6]", "")
    replace_pattern(
        "README.md",
        r"(?m)^This is where the Grant Agreement's T4\.3 promise lives:.*\n\n",
        "",
    )
    replace_exact(
        "docs/model-catalog.md",
        "Selection follows `architecture.md` §5b. Licences must be re-checked on the\nmodel card before any weight is downloaded or fine-tuned.",
        "Licences must be re-checked on the model card before any weight is downloaded or\nfine-tuned.",
    )
    replace_pattern(
        "docs/model-catalog.md",
        r"(?m)^\| APT detection \| none in P1 \| deferred to P2/P3 \| .*pattern-aware LSTM direction retained \|$",
        "| APT detection | none in P1 | deferred to P2/P3 | pattern-aware LSTM direction retained |",
    )
elif name == "xai":
    replace_status(
        "README.md",
        "> Status: proof-of-concept implementation. Fixtures are synthetic or derived from public data.",
    )
    replace_pattern(
        "README.md",
        r"(?m)^The part of secAnoD that makes each alert understandable and actionable\..*$",
        "The part of secAnoD that makes each alert understandable and actionable. For every alert it performs root-cause analysis and writes a natural-language explanation with five elements: (1) what is anomalous, (2) why it matters, (3) the key contributing signals, (4) correlation with related alerts, (5) a suggested next step or playbook reference when available. When the LLM is unreachable it produces a short template-based explanation locally. It also produces the events and knowledge-graph data that secAnoD sends to SecOpsTwin.",
    )
    drop_internal_sections("README.md")
PY

mkdir -p "$repo_root/services"
new_dest="$tmpdir/service"
mv "$tmpdir/tree" "$new_dest"
if [ -d "$dest" ]; then
    rm -rf "$dest"
fi
mv "$new_dest" "$dest"

echo "vendored $name from $upstream_repo@$resolved_sha"
