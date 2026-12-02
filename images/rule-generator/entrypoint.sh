#!/usr/bin/env bash
#
# rule-generator — single-command wrapper around the SecRuleGen `secrulegen` CLI.
#
# Every argument is passed to `secrulegen` unchanged, so the image is used
# exactly like the CLI (list, doctor, preflight, run, resume, eval):
#
#   docker run --rm rule-generator list
#   docker run --rm rule-generator doctor
#   docker run --rm -v "$PWD/work:/data/output" rule-generator \
#       run mmt-rule-generator CVE-2021-44228 --unattended --json \
#       --model openai:<served-model> --base-url http://<vllm-host>:8000/v1 \
#       --work /data/output/run1
#
# The wrapper only adds an image header to the top-level --help (or when run
# with no arguments) and a `versions` command. No model, endpoint or key is
# built in.
#
set -euo pipefail

PROG="rule-generator"
SECRULEGEN_BIN="${SECRULEGEN_BIN:-secrulegen}"

header() {
    cat <<EOF
${PROG} — SecRuleGen: generate and review mmt-security rules with an LLM (secAnoD image).

This image runs the \`secrulegen\` CLI. Every argument is passed to it.
No model and no API key are built in: give --model PROVIDER:MODEL (and
--base-url for a self-hosted server) at run time.

  docker run --rm <image> list                  # the six skills
  docker run --rm <image> doctor                # environment check (no socket: DEGRADED, exit 2)
  docker run --rm <image> versions              # bundled MMT / tool versions
  docker run --rm -v "\$PWD/work:/data/output" <image> \\
      run mmt-rule-generator CVE-2021-44228 --unattended --json \\
      --model openai:<served-model> --base-url http://<vllm-host>:8000/v1 \\
      --work /data/output/run1

--------------------------------------------------------------------------------
EOF
}

versions() {
    local checkout="${SECRULEGEN_CHECKOUT:-/home/agent/mmt-security}"
    echo "secrulegen:    $(/opt/secrulegen/bin/python -c 'from importlib.metadata import version; print(version("secrulegen"))' 2>/dev/null || echo unknown)"
    echo "mmt-dpi:       $(readlink /opt/mmt/dpi/lib/libmmt_core.so.1 2>/dev/null | sed 's/^libmmt_core\.so\.//' || echo unknown) (/opt/mmt/dpi)"
    echo "mmt-security:  $(git -C "${checkout}" rev-parse HEAD 2>/dev/null || echo unknown) (${checkout})"
    echo "cyberlab:      ${CYBERLAB_DIR:-/opt/cyberlab}"
    echo "docker CLI:    $(docker --version 2>/dev/null || echo missing) (no daemon unless a socket is mounted)"
}

case "${1:-}" in
    ""|-h|--help)
        header
        exec "${SECRULEGEN_BIN}" --help
        ;;
    versions)
        versions
        exit 0
        ;;
    *)
        exec "${SECRULEGEN_BIN}" "$@"
        ;;
esac
