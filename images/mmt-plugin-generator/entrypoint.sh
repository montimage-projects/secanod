#!/usr/bin/env bash
#
# mmt-plugin-generator — single-command wrapper around the `mmt-plugin` CLI.
#
# Every argument is passed to `mmt-plugin` unchanged, so the image is used
# exactly like the CLI:
#
#   docker run --rm -v "$PWD/work:/data/output" mmt-plugin-generator \
#       init quick --id 960 --parent udp:dport=4433
#   docker run --rm -v "$PWD/work:/data/output" mmt-plugin-generator -C quick test
#
# The wrapper only adds an image header to the top-level --help (or when run
# with no arguments) and a `versions` command that prints the bundled
# toolchain versions.
#
set -euo pipefail

PROG="mmt-plugin-generator"
MMT_PLUGIN_BIN="${MMT_PLUGIN_BIN:-mmt-plugin}"

header() {
    cat <<EOF
${PROG} — generate, build and test mmt-dpi protocol plugins (secAnoD image).

This image runs the Montimage \`mmt-plugin\` CLI. Every argument is passed to it.

  SDK prefix (MMT_BASE):              ${MMT_BASE:-unset}
  SDK profile (MMT_PLUGIN_SDK_PROFILE): ${MMT_PLUGIN_SDK_PROFILE:-unset}
  Working directory:                  $(pwd)   (mount your projects at /data/output)

  docker run --rm -v "\$PWD/work:/data/output" <image> init quick --id 960 --parent udp:dport=4433
  docker run --rm -v "\$PWD/work:/data/output" <image> -C quick test   # builds quick/build/mmtp_quick.so
  docker run --rm <image> doctor
  docker run --rm <image> versions                                    # bundled toolchain versions

--------------------------------------------------------------------------------
EOF
}

versions() {
    echo "mmt-plugin:   $("${MMT_PLUGIN_BIN}" --version 2>&1)"
    echo "mmt-dpi:      $(dpkg-query -W -f='${Version}' mmt-dpi 2>/dev/null || echo unknown) (pkg-config $(pkg-config --modversion mmt-dpi 2>/dev/null || echo '?'))"
    echo "gcc:          $(gcc -dumpfullversion 2>/dev/null || echo missing)"
    echo "clang:        $(clang -dumpversion 2>/dev/null || echo missing)"
    echo "python3:      $(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
}

case "${1:-}" in
    ""|-h|--help)
        header
        exec "${MMT_PLUGIN_BIN}" --help
        ;;
    versions)
        versions
        exit 0
        ;;
    *)
        exec "${MMT_PLUGIN_BIN}" "$@"
        ;;
esac
