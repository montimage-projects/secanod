#!/bin/sh
# Derive the probe's own pinned configuration and enable only the documented
# ip-event report needed for the Engine input path.
set -eu

conf=/work/mmt-probe-events.conf
sed '/^event-report ip-event {/,/^}/ s/enable = false/enable = true/' \
    /opt/mmt/probe/mmt-probe.conf > "$conf"
grep -A1 '^event-report ip-event {' "$conf" | grep -q 'enable = true'

exec /usr/local/bin/mmt-image -c "$conf" "$@"
