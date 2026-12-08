#!/usr/bin/env bash
# Derive the probe's own pinned configuration and enable only the documented
# ip-event report needed for the Engine input path.
set -euo pipefail

conf=/work/mmt-probe-events.conf
sed '/^event-report ip-event {/,/^}/ s/enable = false/enable = true/' \
    /opt/mmt/probe/mmt-probe.conf > "$conf"
grep -A1 '^event-report ip-event {' "$conf" | grep -q 'enable = true'

replay_id="$(date -u +%Y%m%dT%H%M%S%N)-$$"
replay_dir="/work/probe/${replay_id}"
mkdir -p "$replay_dir"
printf '%s\n' "$replay_id" > /work/probe-events-replay-id

args=()
while (($#)); do
    case "$1" in
        -o|--output-dir)
            if (($# < 2)); then
                echo "mmt-stix-with-events: missing value for $1" >&2
                exit 2
            fi
            shift 2
            ;;
        *)
            args+=("$1")
            shift
            ;;
    esac
done

exec /usr/local/bin/mmt-image -c "$conf" "${args[@]}" -o "$replay_dir"
