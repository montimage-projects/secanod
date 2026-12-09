#!/bin/sh
# OSV-Scanner's image is Alpine-based and has no bash, so this wrapper is POSIX sh.
set -eu

OUTPUT_DIR="${1:-osv-report}"
REPORT="$OUTPUT_DIR/osv-scanner-report.json"
OSV_SCANNER="${OSV_SCANNER:-/osv-scanner}"

mkdir -p "$OUTPUT_DIR"

set +e
"$OSV_SCANNER" scan source --recursive --all-packages --all-vulns --format json --output-file "$REPORT" .
rc=$?
set -e

# OSV-Scanner uses 0 for no findings and 1 for findings; >=127 means the scan
# itself failed (see https://google.github.io/osv-scanner/output/#return-codes).
if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
    echo "ERROR: OSV-Scanner failed with exit $rc; not treating this as a vulnerability result" >&2
    exit "$rc"
fi
if [ ! -s "$REPORT" ]; then
    echo "ERROR: OSV-Scanner did not write $REPORT" >&2
    exit 1
fi

critical=0; high=0; medium=0; low=0; unknown=0; total=0
counts=$(awk '
    /"max_severity"[[:space:]]*:/ {
        split($0, fields, "\"")
        value = fields[4]
        if (value ~ /^[0-9]+([.][0-9]+)?$/) {
            score = value + 0
            if (score >= 9.0) critical++
            else if (score >= 7.0) high++
            else if (score >= 4.0) medium++
            else low++
        } else {
            unknown++
        }
        total++
    }
    END {
        printf "critical=%d high=%d medium=%d low=%d unknown=%d total=%d\n", critical, high, medium, low, unknown, total
    }
' "$REPORT")
eval "$counts"

echo "OSV-Scanner vulnerability groups by severity: critical=$critical high=$high medium=$medium low=$low unknown=$unknown total=$total"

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

    selected() {
        case ",$fail_on," in
            *",$1,"*) return 0 ;;
        esac
        return 1
    }

    matched=""
    if selected CRITICAL && [ "$critical" -gt 0 ]; then matched="$matched CRITICAL"; fi
    if selected HIGH && [ "$high" -gt 0 ]; then matched="$matched HIGH"; fi
    if selected MEDIUM && [ "$medium" -gt 0 ]; then matched="$matched MEDIUM"; fi
    if selected LOW && [ "$low" -gt 0 ]; then matched="$matched LOW"; fi
    if selected UNKNOWN && [ "$unknown" -gt 0 ]; then matched="$matched UNKNOWN"; fi
    if [ -n "$matched" ]; then
        echo "CVE_FAIL_ON=$fail_on matched OSV-Scanner vulnerability groups:$matched" >&2
        exit 1
    fi
fi
