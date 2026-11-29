#!/usr/bin/env bash
# Generate a report from canonical normalized findings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
FINDINGS_DIR=""
OUTPUT_FILE=""
SCAN_DIR=""
INCLUDE_CANDIDATES=false
INCOMPLETE=false

while [ "$#" -gt 0 ]; do
    case "$1" in
        --output|-o) android_pt_require_value "$1" "${2:-}" || exit $?; OUTPUT_FILE="$2"; shift 2 ;;
        --scan-dir) android_pt_require_value "$1" "${2:-}" || exit $?; SCAN_DIR="$2"; shift 2 ;;
        --include-candidates) INCLUDE_CANDIDATES=true; shift ;;
        --incomplete) INCOMPLETE=true; shift ;;
        --help|-h) echo "Usage: generate-report.sh FINDINGS_DIR --output FILE [--scan-dir DIR] [--include-candidates] [--incomplete]"; exit 0 ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) [ -z "$FINDINGS_DIR" ] || { echo "Unexpected argument: $1" >&2; exit 2; }; FINDINGS_DIR="$1"; shift ;;
    esac
done
FINDINGS_DIR="${FINDINGS_DIR:-.}"
OUTPUT_FILE="${OUTPUT_FILE:-./assessment-report-$(date +%Y%m%d-%H%M%S).md}"

bash "$SCRIPT_DIR/normalize-findings.sh" "$FINDINGS_DIR" >/dev/null
args=("$SCRIPT_DIR/lib/report.py" "$FINDINGS_DIR" --output "$OUTPUT_FILE")
[ -z "$SCAN_DIR" ] || args+=(--scan-dir "$SCAN_DIR")
$INCLUDE_CANDIDATES && args+=(--include-candidates)
$INCOMPLETE && args+=(--incomplete)
exec python3 "${args[@]}"
