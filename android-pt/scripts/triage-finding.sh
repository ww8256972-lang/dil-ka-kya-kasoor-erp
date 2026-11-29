#!/usr/bin/env bash
# Record an analyst validation decision and regenerate the canonical index.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FINDINGS_DIR="${1:-}"
[ -n "$FINDINGS_DIR" ] || { echo "Usage: triage-finding.sh FINDINGS_DIR --id ID --status STATUS --confidence CLASS --rationale TEXT" >&2; exit 2; }
shift
python3 "$SCRIPT_DIR/lib/triage.py" "$FINDINGS_DIR" "$@"
bash "$SCRIPT_DIR/normalize-findings.sh" "$FINDINGS_DIR" >/dev/null
