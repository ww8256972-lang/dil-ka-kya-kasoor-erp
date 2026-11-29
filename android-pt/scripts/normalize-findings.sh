#!/usr/bin/env bash
# Normalize scanner Markdown into the canonical findings JSON model.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
FINDINGS_DIR="${1:-.}"

if [ "$#" -gt 1 ]; then
    echo "Usage: normalize-findings.sh [findings_directory]" >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required for finding normalization" >&2
    exit 1
fi

exec python3 "$SCRIPT_DIR/lib/findings.py" "$FINDINGS_DIR"
