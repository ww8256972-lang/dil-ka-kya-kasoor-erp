#!/usr/bin/env bash
# supplementary-scan.sh - Run external analyzers (apkleaks, mobsfscan, semgrep) when
# they are installed, saving their raw output as supplementary artifacts. Every tool is
# optional: absent tools are skipped, and no failure here ever aborts the caller.
# Usage: supplementary-scan.sh <decompiled_dir> [--apk FILE] [--sources DIR] [--output DIR]
set -uo pipefail

SOURCE_DIR="${1:-.}"
APK_FILE=""
SOURCES_DIR=""
OUTPUT_DIR="."
shift || true

require_arg_value() {
    local option="$1"; local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"; exit 1
    fi
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --apk) require_arg_value "$1" "${2:-}"; APK_FILE="$2"; shift 2 ;;
        --sources) require_arg_value "$1" "${2:-}"; SOURCES_DIR="$2"; shift 2 ;;
        --output|-o) require_arg_value "$1" "${2:-}"; OUTPUT_DIR="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: supplementary-scan.sh <decompiled_dir> [--apk FILE] [--sources DIR] [--output DIR]"
            echo "Runs apkleaks / mobsfscan / semgrep when installed; saves raw artifacts."
            exit 0
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

[ -n "$SOURCES_DIR" ] || SOURCES_DIR="$SOURCE_DIR"
mkdir -p "$OUTPUT_DIR"
GREEN='\033[0;32m'; YELLOW='\033[0;33m'; NC='\033[0m'

echo "=== Android PT - Supplementary Analyzers (optional) ==="
echo ""

SUMMARY="$OUTPUT_DIR/supplementary-analyzers.md"
{
    echo "# Supplementary Analyzer Output"
    echo ""
    echo "**Generated**: $(date '+%Y-%m-%d %H:%M:%S')"
    echo ""
    echo "External analyzers run opportunistically. Their findings are raw (not yet"
    echo "normalized into the MASVS finding schema) and should be triaged manually."
    echo ""
} > "$SUMMARY"

RAN_ANY=false

# Count JSON array/length helper (python3; jq may be absent).
json_count() {
    python3 - "$1" "$2" <<'PYEOF' 2>/dev/null || echo "?"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("?"); sys.exit(0)
key = sys.argv[2]
node = d
for part in key.split("."):
    if isinstance(node, dict):
        node = node.get(part, {})
    else:
        node = {}
print(len(node) if hasattr(node, "__len__") else "?")
PYEOF
}

# --- apkleaks: curated secret/endpoint corpus over the APK ---
if command -v apkleaks &>/dev/null && [ -n "$APK_FILE" ] && [ -f "$APK_FILE" ]; then
    echo -e "  ${GREEN}[*]${NC} Running apkleaks..."
    if apkleaks -f "$APK_FILE" -o "$OUTPUT_DIR/apkleaks.txt" >/dev/null 2>&1; then
        HITS=$(grep -c '^\[' "$OUTPUT_DIR/apkleaks.txt" 2>/dev/null || echo "?")
        echo "- **apkleaks**: see \`apkleaks.txt\` (${HITS} pattern group(s))" >> "$SUMMARY"
        RAN_ANY=true
    else
        echo "- **apkleaks**: ran but produced no parseable output" >> "$SUMMARY"
    fi
else
    echo -e "  ${YELLOW}[ - ]${NC} apkleaks not available or no APK supplied - skipped"
fi

# --- mobsfscan: MobSF static rules (AST + dataflow) over source ---
if command -v mobsfscan &>/dev/null && [ -d "$SOURCES_DIR" ]; then
    echo -e "  ${GREEN}[*]${NC} Running mobsfscan (this may take a while)..."
    # mobsfscan returns non-zero when issues are found - that is success for us.
    mobsfscan --json -o "$OUTPUT_DIR/mobsfscan.json" "$SOURCES_DIR" >/dev/null 2>&1 || true
    if [ -s "$OUTPUT_DIR/mobsfscan.json" ]; then
        N=$(json_count "$OUTPUT_DIR/mobsfscan.json" "results")
        echo "- **mobsfscan**: see \`mobsfscan.json\` (${N} rule hit(s))" >> "$SUMMARY"
        RAN_ANY=true
    else
        echo "- **mobsfscan**: ran but produced no output" >> "$SUMMARY"
    fi
else
    echo -e "  ${YELLOW}[ - ]${NC} mobsfscan not available - skipped"
fi

# --- semgrep: AST/taint SAST. Requires a ruleset (SEMGREP_RULES env, or a local path). ---
if command -v semgrep &>/dev/null && [ -d "$SOURCES_DIR" ]; then
    if [ -n "${SEMGREP_RULES:-}" ]; then
        echo -e "  ${GREEN}[*]${NC} Running semgrep with rules: ${SEMGREP_RULES}..."
        semgrep --config "$SEMGREP_RULES" --json --output "$OUTPUT_DIR/semgrep.json" "$SOURCES_DIR" >/dev/null 2>&1 || true
        if [ -s "$OUTPUT_DIR/semgrep.json" ]; then
            N=$(json_count "$OUTPUT_DIR/semgrep.json" "results")
            echo "- **semgrep**: see \`semgrep.json\` (${N} result(s), rules: ${SEMGREP_RULES})" >> "$SUMMARY"
            RAN_ANY=true
        else
            echo "- **semgrep**: ran but produced no output" >> "$SUMMARY"
        fi
    else
        echo -e "  ${YELLOW}[ - ]${NC} semgrep present but no ruleset configured."
        echo "        Set SEMGREP_RULES (e.g. export SEMGREP_RULES=p/mobsfscan) to enable."
        echo "- **semgrep**: skipped (set SEMGREP_RULES to enable; e.g. p/mobsfscan)" >> "$SUMMARY"
    fi
else
    echo -e "  ${YELLOW}[ - ]${NC} semgrep not available - skipped"
fi

echo ""
if $RAN_ANY; then
    echo "[*] Supplementary analyzer artifacts written under: $OUTPUT_DIR/"
    echo "    Summary: $SUMMARY"
else
    echo "[*] No supplementary analyzers were available; nothing to add."
    echo "    (Install apkleaks / mobsfscan / semgrep to enrich future scans.)"
fi
exit 0
