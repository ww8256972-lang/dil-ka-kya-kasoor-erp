#!/usr/bin/env bash
# signature-scan.sh - Audit the APK signing schemes and the signer certificate
# Usage: signature-scan.sh <apk_file> [--output findings/] [--min-sdk N] [--scan-dir DIR]
#
# Which signature schemes an APK carries is invisible in its decompiled output, so a scan
# that only reads decompiled sources never reports it. A v1-only APK is vulnerable to Janus
# (CVE-2017-13156), and the signer certificate says whether a release build went out signed
# with the Android debug key. Read-only: it never modifies the APK.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

APK_FILE="${1:-}"
OUTPUT_DIR=""
MIN_SDK=""
SCAN_DIR=""
shift || true

while [[ $# -gt 0 ]]; do
    case $1 in
        --output|-o)
            android_pt_require_value "$1" "${2:-}" || exit 1
            OUTPUT_DIR="$2"; shift 2 ;;
        --min-sdk)
            android_pt_require_value "$1" "${2:-}" || exit 1
            MIN_SDK="$2"; shift 2 ;;
        --scan-dir)
            android_pt_require_value "$1" "${2:-}" || exit 1
            SCAN_DIR="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: signature-scan.sh <apk_file> [--output findings/] [--min-sdk N] [--scan-dir DIR]"
            echo ""
            echo "  --output     Write finding Markdown files here"
            echo "  --min-sdk    minSdkVersion, used to scope the Janus finding to the affected range"
            echo "  --scan-dir   A scan directory to read minSdkVersion from when --min-sdk is omitted"
            exit 0 ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$APK_FILE" ]; then
    echo "Error: No APK file specified" >&2
    echo "Usage: signature-scan.sh <apk_file> [--output findings/] [--min-sdk N]" >&2
    exit 1
fi
if [ ! -f "$APK_FILE" ]; then
    echo "Error: File not found: $APK_FILE" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required for signature analysis" >&2
    exit 1
fi
[ -z "$OUTPUT_DIR" ] || mkdir -p "$OUTPUT_DIR"

RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

FINDING_NUM=0
CRITICAL=0
HIGH=0
MEDIUM=0
LOW=0
INFO=0

# minSdkVersion scopes the Janus finding: the prepended-DEX behaviour only exists on API
# 21-26. apktool moves <uses-sdk> into apktool.yml, so read both as decompile.sh does.
if [ -z "$MIN_SDK" ] && [ -n "$SCAN_DIR" ] && [ -d "$SCAN_DIR" ]; then
    MANIFEST=$(find "$SCAN_DIR" -name 'AndroidManifest.xml' -not -path '*/original/*' -print -quit 2>/dev/null || true)
    if [ -n "$MANIFEST" ]; then
        MIN_SDK=$(grep -o 'android:minSdkVersion="[0-9]*"' "$MANIFEST" 2>/dev/null | grep -o '[0-9]*' | head -1 || true)
    fi
    if [ -z "$MIN_SDK" ]; then
        APKTOOL_YML=$(find "$SCAN_DIR" -name 'apktool.yml' -print -quit 2>/dev/null || true)
        if [ -n "$APKTOOL_YML" ]; then
            MIN_SDK=$(grep -o "minSdkVersion:[[:space:]]*['\"]*[0-9]*" "$APKTOOL_YML" 2>/dev/null | grep -o '[0-9]*' | head -1 || true)
        fi
    fi
fi

echo "=== Android PT - APK Signature Scan ==="
echo "Target: $APK_FILE"
[ -z "$MIN_SDK" ] || echo "minSdkVersion: $MIN_SDK"
if command -v apksigner >/dev/null 2>&1; then
    echo "Scheme verification: apksigner (authoritative)"
else
    echo "Scheme verification: APK Signing Block parse (install Android SDK build-tools for apksigner)"
fi
if ! command -v keytool >/dev/null 2>&1; then
    echo -e "${YELLOW}[~]${NC} keytool not found; the signer certificate cannot be read"
fi
echo ""

AUDIT_ARGS=(--apk "$APK_FILE")
[ -z "$MIN_SDK" ] || AUDIT_ARGS+=(--min-sdk "$MIN_SDK")

AUDIT_TSV=$(mktemp)
trap 'rm -f "$AUDIT_TSV"' EXIT
if ! python3 "$SCRIPT_DIR/lib/apk_signature.py" "${AUDIT_ARGS[@]}" > "$AUDIT_TSV"; then
    echo -e "${RED}[!]${NC} Signature analysis failed" >&2
    exit 1
fi

while IFS=$'\t' read -r sev title masvs conf expl status desc evid remed; do
    [ -n "$title" ] || continue
    # Decode the embedded-newline separator the analyser emits.
    android_pt_report_finding "$sev" "$title" "$masvs" "$conf" "$expl" "$status" \
        "${desc//$'\x1f'/$'\n'}" "${evid//$'\x1f'/$'\n'}" "${remed//$'\x1f'/$'\n'}"
done < "$AUDIT_TSV"

echo "=============================="
echo "=== Signature Scan Complete ==="
echo "=============================="
echo ""
echo "Scanner candidate summary (requires independent validation):"
echo -e "  ${RED}Critical: $CRITICAL${NC}"
echo -e "  ${RED}High:     $HIGH${NC}"
echo -e "  ${YELLOW}Medium:   $MEDIUM${NC}"
echo -e "  ${YELLOW}Low:      $LOW${NC}"
echo -e "  ${CYAN}Info:     $INFO${NC}"
echo "  Total:    $FINDING_NUM"
if [ -n "$OUTPUT_DIR" ]; then
    echo ""
    echo -e "${GREEN}Finding files written to: $OUTPUT_DIR/${NC}"
fi
echo ""
echo "A signing-scheme or certificate fact is structural, so verify the structure rather than"
echo "looking for a pattern false positive: confirm the artifact is the one distributed to"
echo "users before reporting anything about how it was signed."
