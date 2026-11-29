#!/usr/bin/env bash
# full-scan.sh - Full automated static scan: decompile + secrets + endpoints + firebase + vuln scan + protection map + Frida targets + report
# Usage: full-scan.sh [--deobf] [--install-deps] [--all-code] [--confirm-active-testing] [--allow-write-probes] <apk_file>
set -uo pipefail

# Optional argument arrays are expanded as ${ARR[@]+"${ARR[@]}"}. Bash before 4.4
# (3.2 is the macOS system Bash) treats "${ARR[@]}" on an empty array as an unset
# variable under `set -u` and aborts, which used to kill this script at step 2 with
# no options passed. The idiom keeps the per-element quoting of the plain form.
DEOBF_ARGS=()
INSTALL_DEPS=false
ALL_CODE=false
ACTIVE_TESTING_ARGS=()
APK_FILE=""
ORIGINAL_APK_FILE=""
STEP_ERRORS=()
SCAN_STARTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

require_arg_value() {
    local option="$1"
    local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"
        exit 1
    fi
}

select_decompile_output_dir() {
    local prefix="$1"
    local preferred

    for preferred in "$DECOMPILE_DIR/${prefix}-base" "$DECOMPILE_DIR/${prefix}-base-master" "$DECOMPILE_DIR/${prefix}-master"; do
        if [ -d "$preferred" ]; then
            printf '%s' "$preferred"
            return 0
        fi
    done

    # NOTE: the loop below runs in a pipeline subshell, so `return`/`exit` cannot
    # propagate to the function. Emit one newline-terminated path and let `head -1`
    # collapse to a single result (command substitution strips the trailing newline).
    find "$DECOMPILE_DIR" -maxdepth 1 -name "${prefix}-*" -type d 2>/dev/null | sort | while IFS= read -r candidate; do
        if [ "$prefix" = "apktool" ] && [ -f "$candidate/AndroidManifest.xml" ]; then
            printf '%s\n' "$candidate"
            break
        fi
        if [ "$prefix" = "jadx" ] && [ -d "$candidate/sources" ]; then
            printf '%s\n' "$candidate"
            break
        fi
    done | head -1
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --deobf)
            DEOBF_ARGS=(--deobf)
            shift
            ;;
        --install-deps)
            INSTALL_DEPS=true
            shift
            ;;
        --all-code)
            ALL_CODE=true
            shift
            ;;
        --confirm-active-testing)
            ACTIVE_TESTING_ARGS=(--confirm-active-testing)
            shift
            ;;
        --allow-write-probes)
            ACTIVE_TESTING_ARGS=(--confirm-active-testing --allow-write-probes)
            shift
            ;;
        --help|-h)
            echo "Usage: full-scan.sh [--deobf] [--install-deps] [--all-code] [--confirm-active-testing] [--allow-write-probes] <apk_file>"
            echo ""
            echo "Runs the complete Phase 1 automated scan:"
            echo "  1. Check (and optionally install) dependencies"
            echo "  2. Decompile APK with jadx + apktool"
            echo "  3. Audit the APK signing schemes and signer certificate"
            echo "  4. Scan for hardcoded secrets"
            echo "  5. Extract API endpoints"
            echo "  6. Firebase misconfiguration scan (if Firebase detected)"
            echo "  7. Run automated vulnerability scanner"
            echo "  8. Review native library binary hardening (NX/RELRO/canary)"
            echo "  9. Build a protection map (detection only)"
            echo " 10. Discover Frida target candidates (static, no bypass generation)"
            echo " 11. Generate initial findings report"
            echo ""
            echo "Options:"
            echo "  --deobf                   Enable deobfuscation in jadx"
            echo "  --install-deps            Auto-install missing dependencies"
            echo "  --all-code                Include third-party library code in pattern scans"
            echo "  --confirm-active-testing  Enable read-only Firebase HTTP validation"
            echo "  --allow-write-probes      Also authorize temporary Firebase writes and cleanup"
            exit 0
            ;;
        --output|-o)
            require_arg_value "$1" "${2:-}"
            echo "Error: full-scan.sh does not support --output yet"
            exit 1
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *)
            [ -z "$APK_FILE" ] || { echo "Unexpected argument: $1" >&2; exit 2; }
            APK_FILE="$1"; shift ;;
    esac
done

if [ -z "$APK_FILE" ]; then
    echo "Error: No APK file specified"
    echo "Usage: full-scan.sh [--deobf] [--install-deps] [--confirm-active-testing] <apk_file>"
    exit 1
fi

if [ ! -f "$APK_FILE" ]; then
    echo "Error: File not found: $APK_FILE"
    exit 1
fi
ORIGINAL_APK_FILE="$APK_FILE"

# Resolve script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILENAME=$(basename "$APK_FILE" | sed 's/\.[^.]*$//')

# --- WSL Performance Optimization ---
# WSL2 cross-filesystem I/O (/mnt/c/, /mnt/d/) is 10-100x slower than native Linux fs.
# If running on WSL with APK on Windows filesystem, auto-copy to /tmp/ and work there.
IS_WSL=false
WSL_OPTIMIZED=false
ORIGINAL_CWD="$(pwd)"
FINAL_OUTPUT_DIR=""

if grep -qi "microsoft" /proc/version 2>/dev/null; then
    IS_WSL=true
fi

cleanup_wsl_workdir() {
    if $WSL_OPTIMIZED && [ -n "${WSL_WORK_DIR:-}" ] && [ -d "${WSL_WORK_DIR:-}" ]; then
        rm -rf "$WSL_WORK_DIR"
    fi
}
trap cleanup_wsl_workdir EXIT

if $IS_WSL; then
    APK_REALPATH="$(realpath "$APK_FILE" 2>/dev/null || echo "$APK_FILE")"
    if [[ "$APK_REALPATH" == /mnt/[a-z]/* ]]; then
        WSL_WORK_DIR="$(mktemp -d -t android-pt-scan.XXXXXX)"
        echo "[*] WSL detected: APK is on Windows filesystem (slow I/O)"
        echo "    Copying APK to Linux filesystem for ~10x faster analysis..."
        cp "$APK_FILE" "$WSL_WORK_DIR/"
        APK_FILE="$WSL_WORK_DIR/$(basename "$APK_FILE")"
        WSL_OPTIMIZED=true
        FINAL_OUTPUT_DIR="${ORIGINAL_CWD}/scan-${FILENAME}-$(date +%Y%m%d-%H%M%S)"
        OUTPUT_DIR="$WSL_WORK_DIR/scan-${FILENAME}"
        echo "    Working directory: $WSL_WORK_DIR"
        echo ""
    fi
fi

if [ -z "$FINAL_OUTPUT_DIR" ]; then
    OUTPUT_DIR="./scan-${FILENAME}-$(date +%Y%m%d-%H%M%S)"
fi
FINDINGS_DIR="$OUTPUT_DIR/findings"

mkdir -p "$OUTPUT_DIR" "$FINDINGS_DIR"

echo "============================================"
echo "=== Android PT - Full Automated Scan ==="
echo "============================================"
echo ""
echo "Target: $APK_FILE"
echo "Output: $OUTPUT_DIR"
echo ""

# Step 1/11: Check dependencies
echo "============================================"
echo "=== Step 1/11: Dependency Check ==="
echo "============================================"
if $INSTALL_DEPS; then
    bash "$SCRIPT_DIR/check-deps.sh" --install || true
else
    if ! bash "$SCRIPT_DIR/check-deps.sh"; then
        echo ""
        echo "[!] Some dependencies may be missing. Continuing anyway..."
        echo "    Run with --install-deps to auto-install, or install manually."
        echo ""
    fi
fi
echo ""

# Step 2/11: Decompile
echo "============================================"
echo "=== Step 2/11: Decompilation ==="
echo "============================================"
DECOMPILE_DIR="$OUTPUT_DIR/decompiled"
DECOMPILE_STATUS=0
if bash "$SCRIPT_DIR/decompile.sh" ${DEOBF_ARGS[@]+"${DEOBF_ARGS[@]}"} --output "$DECOMPILE_DIR" "$APK_FILE"; then
    echo "[+] Decompilation completed"
else
    DECOMPILE_STATUS=$?
    echo "[!] Decompilation reported tool failures (exit $DECOMPILE_STATUS)"
    STEP_ERRORS+=("Decompilation")
fi
echo ""

# Determine source directories
JADX_DIR=""
APKTOOL_DIR=""
if [ -d "$DECOMPILE_DIR/jadx-output" ]; then
    JADX_DIR="$DECOMPILE_DIR/jadx-output"
    APKTOOL_DIR="$DECOMPILE_DIR/apktool-output"
else
    # XAPK: prefer base/master APK output instead of arbitrary split modules.
    JADX_DIR=$(select_decompile_output_dir "jadx" || true)
    APKTOOL_DIR=$(select_decompile_output_dir "apktool" || true)
fi

if [ -z "$JADX_DIR" ] && [ -z "$APKTOOL_DIR" ]; then
    echo "Error: No usable decompilation output found"
    exit 1
fi
APP_FRAMEWORK=$(sed -n 's/^Framework: //p' "$DECOMPILE_DIR/app-info.txt" 2>/dev/null | head -1)
APP_FRAMEWORK="${APP_FRAMEWORK:-unknown}"
if [ "$APP_FRAMEWORK" != "native" ]; then
    echo "[!] Framework $APP_FRAMEWORK requires a dedicated code review; Java-centric scan coverage is partial."
fi

# Validate decompilation output
JAVA_COUNT=0
if [ -n "$JADX_DIR" ] && [ -d "$JADX_DIR" ]; then
    JAVA_COUNT=$(find "$JADX_DIR" \( -name "*.java" -o -name "*.kt" \) 2>/dev/null | wc -l | tr -d ' ') || JAVA_COUNT=0
fi
if [ "${JAVA_COUNT:-0}" -eq 0 ]; then
    echo ""
    echo "[!] WARNING: jadx produced no source files. APK may be packed/encrypted."
    echo "    Static analysis results may be limited. Consider manual analysis."
    echo ""
fi

# Auto-detect app package for filtering
APP_PACKAGE=""
APP_PKG_ARGS=()
MANIFEST_FILE=""
# For bundles, use the same base/master module selected for source analysis.
# An arbitrary split manifest may carry a different package and silently scope
# every downstream scanner to the wrong namespace.
if [ -n "$APKTOOL_DIR" ] && [ -f "$APKTOOL_DIR/AndroidManifest.xml" ]; then
    MANIFEST_FILE="$APKTOOL_DIR/AndroidManifest.xml"
else
    MANIFEST_FILE=$(find "$DECOMPILE_DIR" -name "AndroidManifest.xml" -not -path '*/original/*' -print -quit 2>/dev/null || true)
fi
if [ -n "$MANIFEST_FILE" ] && [ -f "$MANIFEST_FILE" ]; then
    APP_PACKAGE=$(grep -o 'package="[^"]*"' "$MANIFEST_FILE" 2>/dev/null | head -1 | sed 's/package="\(.*\)"/\1/' || true)
    if [ -n "$APP_PACKAGE" ]; then
        if ! $ALL_CODE; then APP_PKG_ARGS=(--app-package "$APP_PACKAGE"); fi
        echo "[*] Detected app package: $APP_PACKAGE"
        if $ALL_CODE; then
            echo "    Scope: app and third-party code (--all-code)."
        else
            echo "    Scope: first-party code plus manifests/resources. Use --all-code for dependency review."
        fi
        echo ""
    fi
fi

# Quantify JADX reconstruction gaps and distinguish markers under the detected
# app package from everything outside that prefix. The latter is commonly library
# code, but the artifact deliberately avoids claiming package ownership.
DECOMPILATION_COVERAGE_STATUS="unavailable"
DECOMPILATION_FAILED_METHODS=0
DECOMPILATION_APP_FAILED_METHODS=0
DECOMPILATION_OUTSIDE_FAILED_METHODS=0
if [ -n "$JADX_DIR" ] && [ -d "$JADX_DIR" ] && command -v python3 >/dev/null 2>&1; then
    COVERAGE_ARGS=(
        --jadx-dir "$JADX_DIR"
        --app-package "$APP_PACKAGE"
        --decompile-status "$DECOMPILE_STATUS"
        --tool-status "$DECOMPILE_DIR/tool-status.tsv"
        --output "$OUTPUT_DIR/decompilation-coverage.json"
        --markdown "$OUTPUT_DIR/decompilation-coverage.md"
    )
    if [ -n "$APKTOOL_DIR" ] && [ -d "$APKTOOL_DIR" ]; then
        COVERAGE_ARGS+=(--apktool-dir "$APKTOOL_DIR")
    fi
    if python3 "$SCRIPT_DIR/lib/decompilation_coverage.py" "${COVERAGE_ARGS[@]}"; then
        read -r DECOMPILATION_COVERAGE_STATUS DECOMPILATION_FAILED_METHODS DECOMPILATION_APP_FAILED_METHODS DECOMPILATION_OUTSIDE_FAILED_METHODS < <(
            python3 - "$OUTPUT_DIR/decompilation-coverage.json" <<'PYEOF'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
c=d["counts"]
print(d["status"], c["failed_methods"], c["app_package_failed_methods"], c["outside_app_package_failed_methods"])
PYEOF
        )
        echo "[*] JADX coverage: $DECOMPILATION_COVERAGE_STATUS"
        echo "    Failed methods: $DECOMPILATION_FAILED_METHODS total; $DECOMPILATION_APP_FAILED_METHODS under app package; $DECOMPILATION_OUTSIDE_FAILED_METHODS outside."
        # jadx exits non-zero whenever any single method fails to reconstruct, which happens on
        # essentially every real app because of its dependencies. Treating that exit code as a
        # failed step made every real scan `partial` with no score, so the coverage signal
        # stopped distinguishing a broken decompilation from the normal case. The coverage
        # artifact is the better authority and it is already computed: no failure under the
        # detected app package, with sources actually produced, is not a partial assessment.
        if [ "$DECOMPILATION_APP_FAILED_METHODS" = "0" ] && [ "${JAVA_COUNT:-0}" -gt 0 ]; then
            RETAINED_STEP_ERRORS=()
            for step in ${STEP_ERRORS[@]+"${STEP_ERRORS[@]}"}; do
                [ "$step" = "Decompilation" ] || RETAINED_STEP_ERRORS+=("$step")
            done
            if [ ${#STEP_ERRORS[@]} -ne ${#RETAINED_STEP_ERRORS[@]} ]; then
                STEP_ERRORS=(${RETAINED_STEP_ERRORS[@]+"${RETAINED_STEP_ERRORS[@]}"})
                echo "    Every failed method is outside the app package, so decompilation of the"
                echo "    assessed code is complete; the decompiler's exit status is not treated as"
                echo "    a coverage gap. Library gaps remain recorded in decompilation-coverage.json."
            fi
        fi
        echo ""
    else
        echo "[!] Decompilation coverage analysis failed"
        STEP_ERRORS+=("Decompilation Coverage")
    fi
fi

# Step 3/11: APK signature and signer certificate. The signing schemes are not visible in
# decompiled output, so nothing else in the pipeline can report them.
echo ""
echo "============================================"
echo "=== Step 3/11: APK Signature ==="
echo "============================================"
bash "$SCRIPT_DIR/signature-scan.sh" "$APK_FILE" --output "$FINDINGS_DIR" --scan-dir "$DECOMPILE_DIR" 2>&1 | tee "$OUTPUT_DIR/signature-report.txt" || {
    echo "[!] Signature scan encountered errors"
    STEP_ERRORS+=("Signature Scan")
}
echo ""

# Step 4/11: Secret scan
echo ""
echo "============================================"
echo "=== Step 4/11: Secret Scan ==="
echo "============================================"
SOURCES_DIR=""
# Scan the whole jadx-output (sources AND resources), not just sources/, so secrets in
# resource files like res/values/strings.xml (a very common place for API keys) are
# covered. jadx-output has no smali, so this avoids the duplicate hits that scanning the
# full decompiled tree (jadx + apktool) would produce. SOURCES_DIR stays source-only for
# the AST analyzers.
SECRET_SCAN_DIR="$DECOMPILE_DIR"
if [ -n "$JADX_DIR" ]; then
    SOURCES_DIR="$JADX_DIR/sources"
    SECRET_SCAN_DIR="$JADX_DIR"
fi
bash "$SCRIPT_DIR/find-secrets.sh" "$SECRET_SCAN_DIR" --output "$FINDINGS_DIR" ${APP_PKG_ARGS[@]+"${APP_PKG_ARGS[@]}"} 2>&1 | tee "$OUTPUT_DIR/secrets-report.txt" || {
    echo "[!] Secret scan encountered errors"
    STEP_ERRORS+=("Secret Scan")
}
echo ""

# Step 5/11: Endpoint extraction
echo ""
echo "============================================"
echo "=== Step 5/11: Endpoint Extraction ==="
echo "============================================"
bash "$SCRIPT_DIR/extract-endpoints.sh" "$DECOMPILE_DIR" --output "$OUTPUT_DIR" 2>&1 | tee "$OUTPUT_DIR/endpoints-report.txt" || {
    echo "[!] Endpoint extraction encountered errors"
    STEP_ERRORS+=("Endpoint Extraction")
}
echo ""

# Step 6/11: Firebase scan (conditional)
echo ""
echo "============================================"
echo "=== Step 6/11: Firebase Scan ==="
echo "============================================"

# Check if Firebase is used (broad detection: native SDK, JS SDK, config files, URLs)
HAS_FIREBASE=false
if find "$DECOMPILE_DIR" -name "google-services.json" -print -quit 2>/dev/null | grep -q .; then
    HAS_FIREBASE=true
    echo "[*] Firebase detected via: google-services.json"
fi
if [ "$HAS_FIREBASE" = "false" ]; then
    # Check for Firebase URLs (firebaseio.com, firebaseapp.com) - search all files including JS bundles
    if grep -rq --include="*.java" --include="*.kt" --include="*.smali" --include="*.js" --include="*.json" --include="*.xml" \
        -E "(firebaseio\.com|firebaseapp\.com)" "$DECOMPILE_DIR" 2>/dev/null; then
        HAS_FIREBASE=true
        echo "[*] Firebase detected via: Firebase URLs in code/resources"
    fi
fi
if [ "$HAS_FIREBASE" = "false" ]; then
    # Check for Firebase native SDK classes
    if find "$DECOMPILE_DIR" -path "*/com/google/firebase" -type d -print -quit 2>/dev/null | grep -q .; then
        HAS_FIREBASE=true
        echo "[*] Firebase detected via: com.google.firebase SDK classes"
    fi
fi
if [ "$HAS_FIREBASE" = "false" ]; then
    # Check for Firebase JS SDK (@firebase/ imports in JS bundles or license files)
    if grep -rq --include="*.js" --include="*.txt" "@firebase/" "$DECOMPILE_DIR" 2>/dev/null; then
        HAS_FIREBASE=true
        echo "[*] Firebase detected via: @firebase/ JS SDK references"
    fi
fi

if [ "$HAS_FIREBASE" = "true" ]; then
    echo "[*] Firebase usage detected - running Firebase scanner"
    bash "$SCRIPT_DIR/firebase-scan.sh" "$DECOMPILE_DIR" --output "$FINDINGS_DIR" ${APP_PKG_ARGS[@]+"${APP_PKG_ARGS[@]}"} ${ACTIVE_TESTING_ARGS[@]+"${ACTIVE_TESTING_ARGS[@]}"} 2>&1 | tee "$OUTPUT_DIR/firebase-report.txt" || {
        echo "[!] Firebase scan encountered errors"
        STEP_ERRORS+=("Firebase Scan")
    }
else
    echo "[*] No Firebase usage detected - skipping Firebase scan"
fi
echo ""

# Step 7/11: Vulnerability scan
echo ""
echo "============================================"
echo "=== Step 7/11: Vulnerability Scan ==="
echo "============================================"
# Scan both jadx output (Java/Kotlin source) and apktool output (manifest, resources)
SCAN_TARGET="$JADX_DIR"
if [ -d "$APKTOOL_DIR" ]; then
    # Create a temporary combined view for scanning
    SCAN_TARGET="$DECOMPILE_DIR"
fi
bash "$SCRIPT_DIR/vuln-scan.sh" "$SCAN_TARGET" --output "$FINDINGS_DIR" ${APP_PKG_ARGS[@]+"${APP_PKG_ARGS[@]}"} 2>&1 | tee "$OUTPUT_DIR/vuln-report.txt" || {
    echo "[!] Vulnerability scan encountered errors"
    STEP_ERRORS+=("Vulnerability Scan")
}
echo ""

# Step 8/11: Native Library Hardening
echo ""
echo "============================================"
echo "=== Step 8/11: Native Library Hardening ==="
echo "============================================"
if find "$DECOMPILE_DIR" -type f -name "*.so" -print -quit 2>/dev/null | grep -q .; then
    bash "$SCRIPT_DIR/native-scan.sh" "$DECOMPILE_DIR" --output "$FINDINGS_DIR" 2>&1 | tee "$OUTPUT_DIR/native-hardening-report.txt" || {
        echo "[!] Native hardening scan encountered errors"
        STEP_ERRORS+=("Native Hardening")
    }
else
    echo "[*] No native .so libraries found - skipping native hardening scan"
fi
echo ""

# Step 9/11: Protection Mapping
echo ""
echo "============================================"
echo "=== Step 9/11: Protection Mapping ==="
echo "============================================"
bash "$SCRIPT_DIR/protection-map.sh" "$SCAN_TARGET" --output "$OUTPUT_DIR" ${APP_PKG_ARGS[@]+"${APP_PKG_ARGS[@]}"} 2>&1 | tee "$OUTPUT_DIR/protection-map-report.txt" || {
    echo "[!] Protection mapping encountered errors"
    STEP_ERRORS+=("Protection Mapping")
}
echo ""

# Step 10/11: Frida Target Discovery
echo ""
echo "============================================"
echo "=== Step 10/11: Frida Target Discovery ==="
echo "============================================"
bash "$SCRIPT_DIR/frida-targets.sh" "$SCAN_TARGET" --output "$OUTPUT_DIR" ${APP_PKG_ARGS[@]+"${APP_PKG_ARGS[@]}"} 2>&1 | tee "$OUTPUT_DIR/frida-targets-report.txt" || {
    echo "[!] Frida target discovery encountered errors"
    STEP_ERRORS+=("Frida Target Discovery")
}
echo ""

# Step 11/11: Normalize candidates, then generate the preliminary report. Only
# independently validated records affect the score.
echo ""
echo "============================================"
echo "=== Step 11/11: Report Generation ==="
echo "============================================"
# Supplementary tools are raw evidence for review. Run them before building the
# review queue and report so their artifacts are available in the same scan.
bash "$SCRIPT_DIR/supplementary-scan.sh" "$DECOMPILE_DIR" \
    --apk "$APK_FILE" --sources "${SOURCES_DIR:-$DECOMPILE_DIR}" --output "$OUTPUT_DIR" 2>&1 \
    | tee "$OUTPUT_DIR/supplementary-report.txt" || true
if ! bash "$SCRIPT_DIR/normalize-findings.sh" "$FINDINGS_DIR" > "$OUTPUT_DIR/findings-normalization.txt" 2>&1; then
    echo "[!] Finding normalization encountered errors"
    STEP_ERRORS+=("Finding Normalization")
fi
if [ -f "$FINDINGS_DIR/findings-index.json" ]; then
    if ! python3 "$SCRIPT_DIR/lib/assessment_plan.py" "$OUTPUT_DIR" > "$OUTPUT_DIR/assessment-plan-summary.txt" 2>&1; then
        echo "[!] Analysis queue / attack-chain planning failed"
        STEP_ERRORS+=("Assessment Planning")
    fi
fi
REPORT_COMPLETENESS_ARGS=()
if [ ${#STEP_ERRORS[@]} -gt 0 ] || [ "$APP_FRAMEWORK" != "native" ]; then REPORT_COMPLETENESS_ARGS=(--incomplete); fi
bash "$SCRIPT_DIR/generate-report.sh" "$FINDINGS_DIR" --scan-dir "$OUTPUT_DIR" --include-candidates ${REPORT_COMPLETENESS_ARGS[@]+"${REPORT_COMPLETENESS_ARGS[@]}"} --output "$OUTPUT_DIR/assessment-report.md" || {
    echo "[!] Report generation encountered errors"
    STEP_ERRORS+=("Report Generation")
}
echo ""

# Final summary with categories
echo ""
echo "============================================"
echo "=== Full Scan Complete ==="
echo "============================================"
echo ""

if [ ${#STEP_ERRORS[@]} -gt 0 ]; then
    echo "[!] Completed with warnings in the following step(s):"
    for step in ${STEP_ERRORS[@]+"${STEP_ERRORS[@]}"}; do
        echo "    - $step"
    done
else
    echo "[+] All 11 steps completed successfully"
fi

# Count findings by type
VULN_FINDINGS=$(find "$FINDINGS_DIR" -name "*.md" ! -name "*-firebase-*" ! -name "secrets-findings.md" 2>/dev/null | wc -l | tr -d ' ') || VULN_FINDINGS=0
SECRET_FINDINGS=0
if [ -f "$FINDINGS_DIR/secrets-findings.md" ]; then
    SECRET_FINDINGS=$(grep -c '^## ' "$FINDINGS_DIR/secrets-findings.md" 2>/dev/null) || SECRET_FINDINGS=0
fi
FIREBASE_FINDINGS=0
if [ -d "$FINDINGS_DIR" ]; then
    FIREBASE_FINDINGS=$(find "$FINDINGS_DIR" -name "*-firebase-*.md" 2>/dev/null | wc -l | tr -d ' ') || FIREBASE_FINDINGS=0
fi
ENDPOINT_URLS=0
if [ -f "$OUTPUT_DIR/endpoints.json" ]; then
    ENDPOINT_URLS=$(grep -o '"unique_url_count":[[:space:]]*[0-9]*' "$OUTPUT_DIR/endpoints.json" 2>/dev/null | sed 's/.*:[[:space:]]*//' | head -1) || ENDPOINT_URLS=0
fi
[ -n "$ENDPOINT_URLS" ] || ENDPOINT_URLS=0

VALIDATED_FINDINGS=0
PENDING_FINDINGS=0
INFORMATIONAL_FINDINGS=0
if [ -f "$FINDINGS_DIR/findings-index.json" ] && command -v python3 >/dev/null 2>&1; then
    read -r VALIDATED_FINDINGS PENDING_FINDINGS INFORMATIONAL_FINDINGS < <(python3 - "$FINDINGS_DIR/findings-index.json" <<'PYEOF'
import json, sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
items=d.get("findings", [])
print(sum(x.get("validation_status")=="validated" for x in items),
      sum(x.get("validation_status") in {"candidate", "needs_dynamic"} for x in items),
      sum(x.get("validation_status")=="informational" for x in items))
PYEOF
)
fi
if [ ${#STEP_ERRORS[@]} -gt 0 ] || [ "$APP_FRAMEWORK" != "native" ]; then SCAN_STATUS="partial"; else SCAN_STATUS="complete"; fi

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

echo ""
echo "Findings summary:"
echo "  Vulnerability candidates: $VULN_FINDINGS"
echo "  Secret candidates:        $SECRET_FINDINGS"
echo "  Firebase candidates:      $FIREBASE_FINDINGS"
echo "  Endpoint URLs:   $ENDPOINT_URLS"

cat > "$OUTPUT_DIR/scan-summary.json" << EOF
{
  "scan_date": "$(date '+%Y-%m-%d %H:%M:%S')",
  "started_at": "$SCAN_STARTED_AT",
  "completed_at": "$(date -u '+%Y-%m-%dT%H:%M:%SZ')",
  "status": "$SCAN_STATUS",
  "target": "$(json_escape "$ORIGINAL_APK_FILE")",
  "working_target": "$(json_escape "$APK_FILE")",
  "app_package": "$(json_escape "${APP_PACKAGE:-}")",
  "framework": "$(json_escape "$APP_FRAMEWORK")",
  "has_firebase": $HAS_FIREBASE,
  "vulnerability_findings": $VULN_FINDINGS,
  "secret_findings": $SECRET_FINDINGS,
  "firebase_findings": $FIREBASE_FINDINGS,
  "endpoint_unique_urls": $ENDPOINT_URLS,
  "validated_findings": $VALIDATED_FINDINGS,
  "pending_findings": $PENDING_FINDINGS,
  "informational_findings": $INFORMATIONAL_FINDINGS,
  "step_errors": [$(printf '%s\n' ${STEP_ERRORS[@]+"${STEP_ERRORS[@]}"} | awk 'BEGIN{first=1} NF{gsub(/\\/,"\\\\");gsub(/"/,"\\\"");printf "%s\"%s\"",first?"":",",$0;first=0}')],
  "decompilation_coverage": {
    "status": "$DECOMPILATION_COVERAGE_STATUS",
    "failed_methods": $DECOMPILATION_FAILED_METHODS,
    "app_package_failed_methods": $DECOMPILATION_APP_FAILED_METHODS,
    "outside_app_package_failed_methods": $DECOMPILATION_OUTSIDE_FAILED_METHODS
  },
  "tool_versions": {
    "java": "$(java -version 2>&1 | head -1 | sed 's/"/\\"/g' || true)",
    "jadx": "$(jadx --version 2>/dev/null | head -1 | sed 's/"/\\"/g' || true)",
    "apktool": "$(apktool --version 2>/dev/null | head -1 | sed 's/"/\\"/g' || true)"
  },
  "artifacts": {
    "report": "assessment-report.md",
    "findings_dir": "findings",
    "endpoints_json": "endpoints.json",
    "protection_map_json": "protection-map.json",
    "frida_targets_json": "frida-targets.json",
    "analysis_queue_json": "analysis-queue.json",
    "attack_chains_json": "attack-chains.json",
    "decompilation_coverage_json": "decompilation-coverage.json",
    "decompilation_tool_status": "decompiled/tool-status.tsv",
    "findings_index_json": "findings/findings-index.json",
    "library_inventory_json": "findings/library-inventory.json"
  }
}
EOF

echo ""
echo "Results saved to: $OUTPUT_DIR/"
echo ""
echo "Key output files:"
echo "  $OUTPUT_DIR/assessment-report.md  - Findings report"
echo "  $OUTPUT_DIR/signature-report.txt  - APK signing schemes and signer certificate"
echo "  $OUTPUT_DIR/secrets-report.txt    - Hardcoded secrets"
echo "  $OUTPUT_DIR/endpoints-report.txt  - API endpoints"
echo "  $OUTPUT_DIR/endpoints.json        - API endpoints (JSON)"
if [ "$HAS_FIREBASE" = "true" ]; then
    echo "  $OUTPUT_DIR/firebase-report.txt   - Firebase scan results"
fi
echo "  $OUTPUT_DIR/vuln-report.txt       - Vulnerability scan results"
echo "  $OUTPUT_DIR/protection-map.md     - Protection mapping"
echo "  $OUTPUT_DIR/protection-map.json   - Protection mapping (JSON)"
echo "  $OUTPUT_DIR/frida-targets.md      - Frida target candidates (static)"
echo "  $OUTPUT_DIR/frida-targets.json    - Frida target candidates (JSON)"
echo "  $OUTPUT_DIR/analysis-queue.json   - Source-linked review tasks and strategic surfaces"
echo "  $OUTPUT_DIR/attack-chains.json    - Chain hypotheses and validation state"
echo "  $OUTPUT_DIR/decompilation-coverage.md/json - JADX reconstruction coverage"
echo "  $OUTPUT_DIR/decompiled/tool-logs/ - Complete jadx/apktool logs"
echo "  $FINDINGS_DIR/library-inventory.json - Third-party libraries and versions (not screened)"
echo "  $OUTPUT_DIR/scan-summary.json     - Scan summary (JSON)"
echo "  $FINDINGS_DIR/                    - Individual finding files"
# --- WSL: Copy results back to original location ---
if $WSL_OPTIMIZED && [ -n "$FINAL_OUTPUT_DIR" ]; then
    echo ""
    echo "[*] WSL: Copying results back to Windows filesystem..."
    mkdir -p "$FINAL_OUTPUT_DIR"
    # `cp -a SRC/.` copies hidden files too and preserves attributes, unlike SRC/*.
    if cp -a "$OUTPUT_DIR/." "$FINAL_OUTPUT_DIR/" 2>/dev/null; then
        # Clean up temp working directory only after a verified copy.
        rm -rf "$WSL_WORK_DIR"
        OUTPUT_DIR="$FINAL_OUTPUT_DIR"
        FINDINGS_DIR="$OUTPUT_DIR/findings"
        echo "    Results saved to: $OUTPUT_DIR/"
    else
        echo "    [!] Failed to copy results to $FINAL_OUTPUT_DIR"
        echo "    [!] Results preserved in temp working dir to avoid data loss:"
        echo "        $OUTPUT_DIR"
        echo "    [!] Copy them manually before the directory is cleaned up."
        # Disable the EXIT-trap cleanup so the only copy of the results survives.
        WSL_OPTIMIZED=false
    fi
fi

echo ""
echo "Next steps:"
echo "  1. Review the assessment report"
echo "  2. Manually verify suspected findings"
echo "  3. Proceed to Phase 2 (Protection Mechanism Identification)"
echo "  4. Request Frida bypass generation explicitly when dynamic analysis is needed"
