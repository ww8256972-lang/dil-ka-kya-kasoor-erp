#!/usr/bin/env bash
# frida-targets.sh - Discover code-derived Frida hook candidates without generating bypass scripts
# Usage: frida-targets.sh <decompiled_directory> [--output DIR] [--app-package com.example.app]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SOURCE_DIR="${1:-.}"
OUTPUT_DIR=""
APP_PACKAGE=""
shift || true

require_arg_value() {
    local option="$1"
    local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"
        exit 1
    fi
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --output|-o)
            require_arg_value "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --app-package|-p)
            require_arg_value "$1" "${2:-}"
            APP_PACKAGE="$2"
            shift 2
            ;;
        --help|-h)
            echo "Usage: frida-targets.sh <decompiled_directory> [--output DIR] [--app-package pkg]"
            echo ""
            echo "Discovers candidate classes/methods for targeted Frida work from real decompiled code."
            echo "This script does not generate bypass scripts."
            exit 0
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: frida-targets.sh <decompiled_directory> [--output DIR] [--app-package pkg]"
    exit 1
fi

GREEN='\033[0;32m'
NC='\033[0m'

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
fi

APP_PACKAGE_PATH=""
APP_PACKAGE_SCOPE_REGEX=""
if [ -n "$APP_PACKAGE" ]; then
    APP_PACKAGE_PATH=$(echo "$APP_PACKAGE" | tr '.' '/')
    APP_PACKAGE_SCOPE_REGEX="(^|/)${APP_PACKAGE_PATH}/"
fi

TARGET_COUNT=0
JSON_ITEMS=""
TARGETS_MD=""

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

json_array_from_lines() {
    # Build a JSON string array from stdin lines. Escapes backslash, quote, tab
    # and CR, then strips any remaining control characters so the output stays
    # valid JSON even for smali / minified JS containing literal control bytes.
    awk '
        BEGIN { first=1 }
        {
            gsub(/\\/,"\\\\");
            gsub(/"/,"\\\"");
            gsub(/\t/,"\\t");
            gsub(/\r/,"\\r");
            gsub(/[[:cntrl:]]/," ");
            printf "%s      \"%s\"", first ? "" : ",\n", $0;
            first=0
        }
        END { if (first) printf "      \"\""; printf "\n" }
    '
}

class_from_path() {
    local path="$1"
    local rel="$path"

    rel="${rel#"$SOURCE_DIR"/}"
    # Full scans pass the decompilation root, not jadx-output/sources itself.
    # Strip the JADX container before deriving a Java class name.
    rel="${rel#jadx-output/}"
    if [[ "$rel" == jadx-*/sources/* ]]; then
        rel="${rel#*/}"
    fi
    rel="${rel#sources/}"
    rel="${rel#java/}"
    rel="${rel#kotlin/}"

    case "$rel" in
        *.java|*.kt)
            # Decompiled paths can be rewritten by tools. The source package is
            # a stronger hint than its containing directory when available.
            local declared_package
            declared_package=$(sed -nE 's/^[[:space:]]*package[[:space:]]+([A-Za-z_$][A-Za-z0-9_.$]*)[[:space:]]*;?.*/\1/p' "$path" | head -1)
            if [ -n "$declared_package" ]; then
                printf '%s.%s\n' "$declared_package" "${path##*/}" | sed -E 's/\.(java|kt)$//'
            else
                rel="${rel%.*}"
                rel="${rel//\//.}"
                printf '%s\n' "$rel"
            fi
            ;;
        *.smali)
            local klass
            klass=$(grep -m1 '^\.class ' "$path" 2>/dev/null | sed -n 's/.* L\(.*\);/\1/p' | tr '/' '.' || true)
            [ -n "$klass" ] && printf '%s\n' "$klass" || printf '%s\n' "${rel%.*}"
            ;;
        *)
            printf '%s\n' "$rel"
            ;;
    esac
}

method_hints_from_results() {
    local results="$1"
    local hints=""

    while IFS= read -r line; do
        [ -n "$line" ] || continue
        local code hint
        code="${line#*:*:}"
        hint=$(printf '%s' "$code" | sed -nE 's/.*[[:space:]]([A-Za-z_$][A-Za-z0-9_$]*)[[:space:]]*\(.*/\1/p' | head -1)
        if [ -n "$hint" ]; then
            hints="${hints:+$hints
}$hint"
        fi
    done <<< "$results"

    if [ -n "$hints" ]; then
        printf '%s' "$hints" | sort -u | head -10
    fi
}

search_pattern() {
    local includes="$1"
    local pattern="$2"
    local results

    # Intentional word splitting for grep include flags.
    local include_args=()
    read -r -a include_args <<< "$includes"
    if [ -n "$APP_PACKAGE_PATH" ]; then
        # Filter before truncation so dependency hits cannot consume the result
        # budget. Directory boundaries avoid matching sibling prefixes such as
        # com/exampleevil when the requested package is com/example.
        results=$(grep -rn "${include_args[@]}" -iE "$pattern" "$SOURCE_DIR" 2>/dev/null \
            | grep -E "$APP_PACKAGE_SCOPE_REGEX" | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -50 || true)
    else
        results=$(grep -rn "${include_args[@]}" -iE "$pattern" "$SOURCE_DIR" 2>/dev/null \
            | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -50 || true)
    fi
    printf '%s' "$results"
}

record_target() {
    local key="$1"
    local title="$2"
    local masvs="$3"
    local category="$4"
    local confidence="$5"
    local trace_hint="$6"
    local includes="$7"
    local pattern="$8"
    local notes="$9"

    local results
    results=$(search_pattern "$includes" "$pattern")
    if [ -z "$results" ]; then
        return 0
    fi

    TARGET_COUNT=$((TARGET_COUNT + 1))
    local hit_count classes methods
    hit_count=$(printf '%s\n' "$results" | wc -l | tr -d ' ')
    classes=$(printf '%s\n' "$results" | cut -d: -f1 | sort -u | head -10 | while IFS= read -r f; do class_from_path "$f"; done | sort -u)
    methods=$(method_hints_from_results "$results")

    echo -e "${GREEN}[TARGET]${NC} $title ($hit_count hit(s)) - $masvs [$confidence]"
    printf '%s\n' "$results" | head -10 | while IFS= read -r line; do
        echo "  $line"
    done
    echo ""

    TARGETS_MD="${TARGETS_MD}
## $title

**Type**: Frida Target Candidate
**Category**: $category
**MASVS Control**: $masvs
**Confidence**: $confidence
**Status**: Candidate - requires analyst review before hook generation

### Candidate Classes
\`\`\`
${classes:-N/A}
\`\`\`

### Candidate Methods / Symbols
\`\`\`
${methods:-N/A}
\`\`\`

### Evidence
\`\`\`
$(printf '%s\n' "$results" | head -15)
\`\`\`

### Suggested Dynamic Trace
\`\`\`
$trace_hint
\`\`\`

### Notes
$notes
"

    JSON_ITEMS="${JSON_ITEMS}${JSON_ITEMS:+,}
  {
    \"key\": \"$(json_escape "$key")\",
    \"title\": \"$(json_escape "$title")\",
    \"type\": \"frida-target-candidate\",
    \"category\": \"$(json_escape "$category")\",
    \"masvs_control\": \"$(json_escape "$masvs")\",
    \"confidence\": \"$(json_escape "$confidence")\",
    \"status\": \"candidate-requires-review\",
    \"trace_hint\": \"$(json_escape "$trace_hint")\",
    \"notes\": \"$(json_escape "$notes")\",
    \"candidate_classes\": [
$(printf '%s\n' "$classes" | json_array_from_lines)
    ],
    \"candidate_methods\": [
$(printf '%s\n' "$methods" | json_array_from_lines)
    ],
    \"evidence\": [
$(printf '%s\n' "$results" | head -15 | json_array_from_lines)
    ]
  }"
}

echo "=== Android PT - Frida Target Discovery ==="
echo "Scanning: $SOURCE_DIR"
if [ -n "$APP_PACKAGE" ]; then
    echo "App package: $APP_PACKAGE"
fi
echo "Mode: static discovery only - no bypass scripts generated"
echo ""

JAVA_KT_SMALI="--include=*.java --include=*.kt --include=*.smali"
ALL_CODE="--include=*.java --include=*.kt --include=*.smali --include=*.c --include=*.cpp --include=*.cc --include=*.h --include=*.hpp"

record_target \
    "tls-trust-review" \
    "TLS Trust / Pinning Review Surface" \
    "MASVS-NETWORK-2" \
    "network" \
    "HIGH" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*certificate*/isu' -j '*!*trust*/isu'" \
    "$JAVA_KT_SMALI --include=*.xml" \
    "CertificatePinner|checkServerTrusted|TrustManager|X509TrustManager|TrustKit|pin-set|sha256/|HostnameVerifier|onReceivedSslError|SslErrorHandler" \
    "Use these locations to understand the app-specific trust path before requesting any bypass script."

record_target \
    "root-detection" \
    "Root / Device Compromise Detection" \
    "MASVS-RESILIENCE-1" \
    "resilience" \
    "HIGH" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*root*/isu' -j '*!*integrity*/isu'" \
    "$JAVA_KT_SMALI" \
    "RootBeer|isRooted|isDeviceRooted|detectRoot|/system/xbin/su|/system/bin/su|magisk|test-keys|which su|busybox|ro\\.debuggable|ro\\.secure" \
    "Review whether checks are Java-only, native-assisted, or server-backed before hook planning."

record_target \
    "play-integrity" \
    "Play Integrity / Attestation Flow" \
    "MASVS-RESILIENCE-1" \
    "resilience" \
    "HIGH" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*Integrity*/isu' -j '*!*Token*/isu'" \
    "$JAVA_KT_SMALI" \
    "PlayIntegrityManager|IntegrityTokenRequest|IntegrityTokenResponse|requestIntegrityToken|deviceRecognitionVerdict|appRecognitionVerdict|MEETS_(BASIC|DEVICE|STRONG)_INTEGRITY" \
    "Treat Play Integrity as server-backed unless code proves otherwise; runtime hooks alone may not demonstrate impact."

record_target \
    "anti-debug" \
    "Anti-Debugging Checks" \
    "MASVS-RESILIENCE-4" \
    "resilience" \
    "HIGH" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*debug*/isu' -i 'ptrace'" \
    "$ALL_CODE" \
    "isDebuggerConnected|waitingForDebugger|Debug\\.isDebuggerConnected|TracerPid|ptrace|syscall\\s*\\(.*ptrace|prctl\\s*\\(" \
    "Correlate Java and native checks; native ptrace checks often need native Interceptor analysis."

record_target \
    "anti-frida" \
    "Anti-Frida / Anti-Hooking Checks" \
    "MASVS-RESILIENCE-4" \
    "resilience" \
    "HIGH" \
    "frida-trace -U -f <package> --runtime=v8 -i 'open*' -i 'read*' -i 'strstr' -i 'strcmp'" \
    "$ALL_CODE" \
    "frida|27042|27043|gmain|gdbus|gum-js-loop|/proc/self/maps|/proc/self/fd|D-BUS|dbus|LIBFRIDA|frida-agent|frida-server|(^|[^A-Za-z])xposed|lsposed|substrate|zygisk" \
    "These indicators identify detection surfaces only. Generate bypass hooks only after reviewing the exact implementation."

record_target \
    "integrity-check" \
    "App Integrity / Anti-Tampering Checks" \
    "MASVS-RESILIENCE-2" \
    "resilience" \
    "MEDIUM" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*sign*/isu' -j '*!*checksum*/isu'" \
    "$JAVA_KT_SMALI" \
    "GET_SIGNING_CERTIFICATES|GET_SIGNATURES|SigningInfo|verify(Signature|Apk|Package)|check(Signature|Integrity)|apkDigest|classes\\.dex.{0,80}(MessageDigest|CRC32|checksum)|(MessageDigest|CRC32|checksum).{0,80}classes\\.dex|getPackageInfo[[:space:]]*\\([^)]*(GET_SIGNING_CERTIFICATES|GET_SIGNATURES)" \
    "Identify whether integrity checks gate sensitive flows or only telemetry before prioritizing hooks."

record_target \
    "biometric" \
    "Biometric / Local Authentication Flow" \
    "MASVS-AUTH-2" \
    "authentication" \
    "MEDIUM" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*Biometric*/isu' -j '*!*Fingerprint*/isu'" \
    "$JAVA_KT_SMALI" \
    "BiometricPrompt|FingerprintManager|CryptoObject|AuthenticationCallback|onAuthenticationSucceeded|onAuthenticationFailed|authenticate\\s*\\(" \
    "Check whether authentication is CryptoObject-bound or callback-only before considering runtime validation."

record_target \
    "webview" \
    "WebView Runtime Attack Surface" \
    "MASVS-PLATFORM-2" \
    "platform" \
    "MEDIUM" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*WebView*/isu' -j '*!*loadUrl*/isu'" \
    "$JAVA_KT_SMALI" \
    "addJavascriptInterface|setJavaScriptEnabled|loadUrl\\s*\\(|evaluateJavascript|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|onReceivedSslError" \
    "Useful for dynamic validation of static WebView findings and runtime URL/source inspection."

record_target \
    "crypto" \
    "Crypto / Key Material Runtime Surface" \
    "MASVS-CRYPTO-1" \
    "crypto" \
    "MEDIUM" \
    "frida-trace -U -f <package> --runtime=v8 -j '*!*Cipher*/isu' -j '*!*Key*/isu'" \
    "$JAVA_KT_SMALI" \
    "Cipher\\.getInstance|SecretKeySpec|IvParameterSpec|KeyStore|getKey\\(|Mac\\.getInstance|MessageDigest\\.getInstance|SecureRandom" \
    "Trace only under authorization; avoid dumping secrets unless explicitly in scope."

echo "=============================="
echo "=== Target Discovery Complete ==="
echo "=============================="
echo "Targets: $TARGET_COUNT"

if [ -n "$OUTPUT_DIR" ]; then
    cat > "$OUTPUT_DIR/frida-targets.md" << EOF
# Frida Target Candidates

**Generated**: $(date '+%Y-%m-%d %H:%M:%S')
**Source**: $SOURCE_DIR
**App Package Filter**: ${APP_PACKAGE:-N/A}

This file lists code-derived target candidates for analyst review. It does not contain or generate bypass scripts.

$TARGETS_MD
EOF

    cat > "$OUTPUT_DIR/frida-targets.json" << EOF
{
  "generated": "$(date '+%Y-%m-%d %H:%M:%S')",
  "source": "$(json_escape "$SOURCE_DIR")",
  "app_package": "$(json_escape "${APP_PACKAGE:-}")",
  "count": $TARGET_COUNT,
  "targets": [
$JSON_ITEMS
  ]
}
EOF

    if command -v python3 >/dev/null 2>&1; then
        python3 "$SCRIPT_DIR/lib/enrich_frida_targets.py" "$OUTPUT_DIR/frida-targets.json" --source-dir "$SOURCE_DIR" || \
            echo "[!] Could not enrich Frida target sites; raw candidates remain available" >&2
    fi

    echo "Output:"
    echo "  $OUTPUT_DIR/frida-targets.md"
    echo "  $OUTPUT_DIR/frida-targets.json"
fi
