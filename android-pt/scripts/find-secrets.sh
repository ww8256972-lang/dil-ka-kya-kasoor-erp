#!/usr/bin/env bash
# find-secrets.sh - Search decompiled source for hardcoded secrets and embedded key material.
# Weak crypto algorithms, WebView settings and manifest flags belong to vuln-scan.sh: matching
# them here too produced a second, weaker record of the same finding.
# Usage: find-secrets.sh <source_directory> [--app-package com.example.app] [--no-filter] [--output DIR]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RED='\033[0;31m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

SOURCE_DIR="${1:-.}"
APP_PACKAGE=""
OUTPUT_DIR=""
NO_FILTER=false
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
        --app-package|-p)
            require_arg_value "$1" "${2:-}"
            APP_PACKAGE="$2"
            shift 2
            ;;
        --output|-o)
            require_arg_value "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --no-filter)
            NO_FILTER=true
            shift
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: find-secrets.sh <decompiled_source_directory> [--app-package pkg] [--no-filter] [--output DIR]"
    exit 1
fi

# Auto-detect app package from manifest if not specified
if [ -z "$APP_PACKAGE" ]; then
    MANIFEST_DETECT=$(find "$SOURCE_DIR" -name "AndroidManifest.xml" -not -path '*/original/*' -print -quit 2>/dev/null || true)
    if [ -z "$MANIFEST_DETECT" ]; then
        # Check parent directory (sources/ -> jadx-output/ -> decompiled/)
        MANIFEST_DETECT=$(find "$(dirname "$SOURCE_DIR")" -name "AndroidManifest.xml" -not -path '*/original/*' -print -quit 2>/dev/null || true)
    fi
    if [ -n "$MANIFEST_DETECT" ] && [ -f "$MANIFEST_DETECT" ]; then
        APP_PACKAGE=$(grep -o 'package="[^"]*"' "$MANIFEST_DETECT" 2>/dev/null | head -1 | sed 's/package="\(.*\)"/\1/' || true)
    fi
fi

# Convert package to path for filtering
APP_PACKAGE_PATH=""
APP_PACKAGE_SCOPE_REGEX=""
if [ -n "$APP_PACKAGE" ] && ! $NO_FILTER; then
    APP_PACKAGE_PATH=$(echo "$APP_PACKAGE" | tr '.' '/')
    APP_PACKAGE_SCOPE_REGEX="(^|/)${APP_PACKAGE_PATH}/"
fi

echo "=== Android PT - Secret Scanner ==="
echo "Scanning: $SOURCE_DIR"
if [ -n "$APP_PACKAGE" ]; then
    echo "App package: $APP_PACKAGE"
    if [ -n "$APP_PACKAGE_PATH" ]; then
        echo "Filter: app-code only (use --no-filter for all code)"
    fi
fi
if [ -n "$OUTPUT_DIR" ]; then
    echo "Output directory: $OUTPUT_DIR"
fi
echo ""

# Initialize output file if specified
if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
    {
        echo "# Secret Scanner Findings"
        echo ""
        echo "**Scan date**: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "**Source**: $SOURCE_DIR"
        echo ""
    } > "$OUTPUT_DIR/secrets-findings.md"
fi

# Use temp files for counting since subshells can't update parent vars
FINDINGS_FILE=$(mktemp)
echo "0" > "$FINDINGS_FILE"
CRITICAL_FILE=$(mktemp); echo "0" > "$CRITICAL_FILE"
HIGH_FILE=$(mktemp); echo "0" > "$HIGH_FILE"
MEDIUM_FILE=$(mktemp); echo "0" > "$MEDIUM_FILE"
LOW_FILE=$(mktemp); echo "0" > "$LOW_FILE"
INFO_FILE=$(mktemp); echo "0" > "$INFO_FILE"

# Cleanup temp files on exit
cleanup_temps() { rm -f "$FINDINGS_FILE" "$CRITICAL_FILE" "$HIGH_FILE" "$MEDIUM_FILE" "$LOW_FILE" "$INFO_FILE"; }
trap cleanup_temps EXIT


# --- Key Format Validation ---
validate_key_format() {
    local label="$1"
    local line="$2"
    # Returns 0 if valid or not a known format, 1 if invalid format (declassify to INFO)

    case "$label" in
        "Google API Key")
            # AIza... must be at least 39 chars total (4 prefix + 35 body)
            local key
            key=$(echo "$line" | grep -oE 'AIza[0-9A-Za-z_\-]{35,}' | head -1 || true)
            if [ -n "$key" ] && [ "${#key}" -lt 39 ]; then
                return 1
            fi
            ;;
        "AWS Access Key")
            # AKIA... must be exactly 20 chars
            local key
            key=$(echo "$line" | grep -oE 'AKIA[0-9A-Z]{16,}' | head -1 || true)
            if [ -n "$key" ] && [ "${#key}" -ne 20 ]; then
                return 1
            fi
            ;;
        "GitHub Token")
            # ghp_/gho_/ghs_/ghr_ + at least 36 chars of body (classic PATs are
            # exactly 36; newer tokens can be longer). The regex already enforces
            # the structural minimum, so only declassify shorter-than-canonical hits.
            local key
            key=$(echo "$line" | grep -oE '(ghp_|gho_|ghs_|ghr_)[a-zA-Z0-9]{36,}' | head -1 || true)
            if [ -n "$key" ]; then
                local prefix_len=4
                local after_prefix=$(( ${#key} - prefix_len ))
                if [ "$after_prefix" -lt 36 ]; then
                    return 1
                fi
            fi
            ;;
    esac
    return 0
}

scan_pattern() {
    local label="$1"
    local pattern="$2"
    local app_only="${3:-false}"  # if true, filter to app package only
    local severity="${4:-MEDIUM}"
    local case_sensitive="${5:-false}"  # if true, match case-sensitively (precise token formats)
    local results
    local COLOR
    local grep_flags="-iE"
    if [ "$case_sensitive" = "true" ]; then
        grep_flags="-E"
    fi

    case "$severity" in
        CRITICAL) COLOR="$RED" ;;
        HIGH) COLOR="$RED" ;;
        MEDIUM) COLOR="$YELLOW" ;;
        LOW) COLOR="$YELLOW" ;;
        INFO) COLOR="$CYAN" ;;
        *) COLOR="$NC" ;;
    esac

    local -a search_args=(-rn
        '--include=*.java' '--include=*.kt' '--include=*.xml' '--include=*.json'
        '--include=*.properties' '--include=*.yml' '--include=*.yaml'
        '--include=*.smali' '--include=*.js' '--include=*.ts'
        '--include=*.gradle' '--include=*.gradle.kts' '--include=*.env')
    # Filter before truncation: third-party matches must not consume the first 30
    # slots and hide a first-party result later in grep traversal order.
    if [ "$app_only" = "true" ] && [ -n "$APP_PACKAGE_PATH" ]; then
        results=$(grep "${search_args[@]}" $grep_flags "$pattern" "$SOURCE_DIR" 2>/dev/null | grep -E "$APP_PACKAGE_SCOPE_REGEX" \
            | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -30 || true)
    else
        results=$(grep "${search_args[@]}" $grep_flags "$pattern" "$SOURCE_DIR" 2>/dev/null \
            | grep -Ev '/(R|C[0-9]+R)(\$[^/]*)?\.java:|/R\$[^/]+\.smali:|:@Metadata\(' | head -30 || true)
    fi

    # Apply key format validation - declassify invalid formats to INFO
    if [ -n "$results" ]; then
        local valid_results=""
        local invalid_results=""
        while IFS= read -r line; do
            if validate_key_format "$label" "$line"; then
                valid_results="${valid_results:+$valid_results
}$line"
            else
                invalid_results="${invalid_results:+$invalid_results
}$line"
            fi
        done <<< "$results"

        # Show valid results at original severity
        if [ -n "$valid_results" ]; then
            COUNT=$(echo "$valid_results" | wc -l)
            CURRENT=$(cat "$FINDINGS_FILE")
            echo $((CURRENT + COUNT)) > "$FINDINGS_FILE"

            # Update severity counter
            case "$severity" in
                CRITICAL) CUR=$(cat "$CRITICAL_FILE"); echo $((CUR + COUNT)) > "$CRITICAL_FILE" ;;
                HIGH) CUR=$(cat "$HIGH_FILE"); echo $((CUR + COUNT)) > "$HIGH_FILE" ;;
                MEDIUM) CUR=$(cat "$MEDIUM_FILE"); echo $((CUR + COUNT)) > "$MEDIUM_FILE" ;;
                LOW) CUR=$(cat "$LOW_FILE"); echo $((CUR + COUNT)) > "$LOW_FILE" ;;
                INFO) CUR=$(cat "$INFO_FILE"); echo $((CUR + COUNT)) > "$INFO_FILE" ;;
            esac

            echo -e "${COLOR}[$severity]${NC} --- $label ($COUNT match(es)) ---"
            echo "$valid_results" | while IFS= read -r line; do
                echo "  $line"
            done || true
            echo ""

            # Write to output file if specified
            if [ -n "$OUTPUT_DIR" ]; then
                android_pt_calculate_risk "$severity" "LOCAL_PHYSICAL" "MEDIUM"
                cat >> "$OUTPUT_DIR/secrets-findings.md" << FINDING_EOF

## $label

**Type**: Finding
**MASVS Control**: MASVS-STORAGE-1
**Severity**: $severity
**Confidence**: MEDIUM
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Evidence

Matches ($COUNT)
\`\`\`
$(echo "$valid_results" | head -15)
\`\`\`

### Impact
Hardcoded secrets can be extracted from the APK and reused against backend or third-party services if they are valid and unrestricted.

### Remediation
Move secrets server-side where possible. Restrict API keys by package name, certificate fingerprint, API, domain, and environment. Rotate exposed credentials after validation.

FINDING_EOF
            fi
        fi

        # Show invalid format results as INFO
        if [ -n "$invalid_results" ]; then
            INV_COUNT=$(echo "$invalid_results" | wc -l)
            CURRENT=$(cat "$FINDINGS_FILE")
            echo $((CURRENT + INV_COUNT)) > "$FINDINGS_FILE"
            CUR=$(cat "$INFO_FILE"); echo $((CUR + INV_COUNT)) > "$INFO_FILE"

            echo -e "${CYAN}[INFO]${NC} --- $label (invalid format, $INV_COUNT match(es)) ---"
            echo "$invalid_results" | while IFS= read -r line; do
                echo "  $line"
            done || true
            echo ""

            if [ -n "$OUTPUT_DIR" ]; then
                android_pt_calculate_risk "INFO" "LOCAL_PHYSICAL" "LOW"
                cat >> "$OUTPUT_DIR/secrets-findings.md" << FINDING_EOF

## $label (Invalid Format)

**Type**: Finding
**MASVS Control**: MASVS-STORAGE-1
**Severity**: INFO
**Confidence**: LOW
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Informational - invalid candidate format

### Evidence

Matches ($INV_COUNT)
\`\`\`
$(echo "$invalid_results" | head -15)
\`\`\`

### Impact
The candidate resembles a secret pattern but does not match the expected key format.

### Remediation
No remediation is required unless manual review confirms a valid sensitive value.

FINDING_EOF
            fi
        fi
    fi
}

# ================================================================
# === Firebase Configuration ===
# ================================================================
echo "=== Firebase Configuration ==="
# Parse google-services.json
GS_FILE=$(find "$SOURCE_DIR" -name "google-services.json" -print -quit 2>/dev/null || true)
if [ -z "$GS_FILE" ]; then
    # Check parent/sibling directories
    GS_FILE=$(find "$(dirname "$SOURCE_DIR")" -name "google-services.json" -print -quit 2>/dev/null || true)
fi

if [ -n "$GS_FILE" ] && [ -f "$GS_FILE" ]; then
    echo -e "${CYAN}[INFO]${NC} --- google-services.json found ---"
    echo "  File: $GS_FILE"

    # Extract fields using grep/sed (no jq dependency)
    FB_PROJECT_ID=$(grep -o '"project_id"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)
    FB_API_KEY=$(grep -o '"current_key"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)
    FB_DB_URL=$(grep -o '"firebase_url"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)
    FB_STORAGE=$(grep -o '"storage_bucket"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)
    FB_APP_ID=$(grep -o '"mobilesdk_app_id"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)
    FB_SENDER_ID=$(grep -o '"project_number"\s*:\s*"[^"]*"' "$GS_FILE" 2>/dev/null | head -1 | sed 's/.*: *"\(.*\)"/\1/' || true)

    [ -n "$FB_PROJECT_ID" ] && echo "  Project ID: $FB_PROJECT_ID"
    [ -n "$FB_API_KEY" ] && echo "  API Key: $FB_API_KEY"
    [ -n "$FB_DB_URL" ] && echo "  Database URL: $FB_DB_URL"
    [ -n "$FB_STORAGE" ] && echo "  Storage Bucket: $FB_STORAGE"
    [ -n "$FB_APP_ID" ] && echo "  App ID: $FB_APP_ID"
    [ -n "$FB_SENDER_ID" ] && echo "  Sender ID: $FB_SENDER_ID"
    echo ""
    echo "  [!] Run firebase-scan.sh for active validation of Firebase misconfiguration"
    echo ""

    CURRENT=$(cat "$FINDINGS_FILE")
    echo $((CURRENT + 1)) > "$FINDINGS_FILE"
    CUR_INFO=$(cat "$INFO_FILE"); echo $((CUR_INFO + 1)) > "$INFO_FILE"

    # Write to output if specified
    if [ -n "$OUTPUT_DIR" ]; then
        android_pt_calculate_risk "INFO" "LOCAL_PHYSICAL" "HIGH"
        cat >> "$OUTPUT_DIR/secrets-findings.md" << GS_EOF

## Firebase Configuration Exposed (google-services.json)

**Type**: Observation
**MASVS Control**: MASVS-STORAGE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Observation - requires active Firebase validation

### Evidence
| Field | Value |
|-------|-------|
| Project ID | ${FB_PROJECT_ID:-N/A} |
| API Key | ${FB_API_KEY:-N/A} |
| Database URL | ${FB_DB_URL:-N/A} |
| Storage Bucket | ${FB_STORAGE:-N/A} |
| App ID | ${FB_APP_ID:-N/A} |
| Sender ID | ${FB_SENDER_ID:-N/A} |

### Impact
To be determined after manual verification.

### Remediation
Run \`firebase-scan.sh --confirm-active-testing\` to test for actual Firebase misconfiguration under authorization. Restrict API keys with Android app restrictions in Google Cloud Console.

GS_EOF
    fi
fi

# Also check strings.xml for Firebase values
FB_STRINGS=$(grep -rn --include="*.xml" -E 'name="(google_app_id|google_api_key|firebase_database_url|gcm_defaultSenderId|google_storage_bucket|google_crash_reporting_api_key)"' "$SOURCE_DIR" 2>/dev/null | head -10 || true)
if [ -n "$FB_STRINGS" ]; then
    echo -e "${YELLOW}[MEDIUM]${NC} --- Firebase config in strings.xml ---"
    echo "$FB_STRINGS" | while read -r line; do echo "  $line"; done || true
    echo ""
    CURRENT=$(cat "$FINDINGS_FILE")
    echo $((CURRENT + 1)) > "$FINDINGS_FILE"
    CUR_MED=$(cat "$MEDIUM_FILE"); echo $((CUR_MED + 1)) > "$MEDIUM_FILE"
fi

# Check JavaScript bundles for Firebase config (Capacitor, Ionic, React Native, Flutter web)
JS_FB_CONFIG=$(grep -rnE --include="*.js" --include="*.mjs" \
    'apiKey\s*:\s*"AIza[a-zA-Z0-9_-]{35}' "$SOURCE_DIR" 2>/dev/null | head -5 || true)
# Also search parent dir (in case SOURCE_DIR is sources/ but JS is in resources/)
if [ -z "$JS_FB_CONFIG" ]; then
    PARENT_SRC="$(dirname "$SOURCE_DIR")"
    JS_FB_CONFIG=$(grep -rnE --include="*.js" --include="*.mjs" \
        'apiKey\s*:\s*"AIza[a-zA-Z0-9_-]{35}' "$PARENT_SRC" 2>/dev/null | head -5 || true)
fi

if [ -n "$JS_FB_CONFIG" ] && [ -z "$GS_FILE" ]; then
    echo -e "${CYAN}[INFO]${NC} --- Firebase config in JavaScript bundle ---"

    # Extract key fields
    JS_FB_API_KEY=$(echo "$JS_FB_CONFIG" | grep -oE 'AIza[a-zA-Z0-9_-]{35}' | head -1 || true)
    JS_FB_PROJECT=$(echo "$JS_FB_CONFIG" | grep -oE 'projectId[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9_-]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    if [ -z "$JS_FB_PROJECT" ]; then
        JS_FB_PROJECT=$(echo "$JS_FB_CONFIG" | grep -oE 'authDomain[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9_-]+\.firebaseapp\.com' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//; s/\.firebaseapp\.com$//' || true)
    fi
    JS_FB_BUCKET=$(echo "$JS_FB_CONFIG" | grep -oE 'storageBucket[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9._-]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)

    [ -n "$JS_FB_API_KEY" ] && echo "  API Key: $JS_FB_API_KEY"
    [ -n "$JS_FB_PROJECT" ] && echo "  Project ID: $JS_FB_PROJECT"
    [ -n "$JS_FB_BUCKET" ] && echo "  Storage Bucket: $JS_FB_BUCKET"
    echo ""
    echo "  [!] Run firebase-scan.sh for active validation of Firebase misconfiguration"
    echo ""

    CURRENT=$(cat "$FINDINGS_FILE")
    echo $((CURRENT + 1)) > "$FINDINGS_FILE"
    CUR_INFO=$(cat "$INFO_FILE"); echo $((CUR_INFO + 1)) > "$INFO_FILE"

    if [ -n "$OUTPUT_DIR" ]; then
        android_pt_calculate_risk "INFO" "LOCAL_PHYSICAL" "HIGH"
        cat >> "$OUTPUT_DIR/secrets-findings.md" << JS_FB_EOF

## Firebase Configuration in JavaScript Bundle

**Type**: Observation
**MASVS Control**: MASVS-STORAGE-1
**Severity**: INFO
**Confidence**: HIGH
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Observation - requires active Firebase validation

### Evidence
Firebase configuration found in minified JavaScript bundle (Capacitor/Ionic/React Native app).

| Field | Value |
|-------|-------|
| API Key | ${JS_FB_API_KEY:-N/A} |
| Project ID | ${JS_FB_PROJECT:-N/A} |
| Storage Bucket | ${JS_FB_BUCKET:-N/A} |

### Impact
To be determined after manual verification.

### Remediation
Run \`firebase-scan.sh --confirm-active-testing\` to test for actual misconfiguration. Restrict API key with HTTP referrer or Android app restrictions in Google Cloud Console.

JS_FB_EOF
    fi
fi

# ================================================================
# === API Keys & Tokens ===
# ================================================================
echo "=== API Keys & Tokens ==="
scan_pattern "Generic API Keys" "(api[_-]?(key|secret|token))\s*[:=]\s*[\"'][a-zA-Z0-9_\-]{16,64}[\"']" "false" "HIGH"
scan_pattern "Bearer Tokens" "(bearer|access[_-]?token|auth[_-]?token)\s*[:=]\s*[\"'][a-zA-Z0-9_.-]{16,256}[\"']" "false" "HIGH"
scan_pattern "JWT Tokens" "eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+" "false" "HIGH" "true"

# ================================================================
# === Cloud Service Keys ===
# ================================================================
echo "=== Cloud Service Keys ==="
scan_pattern "Google API Key" "AIza[0-9A-Za-z_\-]{35}" "false" "HIGH" "true"
scan_pattern "Google OAuth Client ID" "[0-9]+-[a-z0-9]{32}\.apps\.googleusercontent\.com" "false" "LOW"
scan_pattern "Firebase CM Key" "AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{100,200}" "false" "HIGH" "true"
scan_pattern "Firebase URL" "https://[a-zA-Z0-9_\-]+\.firebaseio\.com" "false" "MEDIUM"
scan_pattern "Firebase Storage" "gs://[a-zA-Z0-9_\-]+\.appspot\.com" "false" "MEDIUM"
scan_pattern "AWS Access Key" "AKIA[0-9A-Z]{16}" "false" "CRITICAL" "true"
scan_pattern "AWS Secret Key" "aws[_-]?secret[_-]?access[_-]?key" "false" "CRITICAL"
scan_pattern "Azure Connection String" "DefaultEndpointsProtocol=https;AccountName=" "false" "HIGH"
scan_pattern "GCP Service Account Key" '"type"\s*:\s*"service_account"' "false" "CRITICAL"
scan_pattern "Supabase Key" '(supabase|SUPABASE)[_.]*(key|anon|service)[^"]{0,20}["'"'"'][a-zA-Z0-9._\-]{30,256}' "false" "HIGH"
scan_pattern "Sentry DSN" 'https://[a-f0-9]{32}@[a-z0-9.]+\.ingest\.sentry\.io/[0-9]+' "false" "MEDIUM"
scan_pattern "Algolia API Key" '(algolia|ALGOLIA)[_.]*(api[_-]?key|search[_-]?key|admin[_-]?key)' "false" "HIGH"
scan_pattern "Pusher Key" '(pusher|PUSHER)[_.]*(key|secret|app_id)' "false" "MEDIUM"
scan_pattern "Braintree Token" '(sandbox|production)_[a-z0-9]{8}_[a-z0-9]{16}' "false" "HIGH"
scan_pattern "Cloudinary URL" 'cloudinary://[0-9]+:[a-zA-Z0-9_\-]+@[a-zA-Z0-9]+' "false" "HIGH"

# ================================================================
# === Build Configuration Secrets ===
# ================================================================
echo "=== Build Configuration Secrets ==="
scan_pattern "Gradle buildConfigField Secret" 'buildConfigField\s+.*"(API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE)' "false" "HIGH"
# gradle.properties - scan only properties files to avoid false positives
GRADLE_SECRETS=$(grep -rn --include="*.properties" --include="*.gradle" --include="*.gradle.kts" -iE '(api[_.]?key|secret_key|auth_token|password)\s*=' "$SOURCE_DIR" 2>/dev/null | grep -v '^\s*//' | head -15 || true)
if [ -n "$GRADLE_SECRETS" ]; then
    COUNT=$(echo "$GRADLE_SECRETS" | wc -l | tr -d ' ')
    echo -e "${RED}[HIGH]${NC} --- gradle.properties Secret ($COUNT match(es)) ---"
    echo "$GRADLE_SECRETS" | while IFS= read -r line; do echo "  $line"; done || true
    echo ""
    CURRENT=$(cat "$FINDINGS_FILE"); echo $((CURRENT + COUNT)) > "$FINDINGS_FILE"
    CUR_HIGH=$(cat "$HIGH_FILE"); echo $((CUR_HIGH + COUNT)) > "$HIGH_FILE"
fi
# Scan .env files
ENV_FILES=$(find "$SOURCE_DIR" \( -name ".env" -o -name ".env.*" -o -name "*.env" \) 2>/dev/null | head -5 || true)
if [ -n "$ENV_FILES" ]; then
    echo -e "${RED}[HIGH]${NC} --- .env file(s) found ---"
    echo "$ENV_FILES" | while read -r f; do
        echo "  $f"
        grep -n -iE '(API_KEY|SECRET_KEY|DATABASE_URL|PASSWORD|TOKEN|PRIVATE_KEY)\s*=' "$f" 2>/dev/null | head -5 | while read -r l; do echo "    $l"; done || true
    done || true
    echo ""
    CURRENT=$(cat "$FINDINGS_FILE")
    echo $((CURRENT + 1)) > "$FINDINGS_FILE"
    CUR_HIGH=$(cat "$HIGH_FILE"); echo $((CUR_HIGH + 1)) > "$HIGH_FILE"
fi

# ================================================================
# === Connection Strings ===
# ================================================================
echo "=== Connection Strings ==="
scan_pattern "JDBC Connection String" 'jdbc:(mysql|postgresql|oracle|sqlserver|sqlite)://[^\s"'"'"']+' "false" "HIGH"
scan_pattern "MongoDB Connection String" 'mongodb(\+srv)?://[^\s"'"'"']+' "false" "HIGH"
scan_pattern "Redis Connection String" 'redis://[^\s"'"'"']+' "false" "MEDIUM"

# ================================================================
# === Private Keys & Certificates ===
# ================================================================
echo "=== Private Keys & Certificates ==="
scan_pattern "Private Key" "BEGIN (RSA |EC |DSA )?PRIVATE KEY" "false" "CRITICAL"
scan_pattern "Certificate" "BEGIN CERTIFICATE" "false" "LOW"
# A filename reference, not a Java type. The previous pattern was case-insensitive and
# unanchored, so `import java.security.KeyStore` and
# `android.security.keystore.KeyGenParameterSpec` both matched: measured on AndroGoat it
# produced 11 hits, all 11 of them imports in library code and not one a keystore. The
# extension must now follow a filename character and be terminated by something that cannot
# continue a package path, and the match is case-sensitive because real filenames are.
scan_pattern "Keystore or Certificate File Reference" "[A-Za-z0-9_-]\.(p12|pfx|jks|bks|keystore)([^A-Za-z0-9._]|\$)" "false" "INFO" "true"

# The unambiguous signal: a keystore actually shipped inside the APK. A reference in code may
# point at a file the app downloads at runtime; a file in the tree is in the attacker's hands
# the moment they unzip it, and its passphrase is then the only thing protecting the key.
KEYSTORE_FILES=$(find "$SOURCE_DIR" -type f \( -iname '*.p12' -o -iname '*.pfx' -o -iname '*.jks' \
    -o -iname '*.bks' -o -iname '*.keystore' \) 2>/dev/null | head -20 || true)
if [ -n "$KEYSTORE_FILES" ]; then
    KEYSTORE_COUNT=$(printf '%s\n' "$KEYSTORE_FILES" | grep -c . || true)
    echo -e "${RED}[HIGH]${NC} --- Keystore File Shipped In APK ($KEYSTORE_COUNT file(s)) ---"
    printf '%s\n' "$KEYSTORE_FILES" | while IFS= read -r line; do echo "  $line"; done || true
    echo ""
    CURRENT=$(cat "$FINDINGS_FILE"); echo $((CURRENT + KEYSTORE_COUNT)) > "$FINDINGS_FILE"
    CUR=$(cat "$HIGH_FILE"); echo $((CUR + KEYSTORE_COUNT)) > "$HIGH_FILE"
    if [ -n "$OUTPUT_DIR" ]; then
        android_pt_calculate_risk "HIGH" "LOCAL_PHYSICAL" "CONFIRMED"
        cat >> "$OUTPUT_DIR/secrets-findings.md" << KEYSTORE_EOF

## Keystore File Shipped In APK

**Type**: Finding
**MASVS Control**: MASVS-CRYPTO-2
**Severity**: HIGH
**Confidence**: CONFIRMED
**Exploitability**: LOCAL_PHYSICAL
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: Suspected (requires manual verification)

### Description
$KEYSTORE_COUNT keystore or PKCS#12 file(s) are packaged inside the APK. Anyone can unzip the APK and obtain them, so the only thing protecting the private keys is the keystore passphrase - which is frequently hardcoded nearby, and which this scanner also looks for. Determine what the keys authorise: a client certificate for mutual TLS, a signing key, or a pinned identity.

### Evidence
\`\`\`
$(printf '%s\n' "$KEYSTORE_FILES")
\`\`\`

### Impact
To be determined after manual verification.

### Remediation
Do not ship private key material in the APK. Provision client certificates per device at runtime and store them in the Android Keystore, where the private key is non-exportable.
KEYSTORE_EOF
    fi
fi

# ================================================================
# === Hardcoded Credentials ===
# ================================================================
echo "=== Hardcoded Credentials ==="
scan_pattern "Password Fields" "(password|passwd|pwd|pass_word)\s*[:=]\s*[\"'][^\"']{4,128}[\"']" "false" "CRITICAL"
scan_pattern "Username/Login" "(username|user_name|login|admin_user)\s*[:=]\s*[\"'][^\"']{2,64}[\"']" "false" "MEDIUM"
scan_pattern "Secret Fields" "(secret|client_secret|app_secret)\s*[:=]\s*[\"'][^\"']{8,128}[\"']" "false" "HIGH"
scan_pattern "OAuth Refresh Token" '(refresh_token|refreshToken)\s*[:=]\s*["'"'"'][a-zA-Z0-9_./+=-]{16,256}' "false" "HIGH"

# Map-style credential tables (common in Kotlin/Java challenge and offline-auth
# code) do not carry a `password =` label on the same line. Keep this as a
# candidate: generic maps can be benign and require call-chain validation.
scan_pattern "Hardcoded Credential Pair" "\\.put\\s*\\(\\s*[\"'][^\"']{2,64}[\"']\\s*,\\s*[\"'][^\"']{4,128}[\"']\\s*\\)" "true" "HIGH"

# ================================================================
# === Secrets in Comments ===
# ================================================================
echo "=== Secrets in Comments ==="
scan_pattern "TODO/FIXME with Secrets" '(//|/\*|#)\s*(TODO|FIXME|HACK|XXX)\s.*(password|key|secret|token|credential|api.?key)' "true" "HIGH"

# ================================================================
# === Third-Party Service Tokens ===
# ================================================================
echo "=== Third-Party Service Tokens ==="
scan_pattern "GitHub Token" "(ghp_|gho_|ghs_|ghr_)[a-zA-Z0-9]{36,}" "false" "HIGH" "true"
scan_pattern "Slack Token" "(xoxb-|xoxp-|xoxs-|xoxa-)[a-zA-Z0-9\-]+" "false" "HIGH" "true"
scan_pattern "Stripe Key" "(sk_live_|pk_live_|sk_test_|pk_test_)[a-zA-Z0-9]+" "false" "HIGH" "true"
scan_pattern "Twilio" "(AC[a-f0-9]{32}|SK[a-f0-9]{32})" "false" "HIGH" "true"
scan_pattern "SendGrid" "SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}" "false" "HIGH" "true"
scan_pattern "Mapbox Token" "sk\.eyJ[a-zA-Z0-9_\-]+" "false" "HIGH" "true"
scan_pattern "Square/Block API Key" 'sq0[a-z]{3}-[a-zA-Z0-9_\-]{22,64}' "false" "HIGH"
scan_pattern "Telegram Bot Token" '[0-9]+:AA[a-zA-Z0-9_\-]{33}' "false" "HIGH" "true"

# ================================================================
# === Sensitive Data at Rest ===
# ================================================================
# Only what this scanner alone reports. Manifest flags (debuggable, allowBackup,
# usesCleartextTraffic), WebView settings, trust-all verifiers, world-readable file modes and
# the weak-crypto patterns used to be matched here as well, which produced a second, weaker
# record of findings vuln-scan.sh already reports from a dedicated detector. On a real app
# that meant the same manifest flag arriving twice with contradictory severity -- debuggable
# as CRITICAL from vuln-scan and LOW from here -- which is the kind of contradiction that
# gets a whole report questioned. Those detectors now live in vuln-scan.sh only.
echo "=== Sensitive Data at Rest ==="
scan_pattern "Sensitive Data in SharedPreferences" "putString\s*\(\s*[\"'][^\"']*(password|passwd|pwd|secret|token|credential|apikey|api_key|privatekey|supersecure)" "true" "HIGH"

# ================================================================
# === URLs & Endpoints ===
# ================================================================
echo "=== URLs & Endpoints ==="
scan_pattern "Internal/Dev URLs" "https?://[a-zA-Z0-9._\-]+\.(internal|local|dev|staging|test|debug|sandbox)" "false" "MEDIUM"
scan_pattern "IP Address URLs" "https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}" "false" "INFO"
scan_pattern "Localhost URLs" "https?://(localhost|127\.0\.0\.1|10\.0\.[0-9]+\.[0-9]+)" "false" "INFO"

# ================================================================
# === Embedded Key Material ===
# ================================================================
# A literal zero-filled byte array used as a key or IV is key *material* in the binary, which
# is this scanner's subject. The algorithm-choice weaknesses (SecretKeySpec, IvParameterSpec,
# AES/ECB, MD5, SHA-1, DES/3DES/Blowfish) are reported by vuln-scan.sh under MASVS-CRYPTO-1
# and are deliberately not duplicated here.
echo "=== Embedded Key Material ==="
scan_pattern "Hardcoded/Zero IV or Key" "byte\[\]\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*\{\s*(0\s*,\s*){3,}" "true" "HIGH"

# ================================================================
# === Summary ===
# ================================================================
echo "=== Summary ==="
TOTAL_FINDINGS=$(cat "$FINDINGS_FILE")
TOTAL_CRITICAL=$(cat "$CRITICAL_FILE")
TOTAL_HIGH=$(cat "$HIGH_FILE")
TOTAL_MEDIUM=$(cat "$MEDIUM_FILE")
TOTAL_LOW=$(cat "$LOW_FILE")
TOTAL_INFO=$(cat "$INFO_FILE")

echo "Total potential findings: $TOTAL_FINDINGS"
echo ""
echo "Findings by severity:"
echo -e "  ${RED}Critical: $TOTAL_CRITICAL${NC}"
echo -e "  ${RED}High:     $TOTAL_HIGH${NC}"
echo -e "  ${YELLOW}Medium:   $TOTAL_MEDIUM${NC}"
echo -e "  ${YELLOW}Low:      $TOTAL_LOW${NC}"
echo -e "  ${CYAN}Info:     $TOTAL_INFO${NC}"
if [ -n "$APP_PACKAGE_PATH" ]; then
    echo -e "  Filtered to app code: $APP_PACKAGE"
fi
echo ""

if [ "$TOTAL_FINDINGS" -gt 0 ]; then
    echo "Review each finding manually to confirm sensitivity."
    echo "Pay special attention to: CRITICAL and HIGH severity items."
    if [ "$TOTAL_CRITICAL" -gt 0 ] || [ "$TOTAL_HIGH" -gt 0 ]; then
        echo -e "${RED}[!] $((TOTAL_CRITICAL + TOTAL_HIGH)) high-priority findings require immediate review${NC}"
    fi
else
    echo "No obvious hardcoded secrets found. Consider:"
    echo "  - Strings may be obfuscated/encrypted (requires dynamic analysis)"
    echo "  - Secrets may be in native code (.so files)"
    echo "  - Check build configs and gradle files separately"
fi

if [ -n "$OUTPUT_DIR" ]; then
    echo ""
    echo "Finding details written to: $OUTPUT_DIR/secrets-findings.md"
fi
