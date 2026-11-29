#!/usr/bin/env bash
# firebase-scan.sh - Firebase misconfiguration scanner with active validation
# Usage: firebase-scan.sh <decompiled_dir> [--output DIR] [--confirm-active-testing] [--allow-write-probes]
#
# Scans for Firebase configuration and tests for misconfigurations.
# Without --confirm-active-testing, only performs passive extraction.
# --confirm-active-testing enables read-only HTTP validation. Mutating probes require
# the additional --allow-write-probes acknowledgement.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=android-pt/scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

# Colors
RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

# Argument parsing
SOURCE_DIR="${1:-.}"
OUTPUT_DIR=""
ACTIVE_TESTING=false
ALLOW_WRITE_PROBES=false
FINDING_NUM=0
CRITICAL=0; HIGH=0; MEDIUM=0; LOW=0; INFO=0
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
        --output|-o) require_arg_value "$1" "${2:-}"; OUTPUT_DIR="$2"; shift 2 ;;
        --app-package|-p) require_arg_value "$1" "${2:-}"; shift 2 ;;
        --confirm-active-testing) ACTIVE_TESTING=true; shift ;;
        --allow-write-probes) ALLOW_WRITE_PROBES=true; shift ;;
        --help|-h)
            echo "Usage: firebase-scan.sh DIR [--output DIR] [--confirm-active-testing] [--allow-write-probes]"
            exit 0 ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

# Validate
if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: firebase-scan.sh <decompiled_dir> [--output DIR] [--app-package PKG] [--confirm-active-testing]"
    exit 1
fi
if $ALLOW_WRITE_PROBES && ! $ACTIVE_TESTING; then
    echo "Error: --allow-write-probes requires --confirm-active-testing" >&2
    exit 2
fi

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
fi

# Check curl
if ! command -v curl &>/dev/null; then
    echo "Error: curl is required for firebase-scan.sh"
    exit 1
fi

HAS_JQ=false
if command -v jq &>/dev/null; then
    HAS_JQ=true
fi

echo "=== Android PT - Firebase Misconfiguration Scanner ==="
echo "Scanning: $SOURCE_DIR"
if $ACTIVE_TESTING; then
    echo -e "${RED}[!] ACTIVE TESTING ENABLED - read-only HTTP requests will be sent to Firebase services${NC}"
    echo "    Ensure you have authorization for this target."
    if $ALLOW_WRITE_PROBES; then
        echo -e "${RED}[!] MUTATING PROBES ENABLED - writes, uploads, and anonymous account creation are authorized${NC}"
        echo "    Randomized artifacts are deleted immediately and cleanup status is recorded."
    fi
else
    echo -e "${CYAN}[*] Passive mode - extracting config only (use --confirm-active-testing for validation)${NC}"
fi
echo ""


# --- Helper to write finding file ---
write_finding() {
    local title="$1" masvs="$2" severity="$3" confidence="$4" exploitability="$5" description="$6" evidence="$7" remediation="$8"

    # Render the intended "\n" line-break markers as real newlines. Only the exact
    # two-character sequence is converted, so other backslashes (regex, paths) are
    # left intact - unlike printf '%b', which would interpret them all.
    evidence=${evidence//\\n/$'\n'}
    remediation=${remediation//\\n/$'\n'}

    if [ -n "$OUTPUT_DIR" ]; then
        FINDING_FILE="$OUTPUT_DIR/$(printf '%03d' $FINDING_NUM)-firebase-$(echo "$title" | tr ' ' '-' | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-').md"
        cat > "$FINDING_FILE" << FINDING_EOF
## $title

**Type**: Finding
**MASVS Control**: $masvs
**Severity**: $severity
**Confidence**: $confidence
**Exploitability**: $exploitability
**Risk Score**: $RISK_SCORE ($RISK_CLASS)
**Status**: $([ "$confidence" = "CONFIRMED" ] && echo "Confirmed via active testing" || echo "Suspected (requires verification)")

### Description
$description

### Evidence
\`\`\`
$evidence
\`\`\`

### Impact
Confirmed Firebase misconfigurations can expose application data or allow unauthorized writes depending on the affected service and rules.

### Remediation
$remediation
FINDING_EOF
    fi
}

# ============================================================
# Phase 1: Extract Firebase Configuration
# ============================================================
echo "--- Phase 1: Firebase Configuration Extraction ---"
echo ""

FB_PROJECT_ID=""
FB_API_KEY=""
FB_DB_URL=""
FB_STORAGE_BUCKET=""
FB_APP_ID=""
FB_SENDER_ID=""

# Keep discovery inside the supplied assessment target. Blindly walking parents can
# mix a sibling application's Firebase configuration into this scan and, in active
# mode, send requests to the wrong project. The one safe convenience expansion is
# sources/resources -> its containing JADX output directory.
SOURCE_REAL="$(cd "$SOURCE_DIR" && pwd)"
SEARCH_DIRS=("$SOURCE_REAL")
case "$(basename "$SOURCE_REAL")" in
    sources|resources)
        SEARCH_DIRS+=("$(dirname "$SOURCE_REAL")")
        ;;
esac

# --- 1a: Search for google-services.json ---
echo "[*] Searching for google-services.json..."
GS_JSON=""
for dir in "${SEARCH_DIRS[@]}"; do
    found=$(find "$dir" -maxdepth 5 -name "google-services.json" -type f 2>/dev/null | head -1 || true)
    if [ -n "$found" ]; then
        GS_JSON="$found"
        break
    fi
done

if [ -n "$GS_JSON" ]; then
    echo -e "  ${GREEN}[+] Found: $GS_JSON${NC}"

    if $HAS_JQ; then
        FB_PROJECT_ID=$(jq -r '.project_info.project_id // empty' "$GS_JSON" 2>/dev/null || true)
        FB_DB_URL=$(jq -r '.project_info.firebase_url // empty' "$GS_JSON" 2>/dev/null || true)
        FB_STORAGE_BUCKET=$(jq -r '.project_info.storage_bucket // empty' "$GS_JSON" 2>/dev/null || true)
        FB_SENDER_ID=$(jq -r '.project_info.project_number // empty' "$GS_JSON" 2>/dev/null || true)
        FB_API_KEY=$(jq -r '.client[0].api_key[0].current_key // empty' "$GS_JSON" 2>/dev/null || true)
        FB_APP_ID=$(jq -r '.client[0].client_info.mobilesdk_app_id // empty' "$GS_JSON" 2>/dev/null || true)
    else
        # Fallback: grep/sed parsing
        FB_PROJECT_ID=$(grep -o '"project_id"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"project_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
        FB_DB_URL=$(grep -o '"firebase_url"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"firebase_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
        FB_STORAGE_BUCKET=$(grep -o '"storage_bucket"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"storage_bucket"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
        FB_SENDER_ID=$(grep -o '"project_number"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"project_number"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
        FB_API_KEY=$(grep -o '"current_key"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"current_key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
        FB_APP_ID=$(grep -o '"mobilesdk_app_id"[[:space:]]*:[[:space:]]*"[^"]*"' "$GS_JSON" 2>/dev/null | head -1 | sed 's/.*"mobilesdk_app_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
    fi
else
    echo "  [-] google-services.json not found"
fi

# --- 1b: Search in res/values/strings.xml ---
echo "[*] Searching in res/values/strings.xml..."
STRINGS_XML=""
for dir in "${SEARCH_DIRS[@]}"; do
    found=$(find "$dir" -maxdepth 10 -path "*/res/values/strings.xml" -type f 2>/dev/null | head -1 || true)
    if [ -n "$found" ]; then
        STRINGS_XML="$found"
        break
    fi
done

if [ -n "$STRINGS_XML" ]; then
    echo -e "  ${GREEN}[+] Found: $STRINGS_XML${NC}"

    # Extract values from strings.xml (only if not already set from google-services.json)
    extract_xml_string() {
        local name="$1" file="$2"
        grep -o "<string name=\"${name}\">[^<]*</string>" "$file" 2>/dev/null | sed "s/<string name=\"${name}\">\([^<]*\)<\/string>/\1/" | head -1 || true
    }

    if [ -z "$FB_APP_ID" ]; then
        FB_APP_ID=$(extract_xml_string "google_app_id" "$STRINGS_XML")
    fi
    if [ -z "$FB_API_KEY" ]; then
        FB_API_KEY=$(extract_xml_string "google_api_key" "$STRINGS_XML")
    fi
    if [ -z "$FB_DB_URL" ]; then
        FB_DB_URL=$(extract_xml_string "firebase_database_url" "$STRINGS_XML")
    fi
    if [ -z "$FB_SENDER_ID" ]; then
        FB_SENDER_ID=$(extract_xml_string "gcm_defaultSenderId" "$STRINGS_XML")
    fi
    if [ -z "$FB_STORAGE_BUCKET" ]; then
        FB_STORAGE_BUCKET=$(extract_xml_string "google_storage_bucket" "$STRINGS_XML")
    fi
else
    echo "  [-] strings.xml not found"
fi

# --- 1c: Search in code files ---
echo "[*] Searching code files for Firebase configuration..."

# Search for FirebaseApp.initializeApp, FirebaseOptions.Builder, *.firebaseio.com
CODE_HITS=$(grep -rn --include="*.java" --include="*.kt" --include="*.smali" \
    -E "(FirebaseApp\.initializeApp|FirebaseOptions\.Builder|[a-zA-Z0-9_-]+\.firebaseio\.com)" \
    "$SOURCE_DIR" 2>/dev/null | head -20 || true)

if [ -n "$CODE_HITS" ]; then
    echo -e "  ${GREEN}[+] Firebase references found in code:${NC}"
    echo "$CODE_HITS" | while IFS= read -r line; do
        echo "    $line"
    done

    # Try to extract project ID from firebaseio.com URLs in code
    if [ -z "$FB_PROJECT_ID" ]; then
        CODE_PROJECT=$(echo "$CODE_HITS" | grep -oE '[a-zA-Z0-9_-]+\.firebaseio\.com' | head -1 | sed 's/\.firebaseio\.com//' || true)
        if [ -n "$CODE_PROJECT" ]; then
            FB_PROJECT_ID="$CODE_PROJECT"
        fi
    fi
    if [ -z "$FB_DB_URL" ]; then
        CODE_DB_URL=$(echo "$CODE_HITS" | grep -oE 'https://[a-zA-Z0-9_-]+\.firebaseio\.com' | head -1 || true)
        if [ -n "$CODE_DB_URL" ]; then
            FB_DB_URL="$CODE_DB_URL"
        fi
    fi
else
    echo "  [-] No Firebase references in Java/Kotlin/smali files"
fi

# --- 1d: Search in JavaScript/TypeScript bundles (Capacitor, Ionic, React Native, Flutter web) ---
echo "[*] Searching JavaScript bundles for Firebase configuration..."

JS_HITS=""
for dir in "${SEARCH_DIRS[@]}"; do
    JS_HITS=$(grep -rnE --include="*.js" --include="*.ts" --include="*.mjs" \
        '(apiKey\s*:\s*"AIza|projectId\s*:\s*"|storageBucket\s*:\s*"|authDomain\s*:\s*"[^"]*\.firebaseapp\.com|databaseURL\s*:\s*"[^"]*\.firebaseio\.com|messagingSenderId\s*:\s*"|firebaseConfig)' \
        "$dir" 2>/dev/null | head -20 || true)
    if [ -n "$JS_HITS" ]; then
        break
    fi
done

if [ -n "$JS_HITS" ]; then
    echo -e "  ${GREEN}[+] Firebase configuration found in JavaScript bundle:${NC}"

    # Extract API Key (AIzaSy...)
    if [ -z "$FB_API_KEY" ]; then
        FB_API_KEY=$(echo "$JS_HITS" | grep -oE 'AIza[a-zA-Z0-9_-]{35}' | head -1 || true)
    fi

    # Extract projectId
    if [ -z "$FB_PROJECT_ID" ]; then
        FB_PROJECT_ID=$(echo "$JS_HITS" | grep -oE 'projectId[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9_-]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    fi

    # Extract authDomain -> derive project ID
    if [ -z "$FB_PROJECT_ID" ]; then
        FB_PROJECT_ID=$(echo "$JS_HITS" | grep -oE 'authDomain[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9_-]+\.firebaseapp\.com' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//; s/\.firebaseapp\.com$//' || true)
    fi

    # Extract storageBucket
    if [ -z "$FB_STORAGE_BUCKET" ]; then
        FB_STORAGE_BUCKET=$(echo "$JS_HITS" | grep -oE 'storageBucket[[:space:]]*:[[:space:]]*"?[a-zA-Z0-9._-]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    fi

    # Extract databaseURL
    if [ -z "$FB_DB_URL" ]; then
        FB_DB_URL=$(echo "$JS_HITS" | grep -oE 'databaseURL[[:space:]]*:[[:space:]]*"?https://[a-zA-Z0-9._/-]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    fi

    # Extract messagingSenderId
    if [ -z "$FB_SENDER_ID" ]; then
        FB_SENDER_ID=$(echo "$JS_HITS" | grep -oE 'messagingSenderId[[:space:]]*:[[:space:]]*"?[0-9]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    fi

    # Extract appId
    if [ -z "$FB_APP_ID" ]; then
        FB_APP_ID=$(echo "$JS_HITS" | grep -oE 'appId[[:space:]]*:[[:space:]]*"?[0-9]+:[0-9]+:[a-z]+:[a-f0-9]+' | head -1 | sed 's/.*:[[:space:]]*"\{0,1\}//' || true)
    fi

    # Also check for Firebase URLs not in config object
    if [ -z "$FB_DB_URL" ]; then
        for dir in "${SEARCH_DIRS[@]}"; do
            FB_DB_URL=$(grep -rhoE --include="*.js" 'https://[a-zA-Z0-9_-]+\.firebaseio\.com' "$dir" 2>/dev/null | head -1 || true)
            if [ -n "$FB_DB_URL" ]; then break; fi
        done
    fi

    echo "    API Key:    ${FB_API_KEY:-(not extracted)}"
    echo "    Project ID: ${FB_PROJECT_ID:-(not extracted)}"
    echo "    DB URL:     ${FB_DB_URL:-(not extracted)}"
    echo "    Bucket:     ${FB_STORAGE_BUCKET:-(not extracted)}"
    echo "    Sender ID:  ${FB_SENDER_ID:-(not extracted)}"
    echo "    App ID:     ${FB_APP_ID:-(not extracted)}"
else
    echo "  [-] No Firebase configuration in JavaScript bundles"
fi

echo ""

# Derive the project ID from the database URL or storage bucket when it wasn't found
# directly (e.g. config held only a firebase_url). The subdomain is the project ID.
# Keep FB_PROJECT_ID clean - it is reused to build active-testing URLs - and note the
# derivation only in the display line.
FB_PROJECT_ID_NOTE=""
if [ -z "$FB_PROJECT_ID" ]; then
    if [ -n "$FB_DB_URL" ]; then
        FB_PROJECT_ID=$(echo "$FB_DB_URL" | sed -E 's#^https?://##; s#\.(firebaseio\.com|firebasedatabase\.app|firebaseapp\.com).*##; s#/.*##' || true)
    fi
    if [ -z "$FB_PROJECT_ID" ] && [ -n "$FB_STORAGE_BUCKET" ]; then
        FB_PROJECT_ID=$(echo "$FB_STORAGE_BUCKET" | sed -E 's#^gs://##; s#\.appspot\.com.*##; s#/.*##' || true)
    fi
    [ -n "$FB_PROJECT_ID" ] && FB_PROJECT_ID_NOTE=" (derived from URL/bucket)"
fi

# --- Display extracted config ---
echo "--- Extracted Firebase Configuration ---"
echo "  Project ID:      ${FB_PROJECT_ID:-(not found)}${FB_PROJECT_ID_NOTE}"
echo "  API Key:         ${FB_API_KEY:-(not found)}"
echo "  Database URL:    ${FB_DB_URL:-(not found)}"
echo "  Storage Bucket:  ${FB_STORAGE_BUCKET:-(not found)}"
echo "  App ID:          ${FB_APP_ID:-(not found)}"
echo "  Sender ID:       ${FB_SENDER_ID:-(not found)}"
echo ""

# Write config to output file if output dir is set
if [ -n "$OUTPUT_DIR" ]; then
    cat > "$OUTPUT_DIR/firebase-config.txt" << CONFIG_EOF
Firebase Configuration - Extracted from: $SOURCE_DIR
Date: $(date -u '+%Y-%m-%d %H:%M:%S UTC')

Project ID:      ${FB_PROJECT_ID:-(not found)}
API Key:         ${FB_API_KEY:-(not found)}
Database URL:    ${FB_DB_URL:-(not found)}
Storage Bucket:  ${FB_STORAGE_BUCKET:-(not found)}
App ID:          ${FB_APP_ID:-(not found)}
Sender ID:       ${FB_SENDER_ID:-(not found)}

Sources:
  google-services.json: ${GS_JSON:-(not found)}
  strings.xml:          ${STRINGS_XML:-(not found)}
  JS bundle config:     $([ -n "$JS_HITS" ] && echo "found" || echo "(not found)")
CONFIG_EOF
    echo "[*] Config written to: $OUTPUT_DIR/firebase-config.txt"
    echo ""
fi

# Check if any config was found
if [ -z "$FB_PROJECT_ID" ] && [ -z "$FB_API_KEY" ] && [ -z "$FB_DB_URL" ] && [ -z "$FB_STORAGE_BUCKET" ]; then
    echo -e "${YELLOW}[*] No Firebase configuration found. Nothing to test.${NC}"
    echo ""
    echo "=============================="
    echo "=== Firebase Scan Complete ==="
    echo "=============================="
    echo ""
    echo "Findings summary:"
    echo -e "  ${RED}Critical: $CRITICAL${NC}"
    echo -e "  ${RED}High:     $HIGH${NC}"
    echo -e "  ${YELLOW}Medium:   $MEDIUM${NC}"
    echo -e "  ${YELLOW}Low:      $LOW${NC}"
    echo -e "  ${CYAN}Info:     $INFO${NC}"
    echo "  Total:    $FINDING_NUM"
    echo ""
    echo "No Firebase configuration found, or run with --confirm-active-testing for validation."
    if [ -n "$OUTPUT_DIR" ]; then
        echo ""
        echo "Findings written to: $OUTPUT_DIR/"
    fi
    exit 0
fi

# ============================================================
# Phase 2: Active Testing (only if --confirm-active-testing)
# ============================================================
if ! $ACTIVE_TESTING; then
    echo -e "${CYAN}[*] Skipping active testing (passive mode). Use --confirm-active-testing to validate findings.${NC}"
    echo ""
else
    echo "--- Phase 2: Active Firebase Testing ---"
    echo ""
    PROBE_ID="_android_pt_probe_$(date +%Y%m%d%H%M%S)_$$"

    # --- Test 1: Realtime Database ---
    if [ -n "$FB_DB_URL" ] || [ -n "$FB_PROJECT_ID" ]; then
        DB_URL="${FB_DB_URL:-https://${FB_PROJECT_ID}.firebaseio.com}"

        echo "[*] Testing Realtime Database: $DB_URL"

        # Test read access
        RESPONSE=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" "${DB_URL}/.json" 2>/dev/null || echo "000")
        BODY=$(curl -s --max-time 10 "${DB_URL}/.json" 2>/dev/null || true)

        if [ "$RESPONSE" = "200" ] && [ "$BODY" != "null" ] && ! echo "$BODY" | grep -qi "Permission denied"; then
            # Public read access confirmed
            FINDING_NUM=$((FINDING_NUM + 1)); CRITICAL=$((CRITICAL + 1))
            android_pt_calculate_risk "CRITICAL" "REMOTE_NO_INTERACTION" "CONFIRMED"
            echo -e "${RED}[CRITICAL]${NC} Firebase Realtime Database - PUBLIC READ ACCESS [Risk: $RISK_SCORE $RISK_CLASS]"
            echo "  URL: ${DB_URL}/.json"
            echo "  Response: HTTP $RESPONSE"
            BODY_BYTES=$(printf '%s' "$BODY" | wc -c | tr -d ' ')
            if command -v sha256sum >/dev/null 2>&1; then
                BODY_DIGEST=$(printf '%s' "$BODY" | sha256sum | awk '{print $1}')
            else
                BODY_DIGEST=$(printf '%s' "$BODY" | shasum -a 256 | awk '{print $1}')
            fi
            echo "  Response body: $BODY_BYTES bytes (SHA-256: $BODY_DIGEST)"
            echo ""
            write_finding "Firebase Realtime Database Public Read" "MASVS-STORAGE-1" "CRITICAL" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                "Firebase Realtime Database is publicly readable without authentication. Any user can read all data." \
                "URL: ${DB_URL}/.json\nHTTP $RESPONSE\nBody bytes: $BODY_BYTES\nBody SHA-256: $BODY_DIGEST\nResponse content omitted to avoid retaining target data" \
                "Set Firebase Security Rules to deny unauthorized read:\n\`\`\`json\n{\"rules\": {\".read\": \"auth != null\", \".write\": \"auth != null\"}}\n\`\`\`"
        else
            echo -e "  ${GREEN}[-] Read access denied (HTTP $RESPONSE)${NC}"
        fi

        # Test write access only after the separate mutating-probe acknowledgement.
        if $ALLOW_WRITE_PROBES; then
        DB_PROBE_PATH="${PROBE_ID}.json"
        WRITE_RAW=$(curl -sS --max-time 10 -X PUT -H "Content-Type: application/json" -d '{"_pentest_probe": true}' \
            -w $'\n%{http_code}' "${DB_URL}/${DB_PROBE_PATH}" 2>/dev/null || true)
        WRITE_STATUS="${WRITE_RAW##*$'\n'}"; WRITE_RESP="${WRITE_RAW%$'\n'*}"
        if echo "$WRITE_RESP" | grep -q "_pentest_probe"; then
            # Public write - immediately delete
            DELETE_STATUS=$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" -X DELETE "${DB_URL}/${DB_PROBE_PATH}" 2>/dev/null || true)
            VERIFY_BODY=$(curl -sS --max-time 10 "${DB_URL}/${DB_PROBE_PATH}" 2>/dev/null || true)
            if [ "$DELETE_STATUS" != "200" ] || [ "$VERIFY_BODY" != "null" ]; then
                echo -e "  ${RED}[!] CLEANUP FAILED for ${DB_URL}/${DB_PROBE_PATH} (HTTP ${DELETE_STATUS:-unknown}); remove it manually${NC}"
                [ -z "$OUTPUT_DIR" ] || printf 'rtdb\t%s\t%s\n' "${DB_URL}/${DB_PROBE_PATH}" "${DELETE_STATUS:-unknown}" >> "$OUTPUT_DIR/cleanup-required.tsv"
            fi

            FINDING_NUM=$((FINDING_NUM + 1)); CRITICAL=$((CRITICAL + 1))
            android_pt_calculate_risk "CRITICAL" "REMOTE_NO_INTERACTION" "CONFIRMED"
            echo -e "${RED}[CRITICAL]${NC} Firebase Realtime Database - PUBLIC WRITE ACCESS [Risk: $RISK_SCORE $RISK_CLASS]"
            echo "  URL: ${DB_URL}/${DB_PROBE_PATH}"
            echo "  Test data was written; cleanup was attempted immediately."
            echo ""
            write_finding "Firebase Realtime Database Public Write" "MASVS-STORAGE-1" "CRITICAL" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                "Firebase Realtime Database allows unauthenticated writes. Any user can modify or add data." \
                "PUT to ${DB_URL}/${DB_PROBE_PATH} succeeded (HTTP $WRITE_STATUS)\nCleanup HTTP status: ${DELETE_STATUS:-unknown}" \
                "Set Firebase Security Rules to deny unauthorized write:\n\`\`\`json\n{\"rules\": {\".read\": \"auth != null\", \".write\": \"auth != null\"}}\n\`\`\`"
        else
            echo -e "  ${GREEN}[-] Write access denied${NC}"
        fi
        else
            echo -e "  ${CYAN}[*] Write probe skipped (requires --allow-write-probes)${NC}"
        fi
        echo ""
    fi

    # --- Test 2: Cloud Storage ---
    if [ -n "$FB_STORAGE_BUCKET" ]; then
        BUCKET="$FB_STORAGE_BUCKET"
        # Remove gs:// prefix if present
        BUCKET="${BUCKET#gs://}"

        echo "[*] Testing Cloud Storage: $BUCKET"

        # Test listing
        STORAGE_RESP=$(curl -s --max-time 10 "https://firebasestorage.googleapis.com/v0/b/${BUCKET}/o" 2>/dev/null || true)
        if echo "$STORAGE_RESP" | grep -q '"items"'; then
            FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
            android_pt_calculate_risk "HIGH" "REMOTE_NO_INTERACTION" "CONFIRMED"
            ITEM_COUNT=$(echo "$STORAGE_RESP" | grep -c '"name"') || ITEM_COUNT=0
            echo -e "${RED}[HIGH]${NC} Firebase Cloud Storage - PUBLIC LISTING ($ITEM_COUNT items) [Risk: $RISK_SCORE $RISK_CLASS]"
            echo "  Bucket: $BUCKET"
            echo ""
            write_finding "Firebase Cloud Storage Public Listing" "MASVS-STORAGE-1" "HIGH" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                "Firebase Cloud Storage bucket allows unauthenticated listing of all objects ($ITEM_COUNT items found)." \
                "GET https://firebasestorage.googleapis.com/v0/b/${BUCKET}/o\nItems found: $ITEM_COUNT" \
                "Set Storage Security Rules:\n\`\`\`\nrules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /{allPaths=**} {\n      allow read, write: if request.auth != null;\n    }\n  }\n}\n\`\`\`"
        else
            echo -e "  ${GREEN}[-] Storage listing denied${NC}"
        fi

        # Test upload only with explicit authorization for mutating probes.
        if $ALLOW_WRITE_PROBES; then
        STORAGE_PROBE_NAME="${PROBE_ID}"
        UPLOAD_RESP=$(curl -s --max-time 10 -X POST \
            -H "Content-Type: application/octet-stream" \
            --data-binary "X" \
            "https://firebasestorage.googleapis.com/v0/b/${BUCKET}/o?name=${STORAGE_PROBE_NAME}" 2>/dev/null || true)
        if echo "$UPLOAD_RESP" | grep -q '"name"'; then
            # Delete immediately
            STORAGE_DELETE_STATUS=$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" -X DELETE \
                "https://firebasestorage.googleapis.com/v0/b/${BUCKET}/o/${STORAGE_PROBE_NAME}" 2>/dev/null || true)
            if [ "$STORAGE_DELETE_STATUS" != "204" ] && [ "$STORAGE_DELETE_STATUS" != "200" ]; then
                echo -e "  ${RED}[!] CLEANUP FAILED for storage object ${STORAGE_PROBE_NAME} (HTTP ${STORAGE_DELETE_STATUS:-unknown})${NC}"
                [ -z "$OUTPUT_DIR" ] || printf 'storage\t%s\t%s\n' "$STORAGE_PROBE_NAME" "${STORAGE_DELETE_STATUS:-unknown}" >> "$OUTPUT_DIR/cleanup-required.tsv"
            fi

            FINDING_NUM=$((FINDING_NUM + 1)); CRITICAL=$((CRITICAL + 1))
            android_pt_calculate_risk "CRITICAL" "REMOTE_NO_INTERACTION" "CONFIRMED"
            echo -e "${RED}[CRITICAL]${NC} Firebase Cloud Storage - PUBLIC UPLOAD [Risk: $RISK_SCORE $RISK_CLASS]"
            echo "  Bucket: $BUCKET"
            echo "  Test file uploaded; cleanup was attempted immediately."
            echo ""
            write_finding "Firebase Cloud Storage Public Upload" "MASVS-STORAGE-1" "CRITICAL" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                "Firebase Cloud Storage allows unauthenticated file uploads. Attackers can upload malicious content." \
                "POST to storage bucket succeeded\nCleanup attempted for object: ${STORAGE_PROBE_NAME}" \
                "Deny unauthenticated uploads in Storage Security Rules."
        else
            echo -e "  ${GREEN}[-] Storage upload denied${NC}"
        fi
        else
            echo -e "  ${CYAN}[*] Upload probe skipped (requires --allow-write-probes)${NC}"
        fi
        echo ""
    fi

    # --- Test 3: Firestore ---
    if [ -n "$FB_PROJECT_ID" ]; then
        echo "[*] Testing Firestore: $FB_PROJECT_ID"

        FIRESTORE_RESP=$(curl -s --max-time 10 \
            "https://firestore.googleapis.com/v1/projects/${FB_PROJECT_ID}/databases/(default)/documents" 2>/dev/null || true)
        if echo "$FIRESTORE_RESP" | grep -q '"documents"'; then
            FINDING_NUM=$((FINDING_NUM + 1)); HIGH=$((HIGH + 1))
            android_pt_calculate_risk "HIGH" "REMOTE_NO_INTERACTION" "CONFIRMED"
            DOC_COUNT=$(echo "$FIRESTORE_RESP" | grep -c '"name"') || DOC_COUNT=0
            echo -e "${RED}[HIGH]${NC} Firestore - PUBLIC READ ACCESS ($DOC_COUNT documents) [Risk: $RISK_SCORE $RISK_CLASS]"
            echo "  Project: $FB_PROJECT_ID"
            echo ""
            write_finding "Firestore Public Read Access" "MASVS-STORAGE-1" "HIGH" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                "Cloud Firestore database is publicly readable. $DOC_COUNT document(s) accessible without authentication." \
                "GET https://firestore.googleapis.com/v1/projects/${FB_PROJECT_ID}/databases/(default)/documents" \
                "Set Firestore Security Rules to require authentication."
        else
            echo -e "  ${GREEN}[-] Firestore read access denied${NC}"
        fi
        echo ""
    fi

    # --- Test 4: Remote Config ---
    if [ -n "$FB_PROJECT_ID" ] && [ -n "$FB_API_KEY" ]; then
        PROJECT_NUM="${FB_SENDER_ID:-}"
        if [ -n "$PROJECT_NUM" ]; then
            echo "[*] Testing Remote Config: project $PROJECT_NUM"

            RC_RESP=$(curl -s --max-time 10 -X POST \
                -H "Content-Type: application/json" \
                "https://firebaseremoteconfig.googleapis.com/v1/projects/${PROJECT_NUM}/namespaces/firebase:fetch?key=${FB_API_KEY}" \
                -d '{"appId": "'"${FB_APP_ID:-}"'", "appInstanceId": "test"}' 2>/dev/null || true)
            if echo "$RC_RESP" | grep -q '"entries"'; then
                FINDING_NUM=$((FINDING_NUM + 1)); MEDIUM=$((MEDIUM + 1))
                android_pt_calculate_risk "MEDIUM" "REMOTE_NO_INTERACTION" "CONFIRMED"
                echo -e "${YELLOW}[MEDIUM]${NC} Firebase Remote Config - PUBLICLY ACCESSIBLE [Risk: $RISK_SCORE $RISK_CLASS]"
                echo "  Config entries exposed. May contain feature flags, URLs, or sensitive values."
                echo ""
                write_finding "Firebase Remote Config Exposed" "MASVS-STORAGE-1" "MEDIUM" "CONFIRMED" "REMOTE_NO_INTERACTION" \
                    "Firebase Remote Config is accessible without authentication. May expose feature flags, internal URLs, or sensitive configuration." \
                    "POST to Remote Config API returned entries" \
                    "Review Remote Config for sensitive values. Use conditions to restrict access."
            else
                echo -e "  ${GREEN}[-] Remote Config not publicly accessible${NC}"
            fi
            echo ""
        fi
    fi

    # --- Test 5: Anonymous Authentication ---
    if [ -n "$FB_API_KEY" ] && $ALLOW_WRITE_PROBES; then
        echo "[*] Testing Anonymous Authentication..."

        AUTH_RESP=$(curl -s --max-time 10 -X POST \
            -H "Content-Type: application/json" \
            "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${FB_API_KEY}" \
            -d '{"returnSecureToken":true}' 2>/dev/null || true)
        if echo "$AUTH_RESP" | grep -q '"idToken"'; then
            ID_TOKEN=$(echo "$AUTH_RESP" | sed -n 's/.*"idToken"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || true)
            if [ -n "$ID_TOKEN" ]; then
                DELETE_AUTH_RESP=$(curl -s --max-time 10 -X POST \
                    -H "Content-Type: application/json" \
                    "https://identitytoolkit.googleapis.com/v1/accounts:delete?key=${FB_API_KEY}" \
                    -d '{"idToken":"'"${ID_TOKEN}"'"}' 2>/dev/null || true)
                if echo "$DELETE_AUTH_RESP" | grep -qi '"error"'; then
                    echo -e "  ${YELLOW}[!] Anonymous account cleanup may have failed; verify manually${NC}"
                fi
            fi
            FINDING_NUM=$((FINDING_NUM + 1)); INFO=$((INFO + 1))
            android_pt_calculate_risk "INFO" "REMOTE_NO_INTERACTION" "INFORMATIONAL"
            echo -e "${CYAN}[INFO]${NC} Firebase Anonymous Authentication - ENABLED (observation)"
            echo "  Anonymous sign-up succeeded. Check if anonymous users have excessive permissions."
            echo ""
            write_finding "Firebase Anonymous Authentication Enabled" "MASVS-AUTH-1" "INFO" "INFORMATIONAL" "REMOTE_NO_INTERACTION" \
                "Firebase allows anonymous authentication. This is not a vulnerability by itself; validate service rules and authorization before escalating it." \
                "POST to identitytoolkit signUp API returned idToken" \
                "If anonymous auth is not needed, disable it in Firebase Console > Authentication > Sign-in method. If needed, ensure security rules differentiate between anonymous and verified users."
        else
            echo -e "  ${GREEN}[-] Anonymous authentication not enabled or API key restricted${NC}"
        fi
        echo ""
    fi
fi

# ============================================================
# Phase 3: Summary
# ============================================================
echo "=============================="
echo "=== Firebase Scan Complete ==="
echo "=============================="
echo ""
echo "Findings summary:"
echo -e "  ${RED}Critical: $CRITICAL${NC}"
echo -e "  ${RED}High:     $HIGH${NC}"
echo -e "  ${YELLOW}Medium:   $MEDIUM${NC}"
echo -e "  ${YELLOW}Low:      $LOW${NC}"
echo -e "  ${CYAN}Info:     $INFO${NC}"
echo "  Total:    $FINDING_NUM"

if ! $ACTIVE_TESTING && [ "$FINDING_NUM" -eq 0 ]; then
    echo ""
    if [ -n "$FB_PROJECT_ID" ] || [ -n "$FB_API_KEY" ]; then
        echo "Firebase configuration extracted. Run with --confirm-active-testing to validate for misconfigurations."
    else
        echo "No Firebase configuration found."
    fi
fi

if $ACTIVE_TESTING && [ "$FINDING_NUM" -eq 0 ]; then
    echo ""
    echo -e "${GREEN}No Firebase misconfigurations found. All tested services are properly secured.${NC}"
fi

if [ -n "$OUTPUT_DIR" ]; then
    echo ""
    echo "Findings written to: $OUTPUT_DIR/"
fi
