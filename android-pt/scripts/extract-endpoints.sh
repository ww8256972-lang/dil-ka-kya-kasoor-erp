#!/usr/bin/env bash
# extract-endpoints.sh - Extract API endpoints and URLs from decompiled source
# Usage: extract-endpoints.sh <source_directory> [--retrofit|--urls|--all] [--output DIR]
set -euo pipefail

SOURCE_DIR=""
OUTPUT_DIR=""
FILTER="--all"
URL_CACHE=""
# Shared URL character class. NOTE: keep '-' at the END (literal hyphen) - placing
# an escaped '\-' mid-class makes POSIX/ugrep parse it as an invalid range.
URL_PATTERN='(https?://|wss?://|ws://|content://|gs://|s3://)[a-zA-Z0-9._/?&=:%+#~@,-]+'

# Cleanup temp files on exit
cleanup() { if [ -n "${URL_CACHE:-}" ]; then rm -f "$URL_CACHE" 2>/dev/null || true; fi; }
trap cleanup EXIT

require_arg_value() {
    local option="$1"
    local value="${2:-}"
    if [ -z "$value" ] || [[ "$value" == --* ]]; then
        echo "Error: $option requires a value"
        exit 1
    fi
}

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --output|-o) require_arg_value "$1" "${2:-}"; OUTPUT_DIR="$2"; shift 2 ;;
        --retrofit|--urls|--all) FILTER="$1"; shift ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) [ -z "$SOURCE_DIR" ] || { echo "Unexpected argument: $1" >&2; exit 2; }; SOURCE_DIR="$1"; shift ;;
    esac
done
SOURCE_DIR="${SOURCE_DIR:-.}"

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    echo "Usage: extract-endpoints.sh <source_directory> [--retrofit|--urls|--all] [--output DIR]"
    exit 1
fi

# --- Single-pass URL extraction cache ---

extract_all_urls_cache() {
    # Free any previous cache so repeated calls (run_extraction + write_json_output)
    # don't leak temp files.
    if [ -n "${URL_CACHE:-}" ]; then rm -f "$URL_CACHE" 2>/dev/null || true; fi
    URL_CACHE=$(mktemp)
    grep -rnoE --include="*.java" --include="*.kt" --include="*.xml" --include="*.json" \
        --include="*.js" --include="*.properties" --include="*.smali" \
        "$URL_PATTERN" \
        "$SOURCE_DIR" 2>/dev/null | sort -u > "$URL_CACHE" || true
}

# --- Extraction functions ---

extract_retrofit() {
    echo "--- Retrofit Endpoints ---"
    # Find Retrofit interface declarations and their annotations (Java + Kotlin)
    grep -rn --include="*.java" --include="*.kt" -E "@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\(" \
        "$SOURCE_DIR" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""

    # Find base URLs
    echo "--- Retrofit Base URLs ---"
    grep -rn --include="*.java" --include="*.kt" -E "(baseUrl|BASE_URL|base_url|baseURL)\s*[:=(]" \
        "$SOURCE_DIR" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_okhttp() {
    echo "--- OkHttp Direct Calls ---"
    grep -rn --include="*.java" --include="*.kt" -E "(Request\.Builder|HttpUrl\.parse|HttpUrl\.get|newCall\()" \
        "$SOURCE_DIR" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_webview() {
    echo "--- WebView URLs ---"
    grep -rn --include="*.java" --include="*.kt" -E "\.loadUrl\(|\.loadData\(|\.loadDataWithBaseURL\(" \
        "$SOURCE_DIR" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_deeplinks() {
    echo "--- Deep Links (from Manifest) ---"
    MANIFEST=$(find "$SOURCE_DIR" -name "AndroidManifest.xml" -not -path '*/original/*' -print -quit 2>/dev/null)
    if [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ]; then
        grep -n "android:scheme\|android:host\|android:pathPrefix\|android:path\|android:pathPattern" \
            "$MANIFEST" 2>/dev/null | while read -r line; do
            echo "  $line"
        done || true
    else
        echo "  AndroidManifest.xml not found in source directory"
    fi
    echo ""
}

extract_string_resources() {
    echo "--- URLs in String Resources ---"
    find "$SOURCE_DIR" -name "strings.xml" 2>/dev/null | while read -r strfile; do
        grep -noE 'https?://[a-zA-Z0-9._/?&=:%+#~@-]+' "$strfile" 2>/dev/null | while read -r line; do
            echo "  $strfile:$line"
        done || true
    done
    echo ""
}

extract_kotlin_coroutines() {
    echo "--- Kotlin Coroutine Network Calls ---"
    grep -rn --include="*.kt" -E "(suspend\s+fun|withContext|Dispatchers\.IO|CoroutineScope)" \
        "$SOURCE_DIR" 2>/dev/null | grep -iE "(api|request|fetch|call|http|url|endpoint)" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_graphql() {
    echo "--- GraphQL Endpoints ---"
    grep -rn --include="*.java" --include="*.kt" --include="*.json" --include="*.js" \
        -iE "(graphql|query\s*\{|mutation\s*\{|subscription\s*\{)" \
        "$SOURCE_DIR" 2>/dev/null | head -20 | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

# --- New cache-based extraction functions ---

extract_firebase_urls() {
    echo "--- Firebase URLs ---"
    grep -iE '(firebaseio\.com|firebaseapp\.com|googleapis\.com/firebase|fcm\.googleapis\.com|firebasestorage\.googleapis\.com)' "$URL_CACHE" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_cloud_storage() {
    echo "--- Cloud Storage URLs ---"
    grep -iE '(gs://|s3://|s3\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com)' "$URL_CACHE" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_content_providers() {
    echo "--- Content Provider URIs ---"
    grep -E 'content://' "$URL_CACHE" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_websocket() {
    echo "--- WebSocket URLs ---"
    grep -E 'wss?://' "$URL_CACHE" 2>/dev/null | while read -r line; do
        echo "  $line"
    done || true
    echo ""
}

extract_urls() {
    echo "--- All HTTP/HTTPS URLs ---"
    grep -E 'https?://' "$URL_CACHE" 2>/dev/null | while read -r line; do echo "  $line"; done || true
    local occurrences distinct
    occurrences=$(grep -cE 'https?://' "$URL_CACHE" 2>/dev/null) || occurrences=0
    # Distinct URL *values* (strip the file:line: prefix by re-extracting the URL).
    distinct=$(grep -oE "$URL_PATTERN" "$URL_CACHE" 2>/dev/null | grep -E 'https?://' | sort -u | grep -c . ) || distinct=0
    echo "  ($distinct distinct URL value(s) across $occurrences occurrence(s))"
    echo ""
}

# --- Main scan logic ---

run_extraction() {
    echo "=== Android PT - Endpoint Extractor ==="
    echo "Scanning: $SOURCE_DIR"
    echo ""

    case "$FILTER" in
        --retrofit)
            extract_retrofit
            ;;
        --urls)
            extract_all_urls_cache
            extract_urls
            ;;
        --all|*)
            extract_all_urls_cache
            extract_retrofit
            extract_okhttp
            extract_webview
            extract_deeplinks
            extract_string_resources
            extract_kotlin_coroutines
            extract_graphql
            extract_firebase_urls
            extract_cloud_storage
            extract_content_providers
            extract_websocket
            extract_urls
            ;;
    esac

    echo "=== Extraction Complete ==="
}

write_json_output() {
    local json_file="$1"
    local url_count=0
    local url_json=""
    local values_file

    extract_all_urls_cache
    # Distinct URL *values* (the cache holds file:line:url tuples; re-extract the URL).
    values_file=$(mktemp)
    grep -oE "$URL_PATTERN" "$URL_CACHE" 2>/dev/null | sort -u > "$values_file" || true
    url_count=$(grep -c . "$values_file" 2>/dev/null) || url_count=0

    if [ "$url_count" -gt 0 ]; then
        url_json=$(awk '
BEGIN { first=1 }
{
    gsub(/\\/,"\\\\");
    gsub(/"/,"\\\"");
    gsub(/\t/,"\\t");
    gsub(/\r/,"\\r");
    gsub(/[[:cntrl:]]/," ");
    printf "%s    \"%s\"", first ? "" : ",\n", $0;
    first=0
}
END { printf "\n" }' "$values_file")
    fi
    rm -f "$values_file" 2>/dev/null || true

    cat > "$json_file" << EOF
{
  "scan_date": "$(date '+%Y-%m-%d %H:%M:%S')",
  "source": "$(json_escape "$SOURCE_DIR")",
  "filter": "$(json_escape "$FILTER")",
  "unique_url_count": $url_count,
  "urls": [
$url_json
  ]
}
EOF
}

# --- Output handling ---

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"
    run_extraction | tee "$OUTPUT_DIR/endpoints-report.md"
    write_json_output "$OUTPUT_DIR/endpoints.json"
else
    run_extraction
fi
