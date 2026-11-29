#!/usr/bin/env bash
# native-scan.sh - Binary hardening review of native .so libraries (NX, RELRO,
# stack canary, FORTIFY, PIE), checksec-style. Static, read-only.
# Usage: native-scan.sh <decompiled_directory> [--output DIR] [--max N]
set -uo pipefail

SOURCE_DIR="${1:-.}"
OUTPUT_DIR=""
MAX_LIBS=80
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
        --max) require_arg_value "$1" "${2:-}"; MAX_LIBS="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: native-scan.sh <decompiled_directory> [--output DIR] [--max N]"
            echo "Reviews native .so binary hardening (NX, RELRO, stack canary, FORTIFY, PIE)."
            exit 0
            ;;
        --*) echo "Unknown option: $1" >&2; exit 2 ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$SOURCE_DIR" ]; then
    echo "Error: Directory not found: $SOURCE_DIR"
    exit 1
fi

YELLOW='\033[0;33m'; GREEN='\033[0;32m'; NC='\033[0m'

# Locate a readelf implementation.
READELF=""
for cand in readelf llvm-readelf eu-readelf; do
    if command -v "$cand" >/dev/null 2>&1; then READELF="$cand"; break; fi
done

echo "=== Android PT - Native Library Hardening ==="
echo "Scanning: $SOURCE_DIR"
echo ""

if [ -z "$READELF" ]; then
    echo -e "${YELLOW}[~]${NC} readelf not found - skipping native hardening analysis."
    echo "    Install binutils (readelf) or llvm (llvm-readelf) to enable this check."
    exit 0
fi

json_escape() {
    local value="${1:-}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '%s' "$value"
}

# Collect .so files (typically under lib/<abi>/). Dedup identical libs across ABIs by
# basename so we don't report the same library once per architecture.
SO_LIST=$(find "$SOURCE_DIR" -type f -name "*.so" 2>/dev/null | sort || true)
if [ -z "$SO_LIST" ]; then
    echo -e "${YELLOW}[~]${NC} No native .so libraries found."
    exit 0
fi

TOTAL_SO=$(printf '%s\n' "$SO_LIST" | grep -c . || true)
echo "[*] Found $TOTAL_SO native library file(s); analyzing up to $MAX_LIBS (deduplicated by name)."
echo ""

JSON_ITEMS=""
ANALYZED=0
WEAK_LIBS=0
SEEN_NAMES=""

printf '%-34s %-4s %-7s %-7s %-7s %-4s\n' "LIBRARY" "NX" "RELRO" "CANARY" "FORTIFY" "PIE"
printf '%-34s %-4s %-7s %-7s %-7s %-4s\n' "-------" "--" "-----" "------" "-------" "---"

while IFS= read -r so; do
    [ -n "$so" ] || continue
    base=$(basename "$so")
    # Skip duplicate basenames (same lib for other ABIs).
    case $'\n'"$SEEN_NAMES"$'\n' in
        *$'\n'"$base"$'\n'*) continue ;;
    esac
    SEEN_NAMES="${SEEN_NAMES}${base}"$'\n'
    [ "$ANALYZED" -ge "$MAX_LIBS" ] && continue

    hdr=$("$READELF" -hW "$so" 2>/dev/null || true)
    # Only analyze actual ELF objects.
    printf '%s' "$hdr" | grep -q "ELF Header" || continue
    ANALYZED=$((ANALYZED + 1))

    phdr=$("$READELF" -lW "$so" 2>/dev/null || true)
    dyn=$("$READELF" -dW "$so" 2>/dev/null || true)
    syms=$("$READELF" --dyn-syms -W "$so" 2>/dev/null || true)

    # NX: a GNU_STACK segment that is not executable (no RWE). Missing GNU_STACK on
    # modern Android still maps the stack non-exec, so treat "absent" as NX too.
    if printf '%s' "$phdr" | grep -q 'GNU_STACK'; then
        if printf '%s' "$phdr" | grep -E 'GNU_STACK' | grep -q 'RWE'; then NX="no"; else NX="yes"; fi
    else
        NX="yes"
    fi

    # RELRO: GNU_RELRO segment = partial; plus BIND_NOW / (NOW) flag = full.
    if printf '%s' "$phdr" | grep -q 'GNU_RELRO'; then
        if printf '%s' "$dyn" | grep -Eq 'BIND_NOW|\bNOW\b|FLAGS_1.*NOW'; then RELRO="full"; else RELRO="partial"; fi
    else
        RELRO="none"
    fi

    # Stack canary: reference to __stack_chk_fail / __stack_chk_guard.
    if printf '%s' "$syms" | grep -q '__stack_chk'; then CANARY="yes"; else CANARY="no"; fi

    # FORTIFY_SOURCE: presence of *_chk fortified libc wrappers.
    if printf '%s' "$syms" | grep -Eq '__[a-z_]+_chk\b'; then FORTIFY="yes"; else FORTIFY="no"; fi

    # PIE: shared objects (DYN) are position-independent by construction.
    if printf '%s' "$hdr" | grep -E 'Type:' | grep -q 'DYN'; then PIE="yes"; else PIE="no"; fi

    weak="no"
    if [ "$NX" = "no" ] || [ "$RELRO" = "none" ] || [ "$CANARY" = "no" ]; then
        weak="yes"; WEAK_LIBS=$((WEAK_LIBS + 1))
    fi

    color="$GREEN"; [ "$weak" = "yes" ] && color="$YELLOW"
    printf "${color}%-34s %-4s %-7s %-7s %-7s %-4s${NC}\n" "${base:0:34}" "$NX" "$RELRO" "$CANARY" "$FORTIFY" "$PIE"

    JSON_ITEMS="${JSON_ITEMS}${JSON_ITEMS:+,}
    {
      \"library\": \"$(json_escape "$base")\",
      \"nx\": \"$NX\",
      \"relro\": \"$RELRO\",
      \"stack_canary\": \"$CANARY\",
      \"fortify_source\": \"$FORTIFY\",
      \"pie\": \"$PIE\",
      \"weak\": $([ "$weak" = "yes" ] && echo true || echo false)
    }"
done <<< "$SO_LIST"

echo ""
echo "[*] Analyzed $ANALYZED unique library/ies; $WEAK_LIBS with weak hardening (missing NX, RELRO, or stack canary)."

if [ -n "$OUTPUT_DIR" ]; then
    mkdir -p "$OUTPUT_DIR"

    cat > "$OUTPUT_DIR/native-hardening.json" << EOF
{
  "scan_date": "$(date '+%Y-%m-%d %H:%M:%S')",
  "source": "$(json_escape "$SOURCE_DIR")",
  "total_so_files": $TOTAL_SO,
  "analyzed_unique": $ANALYZED,
  "weak_libraries": $WEAK_LIBS,
  "libraries": [$JSON_ITEMS
  ]
}
EOF

    # Emit an aggregated finding only when at least one library is weakly hardened.
    if [ "$WEAK_LIBS" -gt 0 ]; then
        WEAK_TABLE=$(python3 - "$OUTPUT_DIR/native-hardening.json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
rows = [l for l in d.get("libraries", []) if l.get("weak")]
print("| Library | NX | RELRO | Canary | FORTIFY | PIE |")
print("|---------|----|-------|--------|---------|-----|")
for l in rows:
    print("| %s | %s | %s | %s | %s | %s |" % (
        l["library"], l["nx"], l["relro"], l["stack_canary"], l["fortify_source"], l["pie"]))
PYEOF
)
        cat > "$OUTPUT_DIR/native-hardening-finding.md" << FINDING_EOF
## Native Libraries Missing Binary Hardening

**Type**: Finding
**MASVS Control**: MASVS-CODE-4
**Severity**: MEDIUM
**Confidence**: HIGH
**Exploitability**: LOCAL
**Status**: Confirmed via static binary inspection

### Description
$WEAK_LIBS of $ANALYZED analyzed native library/ies are missing one or more standard
binary exploitation mitigations (non-executable stack / RELRO / stack canary). Weak
hardening lowers the cost of exploiting any memory-corruption bug in native (JNI) code.

### Evidence
$WEAK_TABLE

### Impact
Without RELRO the GOT is writable and easier to hijack; without a stack canary, stack
buffer overflows are simpler to exploit; an executable stack enables classic shellcode
injection. These compound the impact of any native memory-safety defect.

### Remediation
Rebuild native libraries with full mitigations:
- Full RELRO: \`-Wl,-z,relro,-z,now\`
- Stack canaries: \`-fstack-protector-strong\`
- FORTIFY: \`-D_FORTIFY_SOURCE=2\` (with optimization enabled)
- Non-executable stack: \`-Wl,-z,noexecstack\`
Prefer current NDK toolchains, which enable most of these by default.
FINDING_EOF
        echo "Artifacts written to:"
        echo "  $OUTPUT_DIR/native-hardening.json"
        echo "  $OUTPUT_DIR/native-hardening-finding.md"
    else
        echo "Artifacts written to:"
        echo "  $OUTPUT_DIR/native-hardening.json"
    fi
fi
