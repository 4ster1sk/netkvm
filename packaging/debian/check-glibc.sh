#!/usr/bin/env bash
set -euo pipefail

# Verify that ELF binaries only require GLIBC versions <= MAX_GLIBC (default: 2.36 for Debian 12 Bookworm).

MAX_GLIBC="2.36"
BINARIES=()

usage() {
    cat <<'EOF'
Usage: check-glibc.sh [--max-glibc <ver>] <binary> [<binary> ...]

Verifies that each ELF binary requires only GLIBC symbol versions <= <ver>
(default: 2.36, matching Debian 12 Bookworm).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --max-glibc)
            MAX_GLIBC="${2:?--max-glibc requires a version argument}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            BINARIES+=("$1")
            shift
            ;;
    esac
done

if [[ ${#BINARIES[@]} -eq 0 ]]; then
    echo "error: at least one binary path is required" >&2
    usage >&2
    exit 1
fi

version_le() {
    local a="$1"
    local b="$2"
    if command -v dpkg >/dev/null 2>&1; then
        dpkg --compare-versions "$a" le "$b"
    else
        [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" == "$a" ]]
    fi
}

status=0

for bin in "${BINARIES[@]}"; do
    if [[ ! -f "$bin" ]]; then
        echo "error: binary not found: $bin" >&2
        status=1
        continue
    fi

    if command -v readelf >/dev/null 2>&1; then
        versions="$(readelf -V "$bin" 2>/dev/null | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -uV || true)"
    elif command -v objdump >/dev/null 2>&1; then
        versions="$(objdump -T "$bin" 2>/dev/null | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -uV || true)"
    else
        echo "error: neither readelf nor objdump is available" >&2
        exit 1
    fi

    if [[ -z "$versions" ]]; then
        echo "[OK] $bin: no GLIBC symbol requirements (static or non-glibc binary)"
        continue
    fi

    max_found=""
    bad_versions=()
    while IFS= read -r ver; do
        [[ -z "$ver" ]] && continue
        max_found="$ver"
        if ! version_le "$ver" "$MAX_GLIBC"; then
            bad_versions+=("$ver")
        fi
    done <<< "$versions"

    if [[ ${#bad_versions[@]} -gt 0 ]]; then
        echo "[FAIL] $bin: requires GLIBC > ${MAX_GLIBC}: ${bad_versions[*]}" >&2
        status=1
    else
        echo "[OK] $bin: max GLIBC requirement is ${max_found} (<= ${MAX_GLIBC})"
    fi
done

exit "$status"
