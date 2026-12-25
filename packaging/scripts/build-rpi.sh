#!/usr/bin/env bash
set -euo pipefail

# Cross-build netkvm for Raspberry Pi (ARM64 and ARMv7 musl static binaries)
# using the size-optimized `release-pi` Cargo profile.
#
# Automatically detects `cargo-zigbuild` (preferred) or `cross`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${WORKSPACE_ROOT}/dist/rpi"

TARGETS=(
    "aarch64-unknown-linux-musl"
    "armv7-unknown-linux-musleabihf"
)

PACKAGES=(
    "netkvm-clientd"
    "netkvm-hostd"
)

if command -v cargo-zigbuild >/dev/null 2>&1; then
    BUILD_CMD=(cargo zigbuild)
    echo "==> Using cargo-zigbuild"
elif command -v cross >/dev/null 2>&1; then
    BUILD_CMD=(cross build)
    echo "==> Using cross"
else
    echo "error: neither cargo-zigbuild nor cross was found in PATH" >&2
    echo "       install one of them, e.g.: cargo install cargo-zigbuild" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
cd "${WORKSPACE_ROOT}"

for target in "${TARGETS[@]}"; do
    package_args=()
    for package in "${PACKAGES[@]}"; do
        package_args+=(--package "${package}")
    done

    echo "==> Building for ${target} (profile=release-pi)"
    "${BUILD_CMD[@]}" \
        --profile release-pi \
        --target "${target}" \
        "${package_args[@]}"

    for binary in "${PACKAGES[@]}"; do
        bin_path="${WORKSPACE_ROOT}/target/${target}/release-pi/${binary}"
        dest_path="${OUT_DIR}/${binary}-${target}"
        cp "${bin_path}" "${dest_path}"
        ls -lh "${dest_path}"
    done
done

echo "==> Done. Artifacts written to ${OUT_DIR}"
