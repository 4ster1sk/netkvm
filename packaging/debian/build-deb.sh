#!/usr/bin/env bash
set -euo pipefail

# Build Debian (.deb) packages for netkvm (Debian 12 Bookworm+ compatible).
# Uses `dpkg-deb --build --root-owner-group` for reproducible ownership.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
LINUX_PKG_DIR="${WORKSPACE_ROOT}/packaging/linux"
DEBIAN_PKG_DIR="${WORKSPACE_ROOT}/packaging/debian"

PACKAGE=""
ARCH=""
BINARY=""
OUT_DIR="${WORKSPACE_ROOT}/dist"
VERSION=""
TARGET_DIR="${WORKSPACE_ROOT}/target"

GUI_RUNTIME_DEPS=(
    "fontconfig"
    "libegl1"
    "libfontconfig1"
    "libfreetype6"
    "libgl1"
    "libwayland-client0"
    "libx11-6"
    "libxcursor1"
    "libxi6"
    "libxkbcommon0"
    "libxkbcommon-x11-0"
    "libxrandr2"
)

CLEANUP_DIRS=()
cleanup() {
    local dir
    for dir in "${CLEANUP_DIRS[@]}"; do
        if [[ -n "$dir" && -d "$dir" ]]; then
            rm -rf "$dir"
        fi
    done
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: build-deb.sh <package> [options]

Packages:
  netkvm-clientd    Client virtual input daemon (amd64, arm64, armhf)
  netkvm-hostd      Host input capture & routing daemon (amd64, arm64)
  netkvm-gui        Desktop GUI & system tray (amd64, arm64)
  all               Build all supported packages for the selected --arch

Options:
  --package <pkg>     Package name (alternative to positional <package>)
  --arch <arch>       Debian architecture: amd64, arm64, armhf (default: host arch)
  --binary <path>     Path to compiled binary (single package mode)
  --out-dir <dir>     Output directory for .deb files (default: dist)
  --version <ver>     Package version (default: workspace.package.version in Cargo.toml)
  --target-dir <dir>  Cargo target directory for auto-locating binaries (default: target)
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --package)
            PACKAGE="${2:?--package requires a value}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?--arch requires a value}"
            shift 2
            ;;
        --binary)
            BINARY="${2:?--binary requires a value}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:?--out-dir requires a value}"
            shift 2
            ;;
        --version)
            VERSION="${2:?--version requires a value}"
            shift 2
            ;;
        --target-dir)
            TARGET_DIR="${2:?--target-dir requires a value}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [[ -z "$PACKAGE" ]]; then
                PACKAGE="$1"
                shift
            else
                echo "error: unexpected positional argument: $1" >&2
                usage >&2
                exit 1
            fi
            ;;
    esac
done

if [[ -z "$PACKAGE" ]]; then
    echo "error: package name is required (netkvm-clientd | netkvm-hostd | netkvm-gui | all)" >&2
    usage >&2
    exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "error: dpkg-deb is required to build .deb packages" >&2
    exit 1
fi

if [[ -z "$ARCH" ]]; then
    if command -v dpkg >/dev/null 2>&1; then
        ARCH="$(dpkg --print-architecture)"
    else
        ARCH="amd64"
    fi
fi

case "$ARCH" in
    amd64|arm64|armhf) ;;
    *)
        echo "error: unsupported architecture '$ARCH' (expected: amd64, arm64, armhf)" >&2
        exit 1
        ;;
esac

extract_workspace_version() {
    awk '
        /^\[workspace\.package\]/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && /^[[:space:]]*version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"/, "")
            gsub(/".*/, "")
            print
            exit
        }
    ' "${WORKSPACE_ROOT}/Cargo.toml"
}

if [[ -z "$VERSION" ]]; then
    VERSION="$(extract_workspace_version)"
    if [[ -z "$VERSION" ]]; then
        echo "error: failed to read workspace.package.version from ${WORKSPACE_ROOT}/Cargo.toml" >&2
        exit 1
    fi
fi

# Verify that an ELF binary's architecture matches the target Debian architecture.
verify_elf_arch() {
    local bin="$1"
    local arch="$2"
    if ! command -v readelf >/dev/null 2>&1; then
        return 0
    fi

    local header
    header="$(readelf -h "$bin" 2>/dev/null || true)"
    if [[ -z "$header" ]]; then
        echo "error: '$bin' is not a valid ELF binary" >&2
        exit 1
    fi

    local machine class
    machine="$(awk -F: '/Machine:/ {gsub(/^[[:space:]]+/, "", $2); print $2; exit}' <<< "$header")"
    class="$(awk -F: '/Class:/ {gsub(/^[[:space:]]+/, "", $2); print $2; exit}' <<< "$header")"

    case "$arch" in
        amd64)
            if [[ "$machine" != *"X86-64"* || "$class" != "ELF64" ]]; then
                echo "error: binary '$bin' has ELF ($class / $machine), expected amd64 (ELF64 / X86-64)" >&2
                exit 1
            fi
            ;;
        arm64)
            if [[ "$machine" != *"AArch64"* || "$class" != "ELF64" ]]; then
                echo "error: binary '$bin' has ELF ($class / $machine), expected arm64 (ELF64 / AArch64)" >&2
                exit 1
            fi
            ;;
        armhf)
            if [[ "$machine" != "ARM" || "$class" != "ELF32" ]]; then
                echo "error: binary '$bin' has ELF ($class / $machine), expected armhf (ELF32 / ARM)" >&2
                exit 1
            fi
            ;;
    esac
}

# Strip an installed binary using the architecture-appropriate strip tool if available.
strip_binary() {
    local bin="$1"
    local arch="$2"
    local host_arch=""
    if command -v dpkg >/dev/null 2>&1; then
        host_arch="$(dpkg --print-architecture)"
    fi

    local strip_cmd=""
    if [[ "$arch" == "$host_arch" ]] && command -v strip >/dev/null 2>&1; then
        strip_cmd="strip"
    else
        case "$arch" in
            amd64) command -v x86_64-linux-gnu-strip >/dev/null 2>&1 && strip_cmd="x86_64-linux-gnu-strip" ;;
            arm64) command -v aarch64-linux-gnu-strip >/dev/null 2>&1 && strip_cmd="aarch64-linux-gnu-strip" ;;
            armhf) command -v arm-linux-gnueabihf-strip >/dev/null 2>&1 && strip_cmd="arm-linux-gnueabihf-strip" ;;
        esac
    fi

    if [[ -n "$strip_cmd" ]]; then
        "$strip_cmd" --strip-unneeded "$bin" 2>/dev/null || "$strip_cmd" "$bin" 2>/dev/null || true
    fi
}

# Check whether an ELF binary dynamically links against a given library prefix.
elf_needs_lib() {
    local bin="$1"
    local pattern="$2"
    if command -v readelf >/dev/null 2>&1; then
        readelf -d "$bin" 2>/dev/null | grep -qE "NEEDED.*\[${pattern}"
        return $?
    elif command -v objdump >/dev/null 2>&1; then
        objdump -p "$bin" 2>/dev/null | grep -qE "NEEDED[[:space:]]+${pattern}"
        return $?
    else
        return 0
    fi
}

is_glibc_dynamic() {
    elf_needs_lib "$1" 'libc\.so'
}

# Compute Depends for netkvm-gui using dpkg-shlibdeps when native, merged with runtime dlopen GUI libs.
compute_gui_depends() {
    local bin="$1"
    local host_arch=""
    if command -v dpkg >/dev/null 2>&1; then
        host_arch="$(dpkg --print-architecture)"
    fi

    local shlibs_deps=""
    if [[ "$host_arch" == "$ARCH" ]] && command -v dpkg-shlibdeps >/dev/null 2>&1; then
        local shlib_tmp
        shlib_tmp="$(mktemp -d)"
        CLEANUP_DIRS+=("$shlib_tmp")
        mkdir -p "${shlib_tmp}/debian"
        cat > "${shlib_tmp}/debian/control" <<'EOF'
Source: netkvm-gui
Maintainer: netkvm maintainers <maintainers@netkvm.local>

Package: netkvm-gui
Architecture: any
Description: netkvm desktop GUI
EOF
        local abs_bin
        abs_bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
        if shlibs_out="$(cd "$shlib_tmp" && dpkg-shlibdeps -O "$abs_bin" 2>/dev/null)"; then
            shlibs_deps="${shlibs_out#shlibs:Depends=}"
        fi
    fi

    if [[ -n "$shlibs_deps" ]]; then
        # Merge runtime dlopen GUI libraries that dpkg-shlibdeps cannot observe statically.
        local merged="$shlibs_deps"
        local dep
        for dep in "${GUI_RUNTIME_DEPS[@]}"; do
            if ! grep -qE "(^|, )${dep}([ ,]|$)" <<< "$merged"; then
                merged="${merged}, ${dep}"
            fi
        done
        echo "$merged"
    else
        local fallback="libc6 (>= 2.36), libgcc-s1"
        local dep
        for dep in "${GUI_RUNTIME_DEPS[@]}"; do
            fallback="${fallback}, ${dep}"
        done
        echo "$fallback"
    fi
}

default_binary_for() {
    local pkg="$1"
    local arch="$2"
    local triple=""
    case "$arch" in
        amd64) triple="x86_64-unknown-linux-gnu" ;;
        arm64) triple="aarch64-unknown-linux-gnu" ;;
        armhf) triple="armv7-unknown-linux-gnueabihf" ;;
    esac

    local host_arch=""
    if command -v dpkg >/dev/null 2>&1; then
        host_arch="$(dpkg --print-architecture)"
    fi

    local profile="release"
    if [[ "$pkg" == "netkvm-clientd" ]]; then
        profile="release-pi"
    fi

    local candidates=(
        "${TARGET_DIR}/${triple}/${profile}/${pkg}"
        "${TARGET_DIR}/${triple}/release/${pkg}"
    )

    # Only fall back to non-triple host target dirs when building for the host architecture.
    if [[ "$arch" == "$host_arch" ]]; then
        candidates+=(
            "${TARGET_DIR}/${profile}/${pkg}"
            "${TARGET_DIR}/release/${pkg}"
        )
    fi

    local candidate
    for candidate in "${candidates[@]}"; do
        if [[ -f "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done

    return 1
}

build_one() {
    local pkg="$1"
    local arch="$2"
    local bin_path="$3"

    case "$pkg" in
        netkvm-clientd)
            case "$arch" in
                amd64|arm64|armhf) ;;
                *) echo "error: $pkg does not support arch '$arch'" >&2; exit 1 ;;
            esac
            ;;
        netkvm-hostd)
            case "$arch" in
                amd64|arm64) ;;
                *) echo "error: $pkg does not support arch '$arch'" >&2; exit 1 ;;
            esac
            ;;
        netkvm-gui)
            case "$arch" in
                amd64|arm64) ;;
                *) echo "error: $pkg does not support arch '$arch'" >&2; exit 1 ;;
            esac
            ;;
        *)
            echo "error: unknown package '$pkg'" >&2
            exit 1
            ;;
    esac

    if [[ -z "$bin_path" ]]; then
        if ! bin_path="$(default_binary_for "$pkg" "$arch")"; then
            echo "error: binary not found for $pkg ($arch); pass --binary <path>" >&2
            exit 1
        fi
    fi

    if [[ ! -f "$bin_path" ]]; then
        echo "error: binary file does not exist: $bin_path" >&2
        exit 1
    fi

    verify_elf_arch "$bin_path" "$arch"

    local stage_dir
    stage_dir="$(mktemp -d)"
    CLEANUP_DIRS+=("${stage_dir}")
    chmod 0755 "${stage_dir}"

    install -d -m 0755 "${stage_dir}/usr/bin"
    install -m 0755 "$bin_path" "${stage_dir}/usr/bin/${pkg}"
    strip_binary "${stage_dir}/usr/bin/${pkg}" "$arch"

    local depends=""
    local recommends=""
    local section="net"
    local description=""

    case "$pkg" in
        netkvm-clientd)
            install -d -m 0755 "${stage_dir}/usr/lib/systemd/system"
            install -d -m 0755 "${stage_dir}/usr/lib/udev/rules.d"
            install -d -m 0755 "${stage_dir}/usr/lib/modules-load.d"

            sed 's|ExecStart=/usr/local/bin/netkvm-clientd|ExecStart=/usr/bin/netkvm-clientd|g' \
                "${LINUX_PKG_DIR}/netkvm-clientd.service" \
                > "${stage_dir}/usr/lib/systemd/system/netkvm-clientd.service"
            chmod 0644 "${stage_dir}/usr/lib/systemd/system/netkvm-clientd.service"

            install -m 0644 \
                "${DEBIAN_PKG_DIR}/udev/99-netkvm-clientd-uinput.rules" \
                "${stage_dir}/usr/lib/udev/rules.d/99-netkvm-clientd-uinput.rules"

            install -m 0644 \
                "${DEBIAN_PKG_DIR}/modules-load/netkvm-clientd-uinput.conf" \
                "${stage_dir}/usr/lib/modules-load.d/netkvm-clientd-uinput.conf"

            depends="systemd | systemd-sysv, udev"
            if elf_needs_lib "$bin_path" 'libgcc_s\.so'; then
                depends="libgcc-s1, ${depends}"
            fi
            if is_glibc_dynamic "$bin_path"; then
                depends="libc6 (>= 2.36), ${depends}"
            fi

            description="netkvm client virtual input daemon
 Lightweight, low-latency software KVM client daemon that receives
 encrypted (mTLS 1.3) keyboard and mouse events from netkvm-hostd and
 injects them via Linux /dev/uinput."
            ;;

        netkvm-hostd)
            install -d -m 0755 "${stage_dir}/usr/lib/systemd/system"
            install -d -m 0755 "${stage_dir}/usr/lib/udev/rules.d"
            install -d -m 0755 "${stage_dir}/usr/lib/modules-load.d"

            sed 's|ExecStart=/usr/local/bin/netkvm-hostd|ExecStart=/usr/bin/netkvm-hostd|g' \
                "${LINUX_PKG_DIR}/netkvm-hostd.service" \
                > "${stage_dir}/usr/lib/systemd/system/netkvm-hostd.service"
            chmod 0644 "${stage_dir}/usr/lib/systemd/system/netkvm-hostd.service"

            install -m 0644 \
                "${DEBIAN_PKG_DIR}/udev/99-netkvm-hostd-uinput.rules" \
                "${stage_dir}/usr/lib/udev/rules.d/99-netkvm-hostd-uinput.rules"

            install -m 0644 \
                "${DEBIAN_PKG_DIR}/modules-load/netkvm-hostd-uinput.conf" \
                "${stage_dir}/usr/lib/modules-load.d/netkvm-hostd-uinput.conf"

            depends="systemd | systemd-sysv, udev"
            if elf_needs_lib "$bin_path" 'libgcc_s\.so'; then
                depends="libgcc-s1, ${depends}"
            fi
            if is_glibc_dynamic "$bin_path"; then
                depends="libc6 (>= 2.36), ${depends}"
            fi

            description="netkvm host input capture and routing daemon
 Captures physical keyboard and mouse events via Linux evdev and routes
 them over mTLS 1.3 to paired netkvm-clientd instances."
            ;;

        netkvm-gui)
            section="utils"
            install -d -m 0755 "${stage_dir}/usr/share/applications"
            install -m 0644 \
                "${DEBIAN_PKG_DIR}/netkvm-gui.desktop" \
                "${stage_dir}/usr/share/applications/netkvm-gui.desktop"

            depends="$(compute_gui_depends "$bin_path")"
            recommends="netkvm-hostd, libvulkan1, fonts-noto-cjk | fonts-ipafont-gothic"

            description="netkvm desktop GUI and system tray controller
 Desktop graphical interface and system tray icon for controlling
 netkvm-hostd, managing paired clients, and switching active targets."
            ;;
    esac

    # Compute Installed-Size in KiB before creating DEBIAN metadata directory.
    local installed_size
    installed_size="$(du -sk "${stage_dir}" | awk '{print $1}')"

    install -d -m 0755 "${stage_dir}/DEBIAN"

    {
        echo "Package: ${pkg}"
        echo "Version: ${VERSION}"
        echo "Section: ${section}"
        echo "Priority: optional"
        echo "Architecture: ${arch}"
        echo "Installed-Size: ${installed_size}"
        echo "Maintainer: netkvm maintainers <maintainers@netkvm.local>"
        echo "Depends: ${depends}"
        if [[ -n "$recommends" ]]; then
            echo "Recommends: ${recommends}"
        fi
        echo "Description: ${description}"
    } > "${stage_dir}/DEBIAN/control"
    chmod 0644 "${stage_dir}/DEBIAN/control"

    if [[ "$pkg" == "netkvm-clientd" || "$pkg" == "netkvm-hostd" ]]; then
        local script
        for script in postinst prerm postrm; do
            install -m 0755 \
                "${DEBIAN_PKG_DIR}/scripts/${pkg}.${script}" \
                "${stage_dir}/DEBIAN/${script}"
        done
    fi

    mkdir -p "${OUT_DIR}"
    local out_deb="${OUT_DIR}/${pkg}_${VERSION}_${arch}.deb"

    echo "==> Building ${out_deb} (binary: ${bin_path})"
    dpkg-deb --build --root-owner-group "${stage_dir}" "${out_deb}"

    echo "==> Verifying ${out_deb}"
    dpkg-deb --info "${out_deb}"
}

if [[ "$PACKAGE" == "all" ]]; then
    if [[ -n "$BINARY" ]]; then
        echo "error: --binary cannot be used with package 'all'" >&2
        exit 1
    fi
    build_one "netkvm-clientd" "$ARCH" ""
    if [[ "$ARCH" == "amd64" || "$ARCH" == "arm64" ]]; then
        build_one "netkvm-hostd" "$ARCH" ""
        build_one "netkvm-gui" "$ARCH" ""
    fi
else
    build_one "$PACKAGE" "$ARCH" "$BINARY"
fi
