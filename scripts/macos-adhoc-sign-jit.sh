#!/bin/sh

set -eu

usage() {
    cat <<'EOF'
Usage: scripts/macos-adhoc-sign-jit.sh [--] <Mach-O binary>

Replace the binary's existing signature with an ad-hoc signature, enable the
hardened runtime, and embed com.apple.security.cs.allow-jit=true.
EOF
}

case "${1-}" in
    -h|--help)
        usage
        exit 0
        ;;
    --)
        shift
        ;;
esac

if [ "$#" -ne 1 ]; then
    usage >&2
    exit 64
fi

if [ "$(/usr/bin/uname -s)" != "Darwin" ]; then
    echo "error: this signing helper requires macOS" >&2
    exit 69
fi

binary_input=$1
if [ ! -f "$binary_input" ]; then
    echo "error: binary is not a regular file: $binary_input" >&2
    exit 66
fi

binary_dir=$(CDPATH='' cd -- "$(/usr/bin/dirname -- "$binary_input")" && pwd -P)
binary_name=$(/usr/bin/basename -- "$binary_input")
binary_path=$binary_dir/$binary_name

script_dir=$(CDPATH='' cd -- "$(/usr/bin/dirname -- "$0")" && pwd -P)
entitlements_path=$script_dir/macos-jit.entitlements
if [ ! -f "$entitlements_path" ]; then
    echo "error: entitlement file is missing: $entitlements_path" >&2
    exit 66
fi

/usr/bin/plutil -lint "$entitlements_path" >/dev/null

/usr/bin/codesign \
    --force \
    --sign - \
    --options runtime \
    --timestamp=none \
    --entitlements "$entitlements_path" \
    "$binary_path"

/usr/bin/codesign --verify --strict --verbose=2 "$binary_path"

temporary_dir=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/opsifter-sign.XXXXXX")
embedded_entitlements=$temporary_dir/embedded-entitlements.plist

cleanup() {
    if [ -f "$embedded_entitlements" ]; then
        /bin/unlink "$embedded_entitlements"
    fi
    /bin/rmdir -- "$temporary_dir" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

/usr/bin/codesign \
    --display \
    --entitlements "$embedded_entitlements" \
    --xml \
    "$binary_path" >/dev/null 2>&1

allow_jit=$(
    /usr/libexec/PlistBuddy \
        -c 'Print :com.apple.security.cs.allow-jit' \
        "$embedded_entitlements" 2>/dev/null || :
)
if [ "$allow_jit" != "true" ]; then
    echo "error: signed binary does not contain com.apple.security.cs.allow-jit=true" >&2
    exit 70
fi

echo "Ad-hoc signed with hardened runtime and JIT entitlement: $binary_path"
