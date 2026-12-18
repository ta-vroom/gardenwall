#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STAGE_DIR="${GARDENWALL_IMAGE_DIR:-$ROOT_DIR/image}/.mkosi.stage"
TARGET="${GARDENWALL_RUST_TARGET:-x86_64-unknown-linux-musl}"
ALLOW_HOST_GLIBC="${GARDENWALL_ALLOW_HOST_GLIBC:-0}"
REQUIRE_EBPF="${GARDENWALL_REQUIRE_EBPF:-0}"

echo "==> Building Web UI"
node ui/build.mjs

if ! rustup target list --installed | grep -qx "$TARGET"; then
    if [ "$ALLOW_HOST_GLIBC" = "1" ]; then
        TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
        echo "WARNING: Target x86_64-unknown-linux-musl not installed; using host target $TARGET (GARDENWALL_ALLOW_HOST_GLIBC=1)" >&2
    else
        echo "ERROR: Rust target '$TARGET' is not installed." >&2
        echo "Run 'rustup target add x86_64-unknown-linux-musl' (or set GARDENWALL_ALLOW_HOST_GLIBC=1 on an AlmaLinux 10 host)." >&2
        exit 1
    fi
fi

echo "==> Building routerd ($TARGET, release)"
cargo build --offline --release -p routerd --target "$TARGET"
ROUTERD_BIN="$ROOT_DIR/target/$TARGET/release/routerd"
if [ ! -x "$ROUTERD_BIN" ]; then
    echo "ERROR: Expected built binary at $ROUTERD_BIN" >&2
    exit 1
fi

EBPF_OBJ="${GARDENWALL_EBPF_OBJ:-}"
DEFAULT_EBPF_OBJ="$ROOT_DIR/crates/routerd-ebpf/target/bpfel-unknown-none/release/routerd-ebpf"
if [ -n "$EBPF_OBJ" ]; then
    if [ ! -f "$EBPF_OBJ" ]; then
        echo "ERROR: GARDENWALL_EBPF_OBJ=$EBPF_OBJ does not exist" >&2
        exit 1
    fi
elif command -v bpf-linker >/dev/null 2>&1; then
    echo "==> Building routerd-ebpf (bpfel-unknown-none, release)"
    cargo +"$(cat "$ROOT_DIR/crates/routerd-ebpf/toolchain")" build --manifest-path "$ROOT_DIR/crates/routerd-ebpf/Cargo.toml" \
        --offline --release --target bpfel-unknown-none -Z build-std=core
    EBPF_OBJ="$DEFAULT_EBPF_OBJ"
elif [ -f "$DEFAULT_EBPF_OBJ" ]; then
    echo "==> Using existing eBPF object at $DEFAULT_EBPF_OBJ"
    EBPF_OBJ="$DEFAULT_EBPF_OBJ"
else
    msg="bpf-linker not found and no prebuilt routerd-ebpf ELF present; staging without XDP object"
    if [ "$REQUIRE_EBPF" = "1" ]; then
        echo "ERROR: $msg (GARDENWALL_REQUIRE_EBPF=1)" >&2
        exit 1
    fi
    echo "WARNING: $msg" >&2
fi

echo "==> Populating $STAGE_DIR"
rm -rf "$STAGE_DIR"
install -d -m 0755 \
    "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/usr/share/gardenwall/ui" \
    "$STAGE_DIR/usr/share/gardenwall/config"

install -m 0755 "$ROUTERD_BIN" "$STAGE_DIR/usr/bin/routerd"
cp -a "$ROOT_DIR/ui/dist/." "$STAGE_DIR/usr/share/gardenwall/ui/"
UI_VERSION="${GARDENWALL_IMAGE_VERSION:-dev}"
UI_VERSION_ESCAPED="${UI_VERSION//\\/\\\\}"
UI_VERSION_ESCAPED="${UI_VERSION_ESCAPED//\"/\\\"}"
printf '{"version":"%s"}\n' "$UI_VERSION_ESCAPED" > "$STAGE_DIR/usr/share/gardenwall/ui/ui-version.json"
chmod 0644 "$STAGE_DIR/usr/share/gardenwall/ui/ui-version.json"
install -m 0644 "$ROOT_DIR"/config/*.pkl "$STAGE_DIR/usr/share/gardenwall/config/"
install -m 0644 "$ROOT_DIR"/image/factory/*.pkl "$STAGE_DIR/usr/share/gardenwall/config/"

if [ -n "$EBPF_OBJ" ] && [ -f "$EBPF_OBJ" ]; then
    install -d -m 0755 "$STAGE_DIR/usr/lib/gardenwall"
    install -m 0644 "$EBPF_OBJ" "$STAGE_DIR/usr/lib/gardenwall/routerd-ebpf"
fi

echo "==> Staged Gardenwall artifacts in $STAGE_DIR"
