#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${1:-1.0.0}"
shift || true

VM_MEM="${VM_MEM:-2048}"
VM_CPUS="${VM_CPUS:-2}"

LAN_PORT="${LAN_PORT:-12345}"
VM_RESET="${VM_RESET:-0}"
VM_REBUILD="${VM_REBUILD:-0}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "ERROR: qemu-system-x86_64 not found in PATH." >&2
    exit 1
fi

OUT_DIR="$ROOT_DIR/image/mkosi.output"
RAW_ZST="$OUT_DIR/gardenwall_${VERSION}_x86-64.raw.zst"
RAW_IMG="$OUT_DIR/gardenwall_${VERSION}_x86-64.raw"

if [ "$VM_REBUILD" = "1" ] || { [ ! -f "$RAW_ZST" ] && [ ! -f "$RAW_IMG" ]; }; then
    echo "==> Built image missing (or VM_REBUILD=1); building gardenwall ${VERSION}..."
    if command -v just >/dev/null 2>&1; then
        just build-image "$VERSION"
    else
        GARDENWALL_IMAGE_VERSION="$VERSION" ./scripts/stage-image.sh
        [ -f image/mkosi.key ] && [ -f image/mkosi.crt ] || mkosi -C image genkey
        sudo mkosi -C image --image-version="$VERSION" --force build
    fi
fi

SRC_IMG=""
SRC_IS_ZST=0
if [ -f "$RAW_ZST" ]; then
    SRC_IMG="$RAW_ZST"
    SRC_IS_ZST=1
elif [ -f "$RAW_IMG" ]; then
    SRC_IMG="$RAW_IMG"
else
    echo "ERROR: Built image not found for version '$VERSION' after build." >&2
    echo "Expected $RAW_ZST or $RAW_IMG" >&2
    exit 1
fi

instance=$VERSION
if [[ ${VM_CLIENT:-0} == 1 ]]; then
    instance=client-$VERSION
    network=(-smbios type=1,product=GardenwallClient
             -netdev "socket,id=lan,connect=127.0.0.1:$LAN_PORT"
             -device virtio-net-pci,netdev=lan,mac=52:54:00:47:57:03)
else
    network=(-netdev user,id=wan -device virtio-net-pci,netdev=wan,addr=2
             -netdev "socket,id=lan,listen=127.0.0.1:$LAN_PORT"
             -device virtio-net-pci,netdev=lan,addr=3)
fi
VM_DISK="$OUT_DIR/vm-disk-${instance}.raw"
VM_VARS="$OUT_DIR/vm-ovmf-vars-${instance}.fd"

if [ "$VM_RESET" = "1" ] || [ ! -f "$VM_DISK" ] || [ "$SRC_IMG" -nt "$VM_DISK" ]; then
    echo "==> Preparing writable VM disk: $VM_DISK"
    if [ "$SRC_IS_ZST" = "1" ]; then
        if ! command -v zstd >/dev/null 2>&1; then
            echo "ERROR: zstd is required to decompress $RAW_ZST" >&2
            exit 1
        fi
        zstd -d -f "$SRC_IMG" -o "$VM_DISK"
    else
        cp -f --reflink=auto "$SRC_IMG" "$VM_DISK"
    fi
fi

# The default image contains only ESP and verified root partitions. Both
# the initrd and the running system mount XFS by the GPT label "var".
VM_STATE="$OUT_DIR/vm-state-${instance}.raw"
if [ "$VM_RESET" = "1" ] || [ ! -f "$VM_STATE" ]; then
    work=$(mktemp -d "$OUT_DIR/.vm-state-XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/definitions"
    cat >"$work/definitions/50-var.conf" <<'PARTITION'
[Partition]
Type=var
Label=var
Format=xfs
SizeMinBytes=512M
PARTITION
    TMPDIR="$work" systemd-repart --offline=yes --empty=create --size=auto \
        --definitions="$work/definitions" --dry-run=no "$work/state.raw"
    mv "$work/state.raw" "$VM_STATE"
    rm -rf "$work"
    trap - EXIT
fi

OVMF_CODE=""
OVMF_VARS_TMPL=""
for pair in \
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
    "/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd:/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd" \
    "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
    "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"; do
    code="${pair%%:*}"
    vars="${pair#*:}"
    if [ -f "$code" ] && [ -f "$vars" ]; then
        OVMF_CODE="$code"
        OVMF_VARS_TMPL="$vars"
        break
    fi
done

if [ -z "$OVMF_CODE" ]; then
    echo "ERROR: Could not find OVMF UEFI firmware (OVMF_CODE*.fd / OVMF_VARS*.fd)." >&2
    exit 1
fi

if [ "$VM_RESET" = "1" ] || [ ! -f "$VM_VARS" ]; then
    cp -f "$OVMF_VARS_TMPL" "$VM_VARS"
fi

KVM_ARGS=()
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    KVM_ARGS=(-enable-kvm -cpu host)
else
    echo "WARNING: /dev/kvm is not accessible; falling back to TCG software emulation." >&2
    KVM_ARGS=(-cpu max)
fi

cat <<EOF
==> Booting Gardenwall VM (version ${VERSION})
    Disk      : ${VM_DISK}
    State     : ${VM_STATE}
    Login     : root / root
    LAN SSH   : ssh -p 2222 root@10.10.0.1
    LAN socket: 127.0.0.1:${LAN_PORT} (connect a client VM with: -netdev socket,id=lan,connect=127.0.0.1:${LAN_PORT})
    Quit QEMU : Ctrl-A then X
EOF

exec qemu-system-x86_64 \
    -machine q35 \
    "${KVM_ARGS[@]}" \
    -m "$VM_MEM" \
    -smp "$VM_CPUS" \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$VM_VARS" \
    -drive "file=$VM_DISK,format=raw,if=virtio" \
    -drive "file=$VM_STATE,format=raw,if=virtio" \
    "${network[@]}" \
    -nographic \
    "$@"
