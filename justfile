# Gardenwall task runner

set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes
default:
    @just --list

# Build the zero-dependency TypeScript web UI into ui/dist/
ui-build:
    node ui/build.mjs

# Build and run the web UI unit tests
ui-test: ui-build
    node --test ui/test/ui.test.mjs

# Build UI and start routerd in mock dataplane mode (no auth)
dev bind="127.0.0.1:8080": ui-build
    cargo run --offline -p routerd -- serve --mock --no-auth --bind {{bind}}

alias serve-mock := dev

# Build UI and start routerd in live dataplane mode
serve bind="127.0.0.1:8080" *args: ui-build
    cargo run --offline -p routerd -- serve --bind {{bind}} {{args}}

# Validate a Pkl configuration and render cbor, frr, or nft output
validate format="check" file="config/router.pkl":
    cargo run --offline -p routerctl -- validate {{file}} --format {{format}}

# Run routerctl subcommands against a running daemon
ctl *args:
    cargo run --offline -p routerctl -- {{args}}

# Run all Rust and Web UI tests
test: ui-test
    cargo test --offline --workspace

# Run Clippy with warnings treated as errors
clippy:
    cargo clippy --offline --workspace --all-targets -- -D warnings

# Type-check the eBPF kernel program (no bpf-linker required)
check-ebpf:
    cargo check --manifest-path crates/routerd-ebpf/Cargo.toml --offline

# Run full test, Clippy, and eBPF check suite
check: test clippy check-ebpf

# Build the UI and Rust workspace binaries
build: ui-build
    cargo build --offline --workspace

# Remove Rust build artifacts and compiled UI output
clean:
    cargo clean
    rm -rf ui/dist

# Build and stage routerd, routerctl, Web UI, and optional eBPF ELF for mkosi
stage-image:
    ./scripts/stage-image.sh

# Build the immutable AlmaLinux 10 mkosi OS image (version defaults to 1.0.0)
build-image version="1.0.0" *args:
    GARDENWALL_IMAGE_VERSION={{version}} ./scripts/stage-image.sh
    [ -f image/mkosi.key ] && [ -f image/mkosi.crt ] || mkosi -C image genkey
    sudo mkosi -C image --image-version={{version}} --force build {{args}}

# Boot a built Gardenwall OS image in QEMU (auto-builds on first run; VM_REBUILD=1 / VM_RESET=1)
vm version="1.0.0" *args:
    ./scripts/run-vm.sh {{version}} {{args}}

# Build a signed systemd-sysext image from image/mkosi.images/<name>
build-sysext name="sysext-ui" version="1.0.0" *args:
    GARDENWALL_IMAGE_VERSION={{version}} ./scripts/stage-image.sh
    [ -f image/mkosi.key ] && [ -f image/mkosi.crt ] || mkosi -C image genkey
    sudo mkosi -C image/mkosi.images/{{name}} --distribution=alma --release=10 --output-directory=../../mkosi.output --image-version={{version}} --verity-key=../../mkosi.key --verity-certificate=../../mkosi.crt --force build {{args}}

# Inspect the resolved mkosi configuration
mkosi-summary *args:
    mkosi -C image summary {{args}}

# Remove mkosi staging and image build outputs
image-clean:
    rm -rf image/.mkosi.stage image/.mkosi.repart.generated image/mkosi.output

# Validate checkpoint recovery, boot decisions and real nftables in a private network namespace
integration: build
    python3 -B scripts/tests/installer.py
    python3 -B scripts/tests/access.py
    cargo test --offline --locked -p routerd --lib systemd::tests::private_bus_jobs_and_disconnect -- --ignored
    python3 scripts/tests/restart.py
    bash scripts/tests/boot-health.sh
    bash scripts/tests/netns.sh

# Build a separate disposable test image and verify real dataplane rollback and restart in QEMU
vm-test:
    bash scripts/tests/vm.sh

# Full local verification, excluding the image build
verify: check integration
    cargo fmt --all -- --check

# Wrap a signed Gardenwall release image in an AlmaLinux 10 Anaconda installer
installer alma_iso version="1.0.0" image_dir="image/mkosi.output":
    python3 -B installer/build.py "{{alma_iso}}" "{{image_dir}}/gardenwall_{{version}}_x86-64.raw.zst" "target/installer/gardenwall_{{version}}_installer.iso"

# Install to a disposable blank VM disk, boot it without the ISO and verify login
installer-test iso:
    python3 -B scripts/tests/anaconda.py "{{iso}}"

# Export an X.509 signer for firmware import, optionally with a signed db append.
[positional-arguments]
secure-boot-key certificate="image/mkosi.crt" output="target/secure-boot" *kek:
    ./scripts/secure-boot.sh "$@"
