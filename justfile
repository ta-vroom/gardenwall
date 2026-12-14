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
serve bind="127.0.0.1:8080" config="config/router.pkl": ui-build
    cargo run --offline -p routerd -- serve --bind {{bind}} --config {{config}}

# Validate a Pkl configuration and render json, frr, or nft output
validate format="json" file="config/router.pkl":
    cargo run --offline -p routerd -- validate {{file}} --format {{format}}

# Run routerd ctl subcommands against a running daemon
ctl *args:
    cargo run --offline -p routerd -- ctl {{args}}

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

# Build and stage routerd, Web UI, configs, and optional eBPF ELF for mkosi
stage-image:
    ./scripts/stage-image.sh

# Build the immutable AlmaLinux 10 mkosi OS image (version defaults to 1.0.0)
build-image version="1.0.0" *args: stage-image
    sudo mkosi --image-version={{version}} --force build {{args}}

# Inspect the resolved mkosi configuration
mkosi-summary *args:
    mkosi summary {{args}}

# Remove mkosi staging and image build outputs
image-clean:
    rm -rf mkosi/.mkosi.stage mkosi/.mkosi.repart.generated mkosi/mkosi.output
