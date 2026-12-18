#[cfg(feature = "embed-ebpf")]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../routerd-ebpf/src");
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "routerd-ebpf",
            root_dir: "../routerd-ebpf",
            no_default_features: false,
            features: &[],
        }],
        aya_build::Toolchain::Custom(include_str!("../routerd-ebpf/toolchain").trim()),
    )
    .expect("failed to build routerd-ebpf eBPF program");
}

#[cfg(not(feature = "embed-ebpf"))]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
