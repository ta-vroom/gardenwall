#![no_std]
#![cfg_attr(target_arch = "bpf", feature(core_intrinsics))]
#![cfg_attr(target_arch = "bpf", allow(internal_features))]
#![no_main]

use aya_ebpf::{
    bindings::{bpf_fib_lookup, xdp_action, BPF_F_NO_PREALLOC},
    helpers::{bpf_fib_lookup as bpf_fib_lookup_helper, bpf_redirect},
    macros::{map, xdp},
    maps::{lpm_trie::Key, HashMap, LpmTrie, PerCpuArray},
    programs::XdpContext,
};
use core::{
    mem,
    ptr::{addr_of, read_unaligned},
    sync::atomic::AtomicU64,
};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::Ipv4Hdr,
};
use routerd_common::{
    ipv4_checksum_dec_ttl, PolicyAction, XdpStats, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IP, ETH_P_IPV6,
    VERDICT_DROP,
};

const AF_INET: u8 = 2;
const FIB_SUCCESS: i64 = 0;

/// IEEE 802.1Q / 802.1AD VLAN tag header (4 bytes following the outer EtherType).
#[repr(C, packed)]
#[derive(Copy, Clone)]
struct VlanHdr {
    _tci: [u8; 2],
    ether_type: [u8; 2],
}

impl VlanHdr {
    const LEN: usize = mem::size_of::<Self>();
}

// Match the userspace ABI while allowing concurrent counter updates through a shared map reference.
#[repr(C)]
struct KernelPolicy {
    verdict: u32,
    _pad: u32,
    hit_count: AtomicU64,
}
const _: () = {
    assert!(mem::size_of::<KernelPolicy>() == mem::size_of::<PolicyAction>());
    assert!(mem::offset_of!(KernelPolicy, hit_count) == mem::offset_of!(PolicyAction, hit_count));
};

/// Stateless LPM CIDR blocklist (`[u8; 4]` network-order IPv4 source -> `PolicyAction`).
/// `BPF_F_NO_PREALLOC` (1) is mandatory for BPF LPM tries.
#[map]
static XDP_BLOCKLIST: LpmTrie<[u8; 4], KernelPolicy> =
    LpmTrie::with_max_entries(65536, BPF_F_NO_PREALLOC);

/// Ingress interface ifindex -> 1 for interfaces opted into XDP fast-path forwarding.
#[map]
static FASTPATH_IFACES: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Per-CPU XDP dataplane packet counters (single slot at index 0).
#[map]
static XDP_STATS: PerCpuArray<XdpStats> = PerCpuArray::with_max_entries(1, 0);

#[xdp]
pub fn router_xdp(ctx: XdpContext) -> u32 {
    try_router_xdp(&ctx).unwrap_or_else(|()| {
        if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
            unsafe { (*stats).xdp_pass_stack += 1 };
        }
        xdp_action::XDP_PASS
    })
}

#[inline(always)]
fn inc_stat(stats: Option<*mut XdpStats>, f: impl FnOnce(&mut XdpStats)) {
    if let Some(ptr) = stats {
        unsafe { f(&mut *ptr) };
    }
}

#[inline(always)]
fn try_router_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let stats = XDP_STATS.get_ptr_mut(0);
    inc_stat(stats, |s| s.rx_packets += 1);

    let eth = ptr_at::<EthHdr>(ctx, 0)?;
    // Read raw 2-byte EtherType rather than loading `EtherType` directly so non-enum
    // values such as 802.1Q (0x8100) / 802.1AD (0x88A8) never create invalid enum discriminants.
    let eth_type_ptr = unsafe { addr_of!((*eth).ether_type) as *const [u8; 2] };
    let mut ether_type = u16::from_be_bytes(unsafe { read_unaligned(eth_type_ptr) });
    let mut l3_offset = EthHdr::LEN;

    // Support up to 2 stacked 802.1Q / 802.1AD (QinQ) VLAN tags, advancing the L3 offset cleanly.
    if ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD {
        let vlan1 = ptr_at::<VlanHdr>(ctx, l3_offset)?;
        ether_type = u16::from_be_bytes(unsafe { (*vlan1).ether_type });
        l3_offset += VlanHdr::LEN;

        if ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD {
            let vlan2 = ptr_at::<VlanHdr>(ctx, l3_offset)?;
            ether_type = u16::from_be_bytes(unsafe { (*vlan2).ether_type });
            l3_offset += VlanHdr::LEN;
        }

        inc_stat(stats, |s| s.xdp_pass_vlan += 1);
    }

    if ether_type == ETH_P_IPV6 || ether_type == u16::from_be(EtherType::Ipv6 as u16) {
        inc_stat(stats, |s| {
            s.xdp_pass_ipv6 += 1;
            s.xdp_pass_stack += 1;
        });
        return Ok(xdp_action::XDP_PASS);
    }

    if ether_type != ETH_P_IP && ether_type != u16::from_be(EtherType::Ipv4 as u16) {
        inc_stat(stats, |s| s.xdp_pass_stack += 1);
        return Ok(xdp_action::XDP_PASS);
    }

    let ip = ptr_at::<Ipv4Hdr>(ctx, l3_offset)?;
    let src_bytes = unsafe { (*ip).src_addr };
    let dst_bytes = unsafe { (*ip).dst_addr };

    // 1. Stateless LPM blocklist (applies on every XDP-attached interface).
    let key = Key::new(32, src_bytes);
    if let Some(policy) = XDP_BLOCKLIST.get(&key) {
        if policy.verdict == VERDICT_DROP {
            // BPF supports XADD but lacks the full CAS API required by fetch_add.
            #[cfg(target_arch = "bpf")]
            unsafe {
                use core::intrinsics::{atomic_xadd, AtomicOrdering};
                atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(policy.hit_count.as_ptr(), 1);
            }
            #[cfg(not(target_arch = "bpf"))]
            policy
                .hit_count
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            inc_stat(stats, |s| s.xdp_drop_blocklist += 1);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // 2. Fast-path forwarding only on opted-in ingress interfaces.
    let ingress_ifindex = unsafe { (*ctx.ctx).ingress_ifindex };
    if unsafe { FASTPATH_IFACES.get(&ingress_ifindex) }.is_none() {
        inc_stat(stats, |s| s.xdp_pass_stack += 1);
        return Ok(xdp_action::XDP_PASS);
    }

    // 3. TTL expiry or IPv4 options (IHL != 5): pass to kernel stack (ICMP Time Exceeded, etc.).
    let ttl = unsafe { (*ip).ttl };
    let ihl = unsafe { (*ip).ihl() };
    if ttl <= 1 || ihl != 5 {
        inc_stat(stats, |s| s.xdp_pass_stack += 1);
        return Ok(xdp_action::XDP_PASS);
    }

    // 4. Kernel FIB lookup.
    let mut fib: bpf_fib_lookup = unsafe { mem::zeroed() };
    fib.family = AF_INET;
    fib.l4_protocol = unsafe { (*ip).proto as u8 };
    fib.ifindex = ingress_ifindex;
    fib.__bindgen_anon_1.tot_len = unsafe { (*ip).tot_len() };
    fib.__bindgen_anon_3.ipv4_src = u32::from_ne_bytes(src_bytes);
    fib.__bindgen_anon_4.ipv4_dst = u32::from_ne_bytes(dst_bytes);

    let rc = unsafe {
        bpf_fib_lookup_helper(
            ctx.ctx as *mut _,
            &mut fib,
            mem::size_of::<bpf_fib_lookup>() as i32,
            0,
        )
    };
    if rc != FIB_SUCCESS {
        inc_stat(stats, |s| s.xdp_pass_stack += 1);
        return Ok(xdp_action::XDP_PASS);
    }

    // 5. Decrement TTL, incrementally update IPv4 checksum, rewrite L2 MACs, and redirect.
    unsafe {
        (*ip).ttl = ttl - 1;
        (*ip).check = ipv4_checksum_dec_ttl((*ip).check);
        (*eth).dst_addr = fib.__bindgen_anon_6.__bindgen_anon_2.dmac;
        (*eth).src_addr = fib.__bindgen_anon_6.__bindgen_anon_2.smac;
    }

    inc_stat(stats, |s| s.xdp_redirect_fastpath += 1);

    // Production improvement: replace `bpf_redirect(fib.ifindex, 0)` with
    // `bpf_redirect_map` backed by an `aya_ebpf::maps::DevMap` populated by
    // userspace (`ifindex -> DevMap entry`) so the kernel can batch XDP_REDIRECT
    // frames per NAPI poll cycle (`xdp_do_flush()`), improving cache locality
    // and multi-Gbps PPS throughput.
    Ok(unsafe { bpf_redirect(fib.ifindex, 0) } as u32)
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *mut T)
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
