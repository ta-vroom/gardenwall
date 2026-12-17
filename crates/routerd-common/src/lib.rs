#![no_std]

pub const VERDICT_DROP: u32 = 1;

pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;

/// Value stored in the blocklist. Explicit padding: no implicit holes,
/// which would make `aya::Pod` unsound.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyAction {
    pub verdict: u32,
    pub _pad: u32,
    pub hit_count: u64,
}

/// Per-CPU XDP dataplane packet statistics.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpStats {
    pub rx_packets: u64,
    pub xdp_drop_blocklist: u64,
    pub xdp_redirect_fastpath: u64,
    pub xdp_pass_stack: u64,
    pub xdp_pass_vlan: u64,
    pub xdp_pass_ipv6: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PolicyAction {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for XdpStats {}

/// Incrementally update an IPv4 header checksum (big-endian bytes) when
/// decrementing TTL by 1 (RFC 1624).
#[inline(always)]
pub fn ipv4_checksum_dec_ttl(check_be: [u8; 2]) -> [u8; 2] {
    let old = u16::from_be_bytes(check_be) as u32;
    let mut sum = old + 0x0100;
    sum = (sum & 0xFFFF) + (sum >> 16);
    if sum == 0xFFFF {
        sum = 0;
    }
    (sum as u16).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    fn rfc1071_ipv4_checksum(hdr: &[u8; 20]) -> [u8; 2] {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i < 20 {
            if i == 10 {
                i += 2;
                continue;
            }
            let word = u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
            sum += word;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        (!(sum as u16)).to_be_bytes()
    }

    fn verify_ipv4_header_checksum(hdr: &[u8; 20]) -> bool {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i < 20 {
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        (sum as u16) == 0xFFFF
    }

    #[test]
    fn vlan_and_ethertype_constants() {
        assert_eq!(ETH_P_8021Q, 0x8100);
        assert_eq!(ETH_P_8021AD, 0x88A8);
        assert_eq!(ETH_P_IP, 0x0800);
        assert_eq!(ETH_P_IPV6, 0x86DD);
        assert_eq!(ETH_P_8021Q.to_be_bytes(), [0x81, 0x00]);
        assert_eq!(ETH_P_8021AD.to_be_bytes(), [0x88, 0xA8]);
        assert_eq!(ETH_P_IP.to_be_bytes(), [0x08, 0x00]);
        assert_eq!(ETH_P_IPV6.to_be_bytes(), [0x86, 0xDD]);
        assert_eq!(VERDICT_DROP, 1);
    }

    #[test]
    fn pod_layouts() {
        assert_eq!(size_of::<PolicyAction>(), 16);
        assert_eq!(align_of::<PolicyAction>(), 8);
        assert_eq!(offset_of!(PolicyAction, verdict), 0);
        assert_eq!(offset_of!(PolicyAction, _pad), 4);
        assert_eq!(offset_of!(PolicyAction, hit_count), 8);
        // Ensure no implicit padding gaps in PolicyAction.
        assert_eq!(
            size_of::<u32>() + size_of::<u32>() + size_of::<u64>(),
            size_of::<PolicyAction>()
        );

        assert_eq!(size_of::<XdpStats>(), 48);
        assert_eq!(align_of::<XdpStats>(), 8);
        assert_eq!(offset_of!(XdpStats, rx_packets), 0);
        assert_eq!(offset_of!(XdpStats, xdp_drop_blocklist), 8);
        assert_eq!(offset_of!(XdpStats, xdp_redirect_fastpath), 16);
        assert_eq!(offset_of!(XdpStats, xdp_pass_stack), 24);
        assert_eq!(offset_of!(XdpStats, xdp_pass_vlan), 32);
        assert_eq!(offset_of!(XdpStats, xdp_pass_ipv6), 40);
        assert_eq!(6 * size_of::<u64>(), size_of::<XdpStats>());

        let default_policy = PolicyAction::default();
        let policy_bytes: [u8; size_of::<PolicyAction>()] =
            unsafe { core::mem::transmute(default_policy) };
        assert_eq!(policy_bytes, [0u8; 16]);

        let default_stats = XdpStats::default();
        let stats_bytes: [u8; size_of::<XdpStats>()] =
            unsafe { core::mem::transmute(default_stats) };
        assert_eq!(stats_bytes, [0u8; 48]);
    }

    #[cfg(feature = "user")]
    #[test]
    fn aya_pod_trait_bounds() {
        fn assert_pod<T: aya::Pod>() {}
        assert_pod::<PolicyAction>();
        assert_pod::<XdpStats>();
    }

    #[test]
    fn incremental_checksum_matches_full_recalc_all_ttls() {
        let mut base = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 10, 0, 2,
            203, 0, 113, 5,
        ];
        for ttl in 2u8..=255 {
            base[8] = ttl;
            let orig_cksum = rfc1071_ipv4_checksum(&base);
            let mut dec = base;
            dec[8] = ttl - 1;
            let full_dec = rfc1071_ipv4_checksum(&dec);
            let inc_dec = ipv4_checksum_dec_ttl(orig_cksum);
            assert_eq!(inc_dec, full_dec, "mismatch for TTL {ttl}");

            dec[10] = inc_dec[0];
            dec[11] = inc_dec[1];
            assert!(
                verify_ipv4_header_checksum(&dec),
                "updated header failed RFC 1071 verification for TTL {ttl}"
            );
        }
    }

    #[test]
    fn incremental_checksum_multi_hop_chain() {
        let mut hdr = [
            0x45, 0x00, 0x00, 0x54, 0xab, 0xcd, 0x40, 0x00, 64, 1, 0x00, 0x00, 192, 0, 2, 10, 198,
            51, 100, 20,
        ];
        let initial_cksum = rfc1071_ipv4_checksum(&hdr);
        hdr[10] = initial_cksum[0];
        hdr[11] = initial_cksum[1];
        assert!(verify_ipv4_header_checksum(&hdr));

        for expected_ttl in (1u8..64).rev() {
            hdr[8] -= 1;
            let next_cksum = ipv4_checksum_dec_ttl([hdr[10], hdr[11]]);
            hdr[10] = next_cksum[0];
            hdr[11] = next_cksum[1];
            assert_eq!(hdr[8], expected_ttl);
            assert!(
                verify_ipv4_header_checksum(&hdr),
                "multi-hop RFC 1071 failure at ttl={expected_ttl}"
            );
            assert_eq!(next_cksum, rfc1071_ipv4_checksum(&hdr));
        }
    }

    #[test]
    fn incremental_checksum_edge_values() {
        let mut hdr = [
            0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00, 192, 0, 2, 1, 198,
            51, 100, 1,
        ];
        for id in [0x0000u16, 0xFEFF, 0xFF00, 0xFF34, 0xFFFF, 0x00FF, 0x0100] {
            let [b0, b1] = id.to_be_bytes();
            hdr[4] = b0;
            hdr[5] = b1;
            hdr[8] = 64;
            let orig = rfc1071_ipv4_checksum(&hdr);
            hdr[8] = 63;
            let expected = rfc1071_ipv4_checksum(&hdr);
            assert_eq!(ipv4_checksum_dec_ttl(orig), expected, "id={id:#06x}");
        }
        assert_eq!(ipv4_checksum_dec_ttl([0x00, 0x00]), [0x01, 0x00]);
        assert_eq!(ipv4_checksum_dec_ttl([0xFE, 0xFF]), [0x00, 0x00]);
        assert_eq!(ipv4_checksum_dec_ttl([0xFF, 0xFF]), [0x01, 0x00]);
        assert_eq!(ipv4_checksum_dec_ttl([0xFF, 0x00]), [0x00, 0x01]);
    }
}
