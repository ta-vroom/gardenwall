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
    use core::mem::{align_of, size_of};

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

    #[test]
    fn pod_layouts() {
        assert_eq!(size_of::<PolicyAction>(), 16);
        assert_eq!(align_of::<PolicyAction>(), 8);
        assert_eq!(size_of::<XdpStats>(), 48);
        assert_eq!(align_of::<XdpStats>(), 8);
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
        }
    }

    #[test]
    fn incremental_checksum_edge_values() {
        let mut hdr = [
            0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00, 192, 0, 2, 1,
            198, 51, 100, 1,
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
        assert_eq!(ipv4_checksum_dec_ttl([0xFE, 0xFF]), [0x00, 0x00]);
        assert_eq!(ipv4_checksum_dec_ttl([0xFF, 0xFF]), [0x01, 0x00]);
        assert_eq!(ipv4_checksum_dec_ttl([0xFF, 0x00]), [0x00, 0x01]);
    }
}
