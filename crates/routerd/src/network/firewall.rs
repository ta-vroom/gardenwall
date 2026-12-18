use super::*;
use std::fmt::Write;

impl Network {
    pub(crate) fn dnat(&self, c: &RouterConfig, s: &mut String) {
        s.push_str(
            " chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n",
        );
        for f in &self.forwards {
            let _ = writeln!(
                s,
                "  iifname \"{}\" fib daddr type local {} dport {} dnat to {}:{}",
                self.wan_device(c, &f.wan),
                f.protocol,
                f.port,
                f.target,
                f.target_port
            );
        }
        s.push_str(" }\n");
    }

    // The early perimeter remains a ceiling on user-defined filter rules.
    pub(crate) fn edge(&self, c: &RouterConfig, s: &mut String) {
        s.push_str("add table inet gardenwall_edge\nflush table inet gardenwall_edge\ntable inet gardenwall_edge {\n chain input {\n  type filter hook input priority -10; policy drop;\n  iifname \"lo\" accept\n  ct state established,related accept\n");
        let mut forward=String::from(" chain forward {\n  type filter hook forward priority -10; policy drop;\n  ct state invalid drop\n  ct state established,related accept\n");
        if c.routing.bgp_enabled {
            for peer in &c.routing.neighbors {
                let _ = writeln!(s, "  ip saddr {} tcp dport 179 accept", peer.peer_ip);
            }
        }
        for (key, i) in &c.interfaces {
            let dev = &i.device;
            let src = format!("iifname \"{dev}\"");
            let link = self.link(key);
            if link.is_some() {
                let _=writeln!(s,"  {src} icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request }} accept\n  {src} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept");
            }
            if i.zone == Zone::Wan {
                if let Some(t) = self.tunnel().filter(|w| w.wan == *key) {
                    let _ = writeln!(
                        s,
                        "  iifname \"{}\" udp dport {} accept",
                        self.wan_device(c, key),
                        t.port
                    );
                }
                if i.addresses.is_empty() && !self.ppp(key) {
                    let _ = writeln!(s, "  {src} udp sport 67 udp dport 68 accept");
                }
                if link.is_some_and(|l| l.accept_ra) {
                    let _=writeln!(s,"  {src} ip6 saddr fe80::/10 ip6 hoplimit 255 icmpv6 type nd-router-advert accept\n  {src} meta nfproto ipv6 udp sport 547 udp dport 546 accept");
                }
                continue;
            }
            for p in self.pools.iter().filter(|p| p.interface == *key) {
                let rule = if p.start.is_ipv6() {
                    "ipv6 udp sport 546 udp dport 547"
                } else {
                    "ipv4 udp sport 68 udp dport 67"
                };
                let _ = writeln!(s, "  {src} meta nfproto {rule} accept");
            }
            for (ip, net) in self.networks(c, std::slice::from_ref(key)) {
                let family = if ip.is_ipv6() { "ip6" } else { "ip" };
                let local = format!("{src} {family} saddr {net} {family} daddr {ip}");
                if self.dns.contains(key) {
                    let _ = writeln!(
                        s,
                        "  {local} udp dport 53 accept\n  {local} tcp dport 53 accept"
                    );
                }
                if self.ntp_lan.contains(key) {
                    let _ = writeln!(s, "  {local} udp dport 123 accept");
                }
                if ip.is_ipv4() {
                    let _ = writeln!(s, "  {local} icmp type echo-request accept");
                    if c.system.ssh.enabled && (key == "lan0" || i.zone == Zone::Mgmt) {
                        let _ = writeln!(s, "  {local} tcp dport {} accept", c.system.ssh.port);
                    }
                }
                if i.zone == Zone::Lan {
                    for (wan, _) in c.interfaces.iter().filter(|(_, w)| w.zone == Zone::Wan) {
                        let _ = writeln!(
                            forward,
                            "  {src} oifname \"{}\" {family} saddr {net} accept",
                            self.wan_device(c, wan)
                        );
                    }
                }
            }
            if let Some(w) = link.and_then(|l| l.upstream.as_ref()) {
                let _ = writeln!(
                    forward,
                    "  {src} oifname \"{}\" ip6 saddr 2000::/3 fib saddr . iif oif exists accept",
                    c.interfaces[w].device
                );
            }
        }
        if let Some(w) = self.tunnel() {
            for lan in &w.lan_access {
                let _ = writeln!(
                    forward,
                    "  iifname \"{}\" oifname \"{}\" accept",
                    c.interfaces[&w.interface].device, c.interfaces[lan].device
                );
            }
        }
        for f in &self.forwards {
            let _ = writeln!(
                forward,
                "  iifname \"{}\" oifname \"{}\" ct status dnat ip daddr {} {} dport {} accept",
                self.wan_device(c, &f.wan),
                c.interfaces[&f.lan].device,
                f.target,
                f.protocol,
                f.target_port
            );
        }
        s.push_str(" }\n");
        s.push_str(&forward);
        s.push_str(" }\n}\n");
    }
}
