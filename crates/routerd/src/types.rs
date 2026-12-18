use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, future::Future, net::Ipv4Addr, pin::Pin};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Zone {
    Wan,
    Lan,
    Mgmt,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Drop,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Input,
    Forward,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultPolicy {
    #[default]
    Accept,
    Drop,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BgpPolicyAction {
    Permit,
    Deny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PermitRootLogin {
    No,
    #[default]
    ProhibitPassword,
    Yes,
}

impl PermitRootLogin {
    pub fn as_str(self) -> &'static str {
        match self {
            PermitRootLogin::No => "no",
            PermitRootLogin::ProhibitPassword => "prohibit-password",
            PermitRootLogin::Yes => "yes",
        }
    }
}

fn default_ssh_enabled() -> bool {
    true
}

fn default_ssh_port() -> u16 {
    2222
}

fn default_user_shell() -> String {
    "/usr/bin/fish".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshCfg {
    #[serde(default = "default_ssh_enabled")]
    pub enabled: bool,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub listen_addresses: Vec<String>,
    #[serde(default)]
    pub permit_root_login: PermitRootLogin,
    #[serde(default)]
    pub password_authentication: bool,
    #[serde(default)]
    pub allow_users: Vec<String>,
}

impl Default for SshCfg {
    fn default() -> Self {
        Self {
            enabled: default_ssh_enabled(),
            port: default_ssh_port(),
            listen_addresses: Vec::new(),
            permit_root_login: PermitRootLogin::default(),
            password_authentication: false,
            allow_users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserCfg {
    pub name: String,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default = "default_user_shell")]
    pub shell: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub authorized_keys: Vec<String>,
    #[serde(default)]
    pub password_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemCfg {
    #[serde(default)]
    pub ssh: SshCfg,
    #[serde(default)]
    pub users: Vec<UserCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::network::Network>,
    pub interfaces: BTreeMap<String, InterfaceCfg>,
    pub routing: RoutingCfg,
    #[serde(default)]
    pub xdp_blocklist: Vec<String>,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRuleCfg>,
    #[serde(default)]
    pub snat_rules: Vec<NatRuleCfg>,
    #[serde(default)]
    pub default_input_policy: DefaultPolicy,
    #[serde(default)]
    pub default_forward_policy: DefaultPolicy,
    #[serde(default)]
    pub system: SystemCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InterfaceCfg {
    pub device: String,
    pub vrf: Option<String>,
    pub addresses: Vec<String>,
    pub zone: Zone,
    #[serde(default)]
    pub fast_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpPrefixEntryCfg {
    pub seq: u32,
    pub action: BgpPolicyAction,
    pub prefix: String,
    pub le: Option<u8>,
    pub ge: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpPrefixListCfg {
    pub name: String,
    #[serde(default)]
    pub entries: Vec<BgpPrefixEntryCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpRouteMapRuleCfg {
    pub seq: u32,
    pub action: BgpPolicyAction,
    pub match_prefix_list: Option<String>,
    pub set_local_pref: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpRouteMapCfg {
    pub name: String,
    #[serde(default)]
    pub rules: Vec<BgpRouteMapRuleCfg>,
}

fn unset_router_id() -> String {
    "0.0.0.0".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingCfg {
    #[serde(default)]
    pub bgp_enabled: bool,
    #[serde(default)]
    pub asn: u32,
    #[serde(default = "unset_router_id")]
    pub router_id: String,
    #[serde(default)]
    pub neighbors: Vec<BgpNeighborCfg>,
    #[serde(default)]
    pub prefix_lists: Vec<BgpPrefixListCfg>,
    #[serde(default)]
    pub route_maps: Vec<BgpRouteMapCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpNeighborCfg {
    pub peer_ip: String,
    pub remote_asn: u32,
    pub description: String,
    pub import_policy: Option<String>,
    pub export_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallRuleCfg {
    pub name: String,
    pub chain: Chain,
    pub action: Action,
    pub src_cidr: String,
    pub dst_port: Option<u16>,
    pub protocol: Proto,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NatRuleCfg {
    pub outbound_interface: String,
    pub src_cidr: String,
}

/// Parse "a.b.c.d/len" into (masked network address, prefix length).
pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u32)> {
    let (ip, len) = s.split_once('/').with_context(|| format!("bad CIDR {s}"))?;
    let ip: Ipv4Addr = ip.parse().with_context(|| format!("bad IPv4 in {s}"))?;
    let len: u32 = len.parse().with_context(|| format!("bad prefix in {s}"))?;
    if len > 32 {
        bail!("prefix length > 32 in {s}");
    }
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Ok((Ipv4Addr::from(u32::from(ip) & mask), len))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DataplaneMode {
    Mock,
    Real,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyReport {
    pub mode: DataplaneMode,
    pub interfaces_synced: usize,
    pub blocklist_entries: usize,
    pub fastpath_ifaces: usize,
    pub firewall_rules: usize,
    pub snat_rules: usize,
    pub bgp_neighbors: usize,
    #[serde(default)]
    pub users_synced: usize,
    #[serde(default)]
    pub ssh_port: u16,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RenderedArtifacts {
    pub frr_conf: String,
    pub nftables_script: String,
    #[serde(default)]
    pub sshd_conf: String,
    #[serde(default)]
    pub sshd_socket_dropin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct XdpStatsSnapshot {
    pub rx_packets: u64,
    pub xdp_drop_blocklist: u64,
    pub xdp_redirect_fastpath: u64,
    pub xdp_pass_stack: u64,
    pub xdp_pass_vlan: u64,
    pub xdp_pass_ipv6: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlocklistEntryStat {
    pub cidr: String,
    pub prefix_len: u32,
    pub verdict: String,
    pub hit_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FastpathIfaceStatus {
    pub name: String,
    pub device: String,
    pub ifindex: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataplaneTelemetry {
    #[serde(default)]
    pub traffic: Option<crate::network::monitor::Sample>,
    pub mode: DataplaneMode,
    pub xdp_stats: XdpStatsSnapshot,
    pub blocklist_entries: Vec<BlocklistEntryStat>,
    pub fastpath_interfaces: Vec<FastpathIfaceStatus>,
    pub artifacts: RenderedArtifacts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PacketSimRequest {
    pub src_ip: String,
    pub dst_ip: String,
    pub ingress_interface: String,
    pub ttl: u8,
    #[serde(default)]
    pub vlan_id: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PacketSimResult {
    pub action: String,
    pub reason: String,
    pub matched_cidr: Option<String>,
    pub new_ttl: Option<u8>,
    pub hit_count: Option<u64>,
}

pub trait DataplaneBackend: Send + Sync {
    fn mode(&self) -> DataplaneMode;
    fn stages(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    fn drift(&self) -> BoxFuture<'_, BTreeMap<String, String>> {
        Box::pin(async { BTreeMap::new() })
    }
    fn apply<'a>(&'a self, cfg: &'a RouterConfig) -> BoxFuture<'a, Result<ApplyReport>>;
    fn preview(&self, cfg: &RouterConfig) -> Result<RenderedArtifacts>;
    fn telemetry<'a>(&'a self) -> BoxFuture<'a, Result<DataplaneTelemetry>>;
    fn simulate_packet<'a>(
        &'a self,
        req: PacketSimRequest,
    ) -> BoxFuture<'a, Result<PacketSimResult>>;
}
