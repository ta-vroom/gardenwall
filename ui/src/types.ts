export type Zone = 'wan' | 'lan' | 'mgmt';
export type Action = 'accept' | 'drop';
export type Proto = 'tcp' | 'udp' | 'icmp' | 'any';
export type Chain = 'input' | 'forward';
export type DefaultPolicy = 'accept' | 'drop';
export type BgpPolicyAction = 'permit' | 'deny';
export type DataplaneMode = 'mock' | 'real';
export type PermitRootLogin = 'no' | 'prohibit-password' | 'yes';

export interface InterfaceCfg {
  device: string;
  vrf: string | null;
  addresses: string[];
  zone: Zone;
  fastPath: boolean;
}

export interface BgpPrefixEntryCfg {
  seq: number;
  action: BgpPolicyAction;
  prefix: string;
  le: number | null;
  ge: number | null;
}

export interface BgpPrefixListCfg {
  name: string;
  entries: BgpPrefixEntryCfg[];
}

export interface BgpRouteMapRuleCfg {
  seq: number;
  action: BgpPolicyAction;
  matchPrefixList: string | null;
  setLocalPref: number | null;
}

export interface BgpRouteMapCfg {
  name: string;
  rules: BgpRouteMapRuleCfg[];
}

export interface BgpNeighborCfg {
  peerIp: string;
  remoteAsn: number;
  description: string;
  importPolicy?: string | null;
  exportPolicy?: string | null;
}

export interface RoutingCfg {
  bgpEnabled?: boolean;
  asn: number;
  routerId: string;
  neighbors: BgpNeighborCfg[];
  prefixLists?: BgpPrefixListCfg[];
  routeMaps?: BgpRouteMapCfg[];
}

export interface FirewallRuleCfg {
  name: string;
  chain: Chain;
  action: Action;
  srcCidr: string;
  dstPort: number | null;
  protocol: Proto;
}

export interface NatRuleCfg {
  outboundInterface: string;
  srcCidr: string;
}

export interface SshCfg {
  enabled: boolean;
  port: number;
  listenAddresses: string[];
  permitRootLogin: PermitRootLogin;
  passwordAuthentication: boolean;
  allowUsers: string[];
}

export interface UserCfg {
  name: string;
  uid?: number | null;
  shell: string;
  groups: string[];
  authorizedKeys: string[];
  passwordHash?: string | null;
}

export interface SystemCfg {
  ssh: SshCfg;
  users: UserCfg[];
}

export interface StaticRoute {
  interface: string;
  destination: string;
  gateway: string;
  metric: number;
}

export interface RouterConfig {
  network?: {
    routes: StaticRoute[];
    vlans: unknown[];
    pools: unknown[];
    ipv6: unknown[];
    dns: string[];
    dnssec: boolean;
    records: unknown[];
    forwarders: string[];
    ntpServers: string[];
    ntpLan: string[];
    forwards: unknown[];
  } | null;
  interfaces: Record<string, InterfaceCfg>;
  routing: RoutingCfg;
  xdpBlocklist: string[];
  firewallRules: FirewallRuleCfg[];
  snatRules: NatRuleCfg[];
  defaultInputPolicy?: DefaultPolicy;
  defaultForwardPolicy?: DefaultPolicy;
  system?: SystemCfg;
}

export interface HealthResponse {
  status: string;
  version: string;
  mode: DataplaneMode | string;
  auth_required: boolean;
}

export interface PendingConfirmInfo {
  revision: number;
  deadline_unix_ms: number;
  remaining_secs: number;
}

export interface StatusResponse {
  recovery_error?: string | null;
  last_applied_ms?: number;
  stages?: Record<string, string>;
  failed_stages?: Record<string, string>;
  drift?: Record<string, string>;
  mode: DataplaneMode | string;
  auth_required: boolean;
  revision: number;
  running: RouterConfig;
  candidate: RouterConfig | null;
  has_candidate: boolean;
  pending_confirm: PendingConfirmInfo | null;
  history_len: number;
}

export interface RunningResponse {
  revision: number;
  config: RouterConfig;
}

export interface CandidateResponse {
  config: RouterConfig | null;
}

export interface ConfigDiffSection {
  added?: unknown[];
  removed?: unknown[];
  modified?: unknown[];
  changed?: unknown[];
  [key: string]: unknown;
}

export const changeLabels = {
  lan_addresses: 'LAN addresses',
  interfaces: 'Interfaces',
  inactive_bgp: 'Inactive BGP settings',
  bgp_descriptions: 'BGP neighbor descriptions',
  routing: 'BGP routing',
  xdp_blocklist: 'XDP blocklist',
  firewall_names: 'Firewall rule names',
  firewall_rules: 'Firewall rules',
  snat: 'Source NAT',
  input_policy: 'Default input policy',
  forward_policy: 'Default forwarding policy',
  ssh: 'SSH access',
  users: 'User accounts',
  managed_network: 'Managed networking',
  wan_access: 'WAN access',
  static_routes: 'Static routes',
  vlans: 'VLANs',
  ipv6: 'IPv6',
  dhcp_reservations: 'DHCP reservations',
  dhcp_pools: 'DHCP pools',
  dns: 'DNS settings',
  dns_forwarders: 'DNS forwarders',
  dns_records: 'DNS records',
  ntp_servers: 'NTP servers',
  ntp_listeners: 'NTP listeners',
  port_forwards_added: 'New port forwards',
  port_forwards: 'Port forwards',
} as const;

export type ConfigChange =
  | { kind: keyof typeof changeLabels }
  | { kind: 'tcp_input'; port: number };

export interface ConfigDiff {
  changes?: ConfigChange[];
  has_changes?: boolean;
  summary?: string | string[] | Record<string, unknown>;
  interfaces?: ConfigDiffSection | unknown;
  routing?: ConfigDiffSection | unknown;
  xdp_blocklist?: ConfigDiffSection | unknown;
  xdpBlocklist?: ConfigDiffSection | unknown;
  firewall_rules?: ConfigDiffSection | unknown;
  firewallRules?: ConfigDiffSection | unknown;
  snat_rules?: ConfigDiffSection | unknown;
  snatRules?: ConfigDiffSection | unknown;
  [key: string]: unknown;
}

export interface StageCandidateRequest {
  config: RouterConfig;
}

export interface StageCandidateResponse {
  config: RouterConfig;
  diff: ConfigDiff;
}

export interface DiscardCandidateResponse {
  discarded: boolean;
}

export interface RenderedArtifacts {
  frr_conf: string;
  nftables_script: string;
  sshd_conf?: string;
  sshd_socket_dropin?: string;
}

export interface DiffResponse {
  has_candidate: boolean;
  diff: ConfigDiff | null;
  running_artifacts: RenderedArtifacts;
  candidate_artifacts: RenderedArtifacts | null;
}

export interface ApplyReport {
  mode: DataplaneMode | string;
  interfaces_synced: number;
  blocklist_entries: number;
  fastpath_ifaces: number;
  firewall_rules: number;
  snat_rules: number;
  bgp_neighbors: number;
  users_synced?: number;
  ssh_port?: number;
  warnings: string[];
}

export interface CommitRequest {
  confirm_timeout_secs?: number;
  message?: string;
}

export interface CommitResponse {
  policy: 'immediate' | 'auto_verify' | 'reconnect_and_verify' | 'manual_confirm';
  revision: number;
  pending_confirm: PendingConfirmInfo | null;
  apply_report: ApplyReport;
}

export interface ConfirmResponse {
  confirmed: boolean;
  revision: number;
}

export interface RollbackRequest {
  revision?: number;
}

export interface RollbackResponse {
  rolled_back_to: number;
  running: RouterConfig;
}

export interface RevisionSummary {
  interfaces: number;
  neighbors: number;
  blocklist: number;
  firewall_rules: number;
  snat_rules: number;
}

export interface HistoryRevision {
  revision: number;
  timestamp_unix_ms: number;
  message: string;
  confirmed: boolean;
  git_commit?: string | null;
  generation_hash?: string | null;
  summary: RevisionSummary;
}

export interface HistoryResponse {
  current_revision: number;
  revisions: HistoryRevision[];
}

export interface XdpStatsSnapshot {
  rx_packets: number;
  xdp_drop_blocklist: number;
  xdp_redirect_fastpath: number;
  xdp_pass_stack: number;
  xdp_pass_vlan: number;
  xdp_pass_ipv6: number;
}

export interface BlocklistEntryStat {
  cidr: string;
  prefix_len: number;
  verdict: string;
  hit_count: number;
}

export interface FastpathIfaceStatus {
  name: string;
  device: string;
  ifindex: number;
  enabled: boolean;
}

export interface TrafficSample {
  timestamp: number;
  links: Array<{
    device: string;
    rxBytes: number; txBytes: number;
    rxPackets: number; txPackets: number;
    rxDrops: number; txDrops: number;
    rxErrors: number; txErrors: number;
  }>;
}

export interface DataplaneTelemetry {
  traffic?: TrafficSample | null;
  mode: DataplaneMode | string;
  xdp_stats: XdpStatsSnapshot;
  blocklist_entries: BlocklistEntryStat[];
  fastpath_interfaces: FastpathIfaceStatus[];
  artifacts: RenderedArtifacts;
}

export interface PacketSimRequest {
  src_ip: string;
  dst_ip: string;
  ingress_interface: string;
  ttl: number;
  vlan_id?: number | null;
}

export interface PacketSimResult {
  action: string;
  reason: string;
  matched_cidr: string | null;
  new_ttl: number | null;
  hit_count: number | null;
}

export type WsEventType =
  | 'candidate_staged'
  | 'candidate_discarded'
  | 'committed'
  | 'confirmed'
  | 'rolled_back'
  | 'telemetry_updated'
  | 'update_started'
  | 'update_progress'
  | 'update_completed'
  | 'update_canceled'
  | 'update_failed'
  | 'extensions_refreshed'
  | 'ui_updated';

export interface WsEvent {
  type: WsEventType | string;
  [key: string]: unknown;
}

export type ExtensionKind = 'sysext' | 'confext';
export type BlessStatus = 'good' | 'indeterminate' | 'dirty' | 'bad' | 'disabled' | 'unknown';

export interface SystemSlotInfo {
  os_id: string;
  os_pretty_name: string;
  image_id: string;
  image_version: string;
  sysext_level: string | null;
  active_slot: string;
  bless_status: BlessStatus;
  reboot_required: boolean;
  staged_os_version: string | null;
}

export interface InstalledExtension {
  name: string;
  kind: ExtensionKind;
  version: string;
  previous_version: string | null;
  enabled: boolean;
  merged: boolean;
  path: string;
  verified: boolean;
}

export interface ComponentUpdateInfo {
  component: string;
  kind: 'os' | 'sysext' | 'confext';
  current_version: string | null;
  available_version: string | null;
  update_available: boolean;
  requires_reboot: boolean;
  description: string;
}

export interface UpdateJobStatus {
  job_id: string;
  component: string;
  target_version: string | null;
  state: 'running' | 'completed' | 'failed' | 'canceled';
  progress_pct: number;
  message: string;
  started_at_unix_ms: number;
  finished_at_unix_ms: number | null;
}

export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  description: string;
  nav_label: string;
  ui_entry: string | null;
  min_api_version: string | null;
  systemd_units: string[];
}

export interface SystemStatusResponse {
  mode: DataplaneMode | string;
  slot: SystemSlotInfo;
  extensions: InstalledExtension[];
  active_job: UpdateJobStatus | null;
  ui_version: string | null;
}

export interface SystemUpdatesResponse {
  checked_at_unix_ms: number | null;
  components: ComponentUpdateInfo[];
  active_job: UpdateJobStatus | null;
}

export interface PluginsResponse {
  plugins: PluginManifest[];
}

export interface ApplyUpdateRequest {
  component: string;
  version?: string;
}

export interface ApplyUpdateResponse {
  job: UpdateJobStatus;
}

export interface RebootResponse {
  scheduled: boolean;
  delay_secs: number;
}

export type NavTab =
  | 'overview'
  | 'interfaces'
  | 'blocklist'
  | 'routing'
  | 'firewall'
  | 'studio'
  | 'history'
  | 'system'
  | `plugin:${string}`;

export interface ToastItem {
  id: number;
  level: 'info' | 'success' | 'warning' | 'error';
  title: string;
  detail?: string;
  createdAt: number;
}

export interface PluginContext {
  manifest: PluginManifest;
  state: AppState;
  escapeHtml: (value: unknown) => string;
  notify: (level: ToastItem['level'], title: string, detail?: string) => void;
  refresh: () => Promise<void>;
}

export interface LoadedUiPlugin {
  manifest: PluginManifest;
  render: (ctx: PluginContext) => string;
  onAction?: (ctx: PluginContext, action: string, el: HTMLElement) => void | Promise<void>;
}

export interface AppState {
  theme: 'dark' | 'light';
  advancedMode: boolean;
  changesDrawerOpen: boolean;
  activeTab: NavTab;
  loading: boolean;
  wsConnected: boolean;
  health: HealthResponse | null;
  status: StatusResponse | null;
  running: RunningResponse | null;
  candidate: CandidateResponse | null;
  diff: DiffResponse | null;
  history: HistoryResponse | null;
  telemetry: DataplaneTelemetry | null;
  previousTraffic?: TrafficSample | null;
  probe?: { tool: string; target: string; output: string; pending: boolean };
  lastSimResult: PacketSimResult | null;
  lastSimRequest: PacketSimRequest | null;
  simLoading: boolean;
  simError: string | null;
  studioError: string | null;
  studioBusy: boolean;
  commitMessage: string;
  confirmTimeoutSecs: number | null;
  pendingRemainingSecs: number | null;
  authModalOpen: boolean;
  authError: string | null;
  hasToken: boolean;
  toasts: ToastItem[];
  lastError: string | null;
  systemStatus: SystemStatusResponse | null;
  systemUpdates: SystemUpdatesResponse | null;
  plugins: PluginManifest[];
  loadedPlugins: Record<string, LoadedUiPlugin>;
  updateBusy: boolean;
  uiUpdateAvailable: string | null;
}
