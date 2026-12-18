import { ApiError, GardenwallApiClient, ReconnectingWsClient } from './api.js';
import { loadPluginModule, syncPluginModules, type PluginImporter, type PluginLoader } from './plugins.js';
import type {
  AppState,
  ConfigDiff,
  ConfigDiffSection,
  DataplaneTelemetry,
  NavTab,
  PacketSimRequest,
  PendingConfirmInfo,
  RouterConfig,
  ToastItem,
  UpdateJobStatus,
  WsEvent,
} from './types.js';

export type StateListener = (state: AppState) => void;

export interface AppStoreOptions {
  importer?: PluginImporter;
  pluginLoader?: PluginLoader;
}

const THEME_STORAGE_KEY = 'gardenwall_theme';
const ADVANCED_STORAGE_KEY = 'gardenwall_advanced_mode';

function loadInitialTheme(): 'dark' | 'light' {
  try {
    if (typeof localStorage !== 'undefined') {
      const val = localStorage.getItem(THEME_STORAGE_KEY);
      if (val === 'light' || val === 'dark') return val;
    }
  } catch {
    // ignore
  }
  return 'dark';
}

function loadInitialAdvancedMode(): boolean {
  try {
    if (typeof localStorage !== 'undefined') {
      return localStorage.getItem(ADVANCED_STORAGE_KEY) === 'true';
    }
  } catch {
    // ignore
  }
  return false;
}

export function getWorkingConfig(state: AppState): RouterConfig | null {
  if (state.status?.has_candidate && state.candidate?.config) {
    return state.candidate.config;
  }
  return state.candidate?.config ?? state.running?.config ?? state.status?.running ?? null;
}

export function countPendingChanges(diff: ConfigDiff | null): number {
  if (!diff || !diff.has_changes) return 0;
  let count = 0;
  const countSection = (sec: unknown) => {
    if (!sec || typeof sec !== 'object') return;
    const s = sec as ConfigDiffSection;
    if (Array.isArray(s.added)) count += s.added.length;
    if (Array.isArray(s.removed)) count += s.removed.length;
    if (Array.isArray(s.modified)) count += s.modified.length;
  };
  countSection(diff.interfaces);
  countSection(diff.xdp_blocklist ?? diff.xdpBlocklist);
  countSection(diff.firewall_rules ?? diff.firewallRules);
  countSection(diff.snat_rules ?? diff.snatRules);
  if (diff.routing && typeof diff.routing === 'object') {
    const r = diff.routing as Record<string, unknown>;
    if (r.bgp_enabled_changed) count += 1;
    if (r.asn_changed) count += 1;
    if (r.router_id_changed) count += 1;
    if (Array.isArray(r.neighbors_added)) count += r.neighbors_added.length;
    if (Array.isArray(r.neighbors_removed)) count += r.neighbors_removed.length;
    if (r.prefix_lists_changed) count += 1;
    if (r.route_maps_changed) count += 1;
  }
  if (diff.default_input_policy) count += 1;
  if (diff.default_forward_policy) count += 1;
  return Math.max(count, diff.changes?.length ?? 0, 1);
}

export function createInitialState(hasToken: boolean): AppState {
  return {
    theme: loadInitialTheme(),
    advancedMode: loadInitialAdvancedMode(),
    changesDrawerOpen: false,
    activeTab: 'overview',
    loading: true,
    wsConnected: false,
    health: null,
    status: null,
    running: null,
    candidate: null,
    diff: null,
    history: null,
    telemetry: null,
    lastSimResult: null,
    lastSimRequest: null,
    simLoading: false,
    simError: null,
    studioError: null,
    studioBusy: false,
    commitMessage: '',
    confirmTimeoutSecs: null,
    pendingRemainingSecs: null,
    authModalOpen: false,
    authError: null,
    hasToken,
    toasts: [],
    lastError: null,
    systemStatus: null,
    systemUpdates: null,
    plugins: [],
    loadedPlugins: {},
    updateBusy: false,
    uiUpdateAvailable: null,
  };
}

export function computeRemainingSecs(pending: PendingConfirmInfo | null, nowMs: number = Date.now()): number | null {
  if (!pending) return null;
  if (typeof pending.deadline_unix_ms === 'number' && Number.isFinite(pending.deadline_unix_ms) && pending.deadline_unix_ms > 0) {
    return Math.max(0, Math.ceil((pending.deadline_unix_ms - nowMs) / 1000));
  }
  if (typeof pending.remaining_secs === 'number' && Number.isFinite(pending.remaining_secs)) {
    return Math.max(0, Math.ceil(pending.remaining_secs));
  }
  return 0;
}

export class AppStore {
  private state: AppState;
  private readonly listeners = new Set<StateListener>();
  private readonly api: GardenwallApiClient;
  private readonly pluginImporter?: PluginImporter;
  private readonly pluginLoader: PluginLoader;
  private wsClient: ReconnectingWsClient | null = null;
  private confirmTimer: ReturnType<typeof setInterval> | null = null;
  private telemetryTimer: ReturnType<typeof setInterval> | null = null;
  private toastSeq = 1;
  private expiredRefreshTriggered = false;

  constructor(api: GardenwallApiClient, options: AppStoreOptions = {}) {
    this.api = api;
    this.pluginImporter = options.importer;
    this.pluginLoader = options.pluginLoader ?? loadPluginModule;
    this.state = createInitialState(Boolean(api.getToken()));
  }

  getState(): AppState {
    return this.state;
  }

  subscribe(listener: StateListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private setState(patch: Partial<AppState>): void {
    if (patch.telemetry?.traffic && this.state.telemetry?.traffic) {
      patch.previousTraffic = this.state.telemetry.traffic;
    }
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) {
      listener(this.state);
    }
  }

  setTheme(theme: 'dark' | 'light'): void {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(THEME_STORAGE_KEY, theme);
      }
    } catch {
      // ignore
    }
    if (typeof document !== 'undefined' && document.documentElement) {
      if (theme === 'light') {
        document.documentElement.setAttribute('data-theme', 'light');
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
    }
    this.setState({ theme });
  }

  toggleTheme(): void {
    this.setTheme(this.state.theme === 'dark' ? 'light' : 'dark');
  }

  setAdvancedMode(enabled: boolean): void {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(ADVANCED_STORAGE_KEY, enabled ? 'true' : 'false');
      }
    } catch {
      // ignore
    }
    const nextTab = !enabled && this.state.activeTab === 'studio' ? 'overview' : this.state.activeTab;
    this.setState({ advancedMode: enabled, activeTab: nextTab });
  }

  toggleAdvancedMode(): void {
    this.setAdvancedMode(!this.state.advancedMode);
  }

  setChangesDrawerOpen(open: boolean): void {
    this.setState({ changesDrawerOpen: open });
  }

  setActiveTab(tab: NavTab): void {
    this.setState({ activeTab: tab });
  }

  setCommitMessage(message: string, notify: boolean = true): void {
    if (notify) {
      this.setState({ commitMessage: message });
    } else {
      this.state = { ...this.state, commitMessage: message };
    }
  }

  setSimDraft(req: PacketSimRequest): void {
    this.state = { ...this.state, lastSimRequest: req };
  }

  setConfirmTimeoutSecs(secs: number | null): void {
    this.setState({ confirmTimeoutSecs: secs });
  }

  openAuthModal(errorMsg: string | null = null): void {
    this.setState({ authModalOpen: true, authError: errorMsg });
  }

  closeAuthModal(): void {
    this.setState({ authModalOpen: false, authError: null });
  }

  saveAuthToken(token: string): void {
    this.api.setToken(token);
    this.setState({
      hasToken: Boolean(this.api.getToken()),
      authModalOpen: false,
      authError: null,
    });
    this.addToast('success', 'Authentication token saved', 'Bearer token stored for this browser session.');
  }

  clearAuthToken(): void {
    this.api.setToken(null);
    this.setState({ hasToken: false });
    this.addToast('info', 'Authentication token cleared');
  }

  addToast(level: ToastItem['level'], title: string, detail?: string): number {
    const id = this.toastSeq++;
    const item: ToastItem = {
      id,
      level,
      title,
      detail,
      createdAt: Date.now(),
    };
    const nextToasts = [...this.state.toasts.slice(-4), item];
    this.setState({ toasts: nextToasts });
    if (typeof setTimeout !== 'undefined') {
      setTimeout(() => {
        this.dismissToast(id);
      }, 5000);
    }
    return id;
  }

  dismissToast(id: number): void {
    if (!this.state.toasts.some((t) => t.id === id)) return;
    this.setState({
      toasts: this.state.toasts.filter((t) => t.id !== id),
    });
  }

  private handleError(err: unknown, contextLabel: string): string {
    if (err instanceof ApiError) {
      if (err.isUnauthorized) {
        this.openAuthModal('Authentication required. Provide a valid Bearer token to continue.');
      }
      return err.message;
    }
    if (err instanceof Error) {
      return err.message;
    }
    return `${contextLabel} failed`;
  }

  async initialize(): Promise<void> {
    this.setTheme(this.state.theme);
    await this.refreshAll();
    this.startLifecycleLoops();
  }

  startLifecycleLoops(): void {
    if (!this.wsClient) {
      this.wsClient = new ReconnectingWsClient(() => this.api.buildWsUrl(), {
        onOpen: () => {
          this.setState({ wsConnected: true });
        },
        onClose: () => {
          this.setState({ wsConnected: false });
        },
        onEvent: (event) => {
          void this.handleWsEvent(event);
        },
      });
      this.wsClient.start();
    }

    if (!this.confirmTimer) {
      this.confirmTimer = setInterval(() => {
        this.tickConfirmCountdown();
      }, 1000);
    }

    if (!this.telemetryTimer) {
      this.telemetryTimer = setInterval(() => {
        void this.refreshHealth();
        if (!this.state.wsConnected) {
          void this.refreshTelemetry();
        }
      }, 5000);
    }
  }

  destroy(): void {
    if (this.wsClient) {
      this.wsClient.stop();
      this.wsClient = null;
    }
    if (this.confirmTimer) {
      clearInterval(this.confirmTimer);
      this.confirmTimer = null;
    }
    if (this.telemetryTimer) {
      clearInterval(this.telemetryTimer);
      this.telemetryTimer = null;
    }
  }

  tickConfirmCountdown(nowMs: number = Date.now()): void {
    const pending = this.state.status?.pending_confirm ?? null;
    if (!pending) {
      if (this.state.pendingRemainingSecs !== null) {
        this.setState({ pendingRemainingSecs: null });
      }
      this.expiredRefreshTriggered = false;
      return;
    }

    let nextSecs: number;
    if (typeof pending.deadline_unix_ms === 'number' && pending.deadline_unix_ms > 0) {
      nextSecs = Math.max(0, Math.ceil((pending.deadline_unix_ms - nowMs) / 1000));
    } else {
      const current = this.state.pendingRemainingSecs ?? pending.remaining_secs;
      nextSecs = Math.max(0, current - 1);
    }

    if (nextSecs !== this.state.pendingRemainingSecs) {
      this.setState({ pendingRemainingSecs: nextSecs });
    }

    if (nextSecs === 0 && !this.expiredRefreshTriggered) {
      this.expiredRefreshTriggered = true;
      void this.refreshAll();
    }
  }

  dismissUiUpdateBanner(): void {
    if (this.state.uiUpdateAvailable !== null) {
      this.setState({ uiUpdateAvailable: null });
    }
  }

  private patchActiveJob(job: UpdateJobStatus | null): void {
    const patch: Partial<AppState> = {};
    if (this.state.systemStatus) {
      patch.systemStatus = { ...this.state.systemStatus, active_job: job };
    }
    if (this.state.systemUpdates) {
      patch.systemUpdates = { ...this.state.systemUpdates, active_job: job };
    }
    if (patch.systemStatus || patch.systemUpdates) {
      this.setState(patch);
    }
  }

  async handleWsEvent(event: WsEvent): Promise<void> {
    switch (event.type) {
      case 'telemetry_updated':
        if (event.telemetry && typeof event.telemetry === 'object') {
          this.setState({ telemetry: event.telemetry as DataplaneTelemetry });
        } else {
          await this.refreshTelemetry();
        }
        break;
      case 'candidate_staged':
        this.addToast('info', 'Candidate configuration staged');
        await this.refreshAll();
        break;
      case 'candidate_discarded':
        this.addToast('info', 'Candidate configuration discarded');
        await this.refreshAll();
        break;
      case 'committed':
        this.addToast('success', 'Configuration committed');
        await this.refreshAll();
        break;
      case 'confirmed':
        this.addToast('success', 'Commit confirmed');
        await this.refreshAll();
        break;
      case 'rolled_back':
        this.addToast('warning', 'Configuration rolled back');
        await this.refreshAll();
        break;
      case 'update_started': {
        const job: UpdateJobStatus = {
          job_id: String(event.job_id ?? ''),
          component: String(event.component ?? ''),
          target_version: typeof event.target_version === 'string' ? event.target_version : null,
          state: 'running',
          progress_pct: 0,
          message: 'Starting update…',
          started_at_unix_ms: Date.now(),
          finished_at_unix_ms: null,
        };
        this.patchActiveJob(job);
        break;
      }
      case 'update_progress': {
        const existing =
          this.state.systemStatus?.active_job ?? this.state.systemUpdates?.active_job ?? null;
        const progressRaw = Number(event.progress_pct ?? existing?.progress_pct ?? 0);
        const progress_pct = Number.isFinite(progressRaw)
          ? Math.max(0, Math.min(100, progressRaw))
          : 0;
        const job: UpdateJobStatus = {
          job_id: String(event.job_id ?? existing?.job_id ?? ''),
          component: String(event.component ?? existing?.component ?? ''),
          target_version: existing?.target_version ?? null,
          state: 'running',
          progress_pct,
          message: String(event.message ?? existing?.message ?? ''),
          started_at_unix_ms: existing?.started_at_unix_ms ?? Date.now(),
          finished_at_unix_ms: null,
        };
        this.patchActiveJob(job);
        break;
      }
      case 'update_completed': {
        const comp = String(event.component ?? 'component');
        const ver = typeof event.version === 'string' && event.version ? ` (${event.version})` : '';
        const detail = event.requires_reboot ? 'Reboot required to activate new slot.' : undefined;
        this.addToast('success', `Update completed: ${comp}${ver}`, detail);
        await this.refreshAll();
        break;
      }
      case 'update_canceled':
        this.addToast('info', 'Update canceled', String(event.component ?? ''));
        await this.refreshAll();
        break;
      case 'update_failed': {
        const comp = String(event.component ?? 'component');
        const errMsg = typeof event.error === 'string' ? event.error : 'Update job failed';
        this.addToast('error', `Update failed: ${comp}`, errMsg);
        await this.refreshAll();
        break;
      }
      case 'extensions_refreshed':
        await this.refreshSystemAndPlugins();
        break;
      case 'ui_updated': {
        const version = String(event.version ?? '').trim();
        const displayVersion = version ? `v${version.replace(/^v/, '')}` : 'a new version';
        this.setState({ uiUpdateAvailable: version || 'new' });
        this.addToast(
          'info',
          `Web UI updated to ${displayVersion}`,
          'Reload the page to switch to the new UI bundle.',
        );
        break;
      }
      default:
        await this.refreshAll();
        break;
    }
  }

  async refreshSystemAndPlugins(): Promise<void> {
    const [systemStatus, pluginsRes] = await Promise.all([
      this.api.getSystemStatus().catch(() => null),
      this.api.getPlugins().catch(() => null),
    ]);

    const nextPlugins = pluginsRes ? pluginsRes.plugins : this.state.plugins;
    const loadedPlugins = pluginsRes
      ? await syncPluginModules(
          nextPlugins,
          this.state.loadedPlugins,
          this.pluginLoader,
          this.pluginImporter,
        )
      : this.state.loadedPlugins;

    this.setState({
      systemStatus: systemStatus ?? this.state.systemStatus,
      plugins: nextPlugins,
      loadedPlugins,
    });
  }

  async refreshAll(): Promise<void> {
    try {
      const [
        health,
        status,
        running,
        candidate,
        diff,
        history,
        telemetry,
        systemStatus,
        systemUpdates,
        pluginsRes,
      ] = await Promise.all([
        this.api.getHealth(),
        this.api.getStatus(),
        this.api.getRunning(),
        this.api.getCandidate().catch(() => ({ config: null })),
        this.api.getDiff(),
        this.api.getHistory(),
        this.api.getTelemetry(),
        this.api.getSystemStatus().catch(() => null),
        this.api.getSystemUpdates().catch(() => null),
        this.api.getPlugins().catch(() => null),
      ]);

      const nextPlugins = pluginsRes ? pluginsRes.plugins : this.state.plugins;
      const loadedPlugins = pluginsRes
        ? await syncPluginModules(
            nextPlugins,
            this.state.loadedPlugins,
            this.pluginLoader,
            this.pluginImporter,
          )
        : this.state.loadedPlugins;

      const remaining = computeRemainingSecs(status.pending_confirm);
      if (status.pending_confirm) {
        this.expiredRefreshTriggered = false;
      }

      const shouldPromptAuth =
        (health.auth_required || status.auth_required) && !this.api.getToken() && this.state.loading;

      this.setState({
        loading: false,
        health,
        status,
        running,
        candidate,
        diff,
        history,
        telemetry,
        systemStatus,
        systemUpdates,
        plugins: nextPlugins,
        loadedPlugins,
        pendingRemainingSecs: remaining,
        hasToken: Boolean(this.api.getToken()),
        authModalOpen: shouldPromptAuth ? true : this.state.authModalOpen,
        lastError: null,
      });
    } catch (err) {
      const msg = this.handleError(err, 'Refresh');
      this.setState({ loading: false, lastError: msg });
    }
  }

  private async refreshHealth(): Promise<void> {
    const previous = this.state.status;
    if (!previous) return;
    try {
      const status = await this.api.getStatus();
      if (previous !== this.state.status) return;
      if (previous.revision !== status.revision || !!previous.pending_confirm !== !!status.pending_confirm) {
        await this.refreshAll();
      } else if (JSON.stringify(previous) !== JSON.stringify(status)) {
        this.setState({ status });
      }
    } catch {
      // Preserve the last published state while reconnecting.
    }
  }

  async refreshTelemetry(): Promise<void> {
    try {
      const telemetry = await this.api.getTelemetry();
      this.setState({ telemetry });
    } catch {
      // silent background telemetry refresh failure
    }
  }

  async stageConfig(config: RouterConfig, successTitle: string = 'Change staged'): Promise<boolean> {
    this.setState({ studioBusy: true, studioError: null });
    try {
      await this.api.stageCandidate({ config });
      this.setState({ studioBusy: false, studioError: null });
      await this.refreshAll();
      const detail = this.state.advancedMode
        ? 'Review pending changes to apply & commit.'
        : 'Click "Apply Changes" in the banner above to make it live.';
      this.addToast('success', successTitle, detail);
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Stage configuration');
      this.setState({ studioBusy: false, studioError: msg });
      this.addToast('error', 'Validation failed', msg);
      return false;
    }
  }

  async discardCandidate(): Promise<boolean> {
    this.setState({ studioBusy: true, studioError: null });
    try {
      await this.api.discardCandidate();
      this.setState({
        studioBusy: false,
        studioError: null,
        changesDrawerOpen: false,
      });
      await this.refreshAll();
      this.addToast('info', 'Candidate discarded');
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Discard candidate');
      this.setState({ studioBusy: false, studioError: msg });
      this.addToast('error', 'Failed to discard candidate', msg);
      return false;
    }
  }

  async commitCandidate(timeout = this.state.confirmTimeoutSecs): Promise<boolean> {
    this.setState({ studioBusy: true, studioError: null });
    try {
      const req: { confirm_timeout_secs?: number; message?: string } = {};
      if (timeout !== null) {
        req.confirm_timeout_secs = timeout;
      }
      if (this.state.commitMessage.trim()) {
        req.message = this.state.commitMessage.trim();
      }
      const res = await this.api.commit(req);
      let pending = res.pending_confirm;
      if (pending && res.policy === 'reconnect_and_verify') {
        this.addToast('info', 'Checking router access on a new connection…');
        try {
          const result = await this.api.confirm(res.revision, true);
          if (result.confirmed && result.revision === res.revision) pending = null;
        } catch {
          // A pooled socket, lost connection or drift must leave rollback armed.
          this.addToast('warning', 'Could not verify router access', 'Check connectivity before confirming manually.');
        }
      }
      this.setState({
        studioBusy: false,
        studioError: null,
        commitMessage: '',
        changesDrawerOpen: false,
      });
      await this.refreshAll();
      if (pending) {
        this.addToast(
          'warning',
          `Committed revision #${res.revision} (confirm pending)`,
          `Confirm within ${pending.remaining_secs}s or automatic rollback will run.`,
        );
      } else {
        this.addToast('success', `Committed revision #${res.revision}`);
      }
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Commit');
      this.setState({ studioBusy: false, studioError: msg });
      this.addToast('error', 'Commit failed', msg);
      return false;
    }
  }

  async confirmCommit(): Promise<boolean> {
    this.setState({ studioBusy: true });
    try {
      const revision = this.state.status?.pending_confirm?.revision;
      if (revision === undefined) throw new Error('No pending revision');
      const res = await this.api.confirm(revision);
      this.setState({ studioBusy: false, pendingRemainingSecs: null });
      await this.refreshAll();
      this.addToast('success', `Revision #${res.revision} confirmed`);
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Confirm commit');
      this.setState({ studioBusy: false });
      this.addToast('error', 'Confirm failed', msg);
      return false;
    }
  }

  async rollback(revision?: number): Promise<boolean> {
    this.setState({ studioBusy: true });
    try {
      const res = await this.api.rollback(revision !== undefined ? { revision } : {});
      this.setState({ studioBusy: false, pendingRemainingSecs: null });
      await this.refreshAll();
      this.addToast('warning', `Rolled back to revision #${res.rolled_back_to}`);
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Rollback');
      this.setState({ studioBusy: false });
      this.addToast('error', 'Rollback failed', msg);
      return false;
    }
  }

  async diagnose(tool: string, target: string): Promise<void> {
    this.setState({ probe: { tool, target, output: 'Running…', pending: true } });
    try {
      const result = await this.api.diagnose(tool, target);
      const output = result.output || (result.success ? 'Complete' : 'No response');
      this.setState({ probe: { tool, target, output, pending: false } });
    } catch (err) {
      const output = this.handleError(err, 'Diagnostics');
      this.setState({ probe: { tool, target, output, pending: false } });
    }
  }

  async simulatePacket(req: PacketSimRequest): Promise<boolean> {
    this.setState({ simLoading: true, simError: null, lastSimRequest: req });
    try {
      const result = await this.api.simulatePacket(req);
      this.setState({ simLoading: false, lastSimResult: result, simError: null });
      await this.refreshTelemetry();
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Packet simulation');
      this.setState({ simLoading: false, simError: msg });
      this.addToast('error', 'Simulation failed', msg);
      return false;
    }
  }

  async checkForUpdates(): Promise<boolean> {
    this.setState({ updateBusy: true });
    try {
      const systemUpdates = await this.api.checkSystemUpdates();
      this.setState({ updateBusy: false, systemUpdates });
      const availableCount = systemUpdates.components.filter((c) => c.update_available).length;
      if (availableCount > 0) {
        this.addToast('info', `${availableCount} update(s) available`);
      } else {
        this.addToast('success', 'System is up to date');
      }
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Check updates');
      this.setState({ updateBusy: false });
      this.addToast('error', 'Update check failed', msg);
      return false;
    }
  }

  async cancelUpdate(id: string): Promise<void> {
    try {
      await this.api.cancelSystemUpdate(id);
      this.addToast('info', 'Cancellation requested');
    } catch (err) {
      this.addToast('error', 'Could not cancel update', this.handleError(err, 'Cancel update'));
    }
  }

  async applyUpdate(component: string, version?: string): Promise<boolean> {
    this.setState({ updateBusy: true });
    try {
      const res = await this.api.applySystemUpdate(
        version !== undefined ? { component, version } : { component },
      );
      this.setState({ updateBusy: false });
      this.patchActiveJob(res.job);
      this.addToast('info', `Started update for ${component}`, res.job.message);
      if (res.job.state !== 'running') {
        await this.refreshAll();
      }
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Apply update');
      this.setState({ updateBusy: false });
      this.addToast('error', `Failed to update ${component}`, msg);
      return false;
    }
  }

  async toggleExtension(name: string, enable: boolean): Promise<boolean> {
    this.setState({ updateBusy: true });
    try {
      const systemStatus = enable
        ? await this.api.enableExtension(name)
        : await this.api.disableExtension(name);
      const pluginsRes = await this.api.getPlugins().catch(() => null);
      const nextPlugins = pluginsRes ? pluginsRes.plugins : this.state.plugins;
      const loadedPlugins = pluginsRes
        ? await syncPluginModules(
            nextPlugins,
            this.state.loadedPlugins,
            this.pluginLoader,
            this.pluginImporter,
          )
        : this.state.loadedPlugins;

      this.setState({
        updateBusy: false,
        systemStatus,
        plugins: nextPlugins,
        loadedPlugins,
      });
      this.addToast('success', `Extension ${name} ${enable ? 'enabled' : 'disabled'}`);
      return true;
    } catch (err) {
      const msg = this.handleError(err, `${enable ? 'Enable' : 'Disable'} extension`);
      this.setState({ updateBusy: false });
      this.addToast('error', `Failed to ${enable ? 'enable' : 'disable'} ${name}`, msg);
      return false;
    }
  }

  async rollbackExtension(name: string): Promise<boolean> {
    this.setState({ updateBusy: true });
    try {
      const systemStatus = await this.api.rollbackExtension(name);
      const pluginsRes = await this.api.getPlugins().catch(() => null);
      const nextPlugins = pluginsRes ? pluginsRes.plugins : this.state.plugins;
      const loadedPlugins = pluginsRes
        ? await syncPluginModules(
            nextPlugins,
            this.state.loadedPlugins,
            this.pluginLoader,
            this.pluginImporter,
          )
        : this.state.loadedPlugins;

      this.setState({
        updateBusy: false,
        systemStatus,
        plugins: nextPlugins,
        loadedPlugins,
      });
      this.addToast('warning', `Rolled back extension ${name}`);
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Rollback extension');
      this.setState({ updateBusy: false });
      this.addToast('error', `Failed to roll back ${name}`, msg);
      return false;
    }
  }

  async rebootSystem(force?: boolean): Promise<boolean> {
    this.setState({ updateBusy: true });
    try {
      const res = await this.api.rebootSystem(force);
      this.setState({ updateBusy: false });
      this.addToast(
        'warning',
        'System reboot scheduled',
        `Appliance rebooting in ${res.delay_secs}s.`,
      );
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'System reboot');
      this.setState({ updateBusy: false });
      this.addToast('error', 'Reboot request failed', msg);
      return false;
    }
  }
}
