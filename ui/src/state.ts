import { ApiError, GardenwallApiClient, ReconnectingWsClient } from './api.js';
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
  WsEvent,
} from './types.js';

export type StateListener = (state: AppState) => void;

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
    if (r.asn_changed) count += 1;
    if (r.router_id_changed) count += 1;
    if (Array.isArray(r.neighbors_added)) count += r.neighbors_added.length;
    if (Array.isArray(r.neighbors_removed)) count += r.neighbors_removed.length;
    if (r.prefix_lists_changed) count += 1;
    if (r.route_maps_changed) count += 1;
  }
  if (diff.default_input_policy) count += 1;
  if (diff.default_forward_policy) count += 1;
  return count > 0 ? count : 1;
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
    editorSource: '',
    editorDirty: false,
    studioError: null,
    studioBusy: false,
    commitMessage: '',
    confirmTimeoutSecs: 60,
    pendingRemainingSecs: null,
    authModalOpen: false,
    authError: null,
    hasToken,
    toasts: [],
    lastError: null,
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
  private wsClient: ReconnectingWsClient | null = null;
  private confirmTimer: ReturnType<typeof setInterval> | null = null;
  private telemetryTimer: ReturnType<typeof setInterval> | null = null;
  private toastSeq = 1;
  private expiredRefreshTriggered = false;

  constructor(api: GardenwallApiClient) {
    this.api = api;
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

  setEditorSource(source: string, notify: boolean = true): void {
    const baseSource =
      (this.state.status?.has_candidate && this.state.candidate?.pkl_source) ||
      this.state.running?.pkl_source ||
      '';
    const patch: Partial<AppState> = {
      editorSource: source,
      editorDirty: source !== baseSource,
      studioError: null,
    };
    if (notify) {
      this.setState(patch);
    } else {
      this.state = { ...this.state, ...patch };
    }
  }

  resetEditorToRunning(): void {
    const runningPkl = this.state.running?.pkl_source ?? '';
    this.setState({
      editorSource: runningPkl,
      editorDirty: false,
      studioError: null,
    });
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
      default:
        await this.refreshAll();
        break;
    }
  }

  async refreshAll(): Promise<void> {
    try {
      const [health, status, running, candidate, diff, history, telemetry] = await Promise.all([
        this.api.getHealth(),
        this.api.getStatus(),
        this.api.getRunning(),
        this.api.getCandidate().catch(() => ({ config: null, pkl_source: null })),
        this.api.getDiff(),
        this.api.getHistory(),
        this.api.getTelemetry(),
      ]);

      const shouldUpdateEditor = !this.state.editorDirty;
      const nextEditorSource = shouldUpdateEditor
        ? (status.has_candidate && candidate.pkl_source ? candidate.pkl_source : running.pkl_source)
        : this.state.editorSource;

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
        editorSource: nextEditorSource,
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

  async refreshTelemetry(): Promise<void> {
    try {
      const telemetry = await this.api.getTelemetry();
      this.setState({ telemetry });
    } catch {
      // silent background telemetry refresh failure
    }
  }

  async stageCandidate(pklSource?: string): Promise<boolean> {
    const source = pklSource ?? this.state.editorSource;
    this.setState({ studioBusy: true, studioError: null });
    try {
      await this.api.stageCandidate({ pkl_source: source });
      this.setState({ editorDirty: false, studioBusy: false, studioError: null });
      await this.refreshAll();
      this.addToast('success', 'Candidate staged', 'Review the diff and artifacts before committing.');
      return true;
    } catch (err) {
      const msg = this.handleError(err, 'Stage candidate');
      this.setState({ studioBusy: false, studioError: msg });
      this.addToast('error', 'Failed to stage candidate', msg);
      return false;
    }
  }

  async stageConfig(config: RouterConfig, successTitle: string = 'Change staged'): Promise<boolean> {
    this.setState({ studioBusy: true, studioError: null });
    try {
      await this.api.stageCandidate({ config });
      this.setState({ editorDirty: false, studioBusy: false, studioError: null });
      await this.refreshAll();
      this.addToast('success', successTitle, 'Review pending changes to apply & commit.');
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
        editorDirty: false,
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

  async commitCandidate(): Promise<boolean> {
    this.setState({ studioBusy: true, studioError: null });
    try {
      const req: { confirm_timeout_secs?: number; message?: string } = {};
      if (this.state.confirmTimeoutSecs && this.state.confirmTimeoutSecs > 0) {
        req.confirm_timeout_secs = this.state.confirmTimeoutSecs;
      }
      if (this.state.commitMessage.trim()) {
        req.message = this.state.commitMessage.trim();
      }
      const res = await this.api.commit(req);
      this.setState({
        studioBusy: false,
        studioError: null,
        commitMessage: '',
        editorDirty: false,
        changesDrawerOpen: false,
      });
      await this.refreshAll();
      if (res.pending_confirm) {
        this.addToast(
          'warning',
          `Committed revision #${res.revision} (confirm pending)`,
          `Confirm within ${res.pending_confirm.remaining_secs}s or automatic rollback will run.`,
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
      const res = await this.api.confirm();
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
      this.setState({ studioBusy: false, editorDirty: false, pendingRemainingSecs: null });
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
}
