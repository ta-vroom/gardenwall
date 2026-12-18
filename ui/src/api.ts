import type {
  ApplyUpdateRequest,
  ApplyUpdateResponse,
  CandidateResponse,
  CommitRequest,
  CommitResponse,
  ConfirmResponse,
  DataplaneTelemetry,
  DiffResponse,
  DiscardCandidateResponse,
  HealthResponse,
  HistoryResponse,
  PacketSimRequest,
  PacketSimResult,
  PluginsResponse,
  RebootResponse,
  RollbackRequest,
  RollbackResponse,
  RunningResponse,
  StageCandidateRequest,
  StageCandidateResponse,
  StatusResponse,
  SystemStatusResponse,
  SystemUpdatesResponse,
  WsEvent,
} from './types.js';

export const TOKEN_STORAGE_KEY = 'gardenwall_bearer_token';

export interface TokenStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, message: string, body: unknown = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  storage?: TokenStorage | null;
  onUnauthorized?: () => void;
}

function defaultStorage(): TokenStorage | null {
  try {
    if (typeof globalThis !== 'undefined' && 'sessionStorage' in globalThis && globalThis.sessionStorage) {
      return globalThis.sessionStorage;
    }
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  return null;
}

export class GardenwallApiClient {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly storage: TokenStorage | null;
  private readonly onUnauthorized?: () => void;
  private memoryToken: string | null = null;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.storage = options.storage !== undefined ? options.storage : defaultStorage();
    this.onUnauthorized = options.onUnauthorized;
  }

  getToken(): string | null {
    if (this.storage) {
      const stored = this.storage.getItem(TOKEN_STORAGE_KEY);
      if (stored) return stored;
    }
    return this.memoryToken;
  }

  setToken(token: string | null): void {
    const trimmed = token ? token.trim() : '';
    if (!trimmed) {
      this.memoryToken = null;
      if (this.storage) {
        this.storage.removeItem(TOKEN_STORAGE_KEY);
      }
      return;
    }
    this.memoryToken = trimmed;
    if (this.storage) {
      this.storage.setItem(TOKEN_STORAGE_KEY, trimmed);
    }
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const token = this.getToken();
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await this.fetchFn(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const contentType = res.headers.get('content-type') ?? '';
    let parsed: unknown = null;
    if (contentType.includes('application/json')) {
      parsed = await res.json().catch(() => null);
    } else {
      const text = await res.text().catch(() => '');
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = { error: text };
        }
      }
    }

    if (!res.ok) {
      if (res.status === 401 && this.onUnauthorized) {
        this.onUnauthorized();
      }
      const errMsg =
        (parsed && typeof parsed === 'object' && 'error' in parsed && typeof (parsed as { error: unknown }).error === 'string'
          ? (parsed as { error: string }).error
          : null) ??
        (parsed && typeof parsed === 'object' && 'message' in parsed && typeof (parsed as { message: unknown }).message === 'string'
          ? (parsed as { message: string }).message
          : null) ??
        `HTTP ${res.status} ${res.statusText || 'Request failed'}`;
      throw new ApiError(res.status, errMsg, parsed);
    }

    return parsed as T;
  }

  getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>('GET', '/api/v1/health');
  }

  getStatus(): Promise<StatusResponse> {
    return this.request<StatusResponse>('GET', '/api/v1/status');
  }

  getRunning(): Promise<RunningResponse> {
    return this.request<RunningResponse>('GET', '/api/v1/running');
  }

  getCandidate(): Promise<CandidateResponse> {
    return this.request<CandidateResponse>('GET', '/api/v1/candidate');
  }

  stageCandidate(req: StageCandidateRequest): Promise<StageCandidateResponse> {
    return this.request<StageCandidateResponse>('POST', '/api/v1/candidate', req);
  }

  discardCandidate(): Promise<DiscardCandidateResponse> {
    return this.request<DiscardCandidateResponse>('DELETE', '/api/v1/candidate');
  }

  getDiff(): Promise<DiffResponse> {
    return this.request<DiffResponse>('GET', '/api/v1/diff');
  }

  commit(req: CommitRequest = {}): Promise<CommitResponse> {
    return this.request<CommitResponse>('POST', '/api/v1/commit', req);
  }

  confirm(revision?: number, reconnect = false): Promise<ConfirmResponse> {
    return this.request<ConfirmResponse>('POST', '/api/v1/confirm', { revision, reconnect });
  }

  rollback(req: RollbackRequest = {}): Promise<RollbackResponse> {
    return this.request<RollbackResponse>('POST', '/api/v1/rollback', req);
  }

  getHistory(): Promise<HistoryResponse> {
    return this.request<HistoryResponse>('GET', '/api/v1/history');
  }

  diagnose(tool: string, target: string): Promise<{success: boolean; output: string}> {
    return this.request('POST', '/api/v1/diagnostics', { tool, target });
  }

  getTelemetry(): Promise<DataplaneTelemetry> {
    return this.request<DataplaneTelemetry>('GET', '/api/v1/telemetry');
  }

  simulatePacket(req: PacketSimRequest): Promise<PacketSimResult> {
    return this.request<PacketSimResult>('POST', '/api/v1/simulate/packet', req);
  }

  getSystemStatus(): Promise<SystemStatusResponse> {
    return this.request<SystemStatusResponse>('GET', '/api/v1/system/status');
  }

  getSystemUpdates(): Promise<SystemUpdatesResponse> {
    return this.request<SystemUpdatesResponse>('GET', '/api/v1/system/updates');
  }

  checkSystemUpdates(): Promise<SystemUpdatesResponse> {
    return this.request<SystemUpdatesResponse>('POST', '/api/v1/system/updates/check');
  }

  cancelSystemUpdate(id: string): Promise<{ job_id: string }> {
    return this.request('POST', `/api/v1/system/updates/${encodeURIComponent(id)}/cancel`);
  }

  applySystemUpdate(req: ApplyUpdateRequest): Promise<ApplyUpdateResponse> {
    return this.request<ApplyUpdateResponse>('POST', '/api/v1/system/updates/apply', req);
  }

  enableExtension(name: string): Promise<SystemStatusResponse> {
    return this.request<SystemStatusResponse>(
      'POST',
      `/api/v1/system/extensions/${encodeURIComponent(name)}/enable`,
    );
  }

  disableExtension(name: string): Promise<SystemStatusResponse> {
    return this.request<SystemStatusResponse>(
      'POST',
      `/api/v1/system/extensions/${encodeURIComponent(name)}/disable`,
    );
  }

  rollbackExtension(name: string): Promise<SystemStatusResponse> {
    return this.request<SystemStatusResponse>(
      'POST',
      `/api/v1/system/extensions/${encodeURIComponent(name)}/rollback`,
    );
  }

  rebootSystem(force?: boolean): Promise<RebootResponse> {
    return this.request<RebootResponse>(
      'POST',
      '/api/v1/system/reboot',
      force !== undefined ? { force } : {},
    );
  }

  getPlugins(): Promise<PluginsResponse> {
    return this.request<PluginsResponse>('GET', '/api/v1/plugins');
  }

  buildWsUrl(): string {
    if (this.baseUrl) {
      const wsBase = this.baseUrl.replace(/^http(s?):\/\//, 'ws$1://');
      return `${wsBase}/api/v1/ws`;
    }
    if (typeof window !== 'undefined' && window.location) {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${proto}//${window.location.host}/api/v1/ws`;
    }
    return 'ws://localhost/api/v1/ws';
  }
}

export interface WsClientCallbacks {
  onOpen?: () => void;
  onClose?: () => void;
  onEvent: (event: WsEvent) => void;
}

export class ReconnectingWsClient {
  private readonly getUrl: () => string;
  private readonly callbacks: WsClientCallbacks;
  private ws: WebSocket | null = null;
  private stopped = false;
  private retryDelayMs = 1000;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(getUrl: () => string, callbacks: WsClientCallbacks) {
    this.getUrl = getUrl;
    this.callbacks = callbacks;
  }

  start(): void {
    if (typeof WebSocket === 'undefined') return;
    this.stopped = false;
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore close errors
      }
      this.ws = null;
    }
  }

  private connect(): void {
    if (this.stopped) return;
    try {
      const ws = new WebSocket(this.getUrl());
      this.ws = ws;

      ws.addEventListener('open', () => {
        this.retryDelayMs = 1000;
        this.callbacks.onOpen?.();
      });

      ws.addEventListener('message', (msg) => {
        try {
          const raw = typeof msg.data === 'string' ? msg.data : String(msg.data ?? '');
          if (!raw) return;
          const parsed = JSON.parse(raw) as WsEvent;
          if (parsed && typeof parsed.type === 'string') {
            this.callbacks.onEvent(parsed);
          }
        } catch {
          // Ignore malformed non-JSON messages
        }
      });

      ws.addEventListener('close', () => {
        this.ws = null;
        this.callbacks.onClose?.();
        if (!this.stopped) {
          this.scheduleReconnect();
        }
      });

      ws.addEventListener('error', () => {
        // close event will trigger reconnect
      });
    } catch {
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer !== null) return;
    const delay = this.retryDelayMs;
    this.retryDelayMs = Math.min(10000, this.retryDelayMs * 2);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }
}
