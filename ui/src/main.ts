import { GardenwallApiClient } from './api.js';
import { renderAuthModal, renderConfirmBanner, renderToastStack } from './components/banner.js';
import { renderBlocklist } from './components/blocklist.js';
import { renderFirewall } from './components/firewall.js';
import { renderHistory } from './components/history.js';
import { renderInterfaces } from './components/interfaces.js';
import { renderOverview } from './components/overview.js';
import { renderRouting } from './components/routing.js';
import { copyElementText, modeBadge } from './components/shared.js';
import { renderStudio } from './components/studio.js';
import { AppStore } from './state.js';
import type { AppState, NavTab } from './types.js';
import { escapeHtml, formatCountdown } from './utils.js';

interface NavItemDef {
  id: NavTab;
  label: string;
  count?: (state: AppState) => string | number | null;
}

const NAV_ITEMS: NavItemDef[] = [
  { id: 'overview', label: 'Overview' },
  {
    id: 'interfaces',
    label: 'Interfaces & Fast Path',
    count: (s) => (s.running ? Object.keys(s.running.config.interfaces).length : null),
  },
  {
    id: 'blocklist',
    label: 'XDP Blocklist & Sim',
    count: (s) => (s.running ? s.running.config.xdpBlocklist.length : null),
  },
  {
    id: 'routing',
    label: 'Routing (BGP / FRR)',
    count: (s) => (s.running ? s.running.config.routing.neighbors.length : null),
  },
  {
    id: 'firewall',
    label: 'Firewall & SNAT',
    count: (s) =>
      s.running ? s.running.config.firewallRules.length + s.running.config.snatRules.length : null,
  },
  {
    id: 'studio',
    label: 'Config Studio',
    count: (s) => (s.status?.has_candidate ? 'DIFF' : null),
  },
  {
    id: 'history',
    label: 'History',
    count: (s) => s.history?.revisions.length ?? s.status?.history_len ?? null,
  },
];

function renderActiveView(state: AppState): string {
  switch (state.activeTab) {
    case 'overview':
      return renderOverview(state);
    case 'interfaces':
      return renderInterfaces(state);
    case 'blocklist':
      return renderBlocklist(state);
    case 'routing':
      return renderRouting(state);
    case 'firewall':
      return renderFirewall(state);
    case 'studio':
      return renderStudio(state);
    case 'history':
      return renderHistory(state);
  }
}

export function renderAppHtml(state: AppState): string {
  const activeMeta = NAV_ITEMS.find((n) => n.id === state.activeTab) ?? NAV_ITEMS[0];
  const authRequired = Boolean(state.health?.auth_required || state.status?.auth_required);

  return `
    <div class="console-shell">
      <aside class="sidebar">
        <div class="brand">
          <div class="brand-mark">GW</div>
          <div>
            <div class="brand-title">gardenwall</div>
            <div class="brand-sub">eBPF · Pkl · FRR · nft</div>
          </div>
        </div>

        <nav class="nav-list" aria-label="Console navigation">
          ${NAV_ITEMS.map((item) => {
            const badge = item.count ? item.count(state) : null;
            return `
              <button
                type="button"
                class="nav-item ${state.activeTab === item.id ? 'active' : ''}"
                data-nav="${escapeHtml(item.id)}"
              >
                <span class="nav-label">${escapeHtml(item.label)}</span>
                ${badge !== null && badge !== undefined ? `<span class="nav-count">${escapeHtml(badge)}</span>` : ''}
              </button>
            `;
          }).join('')}
        </nav>

        <div class="sidebar-footer">
          <div class="ws-indicator">
            <span class="dot ${state.wsConnected ? 'dot-live' : 'dot-offline'}"></span>
            <span>${state.wsConnected ? 'WS STREAM LIVE' : 'WS POLLING'}</span>
          </div>
          <div>
            Revision <strong class="mono">#${escapeHtml(state.status?.revision ?? state.running?.revision ?? 0)}</strong>
          </div>
        </div>
      </aside>

      <div class="main-column">
        <header class="topbar">
          <div class="topbar-left">
            <h1 class="topbar-title">${escapeHtml(activeMeta.label)}</h1>
            ${modeBadge(state.health?.mode ?? state.status?.mode ?? state.telemetry?.mode)}
            ${state.status?.has_candidate ? '<span class="badge badge-wan">CANDIDATE STAGED</span>' : ''}
          </div>

          <div class="topbar-actions">
            <button type="button" class="btn btn-sm" data-action="open-auth">
              ${
                state.hasToken
                  ? 'Auth: Token Set'
                  : authRequired
                    ? 'Auth: Required'
                    : 'Auth Token'
              }
            </button>
            <button type="button" class="btn btn-sm" data-action="toggle-theme">
              ${state.theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
            </button>
            <button type="button" class="btn btn-sm" data-action="refresh-all">Refresh</button>
          </div>
        </header>

        ${renderConfirmBanner(state)}

        <main class="content-area">
          ${
            state.lastError
              ? `<div class="notice notice-error">Control plane error: ${escapeHtml(state.lastError)}</div>`
              : ''
          }
          ${renderActiveView(state)}
        </main>
      </div>
    </div>

    ${renderAuthModal(state)}
    ${renderToastStack(state)}
  `;
}

function captureFocusSnapshot(root: HTMLElement): {
  id: string;
  selectionStart: number | null;
  selectionEnd: number | null;
  scrollTop: number;
} | null {
  const active = document.activeElement;
  if (!active || !(active instanceof HTMLElement) || !root.contains(active) || !active.id) {
    return null;
  }
  if (active instanceof HTMLTextAreaElement || active instanceof HTMLInputElement) {
    return {
      id: active.id,
      selectionStart: active.selectionStart,
      selectionEnd: active.selectionEnd,
      scrollTop: active.scrollTop,
    };
  }
  return { id: active.id, selectionStart: null, selectionEnd: null, scrollTop: 0 };
}

function restoreFocusSnapshot(
  root: HTMLElement,
  snapshot: ReturnType<typeof captureFocusSnapshot>,
): void {
  if (!snapshot) return;
  const target = document.getElementById(snapshot.id);
  if (!target || !root.contains(target)) return;
  target.focus();
  if (
    (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) &&
    snapshot.selectionStart !== null &&
    snapshot.selectionEnd !== null
  ) {
    try {
      target.setSelectionRange(snapshot.selectionStart, snapshot.selectionEnd);
      target.scrollTop = snapshot.scrollTop;
    } catch {
      // ignore input types that do not support selectionRange
    }
  }
}

export function mountApp(root: HTMLElement): () => void {
  let store!: AppStore;
  const api = new GardenwallApiClient({
    onUnauthorized: () => {
      store.openAuthModal('Session token missing or rejected (HTTP 401).');
    },
  });
  store = new AppStore(api);

  let prevSnapshot = store.getState();

  const render = (state: AppState) => {
    // Fast path: if only pendingRemainingSecs changed, update countdown pill in place without disturbing focus
    const timerOnlyChanged =
      prevSnapshot !== state &&
      prevSnapshot.pendingRemainingSecs !== state.pendingRemainingSecs &&
      prevSnapshot.status === state.status &&
      prevSnapshot.activeTab === state.activeTab &&
      prevSnapshot.toasts === state.toasts &&
      prevSnapshot.authModalOpen === state.authModalOpen &&
      prevSnapshot.studioBusy === state.studioBusy;

    if (timerOnlyChanged) {
      const pill = root.querySelector('[data-confirm-timer="true"]');
      if (pill) {
        pill.textContent = formatCountdown(state.pendingRemainingSecs);
        prevSnapshot = state;
        return;
      }
    }

    prevSnapshot = state;
    const focusSnap = captureFocusSnapshot(root);
    root.innerHTML = renderAppHtml(state);
    restoreFocusSnapshot(root, focusSnap);
  };

  root.addEventListener('click', (ev) => {
    const target = ev.target;
    if (!(target instanceof Element)) return;

    const navEl = target.closest<HTMLElement>('[data-nav]');
    if (navEl) {
      const tab = navEl.dataset.nav as NavTab;
      if (tab) store.setActiveTab(tab);
      return;
    }

    const dismissEl = target.closest<HTMLElement>('[data-dismiss-toast]');
    if (dismissEl) {
      const id = Number(dismissEl.dataset.dismissToast);
      if (Number.isFinite(id)) store.dismissToast(id);
      return;
    }

    const copyEl = target.closest<HTMLElement>('[data-copy-target]');
    if (copyEl) {
      const targetId = copyEl.dataset.copyTarget;
      if (targetId) {
        void copyElementText(targetId).then((ok) => {
          if (ok) store.addToast('success', 'Copied to clipboard');
        });
      }
      return;
    }

    const rollbackEl = target.closest<HTMLElement>('[data-rollback-rev]');
    if (rollbackEl) {
      const rev = Number(rollbackEl.dataset.rollbackRev);
      if (Number.isFinite(rev)) {
        void store.rollback(rev);
      }
      return;
    }

    const actionEl = target.closest<HTMLElement>('[data-action]');
    if (!actionEl) return;
    const action = actionEl.dataset.action;

    switch (action) {
      case 'toggle-theme':
        store.toggleTheme();
        break;
      case 'refresh-all':
        void store.refreshAll();
        break;
      case 'refresh-telemetry':
        void store.refreshTelemetry();
        break;
      case 'open-auth':
        store.openAuthModal();
        break;
      case 'close-auth':
        store.closeAuthModal();
        break;
      case 'clear-token':
        store.clearAuthToken();
        store.closeAuthModal();
        break;
      case 'reset-editor':
        store.resetEditorToRunning();
        break;
      case 'stage-candidate':
        void store.stageCandidate();
        break;
      case 'discard-candidate':
        void store.discardCandidate();
        break;
      case 'commit-candidate':
        void store.commitCandidate();
        break;
      case 'confirm-commit':
        void store.confirmCommit();
        break;
      case 'rollback-now':
        void store.rollback();
        break;
    }
  });

  root.addEventListener('input', (ev) => {
    const target = ev.target;
    if (target instanceof HTMLTextAreaElement && target.id === 'pkl-source-editor') {
      const wasDirty = store.getState().editorDirty;
      store.setEditorSource(target.value, false);
      if (wasDirty !== store.getState().editorDirty) {
        const badge = root.querySelector('[data-editor-dirty-badge]');
        if (badge instanceof HTMLElement) {
          badge.style.display = store.getState().editorDirty ? 'inline-flex' : 'none';
        }
      }
    } else if (target instanceof HTMLInputElement && target.id === 'commit-message-input') {
      store.setCommitMessage(target.value, false);
    } else if (
      (target instanceof HTMLInputElement || target instanceof HTMLSelectElement) &&
      target.form?.id === 'packet-sim-form'
    ) {
      const fd = new FormData(target.form);
      const ttlRaw = Number(fd.get('ttl') ?? 64);
      const vlanRaw = String(fd.get('vlan_id') ?? '').trim();
      const vlan_id = vlanRaw ? Number(vlanRaw) : null;
      store.setSimDraft({
        src_ip: String(fd.get('src_ip') ?? '').trim(),
        dst_ip: String(fd.get('dst_ip') ?? '').trim(),
        ingress_interface: String(fd.get('ingress_interface') ?? '').trim(),
        ttl: Number.isFinite(ttlRaw) ? ttlRaw : 64,
        vlan_id: vlan_id !== null && Number.isFinite(vlan_id) ? vlan_id : null,
      });
    }
  });

  root.addEventListener('change', (ev) => {
    const target = ev.target;
    if (target instanceof HTMLSelectElement && target.id === 'commit-timeout-select') {
      const val = target.value.trim();
      store.setConfirmTimeoutSecs(val ? Number(val) : null);
    }
  });

  root.addEventListener('submit', (ev) => {
    const form = ev.target;
    if (!(form instanceof HTMLFormElement)) return;

    if (form.id === 'auth-token-form') {
      ev.preventDefault();
      const input = form.elements.namedItem('token');
      if (input instanceof HTMLInputElement) {
        store.saveAuthToken(input.value);
      }
      return;
    }

    if (form.id === 'packet-sim-form') {
      ev.preventDefault();
      const fd = new FormData(form);
      const src_ip = String(fd.get('src_ip') ?? '').trim();
      const dst_ip = String(fd.get('dst_ip') ?? '').trim();
      const ingress_interface = String(fd.get('ingress_interface') ?? '').trim();
      const ttlRaw = Number(fd.get('ttl') ?? 64);
      const vlanRaw = String(fd.get('vlan_id') ?? '').trim();
      const vlan_id = vlanRaw ? Number(vlanRaw) : null;

      void store.simulatePacket({
        src_ip,
        dst_ip,
        ingress_interface,
        ttl: Number.isFinite(ttlRaw) ? ttlRaw : 64,
        vlan_id: vlan_id !== null && Number.isFinite(vlan_id) ? vlan_id : null,
      });
    }
  });

  const unsub = store.subscribe(render);
  render(store.getState());
  void store.initialize();

  return () => {
    unsub();
    store.destroy();
  };
}

if (typeof document !== 'undefined') {
  const appRoot = document.getElementById('app');
  if (appRoot) {
    mountApp(appRoot);
  }
}
