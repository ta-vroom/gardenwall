import { GardenwallApiClient } from './api.js';
import {
  renderApplyBanner,
  renderAuthModal,
  renderConfirmBanner,
  renderToastStack,
  renderUiUpdateBanner,
} from './components/banner.js';
import { renderBlocklist } from './components/blocklist.js';
import { renderChangesDrawer } from './components/changes_drawer.js';
import { renderFirewall } from './components/firewall.js';
import { renderHistory } from './components/history.js';
import { renderInterfaces } from './components/interfaces.js';
import { renderOverview } from './components/overview.js';
import { renderRouting } from './components/routing.js';
import { copyElementText, modeBadge } from './components/shared.js';
import { renderStudio } from './components/studio.js';
import { renderSystem } from './components/system.js';
import { createPluginContext } from './plugins.js';
import { AppStore, countPendingChanges, getWorkingConfig } from './state.js';
import type { Action, AppState, Chain, NavTab, Proto, RouterConfig, Zone } from './types.js';
import { escapeHtml, formatCountdown } from './utils.js';

interface NavItemDef {
  id: NavTab;
  label: string | ((state: AppState) => string);
  advancedOnly?: boolean;
  count?: (state: AppState) => string | number | null;
}

const NAV_ITEMS: NavItemDef[] = [
  { id: 'overview', label: 'Overview' },
  {
    id: 'interfaces',
    label: 'Interfaces & Fast Path',
    count: (s) => {
      const cfg = getWorkingConfig(s);
      return cfg ? Object.keys(cfg.interfaces).length : null;
    },
  },
  {
    id: 'blocklist',
    label: (s) => (s.advancedMode ? 'XDP Blocklist & Sim' : 'XDP Blocklist'),
    count: (s) => {
      const cfg = getWorkingConfig(s);
      return cfg ? cfg.xdpBlocklist.length : null;
    },
  },
  {
    id: 'routing',
    label: (s) => (s.advancedMode ? 'Routing (BGP / FRR)' : 'Static routes'),
    count: (s) => {
      const cfg = getWorkingConfig(s);
      return cfg ? (cfg.network?.routes.length ?? 0) + (s.advancedMode ? cfg.routing.neighbors.length : 0) : null;
    },
  },
  {
    id: 'firewall',
    label: 'Firewall & SNAT',
    count: (s) => {
      const cfg = getWorkingConfig(s);
      return cfg ? cfg.firewallRules.length + cfg.snatRules.length : null;
    },
  },
  {
    id: 'studio',
    label: 'Config Studio',
    advancedOnly: true,
    count: (s) => (s.status?.has_candidate ? 'DIFF' : null),
  },
  {
    id: 'history',
    label: 'History',
    count: (s) => s.history?.revisions.length ?? s.status?.history_len ?? null,
  },
  {
    id: 'system',
    label: 'System & Updates',
    count: (s) => {
      const available = (s.systemUpdates?.components ?? []).filter((c) => c.update_available).length;
      return available > 0 ? available : null;
    },
  },
];

function buildVisibleNav(state: AppState): NavItemDef[] {
  const base = NAV_ITEMS.filter((item) => !item.advancedOnly || state.advancedMode);
  const seen = new Set<string>();
  const pluginItems: NavItemDef[] = [];

  for (const manifest of state.plugins) {
    const loaded = state.loadedPlugins[manifest.id];
    if (!loaded) continue;
    seen.add(manifest.id);
    pluginItems.push({
      id: `plugin:${loaded.manifest.id}`,
      label: loaded.manifest.nav_label || loaded.manifest.name,
    });
  }

  for (const [id, loaded] of Object.entries(state.loadedPlugins)) {
    if (seen.has(id)) continue;
    pluginItems.push({
      id: `plugin:${loaded.manifest.id}`,
      label: loaded.manifest.nav_label || loaded.manifest.name,
    });
  }

  return [...base, ...pluginItems];
}

function navLabel(item: NavItemDef, state: AppState): string {
  return typeof item.label === 'function' ? item.label(state) : item.label;
}

function cloneWorkingConfig(state: AppState): RouterConfig | null {
  const cfg = getWorkingConfig(state);
  if (!cfg) return null;
  return JSON.parse(JSON.stringify(cfg)) as RouterConfig;
}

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
    case 'system':
      return renderSystem(state);
    default: {
      if (state.activeTab.startsWith('plugin:')) {
        const pluginId = state.activeTab.slice('plugin:'.length);
        const loaded = state.loadedPlugins[pluginId];
        if (loaded) {
          try {
            const ctx = createPluginContext(loaded.manifest, state);
            return `<div class="plugin-view" data-plugin-id="${escapeHtml(pluginId)}">${loaded.render(ctx)}</div>`;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            return `<div class="notice notice-error">Plugin &quot;${escapeHtml(loaded.manifest.name)}&quot; failed to render: ${escapeHtml(msg)}</div>`;
          }
        }
      }
      return renderOverview(state);
    }
  }
}

export function renderAppHtml(state: AppState): string {
  const visibleNav = buildVisibleNav(state);
  const activeMeta = visibleNav.find((n) => n.id === state.activeTab) ?? visibleNav[0];
  const authRequired = Boolean(state.health?.auth_required || state.status?.auth_required);
  const hasCandidate = Boolean(state.status?.has_candidate);
  const pendingCount = hasCandidate ? countPendingChanges(state.diff?.diff ?? null) : 0;

  return `
    <div class="console-shell">
      <aside class="sidebar">
        <div class="brand">
          <div class="brand-mark">GW</div>
          <div>
            <div class="brand-title">gardenwall</div>
            <div class="brand-sub">eBPF · FRR · nft</div>
          </div>
        </div>

        <nav class="nav-list" aria-label="Console navigation">
          ${visibleNav.map((item) => {
            const badge = item.count ? item.count(state) : null;
            return `
              <button
                type="button"
                class="nav-item ${state.activeTab === item.id ? 'active' : ''}"
                data-nav="${escapeHtml(item.id)}"
              >
                <span class="nav-label">${escapeHtml(navLabel(item, state))}</span>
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
            <h1 class="topbar-title">${escapeHtml(navLabel(activeMeta, state))}</h1>
            ${modeBadge(state.health?.mode ?? state.status?.mode ?? state.telemetry?.mode)}
            ${hasCandidate ? '<span class="badge badge-wan">CANDIDATE STAGED</span>' : ''}
          </div>

          <div class="topbar-actions">
            <button
              type="button"
              class="btn btn-sm ${hasCandidate ? 'btn-warning-pill' : ''}"
              data-action="toggle-changes-drawer"
            >
              ${hasCandidate ? `Changes (${escapeHtml(pendingCount)})` : 'Clean'}
            </button>
            <button
              type="button"
              class="btn btn-sm ${state.advancedMode ? 'btn-primary' : ''}"
              data-action="toggle-advanced-mode"
              title="${
                state.advancedMode
                  ? 'Expert mode (Juniper-style commit-confirm &amp; Config Studio). Click to switch to Easy mode.'
                  : 'Easy mode (OPNsense-style Apply banner). Click to switch to Expert mode.'
              }"
            >
              ${state.advancedMode ? 'Mode: Expert' : 'Mode: Easy'}
            </button>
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

        ${renderUiUpdateBanner(state)}
        ${renderConfirmBanner(state)}
        ${renderApplyBanner(state)}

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

    ${renderChangesDrawer(state)}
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
      prevSnapshot.changesDrawerOpen === state.changesDrawerOpen &&
      prevSnapshot.advancedMode === state.advancedMode &&
      prevSnapshot.studioBusy === state.studioBusy &&
      prevSnapshot.systemStatus === state.systemStatus &&
      prevSnapshot.systemUpdates === state.systemUpdates &&
      prevSnapshot.plugins === state.plugins &&
      prevSnapshot.loadedPlugins === state.loadedPlugins &&
      prevSnapshot.updateBusy === state.updateBusy &&
      prevSnapshot.uiUpdateAvailable === state.uiUpdateAvailable;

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

    if (target instanceof HTMLElement && target.dataset.drawerBackdrop === 'true') {
      store.setChangesDrawerOpen(false);
      return;
    }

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

    const fpEl = target.closest<HTMLElement>('[data-toggle-fastpath]');
    if (fpEl) {
      const name = fpEl.dataset.toggleFastpath;
      const cfg = cloneWorkingConfig(store.getState());
      if (name && cfg && cfg.interfaces[name]) {
        cfg.interfaces[name].fastPath = !cfg.interfaces[name].fastPath;
        void store.stageConfig(
          cfg,
          `Fast Path ${cfg.interfaces[name].fastPath ? 'enabled' : 'disabled'} on ${name}`,
        );
      }
      return;
    }

    const rmIfaceEl = target.closest<HTMLElement>('[data-remove-interface]');
    if (rmIfaceEl) {
      const name = rmIfaceEl.dataset.removeInterface;
      const cfg = cloneWorkingConfig(store.getState());
      if (name && cfg && cfg.interfaces[name]) {
        delete cfg.interfaces[name];
        void store.stageConfig(cfg, `Interface ${name} removed`);
      }
      return;
    }

    const rmBlockEl = target.closest<HTMLElement>('[data-remove-blocklist]');
    if (rmBlockEl) {
      const cidr = rmBlockEl.dataset.removeBlocklist;
      const cfg = cloneWorkingConfig(store.getState());
      if (cidr && cfg) {
        cfg.xdpBlocklist = cfg.xdpBlocklist.filter((c) => c !== cidr);
        void store.stageConfig(cfg, `Removed ${cidr} from blocklist`);
      }
      return;
    }

    const removeRoute = target.closest<HTMLElement>('[data-remove-route]');
    if (removeRoute) {
      const idx = Number(removeRoute.dataset.removeRoute);
      const cfg = cloneWorkingConfig(store.getState());
      if (cfg?.network?.routes[idx]) {
        cfg.network.routes.splice(idx, 1);
        void store.stageConfig(cfg, 'Removed static route');
      }
      return;
    }

    const rmNeighborEl = target.closest<HTMLElement>('[data-remove-neighbor]');
    if (rmNeighborEl) {
      const idx = Number(rmNeighborEl.dataset.removeNeighbor);
      const cfg = cloneWorkingConfig(store.getState());
      if (Number.isFinite(idx) && cfg && cfg.routing.neighbors[idx]) {
        const peer = cfg.routing.neighbors[idx].peerIp;
        cfg.routing.neighbors.splice(idx, 1);
        void store.stageConfig(cfg, `Removed BGP neighbor ${peer}`);
      }
      return;
    }

    const rmFwEl = target.closest<HTMLElement>('[data-remove-fw]');
    if (rmFwEl) {
      const idx = Number(rmFwEl.dataset.removeFw);
      const cfg = cloneWorkingConfig(store.getState());
      if (Number.isFinite(idx) && cfg && cfg.firewallRules[idx]) {
        const ruleName = cfg.firewallRules[idx].name;
        cfg.firewallRules.splice(idx, 1);
        void store.stageConfig(cfg, `Removed firewall rule ${ruleName}`);
      }
      return;
    }

    const rmSnatEl = target.closest<HTMLElement>('[data-remove-snat]');
    if (rmSnatEl) {
      const idx = Number(rmSnatEl.dataset.removeSnat);
      const cfg = cloneWorkingConfig(store.getState());
      if (Number.isFinite(idx) && cfg && cfg.snatRules[idx]) {
        cfg.snatRules.splice(idx, 1);
        void store.stageConfig(cfg, 'Removed SNAT rule');
      }
      return;
    }

    const applyUpdateEl = target.closest<HTMLElement>('[data-apply-update]');
    if (applyUpdateEl) {
      const component = applyUpdateEl.dataset.applyUpdate;
      const version = applyUpdateEl.dataset.updateVersion || undefined;
      if (component) {
        void store.applyUpdate(component, version);
      }
      return;
    }

    const enableExtEl = target.closest<HTMLElement>('[data-enable-ext]');
    if (enableExtEl) {
      const name = enableExtEl.dataset.enableExt;
      if (name) {
        void store.toggleExtension(name, true);
      }
      return;
    }

    const disableExtEl = target.closest<HTMLElement>('[data-disable-ext]');
    if (disableExtEl) {
      const name = disableExtEl.dataset.disableExt;
      if (name) {
        void store.toggleExtension(name, false);
      }
      return;
    }

    const rollbackExtEl = target.closest<HTMLElement>('[data-rollback-ext]');
    if (rollbackExtEl) {
      const name = rollbackExtEl.dataset.rollbackExt;
      if (name) {
        void store.rollbackExtension(name);
      }
      return;
    }

    const pluginActionEl = target.closest<HTMLElement>('[data-plugin-action]');
    if (pluginActionEl) {
      const currentState = store.getState();
      if (currentState.activeTab.startsWith('plugin:')) {
        const pluginId = currentState.activeTab.slice('plugin:'.length);
        const loaded = currentState.loadedPlugins[pluginId];
        const pluginAction = pluginActionEl.dataset.pluginAction ?? '';
        if (loaded?.onAction) {
          const ctx = createPluginContext(loaded.manifest, currentState, {
            notify: (level, title, detail) => store.addToast(level, title, detail),
            refresh: () => store.refreshAll(),
          });
          try {
            void Promise.resolve(loaded.onAction(ctx, pluginAction, pluginActionEl)).catch((err) => {
              const msg = err instanceof Error ? err.message : String(err);
              store.addToast('error', `Plugin action failed (${loaded.manifest.name})`, msg);
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            store.addToast('error', `Plugin action failed (${loaded.manifest.name})`, msg);
          }
        }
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
      case 'toggle-advanced-mode':
        store.toggleAdvancedMode();
        break;
      case 'enable-advanced-mode':
        store.setAdvancedMode(true);
        break;
      case 'toggle-changes-drawer':
        store.setChangesDrawerOpen(!store.getState().changesDrawerOpen);
        break;
      case 'close-changes-drawer':
        store.setChangesDrawerOpen(false);
        break;
      case 'open-studio-from-drawer':
        store.setChangesDrawerOpen(false);
        store.setAdvancedMode(true);
        store.setActiveTab('studio');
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
      case 'discard-candidate':
        void store.discardCandidate();
        break;
      case 'commit-candidate':
        void store.commitCandidate();
        break;
      case 'easy-apply':
        void store.commitCandidate(null);
        break;
      case 'confirm-commit':
        void store.confirmCommit();
        break;
      case 'rollback-now':
        void store.rollback();
        break;
      case 'cancel-update':
        if (actionEl.dataset.jobId) void store.cancelUpdate(actionEl.dataset.jobId);
        break;
      case 'check-updates':
        void store.checkForUpdates();
        break;
      case 'reboot-system':
        void store.rebootSystem(actionEl.dataset.force === 'true');
        break;
      case 'reload-ui':
        if (typeof window !== 'undefined' && window.location) {
          window.location.reload();
        }
        break;
      case 'dismiss-ui-update':
        store.dismissUiUpdateBanner();
        break;
    }
  });

  root.addEventListener('input', (ev) => {
    const target = ev.target;
    if (
      target instanceof HTMLInputElement &&
      (target.id === 'commit-message-input' || target.id === 'drawer-commit-message-input')
    ) {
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
    if (
      target instanceof HTMLSelectElement &&
      (target.id === 'commit-timeout-select' || target.id === 'drawer-commit-timeout-select')
    ) {
      const val = target.value.trim();
      store.setConfirmTimeoutSecs(val ? Number(val) : null);
    } else if (target instanceof HTMLSelectElement && target.dataset.policyChain) {
      const chain = target.dataset.policyChain;
      const val = target.value === 'drop' ? 'drop' : 'accept';
      const cfg = cloneWorkingConfig(store.getState());
      if (cfg) {
        if (chain === 'input') cfg.defaultInputPolicy = val;
        if (chain === 'forward') cfg.defaultForwardPolicy = val;
        void store.stageConfig(cfg, `Updated default ${chain} policy to ${val}`);
      }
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

    if (form.id === 'diagnostics') {
      ev.preventDefault();
      const data = new FormData(form);
      void store.diagnose(String(data.get('tool')), String(data.get('target')).trim());
      return;
    }

    if (form.id === 'add-interface-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const name = String(fd.get('name') ?? '').trim();
      const device = String(fd.get('device') ?? '').trim();
      const zone = String(fd.get('zone') ?? 'lan').trim() as Zone;
      const addresses = String(fd.get('addresses') ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const vrfRaw = String(fd.get('vrf') ?? '').trim();
      const fastPath = fd.get('fastPath') !== null;
      if (!name || !device || addresses.length === 0) return;
      cfg.interfaces[name] = {
        device,
        vrf: vrfRaw || null,
        addresses,
        zone,
        fastPath,
      };
      void store.stageConfig(cfg, `Staged interface ${name}`);
      return;
    }

    if (form.id === 'add-blocklist-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const cidr = String(fd.get('cidr') ?? '').trim();
      if (!cidr) return;
      if (!cfg.xdpBlocklist.includes(cidr)) {
        cfg.xdpBlocklist.push(cidr);
      }
      void store.stageConfig(cfg, `Staged blocklist CIDR ${cidr}`);
      return;
    }

    if (form.id === 'add-static-route') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg?.network) return;
      const fd = new FormData(form);
      cfg.network.routes.push({
        interface: String(fd.get('interface')),
        destination: String(fd.get('destination')).trim(),
        gateway: String(fd.get('gateway')).trim(),
        metric: Number(fd.get('metric')),
      });
      void store.stageConfig(cfg, 'Staged static route');
      return;
    }

    if (form.id === 'update-bgp-base-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const asn = Number(fd.get('asn'));
      const routerId = String(fd.get('routerId') ?? '').trim();
      cfg.routing.bgpEnabled = fd.has('bgpEnabled');
      if (Number.isFinite(asn)) {
        cfg.routing.asn = asn;
        cfg.routing.routerId = routerId || '0.0.0.0';
        void store.stageConfig(cfg, cfg.routing.bgpEnabled ? `Staged BGP AS ${asn}` : 'Staged BGP disabled');
      }
      return;
    }

    if (form.id === 'add-bgp-neighbor-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const peerIp = String(fd.get('peerIp') ?? '').trim();
      const remoteAsn = Number(fd.get('remoteAsn'));
      const description = String(fd.get('description') ?? '').trim() || 'unnamed';
      if (!peerIp || !Number.isFinite(remoteAsn)) return;
      cfg.routing.neighbors.push({
        peerIp,
        remoteAsn,
        description,
        importPolicy: null,
        exportPolicy: null,
      });
      void store.stageConfig(cfg, `Staged BGP neighbor ${peerIp}`);
      return;
    }

    if (form.id === 'add-firewall-rule-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const name = String(fd.get('name') ?? '').trim();
      const chain = String(fd.get('chain') ?? 'forward').trim() as Chain;
      const action = String(fd.get('action') ?? 'accept').trim() as Action;
      const srcCidr = String(fd.get('srcCidr') ?? '').trim();
      const protocol = String(fd.get('protocol') ?? 'tcp').trim() as Proto;
      const portRaw = String(fd.get('dstPort') ?? '').trim();
      const dstPort = portRaw ? Number(portRaw) : null;
      if (!name || !srcCidr) return;
      cfg.firewallRules.push({
        name,
        chain,
        action,
        srcCidr,
        dstPort: dstPort !== null && Number.isFinite(dstPort) ? dstPort : null,
        protocol,
      });
      void store.stageConfig(cfg, `Staged firewall rule ${name}`);
      return;
    }

    if (form.id === 'add-snat-rule-form') {
      ev.preventDefault();
      const cfg = cloneWorkingConfig(store.getState());
      if (!cfg) return;
      const fd = new FormData(form);
      const outboundInterface = String(fd.get('outboundInterface') ?? '').trim();
      const srcCidr = String(fd.get('srcCidr') ?? '').trim();
      if (!outboundInterface || !srcCidr) return;
      cfg.snatRules.push({ outboundInterface, srcCidr });
      void store.stageConfig(cfg, `Staged SNAT rule for ${outboundInterface}`);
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
