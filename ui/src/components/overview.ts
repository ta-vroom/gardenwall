import type { AppState } from '../types.js';
import { escapeHtml, formatNumber } from '../utils.js';
import { modeBadge, zoneBadge } from './shared.js';

export function renderOverview(state: AppState): string {
  const cfg = state.running?.config ?? state.status?.running;
  const stats = state.telemetry?.xdp_stats;
  const health = state.health;
  const status = state.status;

  const ifaceEntries = cfg ? Object.entries(cfg.interfaces) : [];
  const neighbors = cfg?.routing.bgpEnabled ? cfg.routing.neighbors : [];

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Appliance Control Plane</h2>
          <div class="card-subtitle">
            ${health ? `Version <span class="mono">${escapeHtml(health.version)}</span> · Status <span class="mono">${escapeHtml(health.status)}</span>` : 'Awaiting health telemetry…'}
          </div>
        </div>
        <div class="toolbar-row">
          ${modeBadge(health?.mode ?? status?.mode ?? state.telemetry?.mode)}
          ${
            status?.has_candidate
              ? '<span class="badge badge-wan">CANDIDATE STAGED</span>'
              : '<span class="badge badge-accept">CLEAN RUNNING</span>'
          }
          <span class="badge badge-neutral mono">REV #${escapeHtml(status?.revision ?? state.running?.revision ?? 0)}</span>
        </div>
      </div>
      <div class="card-body">
        <div class="toolbar-row">
          ${
            state.advancedMode
              ? '<button type="button" class="btn btn-primary" data-nav="studio">Open Config Studio</button>'
              : '<button type="button" class="btn btn-primary" data-action="toggle-changes-drawer">Pending Changes</button>'
          }
          <button type="button" class="btn" data-nav="interfaces">Interfaces &amp; Fast Path</button>
          <button type="button" class="btn" data-nav="blocklist">${state.advancedMode ? 'Blocklist &amp; Simulator' : 'XDP Blocklist'}</button>
          <button type="button" class="btn" data-nav="routing">Routing / BGP</button>
          <button type="button" class="btn" data-nav="firewall">Firewall &amp; SNAT</button>
          <button type="button" class="btn" data-nav="history">Commit History (${escapeHtml(status?.history_len ?? state.history?.revisions.length ?? 0)})</button>
        </div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">
          <span>RX Packets</span>
          <span class="badge badge-neutral">XDP</span>
        </div>
        <div class="kpi-value">${formatNumber(stats?.rx_packets ?? 0)}</div>
        <div class="kpi-meta">VLAN: ${formatNumber(stats?.xdp_pass_vlan ?? 0)} · IPv6: ${formatNumber(stats?.xdp_pass_ipv6 ?? 0)}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">
          <span>Blocklist Drops</span>
          <span class="badge badge-drop">DROP</span>
        </div>
        <div class="kpi-value">${formatNumber(stats?.xdp_drop_blocklist ?? 0)}</div>
        <div class="kpi-meta">${escapeHtml(cfg?.xdpBlocklist.length ?? 0)} CIDR entries in LPM trie</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">
          <span>Fast-Path Redirects</span>
          <span class="badge badge-fastpath">FASTPATH</span>
        </div>
        <div class="kpi-value">${formatNumber(stats?.xdp_redirect_fastpath ?? 0)}</div>
        <div class="kpi-meta">${escapeHtml(ifaceEntries.filter(([, i]) => i.fastPath).length)} opted-in ingress interfaces</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">
          <span>Stack Pass</span>
          <span class="badge badge-accept">PASS</span>
        </div>
        <div class="kpi-value">${formatNumber(stats?.xdp_pass_stack ?? 0)}</div>
        <div class="kpi-meta">Conntrack, nftables, SNAT &amp; BGP</div>
      </div>
    </div>

    ${renderTraffic(state)}
    <div class="card">
      <div class="card-header"><h3 class="card-title">Network diagnostics</h3></div>
      <div class="card-body">
        <form id="diagnostics" class="toolbar-row">
          <select class="input" aria-label="Diagnostic" name="tool">
            ${Object.entries({ping: 'Ping', traceroute: 'Traceroute', dns: 'DNS lookup', route: 'Route lookup'})
              .map(([key,label]) => `<option value="${key}" ${state.probe?.tool === key ? 'selected' : ''}>${label}</option>`).join('')}
          </select>
          <input class="input mono" aria-label="Target" name="target" required maxlength="253"
            placeholder="IP address or DNS name for lookup" value="${escapeHtml(state.probe?.target ?? '')}">
          <button class="btn btn-primary" type="submit" ${state.probe?.pending ? 'disabled' : ''}>Run</button>
        </form>
        ${state.probe ? `<pre aria-live="polite" class="code-block">${escapeHtml(state.probe.output)}</pre>` : ''}
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Interfaces Summary</h3>
          <button type="button" class="btn btn-sm" data-nav="interfaces">Inspect</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Interface</th>
                <th>Device</th>
                <th>Zone</th>
                <th>CIDRs</th>
                <th>Fast Path</th>
              </tr>
            </thead>
            <tbody>
              ${
                ifaceEntries.length === 0
                  ? '<tr><td colspan="5" class="card-subtitle">No interfaces configured</td></tr>'
                  : ifaceEntries
                      .map(
                        ([name, iface]) => `
                      <tr>
                        <td class="mono"><strong>${escapeHtml(name)}</strong></td>
                        <td class="mono">${escapeHtml(iface.device)}</td>
                        <td>${zoneBadge(iface.zone)}</td>
                        <td class="mono">${iface.addresses.map((a) => escapeHtml(a)).join('<br/>')}</td>
                        <td>${iface.fastPath ? '<span class="badge badge-fastpath">FASTPATH</span>' : '<span class="badge badge-neutral">STACK</span>'}</td>
                      </tr>
                    `,
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">BGP Summary</h3>
            <div class="card-subtitle">
              ${
                cfg?.routing.bgpEnabled
                  ? `AS <span class="mono">${escapeHtml(cfg.routing.asn)}</span> · Router ID <span class="mono">${escapeHtml(cfg.routing.routerId)}</span>`
                  : 'Disabled'
              }
            </div>
          </div>
          <button type="button" class="btn btn-sm" data-nav="routing">View FRR</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Peer IP</th>
                <th>Remote ASN</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              ${
                neighbors.length === 0
                  ? '<tr><td colspan="3" class="card-subtitle">No BGP neighbors configured</td></tr>'
                  : neighbors
                      .map(
                        (n) => `
                      <tr>
                        <td class="mono">${escapeHtml(n.peerIp)}</td>
                        <td class="mono">AS ${escapeHtml(n.remoteAsn)}</td>
                        <td>${escapeHtml(n.description)}</td>
                      </tr>
                    `,
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderTraffic(state: AppState): string {
  const now = state.telemetry?.traffic;
  if (!now?.links.length) return '';
  const previous = state.previousTraffic;
  const elapsed = previous ? now.timestamp - previous.timestamp : 0;
  const rate = (bytes: number, before?: number) => {
    if (elapsed <= 0 || before === undefined || bytes < before) return '—';
    return ((bytes - before) * 8 / elapsed / 1000).toFixed(2);
  };
  return `<div class="card">
    <div class="card-header">
      <h3 class="card-title">Interface traffic</h3>
      <span class="card-subtitle">Receive / transmit</span>
    </div>
    <div class="table-wrap"><table>
      <thead><tr><th>Device</th><th>Mbit/s</th><th>Bytes</th><th>Packets</th><th>Drops</th><th>Errors</th></tr></thead>
      <tbody>${now.links.map(link => {
        const last = previous?.links.find(x => x.device === link.device);
        return `<tr><td>${escapeHtml(link.device)}</td>
          <td>${rate(link.rxBytes, last?.rxBytes)} / ${rate(link.txBytes, last?.txBytes)}</td>
          <td>${formatNumber(link.rxBytes)} / ${formatNumber(link.txBytes)}</td>
          <td>${formatNumber(link.rxPackets)} / ${formatNumber(link.txPackets)}</td>
          <td>${formatNumber(link.rxDrops)} / ${formatNumber(link.txDrops)}</td>
          <td>${formatNumber(link.rxErrors)} / ${formatNumber(link.txErrors)}</td></tr>`;
      }).join('')}</tbody>
    </table></div>
  </div>`;
}
