import { getWorkingConfig } from '../state.js';
import type { AppState } from '../types.js';
import { escapeHtml, formatNumber } from '../utils.js';
import { verdictBadge } from './shared.js';

export function renderBlocklist(state: AppState): string {
  const cfg = getWorkingConfig(state);
  const runningCidrs = new Set(state.running?.config.xdpBlocklist ?? []);
  const workingCidrs = cfg?.xdpBlocklist ?? [];
  const telemetryMap = new Map(
    (state.telemetry?.blocklist_entries ?? []).map((e) => [e.cidr, e]),
  );
  const ifaceNames = cfg ? Object.keys(cfg.interfaces) : [];

  const defaultIface = state.lastSimRequest?.ingress_interface ?? ifaceNames[0] ?? 'wan0';
  const defaultSrc =
    state.lastSimRequest?.src_ip ?? workingCidrs[0]?.split('/')[0] ?? '198.51.100.42';
  const defaultDst = state.lastSimRequest?.dst_ip ?? '10.10.0.10';
  const defaultTtl = state.lastSimRequest?.ttl ?? 64;
  const defaultVlan = state.lastSimRequest?.vlan_id ?? '';

  const sim = state.lastSimResult;

  const blocklistCard = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">XDP LPM Trie Blocklist</h2>
          <div class="card-subtitle">Stateless ingress drop table (<span class="mono">XDP_BLOCKLIST</span>)</div>
        </div>
        <button type="button" class="btn btn-sm" data-action="refresh-telemetry">Refresh Telemetry</button>
      </div>
      <div class="card-body" style="border-bottom: 1px solid var(--border-subtle);">
        <form id="add-blocklist-form" class="toolbar-row">
          <input
            id="blocklist-cidr-input"
            name="cidr"
            class="input mono"
            style="max-width: 260px;"
            placeholder="198.18.0.0/15"
            required
          />
          <button type="submit" class="btn btn-primary btn-sm" ${state.studioBusy ? 'disabled' : ''}>
            Add Blocklist CIDR
          </button>
        </form>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>CIDR</th>
              <th>Prefix Len</th>
              <th>Verdict</th>
              <th>Hit Count</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              workingCidrs.length === 0
                ? '<tr><td colspan="5" class="card-subtitle">No blocklist entries configured</td></tr>'
                : workingCidrs
                    .map((cidr) => {
                      const stat = telemetryMap.get(cidr);
                      const prefixLen = stat?.prefix_len ?? Number(cidr.split('/')[1] ?? 32);
                      const isStaged = !runningCidrs.has(cidr);
                      return `
                        <tr>
                          <td class="mono">
                            <strong>${escapeHtml(cidr)}</strong>
                            ${isStaged ? '<span class="badge badge-wan">STAGED</span>' : ''}
                          </td>
                          <td class="mono">/${escapeHtml(prefixLen)}</td>
                          <td>${verdictBadge(stat?.verdict ?? 'DROP')}</td>
                          <td class="mono"><strong>${formatNumber(stat?.hit_count ?? 0)}</strong></td>
                          <td>
                            <button
                              type="button"
                              class="btn btn-danger btn-sm"
                              data-remove-blocklist="${escapeHtml(cidr)}"
                              ${state.studioBusy ? 'disabled' : ''}
                            >
                              Remove
                            </button>
                          </td>
                        </tr>
                      `;
                    })
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  const simulatorCard = state.advancedMode
    ? `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Interactive Packet Simulator</h2>
            <div class="card-subtitle">Trace an IPv4 packet through XDP blocklist &amp; fast-path FIB lookup</div>
          </div>
          <span class="badge badge-mgmt">ADVANCED</span>
        </div>
        <div class="card-body">
          <form id="packet-sim-form">
            <div class="form-grid">
              <div class="field">
                <label for="sim-src-ip">Source IPv4</label>
                <input id="sim-src-ip" name="src_ip" class="input mono" value="${escapeHtml(defaultSrc)}" placeholder="198.51.100.42" required />
              </div>
              <div class="field">
                <label for="sim-dst-ip">Destination IPv4</label>
                <input id="sim-dst-ip" name="dst_ip" class="input mono" value="${escapeHtml(defaultDst)}" placeholder="10.10.0.10" required />
              </div>
              <div class="field">
                <label for="sim-ingress">Ingress Interface</label>
                ${
                  ifaceNames.length > 0
                    ? `<select id="sim-ingress" name="ingress_interface" class="select mono">
                        ${ifaceNames
                          .map(
                            (name) =>
                              `<option value="${escapeHtml(name)}" ${name === defaultIface ? 'selected' : ''}>${escapeHtml(name)}</option>`,
                          )
                          .join('')}
                      </select>`
                    : `<input id="sim-ingress" name="ingress_interface" class="input mono" value="${escapeHtml(defaultIface)}" required />`
                }
              </div>
              <div class="field">
                <label for="sim-ttl">TTL (1-255)</label>
                <input id="sim-ttl" name="ttl" type="number" min="1" max="255" class="input mono" value="${escapeHtml(defaultTtl)}" required />
              </div>
              <div class="field">
                <label for="sim-vlan">VLAN ID (optional)</label>
                <input id="sim-vlan" name="vlan_id" type="number" min="1" max="4094" class="input mono" value="${escapeHtml(defaultVlan)}" placeholder="None" />
              </div>
            </div>

            <div class="toolbar-row" style="margin-top: 14px;">
              <button type="submit" class="btn btn-primary" ${state.simLoading ? 'disabled' : ''}>
                ${state.simLoading ? 'Simulating…' : 'Run Simulation'}
              </button>
              <span class="card-subtitle">Updates live blocklist hit counters &amp; XDP telemetry.</span>
            </div>
          </form>

          ${state.simError ? `<div class="notice notice-error" style="margin-top: 12px;">${escapeHtml(state.simError)}</div>` : ''}

          ${
            sim
              ? `
              <div class="card" style="margin-top: 16px; background: var(--bg-elevated);">
                <div class="card-header">
                  <span class="card-title">Simulation Verdict</span>
                  ${verdictBadge(sim.action)}
                </div>
                <div class="card-body">
                  <div class="form-grid">
                    <div>
                      <div class="card-subtitle">Reason</div>
                      <div><strong>${escapeHtml(sim.reason)}</strong></div>
                    </div>
                    <div>
                      <div class="card-subtitle">Matched CIDR</div>
                      <div class="mono">${sim.matched_cidr ? escapeHtml(sim.matched_cidr) : '—'}</div>
                    </div>
                    <div>
                      <div class="card-subtitle">Resulting TTL</div>
                      <div class="mono">${sim.new_ttl !== null && sim.new_ttl !== undefined ? escapeHtml(sim.new_ttl) : '—'}</div>
                    </div>
                    <div>
                      <div class="card-subtitle">Entry Hit Count</div>
                      <div class="mono">${sim.hit_count !== null && sim.hit_count !== undefined ? formatNumber(sim.hit_count) : '—'}</div>
                    </div>
                  </div>
                </div>
              </div>
            `
              : ''
          }
        </div>
      </div>
    `
    : '';

  if (!state.advancedMode) {
    return `
      ${blocklistCard}
      <div class="notice">
        <div class="toolbar-row" style="justify-content: space-between; width: 100%;">
          <span>Need to trace packets through XDP? Enable <strong>Advanced Mode</strong> to access the interactive Packet Simulator.</span>
          <button type="button" class="btn btn-sm" data-action="enable-advanced-mode">Enable Advanced Mode</button>
        </div>
      </div>
    `;
  }

  return `<div class="grid-2">${blocklistCard}${simulatorCard}</div>`;
}
