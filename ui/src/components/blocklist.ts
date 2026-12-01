import type { AppState } from '../types.js';
import { escapeHtml, formatNumber } from '../utils.js';
import { verdictBadge } from './shared.js';

export function renderBlocklist(state: AppState): string {
  const cfg = state.running?.config ?? state.status?.running;
  const entries = state.telemetry?.blocklist_entries ?? [];
  const ifaceNames = cfg ? Object.keys(cfg.interfaces) : [];

  const defaultIface = state.lastSimRequest?.ingress_interface ?? ifaceNames[0] ?? 'wan0';
  const defaultSrc = state.lastSimRequest?.src_ip ?? entries[0]?.cidr.split('/')[0] ?? '198.51.100.42';
  const defaultDst = state.lastSimRequest?.dst_ip ?? '10.10.0.10';
  const defaultTtl = state.lastSimRequest?.ttl ?? 64;
  const defaultVlan = state.lastSimRequest?.vlan_id ?? '';

  const sim = state.lastSimResult;

  return `
    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">XDP LPM Trie Blocklist</h2>
            <div class="card-subtitle">Stateless ingress drop table (<span class="mono">XDP_BLOCKLIST</span>)</div>
          </div>
          <button type="button" class="btn btn-sm" data-action="refresh-telemetry">Refresh Telemetry</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>CIDR</th>
                <th>Prefix Len</th>
                <th>Verdict</th>
                <th>Hit Count</th>
              </tr>
            </thead>
            <tbody>
              ${
                entries.length === 0
                  ? '<tr><td colspan="4" class="card-subtitle">No blocklist entries active</td></tr>'
                  : entries
                      .map(
                        (e) => `
                        <tr>
                          <td class="mono"><strong>${escapeHtml(e.cidr)}</strong></td>
                          <td class="mono">/${escapeHtml(e.prefix_len)}</td>
                          <td>${verdictBadge(e.verdict)}</td>
                          <td class="mono"><strong>${formatNumber(e.hit_count)}</strong></td>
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
            <h2 class="card-title">Interactive Packet Simulator</h2>
            <div class="card-subtitle">Trace an IPv4 packet through XDP blocklist &amp; fast-path FIB lookup</div>
          </div>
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
    </div>
  `;
}
