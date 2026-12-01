import { getWorkingConfig } from '../state.js';
import type { AppState } from '../types.js';
import { escapeHtml } from '../utils.js';
import { zoneBadge } from './shared.js';

export function renderInterfaces(state: AppState): string {
  const cfg = getWorkingConfig(state);
  const runningIfaces = state.running?.config.interfaces ?? {};
  const ifaces = cfg ? Object.entries(cfg.interfaces) : [];
  const fpMap = new Map(
    (state.telemetry?.fastpath_interfaces ?? []).map((fp) => [fp.name, fp]),
  );

  return `
    <div class="notice notice-fastpath">
      <strong>XDP Fast-Path Notice:</strong> Interfaces with <span class="badge badge-fastpath">FASTPATH</span> enabled
      redirect eligible IPv4 packets via <span class="mono">bpf_fib_lookup</span> directly at XDP ingress, bypassing kernel
      <span class="mono">conntrack</span>, <span class="mono">nftables</span>, and <span class="mono">SNAT</span>.
      Only enable Fast Path on transit interfaces that do not require stateful firewalling or NAT.
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Interfaces &amp; Fast Path</h2>
          <div class="card-subtitle">${escapeHtml(ifaces.length)} logical interfaces configured</div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Logical Name</th>
              <th>Device</th>
              <th>ifindex</th>
              <th>VRF</th>
              <th>Zone</th>
              <th>CIDR Addresses</th>
              <th>Fast Path</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              ifaces.length === 0
                ? '<tr><td colspan="8" class="card-subtitle">No interfaces configured</td></tr>'
                : ifaces
                    .map(([name, iface]) => {
                      const fp = fpMap.get(name);
                      const runningIface = runningIfaces[name];
                      const isStaged =
                        !runningIface || JSON.stringify(runningIface) !== JSON.stringify(iface);
                      return `
                        <tr>
                          <td class="mono">
                            <strong>${escapeHtml(name)}</strong>
                            ${isStaged ? '<span class="badge badge-wan">STAGED</span>' : ''}
                          </td>
                          <td class="mono">${escapeHtml(iface.device)}</td>
                          <td class="mono">${fp ? escapeHtml(fp.ifindex) : '—'}</td>
                          <td class="mono">${iface.vrf ? escapeHtml(iface.vrf) : '<span class="card-subtitle">default</span>'}</td>
                          <td>${zoneBadge(iface.zone)}</td>
                          <td class="mono">${iface.addresses.map((a) => escapeHtml(a)).join('<br/>')}</td>
                          <td>
                            <button
                              type="button"
                              class="btn btn-sm ${iface.fastPath ? 'btn-primary' : ''}"
                              data-toggle-fastpath="${escapeHtml(name)}"
                              ${state.studioBusy ? 'disabled' : ''}
                            >
                              ${iface.fastPath ? 'FASTPATH ON' : 'STACK ONLY'}
                            </button>
                          </td>
                          <td>
                            <button
                              type="button"
                              class="btn btn-danger btn-sm"
                              data-remove-interface="${escapeHtml(name)}"
                              ${ifaces.length <= 1 || state.studioBusy ? 'disabled' : ''}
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

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Add Interface</h3>
          <div class="card-subtitle">Stages a new logical interface into the pending change set</div>
        </div>
      </div>
      <div class="card-body">
        <form id="add-interface-form">
          <div class="form-grid">
            <div class="field">
              <label for="iface-name">Logical Name</label>
              <input id="iface-name" name="name" class="input mono" placeholder="mgmt0" required />
            </div>
            <div class="field">
              <label for="iface-device">Linux Device</label>
              <input id="iface-device" name="device" class="input mono" placeholder="eth2" required />
            </div>
            <div class="field">
              <label for="iface-zone">Zone</label>
              <select id="iface-zone" name="zone" class="select">
                <option value="lan">lan</option>
                <option value="wan">wan</option>
                <option value="mgmt">mgmt</option>
              </select>
            </div>
            <div class="field">
              <label for="iface-addresses">CIDR Addresses (comma-separated)</label>
              <input id="iface-addresses" name="addresses" class="input mono" placeholder="192.168.10.1/24" required />
            </div>
            <div class="field">
              <label for="iface-vrf">VRF (optional)</label>
              <input id="iface-vrf" name="vrf" class="input mono" placeholder="vrf-mgmt" />
            </div>
            <div class="field">
              <label for="iface-fastpath">XDP Fast Path</label>
              <label class="checkbox-row">
                <input id="iface-fastpath" name="fastPath" type="checkbox" />
                <span>Bypass conntrack/NAT via XDP FIB redirect</span>
              </label>
            </div>
          </div>
          <div class="toolbar-row" style="margin-top: 14px;">
            <button type="submit" class="btn btn-primary" ${state.studioBusy ? 'disabled' : ''}>
              Stage Interface
            </button>
          </div>
        </form>
      </div>
    </div>
  `;
}
