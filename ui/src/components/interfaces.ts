import type { AppState } from '../types.js';
import { escapeHtml } from '../utils.js';
import { zoneBadge } from './shared.js';

export function renderInterfaces(state: AppState): string {
  const cfg = state.running?.config ?? state.status?.running;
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
            </tr>
          </thead>
          <tbody>
            ${
              ifaces.length === 0
                ? '<tr><td colspan="7" class="card-subtitle">No interfaces configured</td></tr>'
                : ifaces
                    .map(([name, iface]) => {
                      const fp = fpMap.get(name);
                      const fpEnabled = fp ? fp.enabled : iface.fastPath;
                      return `
                        <tr>
                          <td class="mono"><strong>${escapeHtml(name)}</strong></td>
                          <td class="mono">${escapeHtml(iface.device)}</td>
                          <td class="mono">${fp ? escapeHtml(fp.ifindex) : '—'}</td>
                          <td class="mono">${iface.vrf ? escapeHtml(iface.vrf) : '<span class="card-subtitle">default</span>'}</td>
                          <td>${zoneBadge(iface.zone)}</td>
                          <td class="mono">${iface.addresses.map((a) => escapeHtml(a)).join('<br/>')}</td>
                          <td>
                            ${
                              fpEnabled
                                ? '<span class="badge badge-fastpath">FASTPATH ENABLED</span>'
                                : '<span class="badge badge-neutral">KERNEL STACK</span>'
                            }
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
}
