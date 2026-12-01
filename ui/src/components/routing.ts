import type { AppState } from '../types.js';
import { escapeHtml } from '../utils.js';
import { renderCopyButton } from './shared.js';

export function renderRouting(state: AppState): string {
  const cfg = state.running?.config ?? state.status?.running;
  const routing = cfg?.routing;
  const neighbors = routing?.neighbors ?? [];
  const prefixLists = routing?.prefixLists ?? [];
  const routeMaps = routing?.routeMaps ?? [];
  const frrConf =
    state.telemetry?.artifacts.frr_conf ??
    state.diff?.running_artifacts.frr_conf ??
    '# No FRR configuration rendered yet';

  return `
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Local ASN</div>
        <div class="kpi-value">${routing ? escapeHtml(routing.asn) : '—'}</div>
        <div class="kpi-meta">BGP autonomous system</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Router ID</div>
        <div class="kpi-value" style="font-size: 21px;">${routing ? escapeHtml(routing.routerId) : '—'}</div>
        <div class="kpi-meta">IPv4 BGP identifier</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">BGP Neighbors</div>
        <div class="kpi-value">${escapeHtml(neighbors.length)}</div>
        <div class="kpi-meta">Configured peers</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Policies</div>
        <div class="kpi-value">${escapeHtml(prefixLists.length)} / ${escapeHtml(routeMaps.length)}</div>
        <div class="kpi-meta">Prefix-lists / Route-maps</div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2 class="card-title">BGP Neighbors</h2>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Peer IP</th>
              <th>Remote ASN</th>
              <th>Description</th>
              <th>Import Policy</th>
              <th>Export Policy</th>
            </tr>
          </thead>
          <tbody>
            ${
              neighbors.length === 0
                ? '<tr><td colspan="5" class="card-subtitle">No BGP neighbors configured</td></tr>'
                : neighbors
                    .map(
                      (n) => `
                      <tr>
                        <td class="mono"><strong>${escapeHtml(n.peerIp)}</strong></td>
                        <td class="mono">AS ${escapeHtml(n.remoteAsn)}</td>
                        <td>${escapeHtml(n.description)}</td>
                        <td class="mono">${n.importPolicy ? `<span class="badge badge-mgmt">${escapeHtml(n.importPolicy)}</span>` : '—'}</td>
                        <td class="mono">${n.exportPolicy ? `<span class="badge badge-mgmt">${escapeHtml(n.exportPolicy)}</span>` : '—'}</td>
                      </tr>
                    `,
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>

    ${
      prefixLists.length > 0 || routeMaps.length > 0
        ? `
        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Prefix Lists</h3>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Seq</th>
                    <th>Action</th>
                    <th>Prefix</th>
                    <th>Bounds</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    prefixLists.length === 0
                      ? '<tr><td colspan="5" class="card-subtitle">None</td></tr>'
                      : prefixLists
                          .flatMap((pl) =>
                            pl.entries.map(
                              (e) => `
                                <tr>
                                  <td class="mono"><strong>${escapeHtml(pl.name)}</strong></td>
                                  <td class="mono">${escapeHtml(e.seq)}</td>
                                  <td><span class="badge ${e.action === 'permit' ? 'badge-accept' : 'badge-drop'}">${escapeHtml(e.action)}</span></td>
                                  <td class="mono">${escapeHtml(e.prefix)}</td>
                                  <td class="mono">${e.ge != null ? `ge ${escapeHtml(e.ge)} ` : ''}${e.le != null ? `le ${escapeHtml(e.le)}` : ''}${e.ge == null && e.le == null ? 'exact' : ''}</td>
                                </tr>
                              `,
                            ),
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Route Maps</h3>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Seq</th>
                    <th>Action</th>
                    <th>Match Prefix List</th>
                    <th>Set Local-Pref</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    routeMaps.length === 0
                      ? '<tr><td colspan="5" class="card-subtitle">None</td></tr>'
                      : routeMaps
                          .flatMap((rm) =>
                            rm.rules.map(
                              (r) => `
                                <tr>
                                  <td class="mono"><strong>${escapeHtml(rm.name)}</strong></td>
                                  <td class="mono">${escapeHtml(r.seq)}</td>
                                  <td><span class="badge ${r.action === 'permit' ? 'badge-accept' : 'badge-drop'}">${escapeHtml(r.action)}</span></td>
                                  <td class="mono">${r.matchPrefixList ? escapeHtml(r.matchPrefixList) : '—'}</td>
                                  <td class="mono">${r.setLocalPref != null ? escapeHtml(r.setLocalPref) : '—'}</td>
                                </tr>
                              `,
                            ),
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `
        : ''
    }

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Rendered <span class="mono">frr.conf</span></h3>
          <div class="card-subtitle">Integrated vtysh configuration pushed to FRR</div>
        </div>
        ${renderCopyButton('frr-conf-code', 'Copy frr.conf')}
      </div>
      <div class="card-body">
        <pre id="frr-conf-code" class="code-block">${escapeHtml(frrConf)}</pre>
      </div>
    </div>
  `;
}
