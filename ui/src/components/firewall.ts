import type { AppState, FirewallRuleCfg } from '../types.js';
import { escapeHtml } from '../utils.js';
import { renderCopyButton, verdictBadge } from './shared.js';

function renderRuleRows(rules: FirewallRuleCfg[]): string {
  if (rules.length === 0) {
    return '<tr><td colspan="5" class="card-subtitle">No explicit rules in this chain</td></tr>';
  }
  return rules
    .map(
      (r) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(r.name)}</strong></td>
        <td>${verdictBadge(r.action)}</td>
        <td class="mono">${escapeHtml(r.srcCidr)}</td>
        <td class="mono">${escapeHtml(r.protocol)}</td>
        <td class="mono">${r.dstPort !== null && r.dstPort !== undefined ? escapeHtml(r.dstPort) : 'any'}</td>
      </tr>
    `,
    )
    .join('');
}

export function renderFirewall(state: AppState): string {
  const cfg = state.running?.config ?? state.status?.running;
  const rules = cfg?.firewallRules ?? [];
  const inputRules = rules.filter((r) => r.chain === 'input');
  const forwardRules = rules.filter((r) => r.chain === 'forward');
  const snatRules = cfg?.snatRules ?? [];
  const inputPolicy = cfg?.defaultInputPolicy ?? 'accept';
  const forwardPolicy = cfg?.defaultForwardPolicy ?? 'accept';
  const nftScript =
    state.telemetry?.artifacts.nftables_script ??
    state.diff?.running_artifacts.nftables_script ??
    '# No nftables script rendered yet';

  return `
    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Input Chain Rules</h2>
            <div class="card-subtitle">Traffic destined to the router itself</div>
          </div>
          <div class="toolbar-row">
            <span class="card-subtitle">Default Policy:</span>
            ${verdictBadge(inputPolicy)}
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rule Name</th>
                <th>Action</th>
                <th>Source CIDR</th>
                <th>Protocol</th>
                <th>Dst Port</th>
              </tr>
            </thead>
            <tbody>
              ${renderRuleRows(inputRules)}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Forward Chain Rules</h2>
            <div class="card-subtitle">Transit traffic via kernel stack</div>
          </div>
          <div class="toolbar-row">
            <span class="card-subtitle">Default Policy:</span>
            ${verdictBadge(forwardPolicy)}
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rule Name</th>
                <th>Action</th>
                <th>Source CIDR</th>
                <th>Protocol</th>
                <th>Dst Port</th>
              </tr>
            </thead>
            <tbody>
              ${renderRuleRows(forwardRules)}
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">SNAT Masquerade Rules</h2>
          <div class="card-subtitle">Postrouting source NAT applied on kernel-forwarded traffic</div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Outbound Logical Interface</th>
              <th>Device</th>
              <th>Source CIDR</th>
              <th>Translation</th>
            </tr>
          </thead>
          <tbody>
            ${
              snatRules.length === 0
                ? '<tr><td colspan="4" class="card-subtitle">No SNAT rules configured</td></tr>'
                : snatRules
                    .map((s) => {
                      const dev = cfg?.interfaces[s.outboundInterface]?.device ?? '—';
                      return `
                        <tr>
                          <td class="mono"><strong>${escapeHtml(s.outboundInterface)}</strong></td>
                          <td class="mono">${escapeHtml(dev)}</td>
                          <td class="mono">${escapeHtml(s.srcCidr)}</td>
                          <td><span class="badge badge-wan">MASQUERADE</span></td>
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
          <h3 class="card-title">Atomic <span class="mono">nftables</span> Script</h3>
          <div class="card-subtitle">Applied atomically via <span class="mono">nft -f -</span></div>
        </div>
        ${renderCopyButton('nftables-script-code', 'Copy nftables')}
      </div>
      <div class="card-body">
        <pre id="nftables-script-code" class="code-block">${escapeHtml(nftScript)}</pre>
      </div>
    </div>
  `;
}
