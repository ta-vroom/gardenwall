import { getWorkingConfig } from '../state.js';
import type { AppState, FirewallRuleCfg } from '../types.js';
import { escapeHtml } from '../utils.js';
import { renderCopyButton, verdictBadge } from './shared.js';

function renderRuleRows(
  rules: Array<{ rule: FirewallRuleCfg; index: number; isStaged: boolean }>,
  busy: boolean,
): string {
  if (rules.length === 0) {
    return '<tr><td colspan="6" class="card-subtitle">No explicit rules in this chain</td></tr>';
  }
  return rules
    .map(
      ({ rule: r, index, isStaged }) => `
      <tr>
        <td class="mono">
          <strong>${escapeHtml(r.name)}</strong>
          ${isStaged ? '<span class="badge badge-wan">STAGED</span>' : ''}
        </td>
        <td>${verdictBadge(r.action)}</td>
        <td class="mono">${escapeHtml(r.srcCidr)}</td>
        <td class="mono">${escapeHtml(r.protocol)}</td>
        <td class="mono">${r.dstPort !== null && r.dstPort !== undefined ? escapeHtml(r.dstPort) : 'any'}</td>
        <td>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            data-remove-fw="${escapeHtml(index)}"
            ${busy ? 'disabled' : ''}
          >
            Remove
          </button>
        </td>
      </tr>
    `,
    )
    .join('');
}

export function renderFirewall(state: AppState): string {
  const cfg = getWorkingConfig(state);
  const runningRules = state.running?.config.firewallRules ?? [];
  const runningSnat = state.running?.config.snatRules ?? [];
  const rules = cfg?.firewallRules ?? [];
  const indexed = rules.map((rule, index) => ({
    rule,
    index,
    isStaged: !runningRules.some((rr) => JSON.stringify(rr) === JSON.stringify(rule)),
  }));
  const inputRules = indexed.filter((x) => x.rule.chain === 'input');
  const forwardRules = indexed.filter((x) => x.rule.chain === 'forward');
  const snatRules = cfg?.snatRules ?? [];
  const ifaceNames = cfg ? Object.keys(cfg.interfaces) : [];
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
            <label for="default-input-policy" class="card-subtitle">Default:</label>
            <select id="default-input-policy" class="select" style="width:auto;" data-policy-chain="input" ${state.studioBusy ? 'disabled' : ''}>
              <option value="accept" ${inputPolicy === 'accept' ? 'selected' : ''}>accept</option>
              <option value="drop" ${inputPolicy === 'drop' ? 'selected' : ''}>drop</option>
            </select>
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
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${renderRuleRows(inputRules, state.studioBusy)}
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
            <label for="default-forward-policy" class="card-subtitle">Default:</label>
            <select id="default-forward-policy" class="select" style="width:auto;" data-policy-chain="forward" ${state.studioBusy ? 'disabled' : ''}>
              <option value="accept" ${forwardPolicy === 'accept' ? 'selected' : ''}>accept</option>
              <option value="drop" ${forwardPolicy === 'drop' ? 'selected' : ''}>drop</option>
            </select>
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
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${renderRuleRows(forwardRules, state.studioBusy)}
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Add Firewall Rule</h3>
          <div class="card-subtitle">Stages a stateful <span class="mono">inet gardenwall_filter</span> rule into pending changes</div>
        </div>
      </div>
      <div class="card-body">
        <form id="add-firewall-rule-form">
          <div class="form-grid">
            <div class="field">
              <label for="fw-name">Rule Name</label>
              <input id="fw-name" name="name" class="input mono" placeholder="allow-https" required />
            </div>
            <div class="field">
              <label for="fw-chain">Chain</label>
              <select id="fw-chain" name="chain" class="select">
                <option value="forward">forward</option>
                <option value="input">input</option>
              </select>
            </div>
            <div class="field">
              <label for="fw-action">Action</label>
              <select id="fw-action" name="action" class="select">
                <option value="accept">accept</option>
                <option value="drop">drop</option>
              </select>
            </div>
            <div class="field">
              <label for="fw-src">Source CIDR</label>
              <input id="fw-src" name="srcCidr" class="input mono" placeholder="10.10.0.0/24" required />
            </div>
            <div class="field">
              <label for="fw-proto">Protocol</label>
              <select id="fw-proto" name="protocol" class="select">
                <option value="tcp">tcp</option>
                <option value="udp">udp</option>
                <option value="icmp">icmp</option>
                <option value="any">any</option>
              </select>
            </div>
            <div class="field">
              <label for="fw-port">Destination Port (TCP/UDP)</label>
              <input id="fw-port" name="dstPort" type="number" min="1" max="65535" class="input mono" placeholder="443" />
            </div>
          </div>
          <div class="toolbar-row" style="margin-top: 14px;">
            <button type="submit" class="btn btn-primary" ${state.studioBusy ? 'disabled' : ''}>
              Add Firewall Rule
            </button>
          </div>
        </form>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">SNAT Masquerade Rules</h2>
          <div class="card-subtitle">Postrouting source NAT applied on kernel-forwarded traffic</div>
        </div>
      </div>
      <div class="card-body" style="border-bottom: 1px solid var(--border-subtle);">
        <form id="add-snat-rule-form" class="toolbar-row">
          <select name="outboundInterface" class="select mono" style="max-width: 180px;" required>
            ${ifaceNames
              .map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`)
              .join('')}
          </select>
          <input name="srcCidr" class="input mono" style="max-width: 220px;" placeholder="10.20.0.0/24" required />
          <button type="submit" class="btn btn-primary btn-sm" ${state.studioBusy || ifaceNames.length === 0 ? 'disabled' : ''}>
            Add SNAT Rule
          </button>
        </form>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Outbound Logical Interface</th>
              <th>Device</th>
              <th>Source CIDR</th>
              <th>Translation</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              snatRules.length === 0
                ? '<tr><td colspan="5" class="card-subtitle">No SNAT rules configured</td></tr>'
                : snatRules
                    .map((s, idx) => {
                      const dev = cfg?.interfaces[s.outboundInterface]?.device ?? '—';
                      const isStaged = !runningSnat.some(
                        (rs) =>
                          rs.outboundInterface === s.outboundInterface && rs.srcCidr === s.srcCidr,
                      );
                      return `
                        <tr>
                          <td class="mono">
                            <strong>${escapeHtml(s.outboundInterface)}</strong>
                            ${isStaged ? '<span class="badge badge-wan">STAGED</span>' : ''}
                          </td>
                          <td class="mono">${escapeHtml(dev)}</td>
                          <td class="mono">${escapeHtml(s.srcCidr)}</td>
                          <td><span class="badge badge-wan">MASQUERADE</span></td>
                          <td>
                            <button
                              type="button"
                              class="btn btn-danger btn-sm"
                              data-remove-snat="${escapeHtml(idx)}"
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

    ${
      state.advancedMode
        ? `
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
      `
        : ''
    }
  `;
}
