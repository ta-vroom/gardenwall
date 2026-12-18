import { changeLabels, type AppState, type ConfigDiff } from '../types.js';
import { computeLineDiff, escapeHtml } from '../utils.js';

function formatDiffValue(val: unknown): string {
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return JSON.stringify(val, null, 2);
}

function isNonEmptyDiffValue(val: unknown): boolean {
  if (val === null || val === undefined || val === false) return false;
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === 'object') {
    const entries = Object.entries(val as Record<string, unknown>);
    if (entries.length === 0) return false;
    return entries.some(([, v]) => isNonEmptyDiffValue(v));
  }
  return true;
}

function renderDiffSectionBody(val: unknown): string {
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return `<div class="diff-line same">${escapeHtml(String(val))}</div>`;
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return '<div class="diff-line same">No changes</div>';
    return val
      .map((item) => `<div class="diff-line">${escapeHtml(formatDiffValue(item))}</div>`)
      .join('');
  }
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    const lines: string[] = [];
    const added = Array.isArray(obj.added) ? obj.added : [];
    const removed = Array.isArray(obj.removed) ? obj.removed : [];
    const modified = Array.isArray(obj.modified)
      ? obj.modified
      : Array.isArray(obj.changed)
        ? obj.changed
        : [];

    for (const item of added) {
      lines.push(`<div class="diff-line add">+ ${escapeHtml(formatDiffValue(item))}</div>`);
    }
    for (const item of removed) {
      lines.push(`<div class="diff-line del">- ${escapeHtml(formatDiffValue(item))}</div>`);
    }
    for (const item of modified) {
      lines.push(`<div class="diff-line">~ ${escapeHtml(formatDiffValue(item))}</div>`);
    }

    const handled = new Set(['added', 'removed', 'modified', 'changed']);
    for (const [k, v] of Object.entries(obj)) {
      if (handled.has(k) || !isNonEmptyDiffValue(v)) continue;
      if (k === 'before' || k === 'old' || k === 'from') {
        lines.push(`<div class="diff-line del">- ${escapeHtml(k)}: ${escapeHtml(formatDiffValue(v))}</div>`);
      } else if (k === 'after' || k === 'new' || k === 'to') {
        lines.push(`<div class="diff-line add">+ ${escapeHtml(k)}: ${escapeHtml(formatDiffValue(v))}</div>`);
      } else {
        lines.push(`<div class="diff-line">${escapeHtml(k)}: ${escapeHtml(formatDiffValue(v))}</div>`);
      }
    }
    if (lines.length === 0) {
      return '<div class="diff-line same">No changes</div>';
    }
    return lines.join('');
  }
  return '';
}

export function renderStructuredDiff(diff: ConfigDiff | null): string {
  if (!diff) {
    return '<div class="notice">Stage a change in the console or with routerctl to review it here.</div>';
  }

  const orderedKeys = [
    'summary',
    'interfaces',
    'routing',
    'xdp_blocklist',
    'xdpBlocklist',
    'firewall_rules',
    'firewallRules',
    'snat_rules',
    'snatRules',
  ];

  const seen = new Set<string>(['has_changes', 'changes']);
  const sections: Array<{ key: string; label: string; value: unknown }> = [];

  if (diff.changes?.length) {
    const labels = diff.changes.map(change => change.kind === 'tcp_input'
      ? `TCP input on port ${change.port}`
      : changeLabels[change.kind] ?? change.kind);
    sections.push({ key: 'changes', label: 'Affected settings', value: labels });
  }

  const labelMap: Record<string, string> = {
    summary: 'Summary',
    interfaces: 'Interfaces',
    routing: 'Routing (BGP)',
    xdp_blocklist: 'XDP Blocklist',
    xdpBlocklist: 'XDP Blocklist',
    firewall_rules: 'Firewall Rules',
    firewallRules: 'Firewall Rules',
    snat_rules: 'SNAT Rules',
    snatRules: 'SNAT Rules',
  };

  for (const key of orderedKeys) {
    if (key in diff && !seen.has(key)) {
      seen.add(key);
      if (isNonEmptyDiffValue(diff[key])) {
        sections.push({ key, label: labelMap[key] ?? key, value: diff[key] });
      }
    }
  }

  for (const [key, val] of Object.entries(diff)) {
    if (seen.has(key)) continue;
    seen.add(key);
    if (isNonEmptyDiffValue(val)) {
      sections.push({ key, label: labelMap[key] ?? key, value: val });
    }
  }

  if (sections.length === 0) {
    return '<div class="notice">Candidate matches the currently running configuration (no changes detected).</div>';
  }

  return `
    <div class="diff-section-list">
      ${sections
        .map(
          (sec) => `
          <div class="diff-group">
            <div class="diff-group-header">
              <span>${escapeHtml(sec.label)}</span>
              <span class="badge badge-neutral">${escapeHtml(sec.key)}</span>
            </div>
            <div>${renderDiffSectionBody(sec.value)}</div>
          </div>
        `,
        )
        .join('')}
    </div>
  `;
}

function renderArtifactDiff(title: string, runningText: string, candidateText: string | null): string {
  if (candidateText === null) {
    return `
      <div class="diff-group">
        <div class="diff-group-header">
          <span>${escapeHtml(title)} (Running)</span>
          <span class="badge badge-neutral">CURRENT</span>
        </div>
        <pre class="code-block" style="border:none;border-radius:0;">${escapeHtml(runningText)}</pre>
      </div>
    `;
  }
  const lines = computeLineDiff(runningText, candidateText);
  const changedCount = lines.filter((l) => l.kind !== 'same').length;
  return `
    <div class="diff-group">
      <div class="diff-group-header">
        <span>${escapeHtml(title)} Preview</span>
        <span class="badge ${changedCount > 0 ? 'badge-wan' : 'badge-accept'}">
          ${changedCount > 0 ? `${changedCount} changed line(s)` : 'Unchanged'}
        </span>
      </div>
      <div>
        ${lines
          .map((l) => {
            const prefix = l.kind === 'add' ? '+ ' : l.kind === 'del' ? '- ' : '  ';
            return `<div class="diff-line ${l.kind}">${escapeHtml(prefix + l.text)}</div>`;
          })
          .join('')}
      </div>
    </div>
  `;
}

export function renderStudio(state: AppState): string {
  const hasCandidate = Boolean(state.status?.has_candidate);
  const hasPendingConfirm = Boolean(state.status?.pending_confirm);
  const diffResp = state.diff;

  const runningFrr = diffResp?.running_artifacts.frr_conf ?? '';
  const candidateFrr = diffResp?.candidate_artifacts?.frr_conf ?? null;
  const runningNft = diffResp?.running_artifacts.nftables_script ?? '';
  const candidateNft = diffResp?.candidate_artifacts?.nftables_script ?? null;

  const timeouts: Array<{ value: string; label: string }> = [
    { value: '', label: 'Automatic (recommended)' },
    { value: '0', label: 'Immediate (no rollback timer)' },
    { value: '15', label: '15 seconds' },
    { value: '30', label: '30 seconds' },
    { value: '60', label: '60 seconds' },
    { value: '300', label: '300 seconds (5 min)' },
  ];

  const selectedTimeout = state.confirmTimeoutSecs !== null ? String(state.confirmTimeoutSecs) : '';

  return `
    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Pending Changes</h2>
          </div>
        </div>
        <div class="card-body">
          ${renderStructuredDiff(diffResp?.diff ?? null)}
          ${state.studioError ? `<div class="notice notice-error" style="margin-top: 12px;">${escapeHtml(state.studioError)}</div>` : ''}

          <div class="toolbar-row" style="margin-top: 14px;">
            <button type="button" class="btn btn-danger" data-action="discard-candidate" ${!hasCandidate || state.studioBusy ? 'disabled' : ''}>
              Discard
            </button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Commit Controls</h2>
            <div class="card-subtitle">Apply staged candidate to eBPF maps, FRR &amp; nftables</div>
          </div>
          ${hasCandidate ? '<span class="badge badge-wan">READY TO COMMIT</span>' : '<span class="badge badge-neutral">NO CANDIDATE</span>'}
        </div>
        <div class="card-body">
          ${
            hasPendingConfirm
              ? '<div class="notice notice-warn" style="margin-bottom: 12px;">A commit-confirm timer is currently active. Confirm or roll back the pending commit before committing new changes.</div>'
              : ''
          }
          <div class="form-grid">
            <div class="field">
              <label for="commit-message-input">Commit Message</label>
              <input
                id="commit-message-input"
                type="text"
                class="input"
                value="${escapeHtml(state.commitMessage)}"
                placeholder="e.g. Enable fastPath on lan0, add transit peer"
              />
            </div>
            <div class="field">
              <label for="commit-timeout-select">Commit-Confirm Timeout</label>
              <select id="commit-timeout-select" class="select">
                ${timeouts
                  .map(
                    (t) =>
                      `<option value="${escapeHtml(t.value)}" ${t.value === selectedTimeout ? 'selected' : ''}>${escapeHtml(t.label)}</option>`,
                  )
                  .join('')}
              </select>
            </div>
          </div>

          <div class="toolbar-row" style="margin-top: 14px;">
            <button
              type="button"
              class="btn btn-success"
              data-action="commit-candidate"
              ${!hasCandidate || hasPendingConfirm || state.studioBusy ? 'disabled' : ''}
            >
              Commit Configuration
            </button>
            <span class="card-subtitle">
              Automatic uses a 120-second rollback timer for connectivity changes.
            </span>
          </div>

        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Dataplane Artifacts Preview</h2>
          <div class="card-subtitle">Rendered <span class="mono">frr.conf</span> &amp; <span class="mono">nftables</span> transaction diff</div>
        </div>
      </div>
      <div class="card-body">
        <div class="grid-2">
          ${renderArtifactDiff('frr.conf', runningFrr, candidateFrr)}
          ${renderArtifactDiff('nftables', runningNft, candidateNft)}
        </div>
      </div>
    </div>
  `;
}
