import type { AppState } from '../types.js';
import { escapeHtml, formatRelativeTime, formatTimestamp } from '../utils.js';

export function renderHistory(state: AppState): string {
  const history = state.history;
  const revisions = history?.revisions ? [...history.revisions].sort((a, b) => b.revision - a.revision) : [];
  const currentRev = history?.current_revision ?? state.status?.revision ?? 0;

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Commit History &amp; Rollback</h2>
          <div class="card-subtitle">
            Current running revision: <strong class="mono">#${escapeHtml(currentRev)}</strong> · ${escapeHtml(revisions.length)} recorded revision(s)
          </div>
        </div>
        <button type="button" class="btn btn-sm" data-action="refresh-all">Refresh</button>
      </div>
      <div class="card-body">
        ${
          revisions.length === 0
            ? '<div class="notice">No revision history recorded yet.</div>'
            : `
            <div class="timeline">
              ${revisions
                .map((rev) => {
                  const isCurrent = rev.revision === currentRev;
                  return `
                    <div class="timeline-item">
                      <div>
                        <div class="timeline-meta">
                          <span class="badge ${isCurrent ? 'badge-mgmt' : 'badge-neutral'} mono">REV #${escapeHtml(rev.revision)}</span>
                          ${rev.generation_hash ? `<span class="badge badge-neutral mono" title="${escapeHtml(rev.generation_hash)}">BLAKE3 ${escapeHtml(rev.generation_hash.slice(0, 12))}</span>` : ''}
                          ${rev.git_commit ? `<span class="badge badge-neutral mono">git:${escapeHtml(rev.git_commit)}</span>` : ''}
                          ${isCurrent ? '<span class="badge badge-accept">RUNNING</span>' : ''}
                          ${
                            rev.confirmed
                              ? '<span class="badge badge-accept">CONFIRMED</span>'
                              : '<span class="badge badge-wan">UNCONFIRMED</span>'
                          }
                          <span class="mono card-subtitle">${escapeHtml(formatTimestamp(rev.timestamp_unix_ms))}</span>
                          <span class="card-subtitle">(${escapeHtml(formatRelativeTime(rev.timestamp_unix_ms))})</span>
                        </div>
                        <div><strong>${escapeHtml(rev.message || '(no commit message)')}</strong></div>
                        <div class="summary-pills">
                          <span class="badge badge-neutral">${escapeHtml(rev.summary.interfaces)} ifaces</span>
                          <span class="badge badge-neutral">${escapeHtml(rev.summary.neighbors)} BGP peers</span>
                          <span class="badge badge-neutral">${escapeHtml(rev.summary.blocklist)} blocklist</span>
                          <span class="badge badge-neutral">${escapeHtml(rev.summary.firewall_rules)} fw rules</span>
                          <span class="badge badge-neutral">${escapeHtml(rev.summary.snat_rules)} snat rules</span>
                        </div>
                      </div>
                      <div>
                        <button
                          type="button"
                          class="btn ${isCurrent ? '' : 'btn-danger'} btn-sm"
                          data-rollback-rev="${escapeHtml(rev.revision)}"
                          ${isCurrent || !rev.confirmed || state.studioBusy ? 'disabled' : ''}
                        >
                          ${isCurrent ? 'Active' : `Rollback to #${escapeHtml(rev.revision)}`}
                        </button>
                      </div>
                    </div>
                  `;
                })
                .join('')}
            </div>
          `
        }
      </div>
    </div>
  `;
}
