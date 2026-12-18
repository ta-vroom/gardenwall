import { countPendingChanges } from '../state.js';
import type { AppState } from '../types.js';
import { computeLineDiff, escapeHtml } from '../utils.js';
import { renderStructuredDiff } from './studio.js';

function renderUnifiedLines(beforeText: string, afterText: string, emptyMessage: string): string {
  if (beforeText === afterText) {
    return `<div class="notice">${escapeHtml(emptyMessage)}</div>`;
  }
  const lines = computeLineDiff(beforeText, afterText);
  return `
    <div class="diff-viewer">
      ${lines
        .map((line) => {
          const prefix = line.kind === 'add' ? '+' : line.kind === 'del' ? '-' : ' ';
          return `<div class="diff-line ${line.kind}">${prefix} ${escapeHtml(line.text)}</div>`;
        })
        .join('')}
    </div>
  `;
}

export function renderChangesDrawer(state: AppState): string {
  if (!state.changesDrawerOpen) return '';

  const hasCandidate = Boolean(state.status?.has_candidate);
  const diff = state.diff?.diff ?? null;
  const pendingCount = hasCandidate ? countPendingChanges(diff) : 0;
  const hasPendingConfirm = Boolean(state.status?.pending_confirm);

  const runArt = state.diff?.running_artifacts;
  const candArt = state.diff?.candidate_artifacts;

  return `
    <div class="drawer-backdrop" data-drawer-backdrop="true">
      <aside class="changes-drawer" role="dialog" aria-modal="true" aria-label="Pending configuration changes">
        <div class="drawer-header">
          <div>
            <div class="toolbar-row">
              <h2 class="card-title">Pending Changes</h2>
              ${
                hasCandidate
                  ? `<span class="badge badge-wan mono">${escapeHtml(pendingCount)} CHANGE(S)</span>`
                  : '<span class="badge badge-accept">CLEAN</span>'
              }
            </div>
            <div class="card-subtitle">Compare the running configuration with staged changes</div>
          </div>
          <button type="button" class="btn btn-sm" data-action="close-changes-drawer">Close</button>
        </div>

        <div class="drawer-body">
          ${
            state.studioError
              ? `<div class="notice notice-error">${escapeHtml(state.studioError)}</div>`
              : ''
          }

          ${
            !hasCandidate
              ? `
                <div class="notice">
                  Working configuration matches running revision <strong class="mono">#${escapeHtml(state.status?.revision ?? 1)}</strong>.
                  Edit any interface, blocklist CIDR, BGP neighbor, or firewall rule to stage changes here before applying.
                </div>
              `
              : `
                <div class="card">
                  <div class="card-header">
                    <h3 class="card-title">Change Summary</h3>
                  </div>
                  <div class="card-body">
                    ${renderStructuredDiff(diff)}
                  </div>
                </div>


                ${
                  state.advancedMode && runArt && candArt
                    ? `
                      <div class="card">
                        <div class="card-header">
                          <h3 class="card-title">Dataplane Artifact Diffs (Advanced)</h3>
                        </div>
                        <div class="card-body" style="display:flex;flex-direction:column;gap:12px;">
                          <div>
                            <div class="card-subtitle" style="margin-bottom:6px;">frr.conf</div>
                            ${renderUnifiedLines(runArt.frr_conf, candArt.frr_conf, 'No FRR changes')}
                          </div>
                          <div>
                            <div class="card-subtitle" style="margin-bottom:6px;">nftables</div>
                            ${renderUnifiedLines(runArt.nftables_script, candArt.nftables_script, 'No nftables changes')}
                          </div>
                        </div>
                      </div>
                    `
                    : ''
                }
              `
          }
        </div>

        <div class="drawer-footer">
          <div class="form-grid" style="margin-bottom: 12px;">
            <div class="field">
              <label for="drawer-commit-message-input">Commit Message</label>
              <input
                id="drawer-commit-message-input"
                class="input"
                value="${escapeHtml(state.commitMessage)}"
                placeholder="Describe this router change..."
                ${!hasCandidate ? 'disabled' : ''}
              />
            </div>
            <div class="field">
              <label for="drawer-commit-timeout-select">Commit-Confirm Rollback</label>
              <select
                id="drawer-commit-timeout-select"
                class="select"
                ${!hasCandidate ? 'disabled' : ''}
              >
                <option value="" ${state.confirmTimeoutSecs === null ? 'selected' : ''}>Automatic (recommended)</option>
                <option value="0" ${state.confirmTimeoutSecs === 0 ? 'selected' : ''}>Immediate (no rollback timer)</option>
                <option value="15" ${state.confirmTimeoutSecs === 15 ? 'selected' : ''}>15 seconds</option>
                <option value="30" ${state.confirmTimeoutSecs === 30 ? 'selected' : ''}>30 seconds</option>
                <option value="60" ${state.confirmTimeoutSecs === 60 ? 'selected' : ''}>60 seconds</option>
                <option value="300" ${state.confirmTimeoutSecs === 300 ? 'selected' : ''}>300 seconds</option>
              </select>
            </div>
          </div>

          <div class="toolbar-row">
            <button
              type="button"
              class="btn btn-primary"
              data-action="commit-candidate"
              ${!hasCandidate || state.studioBusy || hasPendingConfirm ? 'disabled' : ''}
            >
              ${state.studioBusy ? 'Applying…' : 'Apply & Commit'}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              data-action="discard-candidate"
              ${!hasCandidate || state.studioBusy ? 'disabled' : ''}
            >
              Discard All
            </button>
            <span class="spacer"></span>
            ${
              state.advancedMode
                ? '<button type="button" class="btn btn-sm" data-action="open-studio-from-drawer">Open Config Studio</button>'
                : ''
            }
          </div>
        </div>
      </aside>
    </div>
  `;
}
