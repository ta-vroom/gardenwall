import { countPendingChanges } from '../state.js';
import type { AppState } from '../types.js';
import { escapeHtml, formatCountdown } from '../utils.js';

export function renderUiUpdateBanner(state: AppState): string {
  const version = state.uiUpdateAvailable;
  if (!version) return '';

  const formattedVersion = version === 'new' ? 'new version' : version.startsWith('v') ? version : `v${version}`;

  return `
    <div class="ui-update-banner" role="status" aria-live="polite">
      <div class="ui-update-banner-info">
        <span class="badge badge-mgmt">UI UPDATED</span>
        <span>
          Web UI updated to <strong class="mono">${escapeHtml(formattedVersion)}</strong> — Reload to load the new console bundle.
        </span>
      </div>
      <div class="ui-update-banner-actions">
        <button type="button" class="btn btn-primary btn-sm" data-action="reload-ui">
          Reload Now
        </button>
        <button type="button" class="btn btn-sm" data-action="dismiss-ui-update" aria-label="Dismiss UI update banner">
          Dismiss
        </button>
      </div>
    </div>
  `;
}

export function renderApplyBanner(state: AppState): string {
  if (state.advancedMode || !state.status?.has_candidate || state.status?.pending_confirm) {
    return '';
  }

  const pendingCount = countPendingChanges(state.diff?.diff ?? null);

  return `
    <div class="apply-banner" role="status" aria-live="polite">
      <div class="apply-banner-info">
        <span class="badge badge-wan">UNAPPLIED CHANGES</span>
        <span>
          <strong>${escapeHtml(pendingCount)}</strong> saved ${pendingCount === 1 ? 'change' : 'changes'} pending — click <strong>Apply Changes</strong> to make ${pendingCount === 1 ? 'it' : 'them'} live.
        </span>
      </div>
      <div class="apply-banner-actions">
        <button type="button" class="btn btn-primary btn-sm" data-action="easy-apply" ${state.studioBusy ? 'disabled' : ''}>
          ${state.studioBusy ? 'Applying…' : 'Apply Changes'}
        </button>
        <button type="button" class="btn btn-sm" data-action="toggle-changes-drawer">
          View Diff
        </button>
        <button type="button" class="btn btn-danger btn-sm" data-action="discard-candidate" ${state.studioBusy ? 'disabled' : ''}>
          Discard
        </button>
      </div>
    </div>
  `;
}

export function renderConfirmBanner(state: AppState): string {
  const pending = state.status?.pending_confirm;
  const error = state.status?.recovery_error;
  const drift = Object.entries(state.status?.drift ?? {});
  const warning = error || drift.length
    ? `<div class="confirm-banner" role="alert"><strong>Dataplane warning</strong>
       <span>${escapeHtml(error || drift.map(([key, value]) => key + ' — ' + value).join(', '))}</span></div>`
    : '';
  if (!pending) return warning;

  const secs = state.pendingRemainingSecs ?? pending.remaining_secs;
  const formatted = formatCountdown(secs);

  return `
    ${warning}
    <div class="confirm-banner" role="alert" aria-live="polite">
      <div class="confirm-banner-info">
        <span class="badge badge-wan">COMMIT-CONFIRM ACTIVE</span>
        <span class="confirm-timer-pill" data-confirm-timer="true">${escapeHtml(formatted)}</span>
        <span>
          Revision <strong class="mono">#${escapeHtml(pending.revision)}</strong> is awaiting confirmation. Check LAN and internet access before confirming.
          Automatic rollback triggers when timer reaches <span class="mono">00:00</span>.
        </span>
      </div>
      <div class="confirm-banner-actions">
        <button type="button" class="btn btn-success" data-action="confirm-commit" ${state.studioBusy || error || secs <= 0 ? 'disabled' : ''}>
          Confirm Commit
        </button>
        <button type="button" class="btn btn-danger" data-action="rollback-now" ${state.studioBusy ? 'disabled' : ''}>
          Rollback Now
        </button>
      </div>
    </div>
  `;
}

export function renderAuthModal(state: AppState): string {
  if (!state.authModalOpen) return '';
  return `
    <div class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
      <div class="modal-card">
        <div class="toolbar-row">
          <h2 id="auth-modal-title" class="card-title" style="margin:0;">API Authentication</h2>
          <span class="spacer"></span>
          <span class="badge badge-mgmt">BEARER TOKEN</span>
        </div>
        <p class="card-subtitle" style="margin:0;">
          Enter the <span class="mono">routerd</span> API token. It is stored in <span class="mono">sessionStorage</span> for this tab only.
        </p>
        ${state.authError ? `<div class="notice notice-error">${escapeHtml(state.authError)}</div>` : ''}
        <form id="auth-token-form" class="field">
          <label for="auth-token-input">Bearer Token</label>
          <input
            id="auth-token-input"
            name="token"
            type="password"
            class="input mono"
            placeholder="Paste routerd API token…"
            autocomplete="off"
            required
          />
          <div class="toolbar-row" style="margin-top: 12px; justify-content: flex-end;">
            ${
              state.hasToken
                ? '<button type="button" class="btn btn-danger btn-sm" data-action="clear-token">Clear Token</button>'
                : ''
            }
            <button type="button" class="btn" data-action="close-auth">Cancel</button>
            <button type="submit" class="btn btn-primary">Save Token</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

export function renderToastStack(state: AppState): string {
  if (!state.toasts.length) return '';
  return `
    <div class="toast-stack" aria-live="polite">
      ${state.toasts
        .map(
          (t) => `
          <div class="toast toast-${escapeHtml(t.level)}">
            <div>
              <div class="toast-title">${escapeHtml(t.title)}</div>
              ${t.detail ? `<div class="toast-detail">${escapeHtml(t.detail)}</div>` : ''}
            </div>
            <button type="button" class="btn btn-sm" data-dismiss-toast="${t.id}" aria-label="Dismiss notification">×</button>
          </div>
        `,
        )
        .join('')}
    </div>
  `;
}
