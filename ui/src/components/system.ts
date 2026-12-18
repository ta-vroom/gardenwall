import type { AppState, BlessStatus, ComponentUpdateInfo, UpdateJobStatus } from '../types.js';
import { escapeHtml, formatRelativeTime, formatTimestamp } from '../utils.js';
import { modeBadge } from './shared.js';

function blessBadge(status: BlessStatus | string): string {
  const s = status.toLowerCase();
  if (s === 'good') {
    return '<span class="badge badge-accept">BLESS: GOOD</span>';
  }
  if (s === 'indeterminate' || s === 'dirty') {
    return `<span class="badge badge-wan">BLESS: ${escapeHtml(s.toUpperCase())}</span>`;
  }
  if (s === 'bad') {
    return '<span class="badge badge-drop">BLESS: BAD</span>';
  }
  return `<span class="badge badge-neutral">BLESS: ${escapeHtml(s.toUpperCase())}</span>`;
}

function renderActiveJobCard(job: UpdateJobStatus | null | undefined): string {
  if (!job || job.state !== 'running') return '';
  const pct = Math.max(0, Math.min(100, Math.round(job.progress_pct)));

  return `
    <div class="card update-job-card" aria-live="polite">
      <div class="card-header">
        <div class="toolbar-row">
          <span class="badge badge-mgmt">UPDATING</span>
          <h3 class="card-title">Active Update Job: <span class="mono">${escapeHtml(job.component)}</span></h3>
          ${job.target_version ? `<span class="badge badge-neutral mono">→ ${escapeHtml(job.target_version)}</span>` : ''}
        </div>
        <span class="mono"><strong>${escapeHtml(pct)}%</strong></span>
      </div>
      <div class="card-body">
        <div class="progress-bar-track" role="progressbar" aria-valuenow="${escapeHtml(pct)}" aria-valuemin="0" aria-valuemax="100">
          <div class="progress-bar-fill" style="width: ${escapeHtml(pct)}%;"></div>
        </div>
        <div class="card-subtitle" style="margin-top: 8px;">
          ${pct < 75 ? `<button type="button" class="btn btn-secondary" data-action="cancel-update" data-job-id="${escapeHtml(job.job_id)}">Cancel update</button>` : ''}
          ${escapeHtml(job.message || 'Applying update…')}
        </div>
      </div>
    </div>
  `;
}

export function renderSystem(state: AppState): string {
  const sys = state.systemStatus;
  const updates = state.systemUpdates;
  const activeJob = sys?.active_job ?? updates?.active_job ?? null;
  const jobRunning = Boolean(activeJob && activeJob.state === 'running');
  const busy = state.updateBusy || jobRunning;

  if (!sys) {
    return `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">System &amp; Updates</h2>
            <div class="card-subtitle">System update status is unavailable from this control plane endpoint.</div>
          </div>
          <button type="button" class="btn btn-sm" data-action="refresh-all">Refresh</button>
        </div>
        <div class="card-body">
          <div class="notice">Awaiting <span class="mono">/api/v1/system/status</span> response…</div>
        </div>
      </div>
    `;
  }

  const { slot, extensions } = sys;
  const components = updates?.components ?? [];
  const updateMap = new Map<string, ComponentUpdateInfo>();
  for (const c of components) {
    updateMap.set(c.component, c);
  }

  const hostUpdate = components.find((c) => c.kind === 'os' || c.component === 'host') ?? null;
  const extNames = new Set(extensions.map((e) => e.name));
  const installableComponents = components.filter(
    (c) => c.kind !== 'os' && c.component !== 'host' && c.update_available && !extNames.has(c.component),
  );
  const pendingConfirm = Boolean(state.status?.pending_confirm);

  return `
    ${renderActiveJobCard(activeJob)}
    <div class="card">
      <div class="card-header"><h2 class="card-title">Dataplane health</h2></div>
      <div class="card-body">
        Last successful apply ${state.status?.last_applied_ms ? escapeHtml(formatTimestamp(state.status.last_applied_ms)) : 'unavailable'}
        ${[['Latest attempt', state.status?.stages], ['Last failed transaction', state.status?.failed_stages], ['Drift', state.status?.drift]].map(([title, checks]) =>
          checks && Object.keys(checks).length ? `<h3>${escapeHtml(title)}</h3><div class="kv-grid">${Object.entries(checks).map(([name, result]) =>
            `<div class="kv-item"><div class="kv-label">${escapeHtml(name)}</div><div class="kv-value">${escapeHtml(result)}</div></div>`).join('')}</div>` : '').join('')}
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">OS Image &amp; A/B Boot Slot</h2>
          <div class="card-subtitle">
            ${escapeHtml(slot.os_pretty_name)} (<span class="mono">${escapeHtml(slot.os_id)}</span>)
            ${updates?.checked_at_unix_ms ? ` · Last checked <span class="mono">${escapeHtml(formatTimestamp(updates.checked_at_unix_ms))}</span> (${escapeHtml(formatRelativeTime(updates.checked_at_unix_ms))})` : ''}
          </div>
        </div>
        <div class="toolbar-row">
          ${modeBadge(sys.mode)}
          <span class="badge badge-mgmt mono">SLOT ${escapeHtml(slot.active_slot)}</span>
          ${blessBadge(slot.bless_status)}
          ${slot.reboot_required ? '<span class="badge badge-wan">REBOOT REQUIRED</span>' : ''}
        </div>
      </div>
      <div class="card-body">
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Image ID &amp; Version</div>
            <div class="kv-value mono">${escapeHtml(slot.image_id)} · ${escapeHtml(slot.image_version)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Sysext Level</div>
            <div class="kv-value mono">${escapeHtml(slot.sysext_level ?? '—')}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Staged OS Version</div>
            <div class="kv-value mono">${escapeHtml(slot.staged_os_version ?? 'None')}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">UI Bundle Version</div>
            <div class="kv-value mono">${escapeHtml(sys.ui_version ?? '—')}</div>
          </div>
        </div>

        ${
          hostUpdate?.update_available
            ? `
            <div class="notice notice-warn" style="margin-top: 14px;">
              OS update available: <strong class="mono">${escapeHtml(hostUpdate.available_version ?? 'latest')}</strong>
              ${hostUpdate.description ? ` — ${escapeHtml(hostUpdate.description)}` : ''}
            </div>
          `
            : ''
        }

        ${
          slot.reboot_required && pendingConfirm
            ? `
            <div class="notice notice-warn" style="margin-top: 12px;">
              <strong>Commit-confirm is active!</strong> Confirm or roll back your pending network configuration before rebooting, or force reboot to bypass the commit-confirm lock.
            </div>
          `
            : ''
        }

        <div class="toolbar-row" style="margin-top: 14px;">
          <button type="button" class="btn btn-primary" data-action="check-updates" ${busy ? 'disabled' : ''}>
            Check for Updates
          </button>
          ${
            hostUpdate?.update_available
              ? `
              <button
                type="button"
                class="btn btn-success"
                data-apply-update="${escapeHtml(hostUpdate.component)}"
                ${hostUpdate.available_version ? `data-update-version="${escapeHtml(hostUpdate.available_version)}"` : ''}
                ${busy ? 'disabled' : ''}
              >
                Stage OS Update${hostUpdate.available_version ? ` (${escapeHtml(hostUpdate.available_version)})` : ''}
              </button>
            `
              : ''
          }
          ${
            slot.reboot_required
              ? `
              <button
                type="button"
                class="btn ${pendingConfirm ? 'btn-danger' : 'btn-primary'}"
                data-action="reboot-system"
                ${pendingConfirm ? 'data-force="true"' : ''}
                ${busy ? 'disabled' : ''}
              >
                ${pendingConfirm ? 'Force Reboot into New Slot' : 'Reboot into New Slot'}
              </button>
            `
              : ''
          }
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">System &amp; Configuration Extensions</h3>
          <div class="card-subtitle">Immutable <span class="mono">systemd-sysext</span> and <span class="mono">systemd-confext</span> overlays</div>
        </div>
        <span class="badge badge-neutral mono">${escapeHtml(extensions.length)} installed</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Extension</th>
              <th>Kind</th>
              <th>Version</th>
              <th>Status</th>
              <th>Update</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              extensions.length === 0
                ? '<tr><td colspan="6" class="card-subtitle">No sysext or confext images installed</td></tr>'
                : extensions
                    .map((ext) => {
                      const upd = updateMap.get(ext.name);
                      const hasUpdate = Boolean(upd && upd.update_available);
                      return `
                        <tr>
                          <td>
                            <div class="mono"><strong>${escapeHtml(ext.name)}</strong></div>
                            <div class="card-subtitle mono">${escapeHtml(ext.path)}</div>
                          </td>
                          <td>
                            <span class="badge ${ext.kind === 'sysext' ? 'badge-fastpath' : 'badge-mgmt'}">${escapeHtml(ext.kind)}</span>
                          </td>
                          <td class="mono">
                            <div>${escapeHtml(ext.version)}</div>
                            ${ext.previous_version ? `<div class="card-subtitle">prev: ${escapeHtml(ext.previous_version)}</div>` : ''}
                          </td>
                          <td>
                            <div class="ext-status-pills">
                              <span class="badge ${ext.enabled ? 'badge-accept' : 'badge-neutral'}">${ext.enabled ? 'ENABLED' : 'DISABLED'}</span>
                              <span class="badge ${ext.merged ? 'badge-accept' : 'badge-neutral'}">${ext.merged ? 'MERGED' : 'UNMERGED'}</span>
                              <span class="badge ${ext.verified ? 'badge-accept' : 'badge-wan'}">${ext.verified ? 'VERIFIED' : 'UNVERIFIED'}</span>
                            </div>
                          </td>
                          <td>
                            ${
                              hasUpdate
                                ? `<span class="badge badge-wan mono">${escapeHtml(upd?.available_version ?? 'NEW')}</span>`
                                : '<span class="card-subtitle">Up to date</span>'
                            }
                          </td>
                          <td>
                            <div class="toolbar-row">
                              ${
                                hasUpdate
                                  ? `
                                  <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    data-apply-update="${escapeHtml(ext.name)}"
                                    ${upd?.available_version ? `data-update-version="${escapeHtml(upd.available_version)}"` : ''}
                                    ${busy ? 'disabled' : ''}
                                  >
                                    Update
                                  </button>
                                `
                                  : ''
                              }
                              ${
                                ext.enabled
                                  ? `<button type="button" class="btn btn-sm" data-disable-ext="${escapeHtml(ext.name)}" ${busy ? 'disabled' : ''}>Disable</button>`
                                  : `<button type="button" class="btn btn-success btn-sm" data-enable-ext="${escapeHtml(ext.name)}" ${busy ? 'disabled' : ''}>Enable</button>`
                              }
                              ${
                                ext.previous_version
                                  ? `<button type="button" class="btn btn-danger btn-sm" data-rollback-ext="${escapeHtml(ext.name)}" ${busy ? 'disabled' : ''}>Rollback</button>`
                                  : ''
                              }
                            </div>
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
      installableComponents.length > 0
        ? `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Available New Extensions</h3>
            <span class="badge badge-wan mono">${escapeHtml(installableComponents.length)} available</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Kind</th>
                  <th>Version</th>
                  <th>Description</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${installableComponents
                  .map(
                    (c) => `
                    <tr>
                      <td class="mono"><strong>${escapeHtml(c.component)}</strong></td>
                      <td><span class="badge badge-neutral">${escapeHtml(c.kind)}</span></td>
                      <td class="mono">${escapeHtml(c.available_version ?? 'latest')}</td>
                      <td>${escapeHtml(c.description)}</td>
                      <td>
                        <button
                          type="button"
                          class="btn btn-primary btn-sm"
                          data-apply-update="${escapeHtml(c.component)}"
                          ${c.available_version ? `data-update-version="${escapeHtml(c.available_version)}"` : ''}
                          ${busy ? 'disabled' : ''}
                        >
                          Install
                        </button>
                      </td>
                    </tr>
                  `,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      `
        : ''
    }

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Discovered Plugins</h3>
          <div class="card-subtitle">Dynamic extension manifests discovered from <span class="mono">/api/v1/plugins</span></div>
        </div>
        <span class="badge badge-neutral mono">${escapeHtml(state.plugins.length)} discovered</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Plugin</th>
              <th>Version</th>
              <th>Description</th>
              <th>Systemd Units</th>
              <th>UI Tab</th>
            </tr>
          </thead>
          <tbody>
            ${
              state.plugins.length === 0
                ? '<tr><td colspan="5" class="card-subtitle">No plugins discovered</td></tr>'
                : state.plugins
                    .map((p) => {
                      const loaded = Boolean(state.loadedPlugins[p.id]);
                      const tabStatus = loaded
                        ? `<button type="button" class="btn btn-sm" data-nav="plugin:${escapeHtml(p.id)}">Open ${escapeHtml(p.nav_label || p.name)}</button>`
                        : p.ui_entry
                          ? '<span class="badge badge-drop">LOAD FAILED</span>'
                          : '<span class="badge badge-neutral">HEADLESS</span>';
                      return `
                        <tr>
                          <td>
                            <div><strong>${escapeHtml(p.name)}</strong></div>
                            <div class="card-subtitle mono">${escapeHtml(p.id)}</div>
                          </td>
                          <td class="mono">${escapeHtml(p.version)}</td>
                          <td>${escapeHtml(p.description)}</td>
                          <td>
                            ${
                              p.systemd_units.length > 0
                                ? `<div class="ext-status-pills">${p.systemd_units.map((u) => `<span class="badge badge-neutral mono">${escapeHtml(u)}</span>`).join('')}</div>`
                                : '<span class="card-subtitle">None</span>'
                            }
                          </td>
                          <td>${tabStatus}</td>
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
