function fallbackEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function render(ctx) {
  const esc = typeof ctx?.escapeHtml === 'function' ? ctx.escapeHtml : fallbackEscape;
  const manifest = ctx?.manifest ?? {};
  const state = ctx?.state ?? {};
  const slot = state.systemStatus?.slot;
  const mode = state.systemStatus?.mode ?? state.health?.mode ?? 'unknown';

  return `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">${esc(manifest.name ?? 'Example Sysext Plugin')}</h2>
          <div class="card-subtitle">${esc(manifest.description ?? 'Loaded dynamically from a signed systemd-sysext image')}</div>
        </div>
        <div class="toolbar-row">
          <span class="badge badge-accept">SYSEXT PLUGIN</span>
          <span class="badge badge-neutral mono">v${esc(manifest.version ?? '1.0.0')}</span>
        </div>
      </div>
      <div class="card-body">
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Plugin ID</div>
            <div class="kv-value mono">${esc(manifest.id ?? 'example')}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">UI Entry</div>
            <div class="kv-value mono">${esc(manifest.ui_entry ?? '/plugins/example/index.js')}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Host Image</div>
            <div class="kv-value mono">${esc(slot?.image_version ?? state.health?.version ?? 'dev')} (SYSEXT_LEVEL=${esc(slot?.sysext_level ?? '1')})</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Active Slot</div>
            <div class="kv-value mono">${esc(slot?.active_slot ?? 'unknown')} · ${esc(mode)}</div>
          </div>
        </div>
        <div class="notice" style="margin-top: 14px;">
          This view was hot-loaded as an ES module from <span class="mono">/usr/share/gardenwall/ui/plugins/example/index.js</span> via a <span class="mono">gardenwall-plugin-example</span> system extension.
        </div>
      </div>
    </div>
  `;
}
