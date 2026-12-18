import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildUi } from '../build.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const UI_ROOT = join(__dirname, '..');
const DIST_DIR = join(UI_ROOT, 'dist');

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
  };
}

function makeSampleConfig(overrides = {}) {
  return {
    interfaces: {
      wan0: {
        device: 'eth0',
        vrf: null,
        addresses: ['203.0.113.2/30'],
        zone: 'wan',
        fastPath: false,
      },
      lan0: {
        device: 'eth1',
        vrf: 'vrf-lan',
        addresses: ['10.10.0.1/24'],
        zone: 'lan',
        fastPath: true,
      },
    },
    routing: {
      asn: 65001,
      routerId: '10.10.0.1',
      neighbors: [
        {
          peerIp: '203.0.113.1',
          remoteAsn: 64512,
          description: 'Upstream-Transit',
          importPolicy: 'rm-in',
          exportPolicy: null,
        },
      ],
      prefixLists: [
        {
          name: 'pl-transit',
          entries: [{ seq: 10, action: 'permit', prefix: '0.0.0.0/0', le: 24, ge: null }],
        },
      ],
      routeMaps: [
        {
          name: 'rm-in',
          rules: [{ seq: 10, action: 'permit', matchPrefixList: 'pl-transit', setLocalPref: 200 }],
        },
      ],
    },
    xdpBlocklist: ['198.51.100.0/24', '192.0.2.0/24'],
    firewallRules: [
      {
        name: 'allow-mgmt-ssh',
        chain: 'input',
        action: 'accept',
        srcCidr: '10.10.0.0/24',
        dstPort: 22,
        protocol: 'tcp',
      },
    ],
    snatRules: [{ outboundInterface: 'wan0', srcCidr: '10.10.0.0/24' }],
    defaultInputPolicy: 'accept',
    defaultForwardPolicy: 'accept',
    ...overrides,
  };
}

function startMockServer({ requireAuth = false, expectedToken = 'secret-token' } = {}) {
  const initialConfig = makeSampleConfig();
  const state = {
    revision: 1,
    running: initialConfig,
    candidate: null,
    diff: null,
    pendingConfirm: null,
    hitCount: 5,
    rxPackets: 120,
    dropPackets: 5,
    history: [
      {
        revision: 1,
        timestamp_unix_ms: 1700000000000,
        message: 'Initial boot configuration',
        confirmed: true,
        summary: { interfaces: 2, neighbors: 1, blocklist: 2, firewall_rules: 1, snat_rules: 1 },
      },
    ],
    systemSlot: {
      os_id: 'gardenwall',
      os_pretty_name: 'Gardenwall OS 1.0.0',
      image_id: 'gardenwall',
      image_version: '1.0.0',
      sysext_level: '1',
      active_slot: 'a',
      bless_status: 'good',
      reboot_required: false,
      staged_os_version: null,
    },
    extensions: [
      {
        name: 'gardenwall-ui',
        kind: 'sysext',
        version: '1.0.0',
        previous_version: '0.9.0',
        enabled: true,
        merged: true,
        path: '/var/lib/extensions/gardenwall-ui.raw',
        verified: true,
      },
      {
        name: 'gardenwall-plugin-example',
        kind: 'sysext',
        version: '1.0.0',
        previous_version: null,
        enabled: true,
        merged: true,
        path: '/var/lib/extensions/gardenwall-plugin-example.raw',
        verified: true,
      },
    ],
    updatesCheckedAt: 1700000001000,
    updatesComponents: [
      {
        component: 'host',
        kind: 'os',
        current_version: '1.0.0',
        available_version: '1.1.0',
        update_available: true,
        requires_reboot: true,
        description: 'Base OS image update',
      },
      {
        component: 'gardenwall-ui',
        kind: 'sysext',
        current_version: '1.0.0',
        available_version: '1.0.1',
        update_available: true,
        requires_reboot: false,
        description: 'Gardenwall Web UI bundle',
      },
    ],
    activeJob: null,
    uiVersion: '1.0.0',
    rebootScheduled: null,
    plugins: [
      {
        id: 'example',
        name: 'Example Sysext Plugin',
        version: '1.0.0',
        description: 'Sample plugin delivered via sysext',
        nav_label: 'Example Plugin',
        ui_entry: '/plugins/example/index.js',
        min_api_version: '0.1.0',
        systemd_units: ['gardenwall-example.service'],
      },
      {
        id: 'headless',
        name: 'Headless Telemetry Extension',
        version: '0.2.0',
        description: 'Background unit without UI tab',
        nav_label: 'Headless',
        ui_entry: null,
        min_api_version: '0.1.0',
        systemd_units: [],
      },
    ],
  };

  const artifactsFor = (cfg) => ({
    frr_conf: `router bgp ${cfg.routing.asn}\n bgp router-id ${cfg.routing.routerId}\n`,
    nftables_script: `table inet gardenwall_filter {\n # rules: ${cfg.firewallRules.length}\n}\n`,
  });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText ? JSON.parse(bodyText) : {};

    const send = (status, payload) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };

    const isAuthed = () => {
      if (!requireAuth) return true;
      return req.headers.authorization === `Bearer ${expectedToken}`;
    };

    if (req.method === 'GET' && url.pathname === '/api/v1/health') {
      return send(200, { status: 'ok', version: '0.1.0', mode: 'mock', auth_required: requireAuth });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/status') {
      return send(200, {
        mode: 'mock',
        auth_required: requireAuth,
        revision: state.revision,
        running: state.running,
        candidate: state.candidate,
        has_candidate: state.candidate !== null,
        pending_confirm: state.pendingConfirm,
        history_len: state.history.length,
      });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/running') {
      return send(200, {
        revision: state.revision,
        config: state.running,
      });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/candidate') {
      return send(200, {
        config: state.candidate,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/candidate') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      if (!body.config?.interfaces) return send(400, { error: 'missing interfaces' });
      state.candidate = body.config;
      state.diff = {
        has_changes: true,
        summary: 'blocklist +1/-0',
        xdp_blocklist: { added: ['203.0.113.0/24'], removed: [] },
      };
      return send(200, {
        config: state.candidate,
        diff: state.diff,
      });
    }
    if (req.method === 'DELETE' && url.pathname === '/api/v1/candidate') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      state.candidate = null;
      state.diff = null;
      return send(200, { discarded: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/diff') {
      return send(200, {
        has_candidate: state.candidate !== null,
        diff: state.diff,
        running_artifacts: artifactsFor(state.running),
        candidate_artifacts: state.candidate ? artifactsFor(state.candidate) : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/commit') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      if (!state.candidate) return send(400, { error: 'No candidate staged' });
      state.revision += 1;
      state.running = state.candidate;
      state.candidate = null;
      state.diff = null;

      const timeout = (body.confirm_timeout_secs ?? 120) || null;
      state.pendingConfirm = timeout
        ? {
            revision: state.revision,
            deadline_unix_ms: Date.now() + timeout * 1000,
            remaining_secs: timeout,
          }
        : null;

      state.history.push({
        revision: state.revision,
        timestamp_unix_ms: Date.now(),
        message: body.message ?? `Commit #${state.revision}`,
        confirmed: timeout === null,
        git_commit: 'abc1234',
        generation_hash: 'abcd'.repeat(16),
        summary: {
          interfaces: 2,
          neighbors: 1,
          blocklist: state.running.xdpBlocklist.length,
          firewall_rules: 1,
          snat_rules: 1,
        },
      });

      return send(200, {
        revision: state.revision,
        pending_confirm: state.pendingConfirm,
        apply_report: {
          mode: 'mock',
          interfaces_synced: 2,
          blocklist_entries: state.running.xdpBlocklist.length,
          fastpath_ifaces: 1,
          firewall_rules: 1,
          snat_rules: 1,
          bgp_neighbors: 1,
          warnings: [],
        },
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/confirm') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      const rev = state.pendingConfirm?.revision ?? state.revision;
      state.pendingConfirm = null;
      const entry = state.history.find((h) => h.revision === rev);
      if (entry) entry.confirmed = true;
      return send(200, { confirmed: true, revision: rev });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/rollback') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      const targetRev = body.revision ?? 1;
      state.revision = targetRev;
      state.pendingConfirm = null;
      state.running = initialConfig;
      return send(200, { rolled_back_to: targetRev, running: state.running });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/history') {
      return send(200, {
        current_revision: state.revision,
        revisions: state.history,
      });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/telemetry') {
      return send(200, {
        mode: 'mock',
        xdp_stats: {
          rx_packets: state.rxPackets,
          xdp_drop_blocklist: state.dropPackets,
          xdp_redirect_fastpath: 40,
          xdp_pass_stack: 75,
          xdp_pass_vlan: 2,
          xdp_pass_ipv6: 3,
        },
        blocklist_entries: state.running.xdpBlocklist.map((cidr, i) => ({
          cidr,
          prefix_len: 24,
          verdict: 'drop',
          hit_count: i === 0 ? state.hitCount : 0,
        })),
        fastpath_interfaces: [
          { name: 'wan0', device: 'eth0', ifindex: 2, enabled: false },
          { name: 'lan0', device: 'eth1', ifindex: 3, enabled: true },
        ],
        artifacts: artifactsFor(state.running),
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/simulate/packet') {
      state.rxPackets += 1;
      if (String(body.src_ip).startsWith('198.51.100.')) {
        state.dropPackets += 1;
        state.hitCount += 1;
        return send(200, {
          action: 'XDP_DROP',
          reason: 'Matched XDP_BLOCKLIST LPM trie',
          matched_cidr: '198.51.100.0/24',
          new_ttl: null,
          hit_count: state.hitCount,
        });
      }
      return send(200, {
        action: 'XDP_REDIRECT',
        reason: 'Fast-path FIB lookup succeeded',
        matched_cidr: null,
        new_ttl: Number(body.ttl) - 1,
        hit_count: null,
      });
    }

    const systemStatusPayload = () => ({
      mode: 'mock',
      slot: state.systemSlot,
      extensions: state.extensions,
      active_job: state.activeJob,
      ui_version: state.uiVersion,
    });

    if (req.method === 'GET' && url.pathname === '/api/v1/system/status') {
      return send(200, systemStatusPayload());
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/system/updates') {
      return send(200, {
        checked_at_unix_ms: state.updatesCheckedAt,
        components: state.updatesComponents,
        active_job: state.activeJob,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/system/updates/check') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      state.updatesCheckedAt = Date.now();
      return send(200, {
        checked_at_unix_ms: state.updatesCheckedAt,
        components: state.updatesComponents,
        active_job: state.activeJob,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/system/updates/apply') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      const component = String(body.component ?? '');
      const compInfo = state.updatesComponents.find((c) => c.component === component);
      if (!compInfo) {
        return send(404, { error: `Unknown component: ${component}` });
      }
      const targetVersion = body.version ? String(body.version) : compInfo.available_version;
      state.activeJob = {
        job_id: 'job-1',
        component,
        target_version: targetVersion,
        state: 'running',
        progress_pct: 10,
        message: `Downloading ${component}`,
        started_at_unix_ms: Date.now(),
        finished_at_unix_ms: null,
      };
      if (component === 'host') {
        state.systemSlot.staged_os_version = targetVersion;
        state.systemSlot.reboot_required = true;
      }
      return send(202, { job: state.activeJob });
    }
    const extMatch = url.pathname.match(/^\/api\/v1\/system\/extensions\/([^/]+)\/(enable|disable|rollback)$/);
    if (req.method === 'POST' && extMatch) {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      const extName = decodeURIComponent(extMatch[1]);
      const op = extMatch[2];
      const ext = state.extensions.find((e) => e.name === extName);
      if (!ext) {
        return send(404, { error: `Unknown extension: ${extName}` });
      }
      if (op === 'enable') {
        ext.enabled = true;
        ext.merged = true;
      } else if (op === 'disable') {
        ext.enabled = false;
        ext.merged = false;
        if (extName === 'gardenwall-plugin-example') {
          state.plugins = state.plugins.filter((p) => p.id !== 'example');
        }
      } else if (op === 'rollback') {
        if (!ext.previous_version) {
          return send(400, { error: `No previous version for ${extName}` });
        }
        const prev = ext.previous_version;
        ext.previous_version = ext.version;
        ext.version = prev;
      }
      return send(200, systemStatusPayload());
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/system/reboot') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      if (state.pendingConfirm && !body.force) {
        return send(409, { error: 'Cannot reboot while commit-confirm is pending without force=true' });
      }
      state.rebootScheduled = { scheduled: true, delay_secs: 5, forced: Boolean(body.force) };
      return send(200, { scheduled: true, delay_secs: 5 });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/plugins') {
      return send(200, {
        plugins: state.plugins,
      });
    }

    return send(404, { error: 'Not found' });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('build.mjs compiles TypeScript modules and copies static assets with zero CDN links', async () => {
  const result = await buildUi();
  assert.ok(result.compiledFiles.length >= 12, 'expected compiled JS modules');

  const expectedJs = [
    'src/types.js',
    'src/utils.js',
    'src/api.js',
    'src/plugins.js',
    'src/state.js',
    'src/main.js',
    'src/components/shared.js',
    'src/components/banner.js',
    'src/components/overview.js',
    'src/components/interfaces.js',
    'src/components/blocklist.js',
    'src/components/routing.js',
    'src/components/firewall.js',
    'src/components/studio.js',
    'src/components/history.js',
    'src/components/system.js',
    'src/components/changes_drawer.js',
  ];

  for (const rel of expectedJs) {
    const info = await stat(join(DIST_DIR, rel));
    assert.ok(info.isFile(), `missing compiled file ${rel}`);
  }

  const indexHtml = await readFile(join(DIST_DIR, 'index.html'), 'utf8');
  const stylesCss = await readFile(join(DIST_DIR, 'styles.css'), 'utf8');
  assert.equal(/https?:\/\//i.test(indexHtml), false, 'index.html must not contain external CDN URLs');
  assert.equal(/https?:\/\//i.test(stylesCss), false, 'styles.css must not contain external CDN URLs');
  assert.match(stylesCss, /\[data-theme="light"\]/);
  assert.match(indexHtml, /\.\/src\/main\.js/);

  // Verify compiled ESM modules import cleanly in Node
  const mainMod = await import('../dist/src/main.js');
  assert.equal(typeof mainMod.renderAppHtml, 'function');
  assert.equal(typeof mainMod.mountApp, 'function');
});

test('utils formatCountdown and computeLineDiff behave accurately', async () => {
  const { formatCountdown, computeLineDiff, escapeHtml } = await import('../dist/src/utils.js');
  assert.equal(formatCountdown(null), '00:00');
  assert.equal(formatCountdown(-5), '00:00');
  assert.equal(formatCountdown(0), '00:00');
  assert.equal(formatCountdown(9), '00:09');
  assert.equal(formatCountdown(65), '01:05');
  assert.equal(formatCountdown(300), '05:00');

  assert.equal(escapeHtml('<script>"x"&\'</script>'), '&lt;script&gt;&quot;x&quot;&amp;&#39;&lt;/script&gt;');

  const diff = computeLineDiff('a\nb\nc', 'a\nx\nc\nd');
  assert.deepEqual(
    diff.map((d) => [d.kind, d.text]),
    [
      ['same', 'a'],
      ['del', 'b'],
      ['add', 'x'],
      ['same', 'c'],
      ['add', 'd'],
    ],
  );
});

test('GardenwallApiClient enforces Bearer auth and maps 400/401 errors', async () => {
  const srv = await startMockServer({ requireAuth: true, expectedToken: 'tok-123' });
  try {
    const { GardenwallApiClient, ApiError } = await import('../dist/src/api.js');
    const storage = createMemoryStorage();
    let unauthorizedCount = 0;

    const api = new GardenwallApiClient({
      baseUrl: srv.baseUrl,
      storage,
      onUnauthorized: () => {
        unauthorizedCount += 1;
      },
    });

    const health = await api.getHealth();
    assert.equal(health.auth_required, true);
    assert.equal(health.mode, 'mock');

    await assert.rejects(
      () => api.stageCandidate({ config: makeSampleConfig() }),
      (err) => err instanceof ApiError && err.status === 401 && err.isUnauthorized,
    );
    assert.equal(unauthorizedCount, 1);

    api.setToken('tok-123');
    assert.equal(storage.getItem('gardenwall_bearer_token'), 'tok-123');

    await assert.rejects(
      () => api.stageCandidate({ config: {} }),
      (err) => err instanceof ApiError && err.status === 400 && err.message.includes('missing interfaces'),
    );

    const staged = await api.stageCandidate({ config: makeSampleConfig({xdpBlocklist: ['198.51.100.0/24', '192.0.2.0/24', '203.0.113.0/24']}) });
    assert.equal(staged.config.xdpBlocklist.length, 3);
    assert.deepEqual(staged.diff.xdp_blocklist.added, ['203.0.113.0/24']);
  } finally {
    await srv.close();
  }
});

test('AppStore lifecycle: stage, commit-confirm countdown, confirm, simulate, rollback, and view rendering', async () => {
  const srv = await startMockServer({ requireAuth: false });
  try {
    const { GardenwallApiClient } = await import('../dist/src/api.js');
    const { AppStore, countPendingChanges } = await import('../dist/src/state.js');
    const { renderAppHtml } = await import('../dist/src/main.js');

    const api = new GardenwallApiClient({ baseUrl: srv.baseUrl, storage: createMemoryStorage() });
    const store = new AppStore(api, {
      importer: async () => ({
        render: () => '<div class="card">Mock Plugin</div>',
      }),
    });

    await store.refreshAll();
    let st = store.getState();
    assert.equal(st.loading, false);
    assert.equal(st.running.revision, 1);
    assert.equal(st.advancedMode, false);

    // Standard mode hides Config Studio, Packet Simulator, and raw frr.conf/nftables
    const standardOverviewHtml = renderAppHtml(st);
    assert.doesNotMatch(standardOverviewHtml, /data-nav="studio"/);
    const traffic = renderAppHtml({
      ...st,
      previousTraffic: { timestamp: 1000, links: [{device: 'eth0', rxBytes: 100, txBytes: 200}] },
      telemetry: {...st.telemetry, traffic: { timestamp: 2000, links: [
        {device: 'eth0', rxBytes: 1000100, txBytes: 500200},
      ] }},
      probe: { tool: 'dns', target: 'router.home.arpa', output: '<test>', pending: false },
    });
    assert.match(traffic, /8.00 \/ 4.00/);
    assert.match(traffic, /&lt;test&gt;/);
    assert.match(standardOverviewHtml, /data-action="toggle-changes-drawer"[^>]*>\s*Clean\s*</);
    store.setActiveTab('routing');
    const routeState = { ...store.getState(), running: structuredClone(st.running) };
    routeState.running.config.network = { routes: [
      { interface: 'wan0', destination: '::/0', gateway: 'fe80::1', metric: 100 },
    ] };
    const routeView = renderAppHtml(routeState);
    assert.match(routeView, /::\/0 via fe80::1 on wan0/);
    assert.match(routeView, /data-remove-route="0"/);
    assert.doesNotMatch(routeView, /BGP Speaker Settings/);
    store.setActiveTab('blocklist');
    assert.doesNotMatch(renderAppHtml(store.getState()), /Interactive Packet Simulator/);

    // Structured UI form staging + Easy Apply banner + Pending Changes drawer Git diff
    const nextCfg = structuredClone(st.running.config);
    nextCfg.xdpBlocklist.push('203.0.113.0/24');
    const okStructured = await store.stageConfig(nextCfg, 'Staged CIDR');
    assert.equal(okStructured, true);
    assert.equal(countPendingChanges(store.getState().diff?.diff ?? null), 1);
    const easyStagedHtml = renderAppHtml(store.getState());
    assert.match(easyStagedHtml, /Mode: Easy/);
    assert.match(easyStagedHtml, /apply-banner/);
    assert.match(easyStagedHtml, /UNAPPLIED CHANGES/);
    assert.match(easyStagedHtml, /data-action="easy-apply"/);
    store.setChangesDrawerOpen(true);
    const drawerHtml = renderAppHtml(store.getState());
    assert.match(drawerHtml, /Changes \(1\)/);
    assert.match(drawerHtml, /Change Summary/);
    store.setChangesDrawerOpen(false);

    // Toggle Expert (Advanced) Mode ON -> reveals Config Studio & Packet Simulator, hides Easy Apply banner
    store.setAdvancedMode(true);
    const expertHtml = renderAppHtml(store.getState());
    assert.match(expertHtml, /Mode: Expert/);
    assert.doesNotMatch(expertHtml, /class="apply-banner"/);
    assert.match(expertHtml, /data-nav="studio"/);
    assert.match(expertHtml, /Interactive Packet Simulator/);
    store.setActiveTab("routing");
    assert.match(renderAppHtml(store.getState()), /name="bgpEnabled"\s*\/>/);
    store.setActiveTab("blocklist");

    // Toggling back to Easy Mode keeps the staged candidate and shows the Apply banner again
    store.setAdvancedMode(false);
    assert.match(renderAppHtml(store.getState()), /class="apply-banner"/);
    store.setAdvancedMode(true);

    // Stage invalid -> inline studioError
    const failStage = await store.stageConfig({});
    assert.equal(failStage, false);
    assert.match(store.getState().studioError, /missing interfaces/);

    // Stage valid candidate
    const okStage = await store.stageConfig(nextCfg);
    assert.equal(okStage, true);
    st = store.getState();
    assert.equal(st.status.has_candidate, true);
    assert.equal(st.diff.has_candidate, true);

    // Commit with 30s commit-confirm timer
    store.setCommitMessage('Add transit blocklist prefix');
    store.setConfirmTimeoutSecs(30);
    const okCommit = await store.commitCandidate();
    assert.equal(okCommit, true);
    st = store.getState();
    assert.equal(st.status.revision, 2);
    assert.ok(st.status.pending_confirm);
    assert.ok(st.pendingRemainingSecs >= 28 && st.pendingRemainingSecs <= 30);

    // Tick countdown forward
    store.tickConfirmCountdown(st.status.pending_confirm.deadline_unix_ms - 12000);
    assert.equal(store.getState().pendingRemainingSecs, 12);

    // Render commit-confirm banner + all tabs
    for (const tab of ['overview', 'interfaces', 'blocklist', 'routing', 'firewall', 'studio', 'history']) {
      store.setActiveTab(tab);
      const html = renderAppHtml(store.getState());
      assert.match(html, /COMMIT-CONFIRM ACTIVE/);
      assert.match(html, /00:12/);
    }
    assert.match(renderAppHtml(store.getState()), /git:abc1234/);
    assert.match(renderAppHtml(store.getState()), /BLAKE3 abcdabcdabcd/);

    // Confirm commit
    const okConfirm = await store.confirmCommit();
    assert.equal(okConfirm, true);
    assert.equal(store.getState().status.pending_confirm, null);

    // Simulate packet & verify hit counter refreshes
    const okSim = await store.simulatePacket({
      src_ip: '198.51.100.42',
      dst_ip: '10.10.0.10',
      ingress_interface: 'wan0',
      ttl: 64,
      vlan_id: null,
    });
    assert.equal(okSim, true);
    st = store.getState();
    assert.equal(st.lastSimResult.action, 'XDP_DROP');
    assert.equal(st.lastSimResult.hit_count, 6);
    assert.equal(st.telemetry.blocklist_entries[0].hit_count, 6);

    // Rollback to rev 1
    const okRollback = await store.rollback(1);
    assert.equal(okRollback, true);
    assert.equal(store.getState().status.revision, 1);

    store.destroy();
  } finally {
    await srv.close();
  }
});

test('System & Updates view, extension management, WS update events, and UI update banner', async () => {
  const srv = await startMockServer({ requireAuth: false });
  try {
    const { GardenwallApiClient } = await import('../dist/src/api.js');
    const { AppStore } = await import('../dist/src/state.js');
    const { renderAppHtml } = await import('../dist/src/main.js');

    const importedUrls = [];
    const api = new GardenwallApiClient({ baseUrl: srv.baseUrl, storage: createMemoryStorage() });
    const store = new AppStore(api, {
      importer: async (url) => {
        importedUrls.push(url);
        return {
          render: (ctx) =>
            `<div class="card"><div class="card-header"><h2 class="card-title">${ctx.escapeHtml(ctx.manifest.name)}</h2></div></div>`,
        };
      },
    });

    await store.refreshAll();
    store.setActiveTab('system');

    let html = renderAppHtml(store.getState());
    assert.match(html, /System &amp; Updates/);
    assert.match(html, /Gardenwall OS 1\.0\.0/);
    assert.match(html, /SLOT a/);
    assert.match(html, /BLESS: GOOD/);
    assert.match(html, /gardenwall-ui/);
    assert.match(html, /Example Sysext Plugin/);
    assert.match(html, /Headless Telemetry Extension/);
    assert.match(html, /Stage OS Update \(1\.1\.0\)/);
    assert.match(html, /data-nav="system"[\s\S]*?<span class="nav-count">2<\/span>/);
    assert.equal(importedUrls.length, 1);
    assert.equal(importedUrls[0], '/plugins/example/index.js?v=1.0.0');

    // Check updates
    const checked = await store.checkForUpdates();
    assert.equal(checked, true);

    // Apply OS update -> returns 202 running job and stages reboot_required
    const applied = await store.applyUpdate('host', '1.1.0');
    assert.equal(applied, true);
    html = renderAppHtml(store.getState());
    assert.match(html, /Active Update Job:.*host/);
    assert.match(html, /10%/);

    // Live WS update_started & update_progress update active_job progress bar in place
    await store.handleWsEvent({
      type: 'update_started',
      job_id: 'job-2',
      component: 'gardenwall-ui',
      target_version: '1.0.1',
    });
    assert.equal(store.getState().systemStatus.active_job.progress_pct, 0);

    await store.handleWsEvent({
      type: 'update_progress',
      job_id: 'job-2',
      component: 'gardenwall-ui',
      progress_pct: 65,
      message: 'Verifying dm-verity image',
    });
    html = renderAppHtml(store.getState());
    assert.match(html, /65%/);
    assert.match(html, /data-action="cancel-update" data-job-id="job-2"/);
    assert.match(html, /Verifying dm-verity image/);

    // Live WS ui_updated displays reload banner and dismiss hides it
    await store.handleWsEvent({ type: 'ui_updated', version: '1.0.1' });
    html = renderAppHtml(store.getState());
    assert.match(html, /Web UI updated to.*v1\.0\.1/);
    assert.match(html, /data-action="reload-ui"/);
    store.dismissUiUpdateBanner();
    assert.doesNotMatch(renderAppHtml(store.getState()), /data-action="reload-ui"/);

    // WS update_failed & update_completed
    await store.handleWsEvent({
      type: 'update_failed',
      job_id: 'job-2',
      component: 'gardenwall-ui',
      error: 'Signature mismatch',
    });
    assert.ok(store.getState().toasts.some((t) => t.level === 'error' && t.detail === 'Signature mismatch'));

    await store.handleWsEvent({
      type: 'update_completed',
      job_id: 'job-1',
      component: 'host',
      version: '1.1.0',
      requires_reboot: true,
    });
    html = renderAppHtml(store.getState());
    assert.match(html, /REBOOT REQUIRED/);
    assert.match(html, /Reboot into New Slot/);

    // Rollback gardenwall-ui extension from 1.0.0 -> 0.9.0
    const rolledBack = await store.rollbackExtension('gardenwall-ui');
    assert.equal(rolledBack, true);
    const uiExt = store.getState().systemStatus.extensions.find((e) => e.name === 'gardenwall-ui');
    assert.equal(uiExt.version, '0.9.0');
    assert.equal(uiExt.previous_version, '1.0.0');

    // Disable gardenwall-plugin-example -> removes plugin from nav
    const disabled = await store.toggleExtension('gardenwall-plugin-example', false);
    assert.equal(disabled, true);
    assert.equal(store.getState().loadedPlugins.example, undefined);
    assert.doesNotMatch(renderAppHtml(store.getState()), /data-nav="plugin:example"/);

    // Enable gardenwall-ui toggle test
    const toggledOff = await store.toggleExtension('gardenwall-ui', false);
    assert.equal(toggledOff, true);
    assert.equal(store.getState().systemStatus.extensions.find((e) => e.name === 'gardenwall-ui').enabled, false);
    const toggledOn = await store.toggleExtension('gardenwall-ui', true);
    assert.equal(toggledOn, true);
    assert.equal(store.getState().systemStatus.extensions.find((e) => e.name === 'gardenwall-ui').enabled, true);

    // Reboot request succeeds
    const rebootOk = await store.rebootSystem();
    assert.equal(rebootOk, true);

    // Pending confirm + reboot_required renders warning and blocks non-forced reboot (409)
    const nextCfg = structuredClone(store.getState().running.config);
    nextCfg.xdpBlocklist.push('198.18.0.0/16');
    await store.stageConfig(nextCfg, 'Stage for reboot lock test');
    store.setConfirmTimeoutSecs(60);
    await store.commitCandidate();
    store.setActiveTab('system');
    const pendingHtml = renderAppHtml(store.getState());
    assert.match(pendingHtml, /Commit-confirm is active!/);
    assert.match(pendingHtml, /Force Reboot into New Slot/);
    const blockedReboot = await store.rebootSystem(false);
    assert.equal(blockedReboot, false);
    const forcedReboot = await store.rebootSystem(true);
    assert.equal(forcedReboot, true);
    await store.confirmCommit();

    store.destroy();
  } finally {
    await srv.close();
  }
});

test('Dynamic plugin loader handles valid plugins, cache-busting, and invalid modules safely', async () => {
  const srv = await startMockServer({ requireAuth: false });
  try {
    const { GardenwallApiClient } = await import('../dist/src/api.js');
    const { loadPluginModule } = await import('../dist/src/plugins.js');
    const { AppStore } = await import('../dist/src/state.js');
    const { renderAppHtml } = await import('../dist/src/main.js');

    // loadPluginModule returns null when render is missing or import throws
    const badExport = await loadPluginModule(
      {
        id: 'bad',
        name: 'Bad Plugin',
        version: '1.0.0',
        description: '',
        nav_label: 'Bad',
        ui_entry: '/plugins/bad/index.js',
        min_api_version: null,
        systemd_units: [],
      },
      async () => ({ notRender: true }),
    );
    assert.equal(badExport, null);

    const throwingImport = await loadPluginModule(
      {
        id: 'broken',
        name: 'Broken Plugin',
        version: '1.0.0',
        description: '',
        nav_label: 'Broken',
        ui_entry: '/plugins/broken/index.js',
        min_api_version: null,
        systemd_units: [],
      },
      async () => {
        throw new Error('404 Not Found');
      },
    );
    assert.equal(throwingImport, null);

    // Valid plugin loads and renders in its dynamic tab
    const api = new GardenwallApiClient({ baseUrl: srv.baseUrl, storage: createMemoryStorage() });
    let actionTriggered = null;
    const store = new AppStore(api, {
      importer: async () => ({
        render: (ctx) =>
          `<div class="card"><div class="card-header"><h2 class="card-title">Dynamic ${ctx.escapeHtml(ctx.manifest.nav_label)}</h2></div><div class="card-body"><button data-plugin-action="ping">Ping</button></div></div>`,
        onAction: async (ctx, action) => {
          actionTriggered = `${ctx.manifest.id}:${action}`;
        },
      }),
    });

    await store.refreshAll();
    const st = store.getState();
    assert.ok(st.loadedPlugins.example);
    assert.equal(st.loadedPlugins.headless, undefined);

    store.setActiveTab('plugin:example');
    const html = renderAppHtml(store.getState());
    assert.match(html, /data-nav="plugin:example"/);
    assert.match(html, /Dynamic Example Plugin/);
    assert.match(html, /data-plugin-action="ping"/);

    // Trigger onAction directly as mountApp does
    await st.loadedPlugins.example.onAction(
      {
        manifest: st.loadedPlugins.example.manifest,
        state: store.getState(),
        escapeHtml: (v) => String(v),
        notify: () => {},
        refresh: async () => {},
      },
      'ping',
      null,
    );
    assert.equal(actionTriggered, 'example:ping');

    // extensions_refreshed WS event re-syncs system status and plugins
    await store.handleWsEvent({ type: 'extensions_refreshed', extensions_count: 2 });
    assert.ok(store.getState().loadedPlugins.example);

    store.destroy();
  } finally {
    await srv.close();
  }
});

test('Easy mode Apply banner stages changes and uses automatic policy for blocklist changes', async () => {
  const srv = await startMockServer({ requireAuth: false });
  try {
    const { GardenwallApiClient } = await import('../dist/src/api.js');
    const { AppStore } = await import('../dist/src/state.js');
    const { renderAppHtml } = await import('../dist/src/main.js');

    const api = new GardenwallApiClient({ baseUrl: srv.baseUrl, storage: createMemoryStorage() });
    const store = new AppStore(api);
    await store.refreshAll();

    assert.equal(store.getState().advancedMode, false);
    assert.doesNotMatch(renderAppHtml(store.getState()), /class="apply-banner"/);

    // Stage a config edit in Easy mode
    const nextCfg = structuredClone(store.getState().running.config);
    nextCfg.xdpBlocklist.push('203.0.113.0/24');
    const staged = await store.stageConfig(nextCfg, 'Added blocklist CIDR');
    assert.equal(staged, true);

    const pendingHtml = renderAppHtml(store.getState());
    assert.match(pendingHtml, /class="apply-banner"/);
    assert.match(pendingHtml, /1<\/strong> saved change pending/);
    assert.match(pendingHtml, /data-action="easy-apply"/);
    assert.match(pendingHtml, /data-action="discard-candidate"/);

    // Exercise the same commit path as the Easy mode button.
    const applied = await store.commitCandidate(null);
    assert.equal(applied, true);

    const after = store.getState();
    assert.equal(after.status.revision, 2);
    assert.equal(after.status.has_candidate, false);
    assert.equal(after.status.pending_confirm.remaining_secs, 120);
    assert.match(renderAppHtml(after), /COMMIT-CONFIRM ACTIVE/);
    assert.doesNotMatch(renderAppHtml(after), /class="apply-banner"/);
    const degraded = { ...after, status: { ...after.status, recovery_error: 'Retries <pending>' } };
    assert.match(renderAppHtml(degraded), /Retries &lt;pending&gt;/);
    assert.match(renderAppHtml(degraded), /data-action="confirm-commit" disabled/);
    assert.equal(await store.confirmCommit(), true);

    store.destroy();
  } finally {
    await srv.close();
  }
});

test('Automatic Apply confirms only the requested reconnect revision and preserves rollback on failure', async () => {
  const { AppStore } = await import('../dist/src/state.js');
  const { GardenwallApiClient } = await import('../dist/src/api.js');
  for (const fail of [false, true]) {
    const calls = [];
    const api = new GardenwallApiClient({
      storage: createMemoryStorage(),
      fetchImpl: async (path, options) => {
        calls.push([path, JSON.parse(options.body)]);
        if (path === '/api/v1/commit') {
          return Response.json({
            revision: 8, policy: 'reconnect_and_verify',
            pending_confirm: { revision: 8, remaining_secs: 120 },
          });
        }
        if (fail) return Response.json({ error: 'old connection' }, { status: 400 });
        return Response.json({ confirmed: true, revision: 8 });
      },
    });
    const store = new AppStore(api);
    store.refreshAll = async () => {};
    assert.equal(await store.commitCandidate(), true);
    assert.deepEqual(calls, [
      ['/api/v1/commit', {}],
      ['/api/v1/confirm', { revision: 8, reconnect: true }],
    ]);
    assert.equal(store.getState().toasts.some(t => t.title.includes('confirm pending')), fail);
    store.destroy();
  }
});

test('Structured diff displays typed network changes and the affected TCP port', async () => {
  const { renderStructuredDiff } = await import('../dist/src/components/studio.js');
  const { countPendingChanges } = await import('../dist/src/state.js');
  const diff = {
    has_changes: true,
    changes: [{ kind: 'dns_forwarders' }, { kind: 'dhcp_reservations' }, { kind: 'tcp_input', port: 8080 }],
  };
  const html = renderStructuredDiff(diff);
  assert.match(html, /DNS forwarders/);
  assert.match(html, /DHCP reservations/);
  assert.match(html, /TCP input on port 8080/);
  assert.equal(countPendingChanges(diff), 3);
});
