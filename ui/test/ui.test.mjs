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
    runningPkl: 'amends "schema.pkl"\n// rev 1\n',
    candidate: null,
    candidatePkl: null,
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
        pkl_source: state.runningPkl,
      });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/candidate') {
      return send(200, {
        config: state.candidate,
        pkl_source: state.candidatePkl,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/candidate') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      if (typeof body.pkl_source === 'string' && body.pkl_source.includes('INVALID')) {
        return send(400, { error: 'pklr syntax error: unexpected token' });
      }
      if (body.config && typeof body.config === 'object') {
        state.candidate = body.config;
        state.candidatePkl = `${state.runningPkl}\n// structured update`;
      } else {
        state.candidate = makeSampleConfig({
          xdpBlocklist: ['198.51.100.0/24', '192.0.2.0/24', '203.0.113.0/24'],
        });
        state.candidatePkl = body.pkl_source ?? state.runningPkl;
      }
      state.diff = {
        has_changes: true,
        summary: 'blocklist +1/-0',
        xdp_blocklist: { added: ['203.0.113.0/24'], removed: [] },
      };
      return send(200, {
        config: state.candidate,
        pkl_source: state.candidatePkl,
        diff: state.diff,
      });
    }
    if (req.method === 'DELETE' && url.pathname === '/api/v1/candidate') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      state.candidate = null;
      state.candidatePkl = null;
      state.diff = null;
      return send(200, { discarded: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/diff') {
      return send(200, {
        has_candidate: state.candidate !== null,
        diff: state.diff,
        running_pkl: state.runningPkl,
        candidate_pkl: state.candidatePkl,
        running_artifacts: artifactsFor(state.running),
        candidate_artifacts: state.candidate ? artifactsFor(state.candidate) : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/commit') {
      if (!isAuthed()) return send(401, { error: 'Unauthorized' });
      if (!state.candidate) return send(400, { error: 'No candidate staged' });
      state.revision += 1;
      state.running = state.candidate;
      state.runningPkl = state.candidatePkl ?? state.runningPkl;
      state.candidate = null;
      state.candidatePkl = null;
      state.diff = null;

      const timeout = body.confirm_timeout_secs ? Number(body.confirm_timeout_secs) : null;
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
      () => api.stageCandidate({ pkl_source: 'amends "schema.pkl"' }),
      (err) => err instanceof ApiError && err.status === 401 && err.isUnauthorized,
    );
    assert.equal(unauthorizedCount, 1);

    api.setToken('tok-123');
    assert.equal(storage.getItem('gardenwall_bearer_token'), 'tok-123');

    await assert.rejects(
      () => api.stageCandidate({ pkl_source: 'INVALID' }),
      (err) => err instanceof ApiError && err.status === 400 && err.message.includes('pklr syntax error'),
    );

    const staged = await api.stageCandidate({ pkl_source: 'amends "schema.pkl"\n// valid' });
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
    const store = new AppStore(api);

    await store.refreshAll();
    let st = store.getState();
    assert.equal(st.loading, false);
    assert.equal(st.running.revision, 1);
    assert.equal(st.advancedMode, false);
    assert.match(st.editorSource, /rev 1/);

    // Standard mode hides Config Studio, Packet Simulator, and raw frr.conf/nftables
    const standardOverviewHtml = renderAppHtml(st);
    assert.doesNotMatch(standardOverviewHtml, /data-nav="studio"/);
    assert.match(standardOverviewHtml, /data-action="toggle-changes-drawer"[^>]*>\s*Clean\s*</);
    store.setActiveTab('blocklist');
    assert.doesNotMatch(renderAppHtml(store.getState()), /Interactive Packet Simulator/);

    // Structured UI form staging + Pending Changes drawer Git diff
    const nextCfg = structuredClone(st.running.config);
    nextCfg.xdpBlocklist.push('203.0.113.0/24');
    const okStructured = await store.stageConfig(nextCfg, 'Staged CIDR');
    assert.equal(okStructured, true);
    assert.equal(countPendingChanges(store.getState().diff?.diff ?? null), 1);
    store.setChangesDrawerOpen(true);
    const drawerHtml = renderAppHtml(store.getState());
    assert.match(drawerHtml, /Changes \(1\)/);
    assert.match(drawerHtml, /Git-Style Config Diff/);
    assert.match(drawerHtml, /\+ \/\/ structured update/);
    store.setChangesDrawerOpen(false);

    // Toggle Advanced Mode ON -> reveals Config Studio & Packet Simulator
    store.setAdvancedMode(true);
    assert.match(renderAppHtml(store.getState()), /data-nav="studio"/);
    assert.match(renderAppHtml(store.getState()), /Interactive Packet Simulator/);

    // Stage invalid -> inline studioError
    const failStage = await store.stageCandidate('INVALID');
    assert.equal(failStage, false);
    assert.match(store.getState().studioError, /pklr syntax error/);

    // Stage valid candidate
    const okStage = await store.stageCandidate('amends "schema.pkl"\n// rev 2');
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
