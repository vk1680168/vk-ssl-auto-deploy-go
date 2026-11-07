const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const template = readFileSync(path.join(__dirname, 'templates/admin.html'), 'utf8');
const script = template.match(/<script>([\s\S]*?)<\/script>/)[1];
const baotaServer = { serverNames: ['example.com'], rootPath: '/www/wwwroot/example.com', baotaSiteName: 'example.com', writable: true };
const otherServer = { serverNames: ['other.com'], rootPath: '/var/www/other.com', writable: true };

function certActionFixture(options = {}) {
  const fixture = loadAdmin();
  const { context } = fixture;
  const buttons = [{ disabled: false }, { disabled: false }];
  const state = { requests: [], confirms: [], alerts: [], refreshes: 0, buttons };
  context.document.querySelectorAll = () => buttons;
  context.showConfirm = async (title, message) => { state.confirms.push({ title, message }); return options.confirm !== false; };
  context.showAlert = async (title, message, type) => { state.alerts.push({ title, message, type }); };
  context.addLog = () => {};
  context.loadCertList = async () => { state.refreshes++; };
  context.authenticatedFetch = async (url, request) => {
    state.requests.push({ url, request });
    if (!request) return { json: async () => ({ code: 0, data: { certDir: '/current/certs', nginxConfigured: options.nginx === true } }) };
    return { json: async () => options.result || ({ code: 0, data: {
      operationId: 'operation-id', stats: { success: 1, skipped: 0, failed: 0 }, nginxCheck: 'skipped',
      items: [{ fileName: 'example.com-2', result: 'success', backupId: 'backup-id' }],
    } }) };
  };
  return { ...fixture, state };
}

test('certificate deletion cancel releases the guard without POST', async () => {
  const { context, state } = certActionFixture({ confirm: false });
  await context.deleteLocalCert('example.com-2');
  assert.equal(state.requests.length, 1);
  assert.equal(state.refreshes, 0);
  assert.equal(state.confirms[0].message, '即将删除证书 example.com-2 的同名 .crt、.key、.pem 文件，是否确认删除？');
  assert.ok(state.buttons.every((button) => !button.disabled));
});

test('invalid current certificate directory prevents confirmation and submission', async () => {
  const { context, state } = certActionFixture();
  context.authenticatedFetch = async (url, request) => {
    state.requests.push({ url, request });
    assert.equal(request, undefined);
    return { json: async () => ({ code: 0, data: { certDir: '/invalid', certDirError: '证书目录不可用', nginxConfigured: true } }) };
  };
  await context.restoreLocalCert('backup-id');
  assert.equal(state.requests.length, 1);
  assert.equal(state.confirms.length, 0);
  assert.match(state.alerts[0].message, /证书目录不可用/);
  assert.match(state.alerts[0].message, /操作尚未提交/);
  assert.ok(state.buttons.every((button) => !button.disabled));
});

test('operation history remains visible with a directory error and no restore action', async () => {
  const { context, elements } = loadAdmin();
  context.authenticatedFetch = async () => ({ json: async () => ({ code: 0, data: {
    certDirError: '证书目录不可用：<invalid>', page: 1, pageSize: 20, total: 1,
    items: [{ operationId: 'record-id', batchId: 'batch-id', type: 'delete', sourceIp: '127.0.0.1', time: new Date().toISOString(),
      stats: { success: 1 }, items: [{ fileName: 'a', backupId: 'backup-a', result: 'success', recoverable: false, restoreReason: '证书目录不可用' }] }],
  } }) });
  await context.loadCertOperations(1);
  const html = elements.get('certOperationsBody').innerHTML;
  assert.match(html, /历史记录仍可查询/);
  assert.match(html, /record-id/);
  assert.match(html, /&lt;invalid&gt;/);
  assert.doesNotMatch(html, /<invalid>|data-backup-id=/);
});

test('certificate action guards both the confirmation and pending request', async () => {
  const { context, state } = certActionFixture();
  let confirmResolve;
  context.showConfirm = () => new Promise((resolve) => { confirmResolve = resolve; });
  const originalFetch = context.authenticatedFetch;
  let requestResolve;
  context.authenticatedFetch = (url, request) => request
    ? new Promise((resolve) => { state.requests.push({ url, request }); requestResolve = resolve; })
    : originalFetch(url, request);
  const first = context.deleteLocalCert('example.com-2');
  await new Promise(setImmediate);
  assert.ok(state.buttons.every((button) => button.disabled));
  await context.deleteLocalCert('example.com-2');
  assert.equal(state.requests.length, 1);
  confirmResolve(true);
  await new Promise(setImmediate);
  await context.deleteExpiredCerts();
  assert.equal(state.requests.length, 2);
  assert.deepEqual(JSON.parse(state.requests[1].request.body), { fileName: 'example.com-2' });
  requestResolve({ json: async () => ({ code: 0, data: { operationId: 'id', stats: { success: 1 }, items: [] } }) });
  await first;
  assert.equal(state.refreshes, 1);
  assert.ok(state.buttons.every((button) => !button.disabled));
});

test('expired cleanup ignores the current search and explains one batch test', async () => {
  const { context, state } = certActionFixture({ nginx: true });
  context.document.getElementById('certSearch').value = 'only-one-domain';
  await context.deleteExpiredCerts();
  const request = state.requests.at(-1);
  assert.equal(request.url, '/admin/api/cert/delete-expired');
  assert.deepEqual(JSON.parse(request.request.body), {});
  assert.match(state.confirms[0].message, /全部本地已过期证书/);
  assert.match(state.confirms[0].message, /不受当前搜索条件影响/);
  assert.match(state.confirms[0].message, /执行一次 nginx -t/);
  assert.equal(context.document.getElementById('certSearch').value, 'only-one-domain');
});

test('batch rollback details are shown as failure, including incomplete recovery', async () => {
  const { context, state } = certActionFixture({ result: { code: 5001, data: {
    operationId: 'batch', stats: { success: 0, skipped: 1, failed: 2 }, nginxCheck: 'failed', nginxOutput: 'cannot load certificate',
    items: [
      { fileName: 'a', result: 'failed', reason: 'Nginx 检测失败', rollback: 'restored' },
      { fileName: 'b', result: 'failed', rollback: 'failed', rollbackError: 'permission denied' },
      { fileName: 'c', result: 'skipped', reason: '证书尚未过期' },
    ],
  } } });
  await context.deleteExpiredCerts();
  assert.equal(state.alerts[0].type, 'error');
  assert.equal(state.alerts[0].title, '操作未成功');
  assert.match(state.alerts[0].message, /成功 0，跳过 1，失败 2/);
  assert.match(state.alerts[0].message, /已恢复操作前状态/);
  assert.match(state.alerts[0].message, /回滚失败：permission denied/);
  assert.match(state.alerts[0].message, /cannot load certificate/);
});

test('restore confirmation shows the saved current destination and sends backup ID', async () => {
  const { context, state } = certActionFixture();
  await context.restoreLocalCert('backup-id');
  assert.match(state.confirms[0].message, /恢复到：\/current\/certs/);
  assert.match(state.confirms[0].message, /拒绝覆盖/);
  assert.match(state.confirms[0].message, /不自动部署或重载/);
  assert.deepEqual(JSON.parse(state.requests.at(-1).request.body), { backupId: 'backup-id' });
});

test('lost mutation response is not retried and directs the user to persistent records', async () => {
  const { context, state } = certActionFixture();
  const originalFetch = context.authenticatedFetch;
  let posts = 0;
  context.authenticatedFetch = (url, request) => {
    if (!request) return originalFetch(url, request);
    posts++;
    throw new Error('network disconnected');
  };
  await context.deleteLocalCert('example.com');
  assert.equal(posts, 1);
  assert.match(state.alerts[0].message, /请求结果无法确认/);
  assert.match(state.alerts[0].message, /证书操作记录/);
  assert.equal(state.refreshes, 1);
  assert.ok(state.buttons.every((button) => !button.disabled));
});

test('certificate reload retains filtering and expires a certificate with zero remaining days', async () => {
  const { context, elements } = loadAdmin();
  context.addLog = () => {};
  const cert = { fileName: 'expired', domain: 'expired.example.com', remainingDays: 0, status: 'expired', notAfter: new Date().toISOString() };
  context.authenticatedFetch = async () => ({ json: async () => ({ code: 0, autoRenewalExpireTimeAvailable: true, data: [cert, { ...cert, fileName: 'other', domain: 'other.example.com' }] }) });
  context.document.getElementById('certSearch').value = 'expired';
  await context.loadCertList();
  const html = elements.get('certListContainer').innerHTML;
  assert.match(html, /已过期/);
  assert.doesNotMatch(html, /即将过期|other.example.com/);
  assert.match(html, />下载<\/button>.*>删除<\/button>/);
  assert.equal(elements.get('certSearch').value, 'expired');
});

test('certificate action attributes do not execute file names as JavaScript', () => {
  const { context, elements } = loadAdmin();
  context.renderCerts([{ fileName: 'bad\'"><img src=x onerror=alert(1)>', domain: 'example.com', remainingDays: 1, status: 'warning' }]);
  const html = elements.get('certListContainer').innerHTML;
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /data-file-name="bad&#39;&quot;&gt;&lt;img/);
  assert.match(html, /deleteLocalCert\(this.dataset.fileName\)/);
});

test('operation records expose per-certificate restore and escape diagnostics', async () => {
  const { context, elements } = loadAdmin();
  context.authenticatedFetch = async () => ({ json: async () => ({ code: 0, data: {
    page: 2, pageSize: 20, total: 41, items: [{
      operationId: 'op', batchId: 'batch', time: new Date().toISOString(), type: 'delete_expired', phase: 'abnormal', sourceIp: '127.0.0.1',
      nginxCheck: 'failed', nginxOutput: '<img src=x onerror=alert(1)>', stats: { success: 0, failed: 2 }, items: [
        { fileName: 'a', result: 'failed', backupId: 'backup-a', recoverable: true },
        { fileName: 'b', result: 'failed', backupId: 'backup-b', recoverable: false, restoreReason: '同名文件冲突' },
      ],
    }],
  } }) });
  await context.loadCertOperations(2);
  const html = elements.get('certOperationsBody').innerHTML;
  assert.match(html, /data-backup-id="backup-a"/);
  assert.doesNotMatch(html, /data-backup-id="backup-b"/);
  assert.doesNotMatch(html, /恢复状态|同名文件冲突/);
  assert.match(html, /异常操作/);
  assert.doesNotMatch(html, /<img/);
  assert.equal(elements.get('certOperationsPageLabel').textContent, '2 / 3');
  assert.equal(elements.get('certOperationsPrev').disabled, false);
  assert.equal(elements.get('certOperationsNext').disabled, false);
});

test('deletion records hide restoration status and do not offer restore after completion', async () => {
  const { context, elements } = loadAdmin();
  context.authenticatedFetch = async () => ({ json: async () => ({ code: 0, data: {
    page: 1, pageSize: 20, total: 1, items: [{
      operationId: 'deleted-op', type: 'delete', phase: 'completed', success: true,
      stats: { success: 1, skipped: 0, failed: 0 }, items: [
        { fileName: 'aa.vk520.cc', result: 'success', backupId: 'backup-a', recoverable: false, restored: true, restoreReason: '已恢复' },
      ],
    }],
  } }) });
  await context.loadCertOperations(1);
  const html = elements.get('certOperationsBody').innerHTML;
  assert.match(html, /删除证书/);
  assert.match(html, /aa\.vk520\.cc/);
  assert.doesNotMatch(html, /恢复状态|已恢复|同名文件冲突|不可恢复|data-backup-id=|<h3>恢复证书/);
  assert.equal(elements.get('certOperationsTotal').textContent, '共 1 条记录');
});

function loadAdmin() {
  const elements = new Map();
  const context = vm.createContext({
    document: {
      addEventListener() {},
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, { innerHTML: '', addEventListener() {} });
        return elements.get(id);
      },
      createElement() {
        return {
          textContent: '',
          get innerHTML() {
            return String(this.textContent).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
          },
        };
      },
    },
    window: { addEventListener() {} },
  });
  vm.runInContext(script, context, { filename: 'admin.html' });
  return { context, elements };
}

const scenarios = [
  { name: 'confirmed environment and all default sites recognized', data: { baotaDetected: true, baotaMappingSafe: true, matched: [baotaServer] }, checked: true },
  { name: 'wwwroot alone is insufficient', data: { baotaDetected: false, matched: [baotaServer] }, checked: false },
  { name: 'legacy response without environment metadata', data: { matched: [baotaServer] }, checked: false },
  { name: 'missing conflict check', data: { baotaDetected: true, matched: [baotaServer] }, checked: false },
  { name: 'unselected site mapping conflict', data: { baotaDetected: true, baotaMappingSafe: false, matched: [baotaServer] }, checked: false },
  { name: 'missing site metadata', data: { baotaDetected: true, baotaMappingSafe: true, matched: [{ ...baotaServer, baotaSiteName: undefined }] }, checked: false },
  { name: 'empty site metadata', data: { baotaDetected: true, baotaMappingSafe: true, matched: [{ ...baotaServer, baotaSiteName: '' }] }, checked: false },
  { name: 'mixed default sites', data: { baotaDetected: true, baotaMappingSafe: true, matched: [baotaServer, otherServer] }, checked: false },
  { name: 'no default selected sites', data: { baotaDetected: true, baotaMappingSafe: true, partialMatched: [baotaServer] }, checked: false },
  {
    name: 'unselected other sites do not prevent default enablement',
    data: { baotaDetected: true, baotaMappingSafe: true, matched: [baotaServer], partialMatched: [otherServer], unmatched: [otherServer] },
    checked: true,
  },
];

for (const scenario of scenarios) {
  test(scenario.name, () => {
    const { context, elements } = loadAdmin();
    context.renderDeployServers(scenario.data);
    const html = elements.get('deployModalBody').innerHTML;
    const input = html.match(/<input[^>]*id="baotaMappingSwitch"[^>]*>/);
    assert.ok(input, 'mapping switch should remain visible');
    assert.equal(/\schecked(?:\s|>)/.test(input[0]), scenario.checked);
    assert.doesNotMatch(input[0], /disabled/);
    if (scenario.data.baotaDetected) {
      assert.ok(html.includes('已检测到宝塔环境'));
    } else {
      assert.doesNotMatch(html, /未确认宝塔环境/);
    }
  });
}

test('detection tooltip escapes server messages', () => {
  const { context, elements } = loadAdmin();
  context.renderDeployServers({ baotaDetected: true, matched: [baotaServer], baotaDetectMessage: '"><img src=x onerror=alert(1)>' });
  const html = elements.get('deployModalBody').innerHTML;
  assert.doesNotMatch(html, /<img/);
  assert.ok(html.includes('&quot;&gt;&lt;img'));
});

test('mapping conflict is visible and escaped', () => {
  const { context, elements } = loadAdmin();
  context.renderDeployServers({
    baotaDetected: true,
    baotaMappingSafe: false,
    matched: [baotaServer],
    baotaMappingMessage: '映射冲突：<img src=x onerror=alert(1)>',
  });
  const html = elements.get('deployModalBody').innerHTML;
  assert.ok(html.includes('映射冲突：&lt;img'));
  assert.doesNotMatch(html, /<img/);
});

for (const detected of [true, false]) {
  test(`manual override is preserved and submitted when detection is ${detected}`, async () => {
    const { context, elements } = loadAdmin();
    context.renderDeployServers({ baotaDetected: detected, baotaMappingSafe: true, matched: [baotaServer], partialMatched: [otherServer] });
    vm.runInContext("currentDeployFileName = 'example.com';", context);
    const originalHTML = elements.get('deployModalBody').innerHTML;
    const mappingSwitch = context.document.getElementById('baotaMappingSwitch');
    mappingSwitch.checked = !detected;

    const partialCheckbox = { checked: false, dataset: { server: JSON.stringify(otherServer) } };
    context.document.querySelectorAll = (selector) => {
      if (selector === '#partialMatchedList .deploy-server-select') return [partialCheckbox];
      return [{ checked: true, dataset: { server: JSON.stringify(baotaServer) } }, partialCheckbox].filter((checkbox) => checkbox.checked);
    };
    context.selectAllPartialServers();
    assert.equal(partialCheckbox.checked, true);
    assert.equal(mappingSwitch.checked, !detected);
    assert.equal(elements.get('deployModalBody').innerHTML, originalHTML);

    let request;
    context.showConfirm = async () => true;
    context.showAlert = () => {};
    context.addLog = () => {};
    context.authenticatedFetch = async (url, options) => {
      request = { url, body: JSON.parse(options.body) };
      return { json: async () => ({ code: 500, msg: 'test response' }) };
    };
    await context.executeDeployToNginx();
    assert.equal(request.url, '/admin/api/nginx/deploy-ssl');
    assert.equal(request.body.baotaMapping, !detected);
    assert.equal(request.body.servers.length, 2);
  });
}

function downloadFixture(chunks, total, fail = false) {
  let index = 0;
  const state = { canceled: false, released: false };
  return {
    state,
    headers: { get(name) { return name === 'Content-Length' ? String(total || '') : null; } },
    body: { getReader() { return {
      async read() { if (fail) throw new Error('network failed'); return index < chunks.length ? { value: new Uint8Array(chunks[index++]), done: false } : { done: true }; },
      async cancel() { state.canceled = true; },
      releaseLock() { state.released = true; },
    }; } },
  };
}

function certDownloadFixture(responses) {
  const { context } = loadAdmin();
  const state = { requests: [], alerts: [], logs: [], downloads: 0, refreshes: 0, authPrompts: 0 };
  context.getStoredPassword = () => 'secret';
  context.clearPassword = () => {};
  context.showPasswordModal = () => { state.authPrompts++; };
  context.addLog = (message, type) => { state.logs.push({ message, type }); };
  context.showAlert = (title, message) => { state.alerts.push({ title, message }); };
  context.loadCertList = async () => { state.refreshes++; };
  context.Blob = Blob;
  context.window.URL = { createObjectURL: () => 'blob:certificate', revokeObjectURL() {} };
  context.document.body = { appendChild() {}, removeChild() {} };
  context.document.createElement = () => ({ click() { state.downloads++; } });
  context.fetch = async (url, request) => {
    state.requests.push({ url, request });
    const response = responses.shift();
    if (response instanceof Error) throw response;
    assert.ok(response, 'unexpected retry');
    return response;
  };
  return { context, state };
}

function certDownloadFailure(status = 400, repairable = true, msg = '证书文件不完整或无法读取: example.com.key', repairToken = 'initial-file-state') {
  return { ok: false, status, json: async () => ({ repairable, msg, repairToken }) };
}

test('certificate download repairs the target once and saves the returned ZIP', async () => {
  const { context, state } = certDownloadFixture([
    certDownloadFailure(),
    { ...downloadFixture([[1, 2]], 2), ok: true, status: 200 },
  ]);
  await context.downloadCert('example.com');
  assert.deepEqual(state.requests.map(({ request }) => request.method), ['GET', 'POST']);
  assert.ok(state.requests.every(({ url, request }) => url === '/admin/api/cert/download/example.com' && request.headers['X-Password'] === 'secret'));
  assert.equal(state.requests[0].request.headers['X-Cert-Repair-Token'], undefined);
  assert.equal(state.requests[1].request.headers['X-Cert-Repair-Token'], 'initial-file-state');
  assert.equal(state.downloads, 1);
  assert.equal(state.refreshes, 1);
  assert.equal(state.alerts.length, 0);
  assert.ok(state.logs.some(({ message }) => message.includes('重新拉取')));
});

test('healthy certificate downloads without repair or refreshing the list', async () => {
  const { context, state } = certDownloadFixture([{ ...downloadFixture([[1]], 1), ok: true, status: 200 }]);
  await context.downloadCert('example.com');
  assert.equal(state.requests.length, 1);
  assert.equal(state.downloads, 1);
  assert.equal(state.refreshes, 0);
});

test('repair failure is reported without further retry, even if marked repairable', async () => {
  const { context, state } = certDownloadFixture([certDownloadFailure(), certDownloadFailure(400, true, '自动重新拉取失败: 远端未找到对应证书')]);
  await context.downloadCert('example.com');
  assert.equal(state.requests.length, 2);
  assert.equal(state.downloads, 0);
  assert.equal(state.alerts.length, 1);
  assert.match(state.alerts[0].message, /远端未找到/);
});

for (const scenario of [
  { name: 'unauthorized', responses: [certDownloadFailure(401)], authPrompts: 1 },
  { name: 'server failure', responses: [certDownloadFailure(500, false)] },
  { name: 'network failure', responses: [new Error('network failed')] },
  { name: 'truncated ZIP', responses: [{ ...downloadFixture([[1]], 2), ok: true, status: 200 }] },
  { name: 'unauthorized repair', responses: [certDownloadFailure(), certDownloadFailure(401)], authPrompts: 1 },
  { name: 'missing repair state', responses: [certDownloadFailure(400, true, 'missing state', '')] },
  { name: 'changed repair state', responses: [certDownloadFailure(), certDownloadFailure(409, false, '证书文件或保存目录已变更')] },
]) {
  test('certificate download does not repair unrelated failure: ' + scenario.name, async () => {
    const expectedRequests = scenario.responses.length;
    const { context, state } = certDownloadFixture([...scenario.responses]);
    await context.downloadCert('example.com');
    assert.equal(state.requests.length, expectedRequests);
    assert.equal(state.downloads, 0);
    assert.equal(state.authPrompts, scenario.authPrompts || 0);
  });
}

test('pending certificate download prevents duplicate requests and releases its guard after failure', async () => {
  const { context, state } = certDownloadFixture([certDownloadFailure(500, false)]);
  const fetch = context.fetch;
  let resolve;
  context.fetch = () => new Promise((done) => { resolve = done; });
  const first = context.downloadCert('example.com');
  const pendingResolve = resolve;
  await context.downloadCert('example.com');
  assert.equal(resolve, pendingResolve);
  resolve(certDownloadFailure(500, false));
  await first;
  context.fetch = fetch;
  await context.downloadCert('example.com');
  assert.equal(state.requests.length, 1);
});

test('ZIP download reports real bytes and completes after the stream', async () => {
  const { context } = loadAdmin();
  context.Blob = Blob;
  const updates = [];
  const fixture = downloadFixture([[1, 2], [3, 4]], 4);
  const blob = await context.readDownloadBlob(fixture, (...args) => updates.push(args));
  assert.equal(blob.size, 4);
  assert.deepEqual(updates, [[0, 4, false], [2, 4, false], [4, 4, false], [4, 4, true]]);
  assert.equal(fixture.state.released, true);
});

test('ZIP unknown size never invents a total', async () => {
  const { context } = loadAdmin();
  context.Blob = Blob;
  const updates = [];
  await context.readDownloadBlob(downloadFixture([[1, 2]], 0), (...args) => updates.push(args));
  assert.ok(updates.every((update) => update[1] === 0));
  assert.deepEqual(updates.at(-1), [2, 0, true]);
});

for (const scenario of [{ total: 9, fail: false }, { total: 2, fail: true }]) {
  test('ZIP failed transfer does not report completion: ' + JSON.stringify(scenario), async () => {
    const { context } = loadAdmin();
    context.Blob = Blob;
    const fixture = downloadFixture([[1, 2]], scenario.total, scenario.fail);
    const updates = [];
    await assert.rejects(context.readDownloadBlob(fixture, (...args) => updates.push(args)));
    assert.ok(updates.every((update) => !update[2]));
    assert.equal(fixture.state.released, true);
    assert.equal(fixture.state.canceled, true);
  });
}

function updateDialogFixture() {
  const { context, elements } = loadAdmin();
  context.setInterval = () => 1;
  context.clearInterval = () => {};
  context.addLog = () => {};
  for (const id of ['customDialog', 'dialogTitleText', 'dialogMessage', 'dialogButtons', 'dialogIcon']) {
    context.document.getElementById(id);
    elements.get(id).classList = { add() {}, remove() {} };
    elements.get(id).replaceChildren = (...children) => { elements.get(id).children = children; };
  }
  vm.runInContext("systemUpdateInfo = { latestVersion: '9.9.9' }", context);
  let state = { taskId: 'job', phase: 'restarting', message: 'restarting' };
  let version = '8.8.8';
  context.authenticatedFetch = async (url) => ({ json: async () => url.endsWith('/state') ? { code: 0, data: { hasState: true, state } } : { code: 0, data: { version } } });
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  return { context, elements, tick, setState(value) { state = value; }, setVersion(value) { version = value; } };
}

test('upgrade requires this job done and the expected running version', async () => {
  const f = updateDialogFixture();
  f.context.showUpdateProgressDialog('starting', 'job');
  await f.tick();
  const controller = vm.runInContext('systemUpdateDialogController', f.context);
  controller.markDisconnected();
  controller.markReconnected();
  await f.tick();
  assert.notEqual(f.elements.get('dialogTitleText').textContent, '更新成功');
  f.setState({ taskId: 'stale-job', phase: 'done' });
  f.setVersion('9.9.9');
  controller.markReconnected();
  await f.tick();
  assert.notEqual(f.elements.get('dialogTitleText').textContent, '更新成功');
  f.setState({ taskId: 'job', phase: 'done' });
  f.setVersion('8.8.8');
  controller.markReconnected();
  await f.tick();
  assert.notEqual(f.elements.get('dialogTitleText').textContent, '更新成功');
  f.setVersion('9.9.9');
  controller.markReconnected();
  await f.tick();
  assert.equal(f.elements.get('dialogTitleText').textContent, '更新成功');
});

test('rollback is a visible failure with a close action', async () => {
  const f = updateDialogFixture();
  f.setState({ taskId: 'job', phase: 'error', message: '已恢复旧程序' });
  f.context.showUpdateProgressDialog('starting', 'job');
  await f.tick();
  assert.equal(f.elements.get('dialogTitleText').textContent, '更新失败');
  assert.ok(f.elements.get('dialogMessage').textContent.includes('已恢复旧程序'));
  assert.equal(f.elements.get('dialogButtons').children[0].textContent, '关闭');
});

function legacyUpdateFixture() {
  const f = loadAdmin();
  for (const id of ['systemUpdateBtn', 'systemUpdateBtnLabel', 'systemUpdateDot', 'currentVersionText']) {
    f.context.document.getElementById(id).style = {};
  }
  f.context.addLog = () => {};
  f.alerts = [];
  f.context.showAlert = (...args) => f.alerts.push(args);
  f.context.showUpdateProgressDialog = () => assert.fail('reinstall must not open progress');
  return f;
}

test('legacy check explains reinstall without submitting or asking to upgrade', async () => {
  const f = legacyUpdateFixture();
  let requests = 0;
  f.context.authenticatedFetch = async () => {
    requests++;
    return { json: async () => ({ code: 0, data: { currentVersion: '2.6.0', hasUpdate: false, requiresReinstall: true, reinstallMessage: '请手动卸载旧程序后重新安装' } }) };
  };
  f.context.showConfirm = () => assert.fail('reinstall must not ask to upgrade');
  await f.context.checkSystemUpdate();
  assert.equal(f.elements.get('systemUpdateBtnLabel').textContent, '需手动重装');
  assert.equal(f.elements.get('systemUpdateBtn').disabled, false);
  await f.context.executeSystemUpdate();
  assert.equal(requests, 1);
  assert.equal(f.alerts[0][0], '需手动重装');
  assert.ok(f.alerts[0][1].includes('手动卸载'));
});

test('execute rejection 4003 replaces stale update information with reinstall guidance', async () => {
  const f = legacyUpdateFixture();
  f.context.showConfirm = async () => true;
  let requests = 0;
  f.context.authenticatedFetch = async () => {
    requests++;
    return { json: async () => ({ code: 4003, msg: '请手动卸载旧程序后重新安装' }) };
  };
  await f.context.executeSystemUpdate();
  assert.equal(f.elements.get('systemUpdateBtnLabel').textContent, '需手动重装');
  await f.context.executeSystemUpdate();
  assert.equal(requests, 1);
  assert.equal(f.alerts.length, 2);
});
