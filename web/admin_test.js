const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const template = readFileSync(path.join(__dirname, 'templates/admin.html'), 'utf8');
const script = template.match(/<script>([\s\S]*?)<\/script>/)[1];
const baotaServer = { serverNames: ['example.com'], rootPath: '/www/wwwroot/example.com', baotaSiteName: 'example.com', writable: true };
const otherServer = { serverNames: ['other.com'], rootPath: '/var/www/other.com', writable: true };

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
