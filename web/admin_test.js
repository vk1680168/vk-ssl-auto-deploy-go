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
