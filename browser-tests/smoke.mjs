import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { chromium } from 'playwright';

const normalBase = process.env.LSG_URL_NORMAL;
const demoBase = process.env.LSG_URL_DEMO;
const tlsBase = process.env.LSG_URL_TLS;
const routingBase = process.env.LSG_URL_ROUTING;
const testUsername = process.env.LSG_BROWSER_TEST_USERNAME;
const testPassword = process.env.LSG_BROWSER_TEST_PASSWORD;
let activePassword = testPassword;
assert.ok(normalBase, 'LSG_URL_NORMAL должен указывать на локальный обычный режим');
assert.ok(demoBase, 'LSG_URL_DEMO должен указывать на локальный demo-режим');
assert.ok(tlsBase, 'LSG_URL_TLS должен указывать на локальный HTTPS режим');
assert.ok(routingBase, 'LSG_URL_ROUTING должен указывать на локальный READ-ONLY runtime');
assert.ok(testUsername, 'Нужна синтетическая учётная запись браузерного теста');
assert.ok(testPassword, 'Нужен синтетический пароль браузерного теста');
for (const value of [normalBase, demoBase]) {
  const url = new URL(value);
  assert.equal(url.protocol, 'http:');
  assert.equal(url.hostname, '127.0.0.1', 'браузерные тесты работают только с loopback');
}
assert.equal(new URL(tlsBase).protocol, 'https:');
assert.equal(new URL(tlsBase).hostname, '127.0.0.1');
assert.equal(new URL(routingBase).protocol, 'http:');
assert.equal(new URL(routingBase).hostname, '127.0.0.1');

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const evidence = path.join(root, 'docs', 'evidence');
await mkdir(evidence, { recursive: true });
// CI targets only ephemeral loopback servers. Ignore workstation proxy settings
// so local Host/Origin tests exercise the application directly.
const browser = await chromium.launch({
  headless: process.env.CI === 'true',
  args: ['--no-proxy-server'],
});
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const tlsContext = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  ignoreHTTPSErrors: true,
});
const cspViolations = [];
const externalRequests = [];
await context.addInitScript(() => {
  addEventListener('securitypolicyviolation', event => {
    const list = window.__lsgCspViolations || (window.__lsgCspViolations = []);
    list.push(`${event.violatedDirective}: ${event.blockedURI}`);
  });
});
context.on('request', request => {
  if (new URL(request.url()).origin !== new URL(normalBase).origin &&
      new URL(request.url()).origin !== new URL(demoBase).origin) {
    externalRequests.push(request.url());
  }
});
tlsContext.addInitScript(() => {
  addEventListener('securitypolicyviolation', event => {
    const list = window.__lsgCspViolations || (window.__lsgCspViolations = []);
    list.push(`${event.violatedDirective}: ${event.blockedURI}`);
  });
});
tlsContext.on('request', request => {
  if (new URL(request.url()).origin !== new URL(tlsBase).origin) {
    externalRequests.push(request.url());
  }
});

async function noHorizontalOverflow(page, label) {
  const widths = await page.evaluate(() => ({
    client: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
    offenders: [...document.querySelectorAll('body *')].flatMap(element => {
      const rect = element.getBoundingClientRect();
      return rect.right > document.documentElement.clientWidth + 1 || rect.left < -1
        ? [{ tag: element.tagName, id: element.id, className: String(element.className).slice(0, 100), text: element.textContent?.trim().slice(0, 80), parent: String(element.parentElement?.className).slice(0, 80), left: Math.round(rect.left), right: Math.round(rect.right) }]
        : [];
    }).slice(0, 8),
  }));
  assert.ok(widths.document <= widths.client, `${label}: горизонтальная прокрутка страницы ${JSON.stringify(widths)}`);
}

async function take(page, name) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await page.screenshot({ path: path.join(evidence, name) });
      return;
    } catch (error) {
      lastError = error;
      if (attempt < 2) await page.waitForTimeout(150);
    }
  }
  throw lastError;
}

function syntheticNetworkSnapshot() {
  const address = (family, value, prefix_length) => ({
    family, address: value, prefix_length, scope: 'universe', flags: [], raw_flags: 0,
    opaque_attributes: [],
  });
  const statistics = {
    rx_bytes: 5_000_000_123, tx_bytes: 6_000_000_456,
    rx_packets: 9_000_000_001, tx_packets: 10,
    rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0, source_width_bits: 64,
  };
  const base = (ifindex, name, kind) => ({
    ifindex, name, alias: `synthetic ${name}`, kind, kernel_kind: kind,
    administrative_state: 'up', operational_state: 'up', carrier: true,
    mac_address: '02:00:00:00:00:01', mtu: 1500,
    master_ifindex: null, master_name: null, parent_ifindex: null, parent_name: null,
    vlan_id: null, vlan_protocol: null, bridge_membership: null, bond_mode: null,
    addresses: [], statistics, opaque_attributes: [],
  });
  const physical = base(2, 'eth-fixture', 'physical_ethernet');
  physical.addresses = [address('ipv4', '192.0.2.10', 24), address('ipv6', '2001:db8::10', 64)];
  const vlan = base(42, 'vlan-fixture', 'vlan');
  vlan.parent_ifindex = 2;
  vlan.parent_name = physical.name;
  vlan.vlan_id = 42;
  vlan.vlan_protocol = '802.1Q';
  vlan.addresses = [address('ipv4', '198.51.100.42', 24)];
  vlan.opaque_attributes = [{ scope: 'link', kind: 65000, order: 4, encoded_hex: '0800e8fd01020304' }];
  const bridge = base(70, 'bridge-fixture', 'bridge');
  const tunnel = base(90, 'wg-fixture', 'wireguard');
  tunnel.master_ifindex = 70;
  tunnel.master_name = bridge.name;
  tunnel.bridge_membership = bridge.name;
  tunnel.addresses = [address('ipv6', '2001:db8:1::90', 64)];
  return {
    kind: 'interfaces',
    snapshot: {
      snapshot_id: 'fixture-0031-001', timestamp_utc: '2026-12-20T12:00:00.000000000Z',
      namespace: null, source: 'test_fixture', state: 'complete', stale: false,
      capabilities: [], error: null,
      diagnostics: {
        requests_sent: 0, datagrams_received: 0, bytes_received: 0, messages_received: 0,
        newlink_received: 0, newaddr_received: 0, decode_success: 0, decode_errors: 0,
        unknown_attributes: 0, filtered_records: 0, domain_records: 0, ipc_records: 0,
        api_records: 0, orphan_address_records: 0, dump_done: 0, dump_interrupted: 0,
        truncated_messages: 0, sequence_mismatch: 0, kernel_errors: 0,
        messages_without_multi: 0, raw_bytes_captured: 0, raw_capture_complete: false,
        consistency_attempts: 0,
      },
    },
    interfaces: [
      { ...base(1, 'lo-fixture', 'loopback'), addresses: [address('ipv4', '127.0.0.1', 8), address('ipv6', '::1', 128)] },
      physical, vlan, bridge, tunnel,
    ],
    orphan_addresses: [],
  };
}

async function ensureLogin(page, base, username = testUsername, password = activePassword) {
  await page.goto(base, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() =>
    Boolean(document.querySelector('#login-username') || document.querySelector('.identity-indicator')),
  );
  if (await page.locator('#login-username').count()) {
    await page.locator('#login-username').fill(username);
    await page.locator('#login-password').fill(password);
    await page.getByRole('button', { name: 'Войти' }).click();
    await page.locator('.identity-indicator').waitFor();
  } else {
    await page.locator('.identity-indicator').waitFor();
  }
}

try {
  const page = await context.newPage();
  const pageErrors = [];
  let showSyntheticNetwork = false;
  let failNetworkRequest = false;
  await page.route(`${normalBase}/api/v1/network/interfaces`, async route => {
    if (failNetworkRequest) {
      await route.abort();
    } else if (showSyntheticNetwork) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(syntheticNetworkSnapshot()),
      });
    } else {
      await route.continue();
    }
  });
  page.on('pageerror', error => pageErrors.push(error.message));
  page.on('console', message => {
    // Chromium reports expected HTTP status responses from the UI as console
    // errors: anonymous /auth/me (401) and disabled local discovery (503).
    const expectedAnonymousAuth =
      message.type() === 'error' &&
      /^Failed to load resource: the server responded with a status of 401\b/.test(message.text());
    const expectedDisabledSource =
      message.type() === 'error' &&
      /^Failed to load resource: the server responded with a status of 503\b/.test(message.text());
    const expectedDiscoveryTransportFailure =
      failNetworkRequest && message.type() === 'error' &&
      /^Failed to load resource: net::ERR_FAILED/.test(message.text());
    if (message.type() === 'error' && !expectedAnonymousAuth && !expectedDisabledSource &&
        !expectedDiscoveryTransportFailure) {
      pageErrors.push(message.text());
    }
  });

  // До входа все защищённые API отклоняются; setup-status и health доступны.
  await page.goto(normalBase, { waitUntil: 'domcontentloaded' });
  await page.locator('#login-username').waitFor();
  await take(page, 'task002-login-1440x900.png');
  assert.equal((await page.request.get(`${normalBase}/api/v1/firewall/rules`)).status(), 401);
  assert.equal((await page.request.get(`${normalBase}/api/v1/metrics`)).status(), 401);
  assert.equal((await (await page.request.get(`${normalBase}/api/v1/auth/setup-status`)).json()).initialized, true);
  await page.locator('#login-username').fill(testUsername);
  await page.locator('#login-password').fill(testPassword);
  await page.getByRole('button', { name: 'Войти' }).click();
  await page.locator('.identity-indicator').waitFor();
  assert.equal(
    (await page.request.post(`${normalBase}/api/v1/auth/logout`, {
      data: {},
      headers: { origin: normalBase },
    })).status(),
    403,
    'Запись без CSRF-токена должна быть отклонена',
  );

  // Обычный режим: состояния процесса доступны, сетевой источник явно отключён.
  assert.equal(await page.locator('.demo-badge').count(), 0);
  await page.getByText('Интерфейсы показываются только при явном включении LOCAL READ-ONLY.', { exact: false }).waitFor();
  const disabledInterfaces = await page.request.get(`${normalBase}/api/v1/network/interfaces`);
  assert.equal(disabledInterfaces.status(), 503);
  assert.equal((await disabledInterfaces.json()).code, 'source_disabled');
  const disabledRoutes = await page.request.get(`${normalBase}/api/v1/network/routing/routes`);
  assert.equal(disabledRoutes.status(), 503);
  assert.equal((await disabledRoutes.json()).state, 'disabled');
  const disabledFirewall = await page.request.get(`${normalBase}/api/v1/firewall/discovery`);
  assert.equal(disabledFirewall.status(), 503);
  assert.equal((await disabledFirewall.json()).code, 'netfilter_discovery_disabled');
  const disabledConntrack = await page.request.get(`${normalBase}/api/v1/network/conntrack`);
  assert.equal(disabledConntrack.status(), 503);
  assert.equal((await disabledConntrack.json()).code, 'conntrack_discovery_disabled');
  await page.goto(`${normalBase}/diagnostics/conntrack`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Conntrack' }).waitFor();
  await page.getByRole('alert').getByText('Conntrack недоступен', { exact: true }).waitFor();
  assert.equal(await page.locator('.demo-badge').count(), 0, 'disabled conntrack must not fall back to DEMO');
  await page.goto(`${normalBase}/firewall/discovery`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Read-only Discovery' }).waitFor();
  await page.getByRole('alert').getByText('Источник Netfilter недоступен', { exact: true }).waitFor();
  assert.equal(await page.locator('.demo-badge').count(), 0, 'disabled nft source must not fall back to DEMO');
  await take(page, 'firewall-discovery-disabled-1440x900.png');
  await noHorizontalOverflow(page, 'disabled firewall discovery 1440x900');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${normalBase}/firewall/discovery`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('alert').getByText('Источник Netfilter недоступен', { exact: true }).waitFor();
  await take(page, 'firewall-discovery-disabled-390x844.png');
  await noHorizontalOverflow(page, 'disabled firewall discovery 390x844');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${normalBase}/diagnostics/routes`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('alert').getByText(/Чтение маршрутизации отключено/).waitFor();
  assert.equal(await page.locator('.demo-badge').count(), 0, 'ошибка live source не переключает обычный режим в demo');
  await page.getByText('LOCAL READ-ONLY выключен', { exact: false }).waitFor();
  const normalHealth = await page.request.get(`${normalBase}/healthz`);
  assert.equal(normalHealth.status(), 200);
  assert.equal((await normalHealth.json()).status, 'ok');
  const normalRulesResponse = await page.request.get(`${normalBase}/api/v1/firewall/rules`);
  const normalRules = await normalRulesResponse.json();
  assert.equal(normalRulesResponse.status(), 200);
  assert.equal(normalRules.state, 'source_disabled');
  assert.deepEqual(normalRules.rules, []);
  const monitorSnapshotResponse = await page.request.get(`${normalBase}/api/v1/monitoring`);
  assert.equal(monitorSnapshotResponse.status(), 200);
  const monitorSnapshot = await monitorSnapshotResponse.json();
  assert.equal(monitorSnapshot.sample_interval_ms, 5000);
  assert.equal(monitorSnapshot.stale, false);
  const metricsResponse = await page.request.get(`${normalBase}/api/v1/metrics`);
  assert.equal(metricsResponse.status(), 200);
  assert.match(metricsResponse.headers()['content-type'], /text\/plain; version=0\.0\.4/);
  const metricsBody = await metricsResponse.text();
  assert.match(metricsBody, /lsg_monitoring_snapshot_stale 0/);
  assert.doesNotMatch(metricsBody, /127\.0\.0\.1/);
  await take(page, 'task001-dashboard-normal-1440x900.png');
  await noHorizontalOverflow(page, 'обычный dashboard 1440x900');

  await page.goto(`${normalBase}/firewall/rules`, { waitUntil: 'domcontentloaded' });
  await page.getByText('Источник данных отключён', { exact: true }).waitFor();
  assert.equal(await page.locator('.rules-table').count(), 0);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.getByText('Источник данных отключён', { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(normalBase, { waitUntil: 'domcontentloaded' });
  await page.getByText('Готово', { exact: true }).waitFor();
  await page.getByText('LOCAL READ-ONLY выключен', { exact: false }).waitFor();
  await take(page, 'task001-dashboard-normal-390x844.png');
  await noHorizontalOverflow(page, 'обычный dashboard 390x844');

  // Страницы безопасности открываются напрямую и используют серверные данные.
  await page.setViewportSize({ width: 1440, height: 900 });
  const securityPages = [
    ['/system/user-manager', 'User Manager', 'task002-user-manager-1440x900.png'],
    ['/system/groups', 'Groups / Roles', 'task002-groups-roles-1440x900.png'],
    ['/system/sessions', 'Sessions', 'task002-sessions-1440x900.png'],
    ['/system/general', 'General Setup', 'task002-general-setup-1440x900.png'],
    ['/system/configuration', 'Configuration Candidates', 'configuration-candidates-empty-1440x900.png'],
    ['/status/authentication-logs', 'Authentication Logs', 'task002-authentication-logs-1440x900.png'],
    ['/status/audit-logs', 'Audit Logs', 'task002-audit-logs-1440x900.png'],
  ];
  for (const [route, title, screenshot] of securityPages) {
    await page.goto(`${normalBase}${route}`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { level: 1, name: title }).waitFor();
    if (route === '/system/sessions') {
      await page.getByRole('row').filter({ hasText: testUsername }).waitFor();
    }
    await take(page, screenshot);
    await noHorizontalOverflow(page, `${title} 1440x900`);
  }
  await page.goto(`${normalBase}/system/configuration`, { waitUntil: 'domcontentloaded' });
  await page.getByText('not_adopted', { exact: true }).waitFor();
  await page.locator('#configuration-model').fill('{"schema_version":1,"objects":[]}');
  await page.getByRole('button', { name: 'Сохранить draft' }).click();
  await page.getByRole('status').filter({ hasText: 'сохранён в локальной базе' }).waitFor();
  const configurationCandidateRow = page.getByRole('row').filter({ hasText: 'draft' });
  await configurationCandidateRow.waitFor();
  const configurationCandidateId = await configurationCandidateRow.locator('td').first().innerText();
  await configurationCandidateRow.getByRole('button', { name: 'Diff' }).click();
  await page.getByRole('heading', { name: 'Semantic object diff' }).waitFor();
  await configurationCandidateRow.getByRole('button', { name: 'Проверить схему' }).click();
  await page.getByRole('status').filter({ hasText: 'Offline schema validation: valid' }).waitFor();
  await page.getByRole('row').filter({ hasText: configurationCandidateId }).getByText('schema valid', { exact: true }).waitFor();
  await page.getByRole('row').filter({ hasText: configurationCandidateId }).getByRole('button', { name: 'Зафиксировать revision' }).click();
  await page.getByRole('status').filter({ hasText: 'изменения хоста не выполнялись' }).waitFor();
  assert.equal((await (await page.request.get(`${normalBase}/api/v1/configuration/desired`)).json()).revision, 1);
  const hostConfigurationAfterDesiredCommit = await page.request.get(`${normalBase}/api/v1/configuration/running`);
  assert.equal((await hostConfigurationAfterDesiredCommit.json()).state, 'not_adopted');
  await page.getByRole('row').filter({ hasText: configurationCandidateId }).getByText('revision 1', { exact: true }).waitFor();
  await page.evaluate(() => window.scrollTo(0, 0));
  await take(page, 'configuration-candidate-diff-1440x900.png');
  await noHorizontalOverflow(page, 'configuration candidate diff 1440x900');
  await page.goto(`${normalBase}/system/user-manager`, { waitUntil: 'domcontentloaded' });
  await page.locator('#new-username').fill('viewer-browser');
  await page.locator('#new-password').fill('viewer-browser-password-81');
  await page.locator('#new-role').selectOption('read_only');
  await page.getByRole('button', { name: 'Создать пользователя' }).click();
  await page.getByRole('row').filter({ hasText: 'viewer-browser' }).waitFor();
  const waitForUserRole = async role => {
    await page.waitForFunction(async ({ base, username, expectedRole }) => {
      const response = await fetch(`${base}/api/v1/users`);
      if (!response.ok) return false;
      const body = await response.json();
      return body.users.some(user => user.username === username && user.role === expectedRole);
    }, { base: normalBase, username: 'viewer-browser', expectedRole: role });
  };
  const ownerRow = page.getByRole('row').filter({ hasText: testUsername });
  assert.equal(await ownerRow.getByRole('button', { name: 'Заблокировать' }).isDisabled(), true);
  let viewerRow = page.getByRole('row').filter({ hasText: 'viewer-browser' });
  await viewerRow.getByRole('button', { name: 'Заблокировать' }).click();
  await page.getByText('Заблокирована', { exact: true }).waitFor();
  viewerRow = page.getByRole('row').filter({ hasText: 'viewer-browser' });
  await viewerRow.getByRole('button', { name: 'Разблокировать' }).click();
  await viewerRow.getByText('Активна', { exact: true }).waitFor();
  viewerRow = page.getByRole('row').filter({ hasText: 'viewer-browser' });
  await viewerRow.getByLabel('Назначить роль').selectOption('security_auditor');
  await waitForUserRole('security_auditor');
  // Reset the test account through the same protected API so the following
  // independent browser context always starts with the intended ReadOnly role.
  const ownerAuth = await (await page.request.get(`${normalBase}/api/v1/auth/me`)).json();
  const viewerRecord = (await (await page.request.get(`${normalBase}/api/v1/users`)).json()).users
    .find(user => user.username === 'viewer-browser');
  assert.ok(viewerRecord);
  const resetRole = await page.request.patch(`${normalBase}/api/v1/users/${viewerRecord.user_id}`, {
    data: { role: 'read_only' },
    headers: { 'x-csrf-token': ownerAuth.csrf_token, origin: normalBase },
  });
  assert.equal(resetRole.status(), 200);
  assert.equal((await resetRole.json()).role, 'read_only');
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => {
    const row = [...document.querySelectorAll('tr')].find(item => item.textContent.includes('viewer-browser'));
    return row?.querySelector('select[aria-label="Назначить роль"]')?.value === 'read_only';
  });
  await page.locator('#new-username').fill('');
  await page.locator('#new-password').fill('');

  const viewerContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const viewerPage = await viewerContext.newPage();
  await ensureLogin(viewerPage, normalBase, 'viewer-browser', 'viewer-browser-password-81');
  const viewerMe = await (await viewerPage.request.get(`${normalBase}/api/v1/auth/me`)).json();
  assert.equal(viewerMe.user.role, 'read_only', 'браузерная тестовая сессия должна иметь роль ReadOnly');
  await viewerPage.goto(`${normalBase}/system/user-manager`, { waitUntil: 'domcontentloaded' });
  await viewerPage.getByRole('heading', { name: 'Доступ запрещён' }).waitFor();
  assert.equal(await viewerPage.locator('#new-username').count(), 0);
  assert.equal((await viewerPage.request.get(`${normalBase}/api/v1/users`)).status(), 403);
  assert.equal((await viewerPage.request.get(`${normalBase}/api/v1/network/interfaces/1`)).status(), 403,
    'ReadOnly cannot access network discovery through the REST API');
  const auditResponse = await viewerPage.request.get(`${normalBase}/api/v1/audit`);
  assert.equal(auditResponse.status(), 403, `ReadOnly audit access denied; current role=${viewerMe.user.role}`);
  const ownerUsers = await (await page.request.get(`${normalBase}/api/v1/users`)).json();
  const owner = ownerUsers.users.find(user => user.username === testUsername);
  assert.ok(owner);
  const idorAttempt = await viewerPage.request.patch(`${normalBase}/api/v1/users/${owner.user_id}`, {
    data: { role: 'super_admin' },
    headers: {
      'x-csrf-token': viewerMe.csrf_token,
      origin: normalBase,
    },
  });
  assert.equal(idorAttempt.status(), 403, 'ReadOnly не может менять чужую учётную запись');

  const secondAdminContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const secondAdminPage = await secondAdminContext.newPage();
  await ensureLogin(secondAdminPage, normalBase, testUsername, activePassword);
  await page.goto(`${normalBase}/system/sessions`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('row').filter({ hasText: testUsername }).filter({ hasText: '· текущая' }).waitFor();
  const otherAdminSession = page.getByRole('row')
    .filter({ hasText: testUsername })
    .filter({ hasNotText: '· текущая' });
  await otherAdminSession.getByRole('button', { name: 'Завершить' }).click();
  await page.getByRole('status').filter({ hasText: 'Сессия завершена.' }).waitFor();
  assert.equal(
    (await secondAdminPage.request.get(`${normalBase}/api/v1/auth/me`)).status(),
    401,
    'SuperAdmin отзывает активную сессию через страницу Sessions',
  );
  await secondAdminContext.close();

  const readerLogout = await viewerPage.request.post(`${normalBase}/api/v1/auth/logout`, {
    data: {},
    headers: { 'x-csrf-token': viewerMe.csrf_token, origin: normalBase },
  });
  assert.equal(readerLogout.status(), 200);
  assert.equal((await viewerPage.request.get(`${normalBase}/api/v1/auth/me`)).status(), 401);
  await viewerContext.close();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${normalBase}/system/user-manager`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: 'User Manager' }).waitFor();
  await take(page, 'task002-user-manager-390x844.png');
  await noHorizontalOverflow(page, 'User Manager 390x844');
  await page.goto(`${normalBase}/system/configuration`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: 'Configuration Candidates' }).waitFor();
  await page.getByText('not_adopted', { exact: true }).waitFor();
  await noHorizontalOverflow(page, 'Configuration Candidates 390x844');
  await take(page, 'configuration-candidates-390x844.png');

  // Смена пароля отзывает серверную сессию и требует повторного входа.
  const changedPassword = `${activePassword}-rotated-once`;
  await page.goto(`${normalBase}/system/general`, { waitUntil: 'domcontentloaded' });
  await page.locator('#current-password').fill(activePassword);
  await page.locator('#new-password-change').fill(changedPassword);
  await page.getByRole('button', { name: 'Изменить пароль' }).click();
  await page.getByRole('link', { name: 'Войти с новым паролем' }).waitFor();
  assert.match(await page.locator('.notice.info').innerText(), /Пароль изменён, все сессии отозваны/);
  assert.equal((await page.request.get(`${normalBase}/api/v1/auth/me`)).status(), 401);
  activePassword = changedPassword;
  await page.getByRole('link', { name: 'Войти с новым паролем' }).click();
  await page.locator('#login-username').waitFor();
  await page.locator('#login-username').fill(testUsername);
  await page.locator('#login-password').fill(activePassword);
  await page.getByRole('button', { name: 'Войти' }).click();
  await page.locator('.identity-indicator').waitFor();

  // Synthetic browser fixtures exercise the UI without exposing local network data.
  await page.setViewportSize({ width: 1440, height: 900 });
  showSyntheticNetwork = true;
  await page.goto(`${normalBase}/status/interfaces`, { waitUntil: 'domcontentloaded' });
  await page.getByText('TEST FIXTURE', { exact: false }).waitFor();
  await page.locator('.footer').filter({ hasText: /^LSG \d+\.\d+\.\d+/ }).waitFor();
  await page.getByText('vlan-fixture', { exact: true }).waitFor();
  await take(page, 'task0031-interfaces-status-1440x900.png');
  await noHorizontalOverflow(page, 'synthetic interfaces 1440x900');
  const vlanRow = page.getByRole('row').filter({ hasText: 'vlan-fixture' });
  assert.equal(await vlanRow.locator('small').evaluate(element => getComputedStyle(element).display), 'block');
  await vlanRow.getByRole('button', { name: 'Подробности интерфейса vlan-fixture' }).click();
  const vlanDetails = page.locator('.interface-details');
  await vlanDetails.waitFor();
  assert.match(await vlanDetails.innerText(), /198\.51\.100\.42\/24/);
  assert.match(await vlanDetails.innerText(), /5000000123/);
  await vlanDetails.locator('.opaque-attributes summary').click();
  assert.match(await vlanDetails.innerText(), /0800e8fd01020304/);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
  await take(page, 'task0031-interface-details-1440x900.png');
  await page.goto(`${normalBase}/interfaces/vlans`, { waitUntil: 'domcontentloaded' });
  await page.getByText('vlan-fixture', { exact: true }).waitFor();
  await page.goto(`${normalBase}/interfaces/bridges`, { waitUntil: 'domcontentloaded' });
  await page.getByText('bridge-fixture', { exact: true }).waitFor();
  await page.goto(`${normalBase}/interfaces/bonds`, { waitUntil: 'domcontentloaded' });
  await page.getByText('Интерфейсы этого типа не обнаружены.', { exact: true }).waitFor();
  await page.goto(normalBase, { waitUntil: 'domcontentloaded' });
  await page.getByText('Готово', { exact: true }).waitFor();
  await page.getByText('5 интерфейсов', { exact: false }).waitFor();
  await take(page, 'task0031-dashboard-interfaces-1440x900.png');
  await noHorizontalOverflow(page, 'synthetic interfaces dashboard 1440x900');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${normalBase}/status/interfaces`, { waitUntil: 'domcontentloaded' });
  await page.getByText('vlan-fixture', { exact: true }).waitFor();
  await noHorizontalOverflow(page, 'synthetic interfaces 390x844');
  await take(page, 'task0031-interfaces-status-390x844.png');
  await page.goto(normalBase, { waitUntil: 'domcontentloaded' });
  await page.getByText('Готово', { exact: true }).waitFor();
  await page.getByText('5 интерфейсов', { exact: false }).waitFor();
  await noHorizontalOverflow(page, 'synthetic interfaces dashboard 390x844');
  await take(page, 'task0031-dashboard-interfaces-390x844.png');
  await page.goto(`${normalBase}/status/interfaces`, { waitUntil: 'domcontentloaded' });
  failNetworkRequest = true;
  await page.getByRole('button', { name: 'Обновить' }).click();
  await page.getByRole('alert').getByText('Источник недоступен.', { exact: true }).waitFor();
  assert.equal(await page.locator('.demo-badge').count(), 0);
  failNetworkRequest = false;
  await page.getByRole('button', { name: 'Повторить' }).click();
  await page.getByText('vlan-fixture', { exact: true }).waitFor();
  showSyntheticNetwork = false;
  await page.setViewportSize({ width: 1440, height: 900 });

  // Неизвестный API route остаётся JSON 404.
  const unknown = await page.request.get(`${normalBase}/api/v1/not-a-route`);
  assert.equal(unknown.status(), 404);
  assert.match(unknown.headers()['content-type'], /application\/json/);
  assert.equal((await unknown.json()).code, 'api_route_not_found');

  const demoRoutingContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const demoRoutingPage = await demoRoutingContext.newPage();
  let demoRoutingRequests = 0;
  let demoRoutingResponses = 0;
  demoRoutingPage.on('request', request => {
    if (new URL(request.url()).pathname.startsWith('/api/v1/network/routing/')) demoRoutingRequests++;
  });
  demoRoutingPage.on('response', response => {
    if (new URL(response.url()).pathname.startsWith('/api/v1/network/routing/')) demoRoutingResponses++;
  });
  demoRoutingPage.on('pageerror', error => console.log(`BROWSER_DEMO_PAGE_ERROR=${error.name}`));
  await ensureLogin(demoRoutingPage, demoBase, testUsername, testPassword);
  const demoRoutingRequestsBeforeNavigation = demoRoutingRequests;
  await demoRoutingPage.goto(`${demoBase}/diagnostics/routes`, { waitUntil: 'domcontentloaded' });
  await demoRoutingPage.waitForFunction(
    () => document.querySelector('.routing-meta') || document.querySelector('.routing-panel [role="alert"]'),
    undefined,
    { timeout: 5000 },
  ).catch(() => {});
  assert.ok(
    await demoRoutingPage.locator('.routing-meta').count(),
    `DEMO routing UI failed; requests=${demoRoutingRequests}, responses=${demoRoutingResponses}, alert=${await demoRoutingPage.locator('.routing-panel [role="alert"]').count()}`,
  );
  assert.equal(demoRoutingRequests - demoRoutingRequestsBeforeNavigation, 1, 'Начальный snapshot должен запрашиваться один раз');
  assert.ok((await demoRoutingPage.locator('.routing-meta').innerText()).includes('DEMO'));
  await demoRoutingContext.close();

  // Authenticated browser smoke reaches a real, unprivileged NETLINK_ROUTE
  // snapshot. Values stay in the local page and are never screenshotted/logged.
  const liveRoutingContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const liveRoutingPage = await liveRoutingContext.newPage();
  const liveRoutingErrors = [];
  liveRoutingPage.on('pageerror', error => liveRoutingErrors.push(error.message));
  await ensureLogin(liveRoutingPage, routingBase, testUsername, testPassword);
  const liveRoutes = await liveRoutingPage.request.get(`${routingBase}/api/v1/network/routing/routes`, { timeout: 10000 });
  assert.equal(liveRoutes.status(), 200);
  const liveBody = await liveRoutes.json();
  assert.equal(liveBody.source, 'netlink_route');
  assert.ok(['complete', 'partial', 'unsupported'].includes(liveBody.state));
  assert.ok(liveBody.diagnostics.requests_sent >= 1);
  await liveRoutingPage.goto(`${routingBase}/diagnostics/routes`, { waitUntil: 'domcontentloaded' });
  await liveRoutingPage.getByRole('heading', { level: 1, name: 'Routes' }).waitFor();
  await liveRoutingPage.locator('.routing-meta').waitFor();
  assert.ok(
    (await liveRoutingPage.locator('.routing-meta').innerText()).includes('LOCAL READ-ONLY · NETLINK_ROUTE'),
    'Страница должна показывать LOCAL READ-ONLY snapshot.',
  );
  await liveRoutingPage.getByText(/Netlink: \d+ requests \/ \d+ datagrams \/ \d+ messages/).waitFor();
  await noHorizontalOverflow(liveRoutingPage, 'live routing 1440x900');
  const liveFirewall = await liveRoutingPage.request.get(`${routingBase}/api/v1/firewall/discovery?limit=10`, { timeout: 18000 });
  assert.equal(liveFirewall.status(), 200);
  const liveFirewallBody = await liveFirewall.json();
  assert.equal(liveFirewallBody.source, 'local_read_only_netlink_netfilter');
  assert.ok(['complete', 'partial'].includes(liveFirewallBody.state));
  assert.ok(Array.isArray(liveFirewallBody.statuses));
  assert.ok(Array.isArray(liveFirewallBody.records));
  assert.equal('raw_datagrams' in liveFirewallBody, false, 'raw Netlink bytes must not cross the API');
  const nftRuntimeCycles = [];
  for (let cycle = 1; cycle <= 10; cycle++) {
    await liveRoutingPage.waitForTimeout(800);
    const started = Date.now();
    const response = await liveRoutingPage.request.get(
      `${routingBase}/api/v1/firewall/discovery?kind=rule&limit=1&refresh=true`,
      { timeout: 18000 },
    );
    assert.equal(response.status(), 200, `nftables read-only cycle ${cycle} must return a structured snapshot`);
    const body = await response.json();
    assert.equal(body.source, 'local_read_only_netlink_netfilter');
    assert.ok(['complete', 'partial'].includes(body.state));
    assert.equal('raw_datagrams' in body, false);
    const rules = body.statuses.find(status => status.subsystem === 'rules');
    assert.ok(rules, 'each nftables snapshot must report the rules dump status');
    assert.equal(body.record_count, rules.record_count, 'API rule pagination count must match agent rule projection count');
    nftRuntimeCycles.push({
      cycle,
      api_requests: 1,
      api_records: body.record_count,
      agent_records: rules.record_count,
      status: rules.state,
      duration_ms: Date.now() - started,
    });
  }
  let nftOracleRuleCount = null;
  let nftOracleAccess = 'unavailable';
  try {
    const oracleJson = execFileSync('/usr/sbin/nft', ['-j', 'list', 'ruleset'], {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const oracle = JSON.parse(oracleJson);
    nftOracleRuleCount = oracle.nftables.filter(item => Object.hasOwn(item, 'rule')).length;
    nftOracleAccess = 'readable';
  } catch (error) {
    // Oracle diagnostics are intentionally generic: do not expose rules or host data.
    if (/permission denied|operation not permitted/i.test(String(error.stderr ?? ''))) {
      nftOracleAccess = 'permission_denied';
    }
  }
  const nftObservedCounts = [...new Set(nftRuntimeCycles.map(cycle => cycle.api_records))];
  const nftRuntimeOracle = nftOracleRuleCount === null
    ? nftOracleAccess
    : (nftObservedCounts.length === 1 && nftObservedCounts[0] === nftOracleRuleCount ? 'match' : 'mismatch');
  for (const cycle of nftRuntimeCycles) {
    console.log(`NFT_RUNTIME cycle=${cycle.cycle} api_requests=${cycle.api_requests} api_records=${cycle.api_records} agent_records=${cycle.agent_records} rules_state=${cycle.status} duration_ms=${cycle.duration_ms}`);
  }
  console.log(`NFT_RUNTIME_SUMMARY cycles=10 stable_counts=${nftObservedCounts.length === 1} independent_oracle=${nftRuntimeOracle}`);
  const conntrackRuntimeCycles = [];
  for (let cycle = 1; cycle <= 10; cycle++) {
    if (cycle > 1) await liveRoutingPage.waitForTimeout(1100);
    const started = Date.now();
    const response = await liveRoutingPage.request.get(
      `${routingBase}/api/v1/network/conntrack?limit=10${cycle > 1 ? '&refresh=true' : ''}`,
      { timeout: 18000 },
    );
    assert.equal(response.status(), 200, `conntrack read-only cycle ${cycle} must return a structured snapshot`);
    const body = await response.json();
    assert.equal(body.source, 'local_read_only_netlink_conntrack');
    assert.ok(['complete', 'partial', 'permission_denied', 'unsupported', 'timeout', 'unavailable'].includes(body.state));
    assert.ok(Array.isArray(body.status));
    assert.ok(Array.isArray(body.items));
    assert.equal('raw_datagrams' in body, false, 'raw conntrack bytes must not cross the API');
    const familyRecords = body.status
      .filter(status => status.family !== 'snapshot')
      .reduce((total, status) => total + status.record_count, 0);
    assert.equal(body.total, familyRecords, 'API record count must match family collector counts');
    conntrackRuntimeCycles.push({
      cycle,
      api_requests: 1,
      api_records: body.total,
      items_returned: body.items.length,
      family_records: familyRecords,
      status: body.state,
      duration_ms: Date.now() - started,
    });
  }
  for (const cycle of conntrackRuntimeCycles) {
    console.log(`CONNTRACK_RUNTIME cycle=${cycle.cycle} api_requests=${cycle.api_requests} api_records=${cycle.api_records} items_returned=${cycle.items_returned} family_records=${cycle.family_records} state=${cycle.status} duration_ms=${cycle.duration_ms}`);
  }
  const conntrackCounts = [...new Set(conntrackRuntimeCycles.map(cycle => cycle.api_records))];
  console.log(`CONNTRACK_RUNTIME_SUMMARY cycles=10 stable_counts=${conntrackCounts.length === 1} independent_oracle=unavailable`);
  await liveRoutingPage.goto(`${routingBase}/diagnostics/conntrack`, { waitUntil: 'domcontentloaded' });
  await liveRoutingPage.getByRole('heading', { level: 1, name: 'Conntrack' }).waitFor();
  await liveRoutingPage.locator('.routing-meta').waitFor();
  assert.ok((await liveRoutingPage.locator('.routing-meta').innerText()).includes('local_read_only_netlink_conntrack'));
  await liveRoutingPage.goto(`${routingBase}/firewall/discovery`, { waitUntil: 'domcontentloaded' });
  await liveRoutingPage.getByRole('heading', { level: 1, name: 'Read-only Discovery' }).waitFor();
  await liveRoutingPage.locator('.routing-meta').waitFor();
  assert.ok((await liveRoutingPage.locator('.routing-meta').innerText()).includes('local_read_only_netlink_netfilter'));
  await noHorizontalOverflow(liveRoutingPage, 'live firewall discovery 1440x900');
  assert.deepEqual(liveRoutingErrors, []);
  const liveExternal = [];
  liveRoutingContext.on('request', request => {
    if (new URL(request.url()).origin !== new URL(routingBase).origin) liveExternal.push(request.url());
  });
  assert.deepEqual(liveExternal, []);
  await liveRoutingContext.close();

  // Demo-режим: цепочки, фильтр до пагинации, порядок и opaque object.
  await page.setViewportSize({ width: 1440, height: 900 });
  await ensureLogin(page, demoBase, testUsername, testPassword);
  await page.locator('.demo-badge').waitFor();
  await take(page, 'task001-dashboard-demo-1440x900.png');
  await noHorizontalOverflow(page, 'demo dashboard 1440x900');
  const demoResponse = await page.request.get(`${demoBase}/api/v1/firewall/rules`);
  const demo = await demoResponse.json();
  assert.equal(demoResponse.status(), 200);
  assert.equal(demo.mode, 'demo');
  assert.equal(demo.rules.length, 14);
  assert.deepEqual(demo.chains.map(chain => demo.rules.filter(rule => rule.chain_key === chain.key).length), [8, 6]);

  // Test-only synthetic API interception validates the typed nft expression
  // DTO through Leptos without introducing discovery fallback in the app.
  await page.route('**/api/v1/firewall/discovery*', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({
      snapshot_id: 'synthetic-nft-fixture',
      captured_at: '2026-12-20T00:00:00Z',
      source: 'synthetic_browser_fixture',
      state: 'partial',
      raw_capture_complete: true,
      record_count: 9,
      offset: 0,
      limit: 50,
      statuses: [
        { subsystem: 'rules', state: 'partial', record_count: 1, error_code: 'opaque_attributes_or_expressions' },
        { subsystem: 'set_elements', state: 'partial', record_count: 1, error_code: 'opaque_set_element_values' },
        { subsystem: 'flowtables', state: 'complete', record_count: 1, error_code: null },
        { subsystem: 'chains', state: 'complete', record_count: 1, error_code: null },
        { subsystem: 'stateful_objects_and_counters', state: 'complete', record_count: 5, error_code: null },
      ],
      records: [{
        source_order: 0,
        kind: 'rule',
        family: 'inet',
        table: 'synthetic_table',
        chain: 'input',
        name: null,
        handle: '9007199254740993',
        expressions: ['meta', 'cmp', 'payload', 'nat', 'counter', 'immediate', 'reject', 'log', 'queue', 'ct', 'objref', 'fib', 'limit', 'quota', 'masq', 'redir', 'byteorder', 'exthdr', 'rt', 'numgen', 'hash', 'synproxy', 'tproxy', 'socket', 'dup', 'fwd'],
        expression_details: [
          { name: 'meta', decoded: true, attributes: [{ kind: 2, field: 'key', value: 'Iifname', recognized: true }] },
          { name: 'cmp', decoded: false, attributes: [{ kind: 3, field: 'data', value: 'hex:fixture', recognized: false }] },
          { name: 'payload', decoded: true, attributes: [
            { kind: 1, field: 'destination_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 2, field: 'base', value: 'network_header', recognized: true },
            { kind: 3, field: 'offset', value: '12', recognized: true },
            { kind: 4, field: 'length', value: '4', recognized: true },
          ] },
          { name: 'nat', decoded: true, attributes: [
            { kind: 1, field: 'type', value: 'snat (0)', recognized: true },
            { kind: 2, field: 'family', value: 'ipv4 (2)', recognized: true },
            { kind: 3, field: 'address_register_min', value: 'Reg1 (1)', recognized: true },
            { kind: 7, field: 'flags', value: '0x00000003', recognized: true },
          ] },
          { name: 'counter', decoded: true, attributes: [
            { kind: 1, field: 'bytes', value: '4294967297', recognized: true },
            { kind: 2, field: 'packets', value: '8589934594', recognized: true },
          ] },
          { name: 'immediate', decoded: true, attributes: [
            { kind: 1, field: 'verdict', value: 'jump', recognized: true },
            { kind: 2, field: 'chain', value: 'accepted', recognized: true },
            { kind: 3, field: 'chain_id', value: '4294967295', recognized: true },
          ] },
          { name: 'reject', decoded: true, attributes: [
            { kind: 16385, field: 'reject_type', value: 'icmpx_unreachable (2)', recognized: true },
            { kind: 2, field: 'icmp_code', value: '3', recognized: true },
          ] },
          { name: 'log', decoded: true, attributes: [
            { kind: 2, field: 'prefix', value: 'synthetic: ', recognized: true },
            { kind: 16389, field: 'level', value: 'warning (4)', recognized: true },
            { kind: 16390, field: 'flags', value: '0x00000005', recognized: true },
          ] },
          { name: 'queue', decoded: true, attributes: [
            { kind: 16385, field: 'queue_number', value: '42', recognized: true },
            { kind: 16386, field: 'queue_total', value: '3', recognized: true },
            { kind: 16387, field: 'queue_flags', value: '0x0001 (bypass)', recognized: true },
          ] },
          { name: 'ct', decoded: true, attributes: [
            { kind: 16386, field: 'key', value: 'src_ip (19)', recognized: true },
            { kind: 3, field: 'direction', value: 'original (0)', recognized: true },
            { kind: 16385, field: 'destination_register', value: 'Reg1 (1)', recognized: true },
          ] },
          { name: 'objref', decoded: true, attributes: [
            { kind: 16385, field: 'object_type', value: 'counter (1)', recognized: true },
            { kind: 2, field: 'object_name', value: 'counter_main', recognized: true },
          ] },
          { name: 'fib', decoded: true, attributes: [
            { kind: 16385, field: 'destination_register', value: 'Reg1 (1)', recognized: true },
            { kind: 16386, field: 'result', value: 'oifname (2)', recognized: true },
            { kind: 16387, field: 'flags', value: '0x00000006 (daddr,mark)', recognized: true },
          ] },
          { name: 'limit', decoded: true, attributes: [
            { kind: 16385, field: 'rate', value: '20', recognized: true },
            { kind: 16386, field: 'unit_seconds', value: '1', recognized: true },
            { kind: 16387, field: 'burst', value: '5', recognized: true },
            { kind: 16388, field: 'limit_type', value: 'packets (0)', recognized: true },
            { kind: 16389, field: 'flags', value: '0x00000001 (inverted)', recognized: true },
          ] },
          { name: 'quota', decoded: true, attributes: [
            { kind: 16385, field: 'bytes', value: '1073741824', recognized: true },
            { kind: 16386, field: 'flags', value: '0x00000000', recognized: true },
            { kind: 16387, field: 'consumed_bytes', value: '4096', recognized: true },
          ] },
          { name: 'masq', decoded: true, attributes: [
            { kind: 32769, field: 'flags', value: '0x00000043 (map_ips,protocol_specified,netmap)', recognized: true },
            { kind: 32770, field: 'protocol_register_min', value: 'Reg1 (1)', recognized: true },
            { kind: 32771, field: 'protocol_register_max', value: 'Reg2 (2)', recognized: true },
          ] },
          { name: 'redir', decoded: true, attributes: [
            { kind: 32769, field: 'protocol_register_min', value: 'Reg3 (3)', recognized: true },
            { kind: 32770, field: 'protocol_register_max', value: 'Reg4 (4)', recognized: true },
            { kind: 32771, field: 'flags', value: '0x00000014 (protocol_random,protocol_random_fully)', recognized: true },
          ] },
          { name: 'byteorder', decoded: true, attributes: [
            { kind: 32769, field: 'source_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 32770, field: 'destination_register', value: 'Reg32_01 (9)', recognized: true },
            { kind: 32771, field: 'operation', value: 'ntoh (0)', recognized: true },
            { kind: 32772, field: 'length_bytes', value: '4', recognized: true },
            { kind: 32773, field: 'element_size_bytes', value: '4', recognized: true },
          ] },
          { name: 'exthdr', decoded: true, attributes: [
            { kind: 16385, field: 'destination_register', value: 'Reg1 (1)', recognized: true },
            { kind: 2, field: 'header_type', value: '43', recognized: true },
            { kind: 16387, field: 'offset', value: '0', recognized: true },
            { kind: 16388, field: 'length', value: '4', recognized: true },
            { kind: 16389, field: 'flags', value: '0x00000000', recognized: true },
            { kind: 16390, field: 'operation', value: 'ipv6 (0)', recognized: true },
          ] },
          { name: 'rt', decoded: true, attributes: [
            { kind: 16385, field: 'destination_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 16386, field: 'key', value: 'nexthop6 (2)', recognized: true },
          ] },
          { name: 'numgen', decoded: true, attributes: [
            { kind: 32771, field: 'mode', value: 'incremental (0)', recognized: true },
            { kind: 32769, field: 'destination_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 32772, field: 'offset', value: '100', recognized: true },
            { kind: 32770, field: 'modulus', value: '32', recognized: true },
          ] },
          { name: 'hash', decoded: true, attributes: [
            { kind: 32770, field: 'destination_register', value: 'Reg1 (1)', recognized: true },
            { kind: 32772, field: 'modulus', value: '256', recognized: true },
            { kind: 32775, field: 'hash_type', value: 'symmetric (1)', recognized: true },
          ] },
          { name: 'synproxy', decoded: true, attributes: [
            { kind: 32769, field: 'mss', value: '1460', recognized: true },
            { kind: 2, field: 'window_scale', value: '7', recognized: true },
            { kind: 32771, field: 'flags', value: '0x0000000f (mss,wscale,sack_perm,timestamp)', recognized: true },
          ] },
          { name: 'tproxy', decoded: true, attributes: [
            { kind: 16385, field: 'family', value: 'ipv6 (10)', recognized: true },
            { kind: 16386, field: 'address_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 16387, field: 'port_register', value: 'Reg32_04 (12)', recognized: true },
          ] },
          { name: 'socket', decoded: true, attributes: [
            { kind: 16385, field: 'key', value: 'mark (1)', recognized: true },
            { kind: 16386, field: 'destination_register', value: 'Reg32_00 (8)', recognized: true },
          ] },
          { name: 'dup', decoded: true, attributes: [
            { kind: 16385, field: 'address_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 16386, field: 'device_register', value: 'Reg32_04 (12)', recognized: true },
          ] },
          { name: 'fwd', decoded: true, attributes: [
            { kind: 16385, field: 'device_register', value: 'Reg32_04 (12)', recognized: true },
            { kind: 16386, field: 'address_register', value: 'Reg32_00 (8)', recognized: true },
            { kind: 16387, field: 'family', value: 'ipv6 (10)', recognized: true },
          ] },
        ],
        attributes: [],
        set_elements: [],
        attribute_kinds: [1, 1],
        opaque: true,
      }, {
        source_order: 1,
        kind: 'set_element',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'verdict_map',
        handle: null,
        expressions: [],
        expression_details: [],
        attributes: [],
        set_elements: [{
          source_order: 0,
          key_hex: '0xc0000201',
          key_len_bytes: 4,
          key_end_hex: '0xc00002ff',
          key_end_len_bytes: 4,
          data_hex: null,
          data_len_bytes: null,
          verdict_code: 'jump',
          verdict_chain: 'allowed',
          verdict_chain_id: '7',
          verdict_attributes: [
            { kind: 1, field: 'code', value: 'jump', recognized: true },
            { kind: 2, field: 'chain', value: 'allowed', recognized: true },
          ],
          flags: 0,
          timeout_ms: '9007199254740993',
          expiration_ms: null,
          object_reference: null,
          attribute_kinds: [1, 2, 4],
          opaque: false,
        }],
        attribute_kinds: [1, 2, 3],
        opaque: false,
      }, {
        source_order: 2,
        kind: 'flowtable',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'fastpath',
        handle: '18446744073709551615',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'fastpath', recognized: true },
          { kind: 32771, field: 'hook', value: 'present', recognized: true },
          { kind: 1, field: 'hook_number', value: '0', recognized: true },
          { kind: 2, field: 'hook_priority', value: '10', recognized: true },
          { kind: 1, field: 'hook_device', value: 'edge-fixture', recognized: true },
          { kind: 7, field: 'flags', value: '0x00000001', recognized: true },
          { kind: 7, field: 'hardware_offload', value: 'enabled', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32771, 4, 5, 7],
        opaque: false,
      }, {
        source_order: 3,
        kind: 'chain',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'input-fixture',
        handle: '18446744073709551615',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 3, field: 'name', value: 'input-fixture', recognized: true },
          { kind: 7, field: 'chain_type', value: 'filter', recognized: true },
          { kind: 10, field: 'base_chain', value: 'enabled', recognized: true },
          { kind: 4, field: 'hook_name', value: 'prerouting', recognized: true },
          { kind: 4, field: 'hook_priority', value: '-50', recognized: true },
          { kind: 4, field: 'hook_device', value: 'wan-fixture', recognized: true },
          { kind: 5, field: 'policy', value: 'accept', recognized: true },
          { kind: 8, field: 'chain_bytes', value: '4294967297', recognized: true },
          { kind: 8, field: 'chain_packets', value: '8589934594', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 3, 7, 10, 32772, 5, 8],
        opaque: false,
      }, {
        source_order: 4,
        kind: 'stateful_object',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'global_meter',
        handle: '1230066625199609624',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'global_meter', recognized: true },
          { kind: 4, field: 'counter_data', value: 'present', recognized: true },
          { kind: 1, field: 'object_bytes', value: '72623859790382856', recognized: true },
          { kind: 2, field: 'object_packets', value: '4294967297', recognized: true },
          { kind: 5, field: 'reference_count', value: '16909060', recognized: true },
          { kind: 3, field: 'object_type', value: 'counter', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32772, 5, 6, 3],
        opaque: false,
      }, {
        source_order: 5,
        kind: 'stateful_object',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'quota_limit',
        handle: '25',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'quota_limit', recognized: true },
          { kind: 4, field: 'quota_data', value: 'present', recognized: true },
          { kind: 1, field: 'quota_bytes', value: '72623859790382856', recognized: true },
          { kind: 2, field: 'quota_flags', value: '0x00000001', recognized: true },
          { kind: 2, field: 'quota_inverted', value: 'true', recognized: true },
          { kind: 2, field: 'quota_depleted', value: 'false', recognized: true },
          { kind: 4, field: 'quota_consumed_bytes', value: '4294967297', recognized: true },
          { kind: 3, field: 'object_type', value: 'quota', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32772, 5, 6, 3],
        opaque: false,
      }, {
        source_order: 6,
        kind: 'stateful_object',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'packet_limit',
        handle: '26',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'packet_limit', recognized: true },
          { kind: 4, field: 'limit_data', value: 'present', recognized: true },
          { kind: 1, field: 'limit_rate', value: '72623859790382856', recognized: true },
          { kind: 2, field: 'limit_unit', value: '60', recognized: true },
          { kind: 3, field: 'limit_burst', value: '16909060', recognized: true },
          { kind: 4, field: 'limit_type', value: 'bytes', recognized: true },
          { kind: 5, field: 'limit_flags', value: '0x00000001', recognized: true },
          { kind: 5, field: 'limit_inverted', value: 'true', recognized: true },
          { kind: 3, field: 'object_type', value: 'limit', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32772, 5, 6, 3],
        opaque: false,
      }, {
        source_order: 7,
        kind: 'stateful_object',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'connection_cap',
        handle: '27',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'connection_cap', recognized: true },
          { kind: 4, field: 'connlimit_data', value: 'present', recognized: true },
          { kind: 16385, field: 'connlimit_limit', value: '16909060', recognized: true },
          { kind: 16386, field: 'connlimit_flags', value: '0x00000001', recognized: true },
          { kind: 16386, field: 'connlimit_inverted', value: 'true', recognized: true },
          { kind: 3, field: 'object_type', value: 'connlimit', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32772, 5, 6, 3],
        opaque: false,
      }, {
        source_order: 8,
        kind: 'stateful_object',
        family: 'inet',
        table: 'synthetic_table',
        chain: null,
        name: 'ftp_helper_object',
        handle: '28',
        expressions: [],
        expression_details: [],
        attributes: [
          { kind: 1, field: 'table', value: 'synthetic_table', recognized: true },
          { kind: 2, field: 'name', value: 'ftp_helper_object', recognized: true },
          { kind: 4, field: 'ct_helper_data', value: 'present', recognized: true },
          { kind: 1, field: 'ct_helper_name', value: 'ftp', recognized: true },
          { kind: 16386, field: 'ct_helper_l3_protocol', value: 'ipv6 (10)', recognized: true },
          { kind: 3, field: 'ct_helper_l4_protocol', value: 'tcp (6)', recognized: true },
          { kind: 3, field: 'object_type', value: 'ct_helper', recognized: true },
        ],
        set_elements: [],
        attribute_kinds: [1, 2, 32772, 5, 6, 3],
        opaque: false,
      }],
    }),
  }));
  await page.goto(`${demoBase}/firewall/discovery`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Read-only Discovery' }).waitFor();
  await page.getByText('meta(key=Iifname)', { exact: false }).waitFor();
  await page.getByText('cmp(data=hex:fixture) [OPAQUE]', { exact: false }).waitFor();
  await page.getByText('payload(destination_register=Reg32_00 (8); base=network_header; offset=12; length=4)', { exact: false }).waitFor();
  await page.getByText('nat(type=snat (0); family=ipv4 (2); address_register_min=Reg1 (1); flags=0x00000003)', { exact: false }).waitFor();
  await page.getByText('counter(bytes=4294967297; packets=8589934594)', { exact: false }).waitFor();
  await page.getByText('immediate(verdict=jump; chain=accepted; chain_id=4294967295)', { exact: false }).waitFor();
  await page.getByText('reject(reject_type=icmpx_unreachable (2); icmp_code=3)', { exact: false }).waitFor();
  await page.getByText('log(prefix=synthetic: ; level=warning (4); flags=0x00000005)', { exact: false }).waitFor();
  await page.getByText('queue(queue_number=42; queue_total=3; queue_flags=0x0001 (bypass))', { exact: false }).waitFor();
  await page.getByText('ct(key=src_ip (19); direction=original (0); destination_register=Reg1 (1))', { exact: false }).waitFor();
  await page.getByText('objref(object_type=counter (1); object_name=counter_main)', { exact: false }).waitFor();
  await page.getByText('fib(destination_register=Reg1 (1); result=oifname (2); flags=0x00000006 (daddr,mark))', { exact: false }).waitFor();
  await page.getByText('limit(rate=20; unit_seconds=1; burst=5; limit_type=packets (0); flags=0x00000001 (inverted))', { exact: false }).waitFor();
  await page.getByText('quota(bytes=1073741824; flags=0x00000000; consumed_bytes=4096)', { exact: false }).waitFor();
  await page.getByText('masq(flags=0x00000043 (map_ips,protocol_specified,netmap); protocol_register_min=Reg1 (1); protocol_register_max=Reg2 (2))', { exact: false }).waitFor();
  await page.getByText('redir(protocol_register_min=Reg3 (3); protocol_register_max=Reg4 (4); flags=0x00000014 (protocol_random,protocol_random_fully))', { exact: false }).waitFor();
  await page.getByText('byteorder(source_register=Reg32_00 (8); destination_register=Reg32_01 (9); operation=ntoh (0); length_bytes=4; element_size_bytes=4)', { exact: false }).waitFor();
  await page.getByText('exthdr(destination_register=Reg1 (1); header_type=43; offset=0; length=4; flags=0x00000000; operation=ipv6 (0))', { exact: false }).waitFor();
  await page.getByText('rt(destination_register=Reg32_00 (8); key=nexthop6 (2))', { exact: false }).waitFor();
  await page.getByText('numgen(mode=incremental (0); destination_register=Reg32_00 (8); offset=100; modulus=32)', { exact: false }).waitFor();
  await page.getByText('hash(destination_register=Reg1 (1); modulus=256; hash_type=symmetric (1))', { exact: false }).waitFor();
  await page.getByText('synproxy(mss=1460; window_scale=7; flags=0x0000000f (mss,wscale,sack_perm,timestamp))', { exact: false }).waitFor();
  await page.getByText('tproxy(family=ipv6 (10); address_register=Reg32_00 (8); port_register=Reg32_04 (12))', { exact: false }).waitFor();
  await page.getByText('socket(key=mark (1); destination_register=Reg32_00 (8))', { exact: false }).waitFor();
  await page.getByText('dup(address_register=Reg32_00 (8); device_register=Reg32_04 (12))', { exact: false }).waitFor();
  await page.getByText('fwd(device_register=Reg32_04 (12); address_register=Reg32_00 (8); family=ipv6 (10))', { exact: false }).waitFor();
  await page.getByText('hook_device=edge-fixture', { exact: false }).waitFor();
  await page.getByText('chain_bytes=4294967297', { exact: false }).waitFor();
  await page.getByText('hook_priority=-50', { exact: false }).waitFor();
  await page.getByText('object_bytes=72623859790382856', { exact: false }).waitFor();
  await page.getByText('quota_bytes=72623859790382856', { exact: false }).waitFor();
  await page.getByText('quota_inverted=true', { exact: false }).waitFor();
  await page.getByText('limit_type=bytes', { exact: false }).waitFor();
  await page.getByText('limit_rate=72623859790382856', { exact: false }).waitFor();
  await page.getByText('connlimit_limit=16909060', { exact: false }).waitFor();
  await page.getByText('connlimit_inverted=true', { exact: false }).waitFor();
  await page.getByText('ct_helper_name=ftp', { exact: false }).waitFor();
  await page.getByText('ct_helper_l3_protocol=ipv6 (10)', { exact: false }).waitFor();
  await page.getByText('ct_helper_l4_protocol=tcp (6)', { exact: false }).waitFor();
  await page.getByText('elements: #0 key=0xc0000201..=0xc00002ff data=verdict=jump chain=allowed id=7', { exact: false }).waitFor();
  await page.getByText('synthetic_browser_fixture', { exact: false }).waitFor();
  await noHorizontalOverflow(page, 'synthetic nft expression DTO 1440x900');
  await take(page, 'nftables-reject-synthetic-1440x900.png');
  await take(page, 'nftables-log-synthetic-1440x900.png');
  await take(page, 'nftables-queue-synthetic-1440x900.png');
  await take(page, 'nftables-ct-expression-synthetic-1440x900.png');
  await take(page, 'nftables-objref-expression-synthetic-1440x900.png');
  await take(page, 'nftables-fib-expression-synthetic-1440x900.png');
  await take(page, 'nftables-limit-quota-expression-synthetic-1440x900.png');
  await take(page, 'nftables-masq-redir-synthetic-1440x900.png');
  await take(page, 'nftables-byteorder-synthetic-1440x900.png');
  await take(page, 'nftables-exthdr-synthetic-1440x900.png');
  await take(page, 'nftables-rt-synthetic-1440x900.png');
  await take(page, 'nftables-numgen-synthetic-1440x900.png');
  await take(page, 'nftables-hash-synthetic-1440x900.png');
  await take(page, 'nftables-synproxy-synthetic-1440x900.png');
  await take(page, 'nftables-tproxy-synthetic-1440x900.png');
  await take(page, 'nftables-socket-synthetic-1440x900.png');
  await take(page, 'nftables-dup-synthetic-1440x900.png');
  await take(page, 'nftables-fwd-synthetic-1440x900.png');
  await take(page, 'nftables-payload-synthetic-1440x900.png');
  await take(page, 'nftables-expression-synthetic-1440x900.png');
  await take(page, 'nftables-flowtable-synthetic-1440x900.png');
  await page.getByRole('row').filter({ hasText: 'fastpath' }).waitFor();
  await page.locator('.routing-table tbody tr').nth(3).scrollIntoViewIfNeeded();
  await take(page, 'nftables-chain-synthetic-1440x900.png');
  await page.locator('.routing-table tbody tr').nth(4).scrollIntoViewIfNeeded();
  await take(page, 'nftables-counter-object-synthetic-1440x900.png');
  await page.locator('.routing-table tbody tr').nth(5).scrollIntoViewIfNeeded();
  await take(page, 'nftables-stateful-objects-synthetic-1440x900.png');
  await page.locator('.routing-table tbody tr').nth(7).scrollIntoViewIfNeeded();
  await take(page, 'nftables-connlimit-synthetic-1440x900.png');
  await page.locator('.routing-table tbody tr').nth(8).scrollIntoViewIfNeeded();
  await take(page, 'nftables-ct-helper-synthetic-1440x900.png');
  await page.setViewportSize({ width: 390, height: 844 });
  await noHorizontalOverflow(page, 'synthetic nft expression DTO 390x844');
  const mobileTable = page.locator('.table-wrap');
  const mobileSetRow = page.locator('.routing-table tbody tr').nth(1);
  await mobileSetRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = 300; });
  await page.waitForTimeout(100);
  const mobileExpressionHeader = await page.locator('.routing-table thead th').nth(3).boundingBox();
  assert.ok(mobileExpressionHeader && mobileExpressionHeader.x >= 0 && mobileExpressionHeader.x < 390,
    'mobile expression column must be visible in its horizontal scroll region');
  await take(page, 'nftables-expression-nat-mobile-390x844.png');
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await mobileSetRow.scrollIntoViewIfNeeded();
  const mobileSetRowBox = await mobileSetRow.boundingBox();
  assert.ok(mobileSetRowBox && mobileSetRowBox.y < 844 && mobileSetRowBox.y + mobileSetRowBox.height > 0,
    'mobile range row must be visible in the screenshot viewport');
  await page.waitForTimeout(100);
  await take(page, 'nftables-expression-synthetic-390x844.png');
  const mobileFlowtableRow = page.locator('.routing-table tbody tr').nth(2);
  await mobileFlowtableRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-flowtable-synthetic-390x844.png');
  const mobileChainRow = page.locator('.routing-table tbody tr').nth(3);
  await mobileChainRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-chain-synthetic-390x844.png');
  const mobileCounterRow = page.locator('.routing-table tbody tr').nth(4);
  await mobileCounterRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-counter-object-synthetic-390x844.png');
  const mobileStatefulRow = page.locator('.routing-table tbody tr').nth(6);
  await mobileStatefulRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-stateful-objects-synthetic-390x844.png');
  const mobileConnlimitRow = page.locator('.routing-table tbody tr').nth(7);
  await mobileConnlimitRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-connlimit-synthetic-390x844.png');
  const mobileCtHelperRow = page.locator('.routing-table tbody tr').nth(8);
  await mobileCtHelperRow.scrollIntoViewIfNeeded();
  await mobileTable.evaluate(element => { element.scrollLeft = element.scrollWidth; });
  await page.waitForTimeout(100);
  await take(page, 'nftables-ct-helper-synthetic-390x844.png');
  await mobileTable.evaluate(element => { element.scrollLeft = 300; });
  await page.locator('.routing-table tbody tr').first().scrollIntoViewIfNeeded();
  await page.waitForTimeout(100);
  await take(page, 'nftables-reject-synthetic-390x844.png');
  await take(page, 'nftables-log-synthetic-390x844.png');
  await take(page, 'nftables-queue-synthetic-390x844.png');
  await take(page, 'nftables-ct-expression-synthetic-390x844.png');
  await take(page, 'nftables-objref-expression-synthetic-390x844.png');
  await take(page, 'nftables-fib-expression-synthetic-390x844.png');
  await take(page, 'nftables-limit-quota-expression-synthetic-390x844.png');
  await take(page, 'nftables-masq-redir-synthetic-390x844.png');
  await take(page, 'nftables-byteorder-synthetic-390x844.png');
  await take(page, 'nftables-exthdr-synthetic-390x844.png');
  await take(page, 'nftables-rt-synthetic-390x844.png');
  await take(page, 'nftables-numgen-synthetic-390x844.png');
  await take(page, 'nftables-hash-synthetic-390x844.png');
  await take(page, 'nftables-synproxy-synthetic-390x844.png');
  await take(page, 'nftables-tproxy-synthetic-390x844.png');
  await take(page, 'nftables-socket-synthetic-390x844.png');
  await take(page, 'nftables-dup-synthetic-390x844.png');
  await take(page, 'nftables-fwd-synthetic-390x844.png');
  await take(page, 'nftables-payload-synthetic-390x844.png');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.unroute('**/api/v1/firewall/discovery*');

  // Synthetic routing snapshots exercise API filters, family/table selection,
  // pagination, ECMP, opaque values and direct-link browser navigation.
  const routingApi = await page.request.get(`${demoBase}/api/v1/network/routing/routes?family=ipv4&table=256&limit=1`);
  assert.equal(routingApi.status(), 200);
  const routingPage = await routingApi.json();
  assert.equal(routingPage.source, 'synthetic_demo');
  assert.equal(routingPage.total, 1);
  assert.equal(routingPage.items[0].table_id, 256);
  await page.goto(`${demoBase}/diagnostics/routes`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Routes' }).waitFor();
  await page.locator('.demo-badge').waitFor();
  await page.locator('.routing-meta').getByText('DEMO · синтетические данные', { exact: true }).waitFor();
  await page.getByText('ECMP · 2 paths', { exact: true }).waitFor();
  await page.getByText('256 · demo1', { exact: true }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'demo0', exact: true }).first().getAttribute('href'), '/status/interfaces');
  await take(page, 'task0032-routes-demo-1440x900.png');
  await noHorizontalOverflow(page, 'routing Routes 1440x900');
  await page.locator('.routing-table details summary').nth(1).click();
  await page.getByText(/0800701701020304/).waitFor();
  await take(page, 'task0032-route-details-demo-1440x900.png');
  await page.goto(`${demoBase}/diagnostics/policy-routing`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Policy Routing' }).waitFor();
  await page.getByText('Priority 100', { exact: true }).first().waitFor();
  await page.goto(`${demoBase}/diagnostics/arp`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'ARP Table' }).waitFor();
  await page.getByText('STALE · flags 0', { exact: true }).waitFor();
  await page.goto(`${demoBase}/diagnostics/ndp`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'NDP Table' }).waitFor();
  await page.getByText('REACHABLE · flags 0', { exact: true }).waitFor();
  await page.goto(`${demoBase}/diagnostics/nexthops`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Nexthops' }).waitFor();
  await page.getByText('Nexthop 42', { exact: true }).waitFor();
  const demoConntrackResponse = await page.request.get(`${demoBase}/api/v1/network/conntrack?limit=1&protocol=tcp`);
  assert.equal(demoConntrackResponse.status(), 200);
  const demoConntrack = await demoConntrackResponse.json();
  assert.equal(demoConntrack.source, 'demo_synthetic');
  assert.equal(demoConntrack.items[0].tcp_state, 'established');
  await page.goto(`${demoBase}/status/monitoring`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Monitoring' }).waitFor();
  await page.locator('.monitoring-resources').waitFor();
  assert.ok((await page.locator('.routing-meta').innerText()).includes('demo_synthetic'));
  assert.ok((await page.locator('.monitoring-resources').innerText()).includes('37.5%'));
  await take(page, 'monitoring-demo-1440x900.png');
  await noHorizontalOverflow(page, 'monitoring 1440x900');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.locator('.monitoring-resources').waitFor();
  await take(page, 'monitoring-demo-390x844.png');
  await noHorizontalOverflow(page, 'monitoring 390x844');
  await page.setViewportSize({ width: 1440, height: 900 });
  const conntrackUiResponse = page.waitForResponse(response => response.url().includes('/api/v1/network/conntrack'));
  await page.goto(`${demoBase}/diagnostics/conntrack`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { level: 1, name: 'Conntrack' }).waitFor();
  const conntrackUiBody = await (await conntrackUiResponse).json();
  assert.equal(conntrackUiBody.source, 'demo_synthetic');
  assert.equal(conntrackUiBody.items?.[0]?.tcp_state, 'established', `conntrack UI API response has no established record: ${JSON.stringify({ total: conntrackUiBody.total, count: conntrackUiBody.items?.length, state: conntrackUiBody.items?.[0]?.tcp_state })}`);
  await page.getByText(/established/).waitFor();
  await take(page, 'conntrack-demo-1440x900.png');
  await noHorizontalOverflow(page, 'conntrack 1440x900');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.getByText(/established/).waitFor();
  await take(page, 'conntrack-demo-390x844.png');
  await noHorizontalOverflow(page, 'conntrack 390x844');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${demoBase}/diagnostics/routes`, { waitUntil: 'domcontentloaded' });
  await page.getByText('ECMP · 2 paths', { exact: true }).waitFor();
  await take(page, 'task0032-routes-demo-390x844.png');
  await noHorizontalOverflow(page, 'routing Routes 390x844');
  await page.locator('#routing-table-filter').fill('256');
  await page.getByRole('button', { name: 'Найти' }).click();
  await page.getByText('1–1 из 1', { exact: true }).waitFor();
  await page.locator('#routing-gateway-filter').fill('198.51.100.1');
  await page.locator('#routing-table-filter').fill('');
  await page.getByRole('button', { name: 'Найти' }).click();
  await page.getByText('1–1 из 1', { exact: true }).waitFor();
  await page.locator('#routing-gateway-filter').fill('');
  await page.locator('#routing-search').fill('2001:db8');
  await page.getByRole('button', { name: 'Найти' }).click();
  await page.getByText('::/0', { exact: true }).waitFor();
  assert.equal(await page.getByText('198.51.100.0/24', { exact: true }).count(), 0);
  await page.setViewportSize({ width: 1440, height: 900 });

  await page.goto(`${demoBase}/firewall/rules`, { waitUntil: 'domcontentloaded' });
  const chainSelect = page.locator('#chain-select');
  await chainSelect.waitFor();
  await page.locator('.demo-badge').waitFor();
  let selectedKey = await chainSelect.inputValue();
  let chainRules = demo.rules.filter(rule => rule.chain_key === selectedKey);
  assert.equal(chainRules.length, 8);
  assert.equal(await page.locator('.result-count').innerText(), '8 правил в цепочке');
  assert.equal(await page.locator('.pagination span').innerText(), 'Страница 1 из 2');
  const positions = async () => (await page.locator('.rules-table tbody tr td:first-child').allTextContents()).map(value => value.trim());
  assert.deepEqual(await positions(), chainRules.slice(0, 5).map(rule => rule.source_position));
  const next = page.getByRole('button', { name: 'Следующая' });
  const previous = page.getByRole('button', { name: 'Предыдущая' });
  assert.equal(await next.isEnabled(), true, 'Следующая активна при двух страницах');
  assert.equal(await previous.isEnabled(), false, 'Предыдущая отключена на первой странице');
  await take(page, 'task001-rules-demo-1440x900.png');
  await noHorizontalOverflow(page, 'demo Rules 1440x900');
  await next.click();
  assert.equal(await page.locator('.pagination span').innerText(), 'Страница 2 из 2');
  assert.deepEqual(await positions(), chainRules.slice(5).map(rule => rule.source_position));
  assert.equal(await next.isEnabled(), false);
  assert.equal(await previous.isEnabled(), true);
  await previous.click();
  assert.deepEqual(await positions(), chainRules.slice(0, 5).map(rule => rule.source_position));

  const filter = page.locator('#rule-filter');
  await filter.fill('NTP');
  const ntpRules = chainRules.filter(rule => JSON.stringify(rule).toLowerCase().includes('ntp'));
  assert.equal(ntpRules.length, 2);
  assert.equal(Number((await page.locator('.result-count').innerText()).match(/^\d+/)[0]), ntpRules.length);
  assert.deepEqual(await positions(), ntpRules.map(rule => rule.source_position));
  await filter.fill('');

  const forwardKey = demo.chains.find(chain => chain.chain === 'forward').key;
  await chainSelect.selectOption(forwardKey);
  selectedKey = await chainSelect.inputValue();
  chainRules = demo.rules.filter(rule => rule.chain_key === selectedKey);
  assert.equal(chainRules.length, 6);
  assert.equal(await page.locator('.result-count').innerText(), '6 правил в цепочке');
  await filter.fill('demo1');
  assert.equal(Number((await page.locator('.result-count').innerText()).match(/^\d+/)[0]), 6);
  assert.equal(await page.locator('.pagination span').innerText(), 'Страница 1 из 2');
  assert.deepEqual(await positions(), chainRules.slice(0, 5).map(rule => rule.source_position));
  await next.click();
  assert.deepEqual(await positions(), chainRules.slice(5).map(rule => rule.source_position));
  await previous.click();
  await filter.fill('198.51.100');
  const addressMatches = chainRules.filter(rule => JSON.stringify(rule).includes('198.51.100'));
  assert.deepEqual(await positions(), addressMatches.map(rule => rule.source_position));
  await filter.fill('');

  // Длинный handle остаётся точной десятичной строкой.
  await chainSelect.selectOption(demo.chains.find(chain => chain.chain === 'input').key);
  selectedKey = await chainSelect.inputValue();
  chainRules = demo.rules.filter(rule => rule.chain_key === selectedKey);
  const firstRule = page.locator('.rules-table tbody tr').filter({ hasText: 'Разрешить SSH из тестовой сети' });
  await firstRule.getByRole('button', { name: 'Открыть' }).click();
  const handleDialog = page.getByRole('dialog');
  await handleDialog.waitFor();
  assert.match(await handleDialog.innerText(), /4294967297/);
  await page.getByRole('button', { name: 'Закрыть подробности правила' }).click();

  await filter.fill('opaque');
  const opaqueRow = page.locator('.rules-table tbody tr').filter({ hasText: 'synthetic HTML text:' });
  await opaqueRow.waitFor();
  assert.match(await opaqueRow.innerText(), /OPAQUE/);
  assert.equal(await page.getByText('synthetic HTML text: <img src=x onerror=alert(1)>', { exact: true }).count(), 1);
  assert.equal(await page.locator('img[src="x"]').count(), 0, 'HTML fixture must remain text');
  await take(page, 'task001-rules-opaque-demo-1440x900.png');
  const openOpaque = opaqueRow.getByRole('button', { name: 'Открыть' });
  await openOpaque.focus();
  await page.keyboard.press('Enter');
  const opaqueDialog = page.getByRole('dialog');
  await opaqueDialog.waitFor();
  assert.equal(await page.locator('.rules-panel').getAttribute('inert'), '');
  assert.equal(await page.locator('.topbar').getAttribute('inert'), '');
  assert.equal(await page.locator('body').getAttribute('class'), 'lsg-modal-open');
  const opaqueDetails = await opaqueDialog.innerText();
  assert.match(opaqueDetails, /не интерпретируются/i);
  assert.match(opaqueDetails, /редактирование запрещено/i);
  assert.match(opaqueDetails, /x_lsg_demo/);
  assert.match(opaqueDetails, /4294967300/);
  await take(page, 'task001-opaque-detail-demo-1440x900.png');
  await noHorizontalOverflow(page, 'opaque details 1440x900');
  const closeDetails = page.getByRole('button', { name: 'Закрыть подробности правила' });
  await page.keyboard.press('Tab');
  assert.equal(await closeDetails.evaluate(element => element === document.activeElement), true, 'Tab остаётся внутри диалога');
  await page.keyboard.press('Shift+Tab');
  assert.equal(await closeDetails.evaluate(element => element === document.activeElement), true, 'Shift+Tab остаётся внутри диалога');
  await page.keyboard.press('Escape');
  await opaqueDialog.waitFor({ state: 'detached' });
  assert.equal(await page.locator('.rules-panel').getAttribute('inert'), null);
  assert.equal(await page.locator('body').getAttribute('class'), null);
  assert.equal(await openOpaque.evaluate(element => element === document.activeElement), true, 'Escape возвращает фокус на кнопку открытия');

  // Mobile screenshots and whole-page overflow checks.
  await page.setViewportSize({ width: 390, height: 844 });
  await ensureLogin(page, demoBase, testUsername, testPassword);
  await take(page, 'task001-dashboard-demo-390x844.png');
  await noHorizontalOverflow(page, 'demo dashboard 390x844');
  await page.goto(`${demoBase}/firewall/rules`, { waitUntil: 'domcontentloaded' });
  await page.locator('#chain-select').waitFor();
  await noHorizontalOverflow(page, 'demo Rules 390x844');
  await take(page, 'task001-rules-demo-390x844.png');
  await page.locator('#rule-filter').fill('opaque');
  const mobileOpaque = page.locator('.rules-table tbody tr').filter({ hasText: 'synthetic HTML text:' });
  await mobileOpaque.getByRole('button', { name: 'Открыть' }).click();
  await page.getByRole('dialog').waitFor();
  await noHorizontalOverflow(page, 'opaque details 390x844');
  await take(page, 'task001-opaque-detail-demo-390x844.png');

  // Ошибка запроса не включает demo; ручной повтор восстанавливает страницу.
  const failurePage = await context.newPage();
  const failureJsErrors = [];
  failurePage.on('pageerror', error => failureJsErrors.push(error.message));
  await failurePage.route(`${normalBase}/api/v1/firewall/rules`, route => route.abort());
  await ensureLogin(failurePage, normalBase);
  await failurePage.goto(`${normalBase}/firewall/rules`, { waitUntil: 'domcontentloaded' });
  await failurePage.getByRole('alert').getByText('Не удалось загрузить правила.').waitFor();
  assert.equal(await failurePage.locator('.demo-badge').count(), 0, 'ошибка обычного режима не включает demo');
  await failurePage.unroute(`${normalBase}/api/v1/firewall/rules`);
  await failurePage.getByRole('button', { name: 'Повторить' }).click();
  await failurePage.getByText('Источник данных отключён', { exact: true }).waitFor();
  assert.equal(await failurePage.locator('#chain-select').count(), 0);
  assert.equal(await failurePage.locator('.demo-badge').count(), 0);
  assert.deepEqual(failureJsErrors, []);
  await failurePage.close();

  // HTTPS обслуживает локальный rustls instance; сессия остаётся Secure/HttpOnly.
  const tlsPage = await tlsContext.newPage();
  const tlsErrors = [];
  tlsPage.on('pageerror', error => tlsErrors.push(error.message));
  tlsPage.on('console', message => {
    const expectedAnonymousAuth =
      message.type() === 'error' &&
      /^Failed to load resource: the server responded with a status of 401\b/.test(message.text());
    const expectedDisabledSource =
      message.type() === 'error' &&
      /^Failed to load resource: the server responded with a status of 503\b/.test(message.text());
    if (message.type() === 'error' && !expectedAnonymousAuth && !expectedDisabledSource) {
      tlsErrors.push(message.text());
    }
  });
  await ensureLogin(tlsPage, tlsBase, testUsername, activePassword);
  const tlsHealth = await tlsPage.request.get(`${tlsBase}/healthz`);
  assert.equal(tlsHealth.status(), 200);
  assert.match(tlsHealth.headers()['content-security-policy'], /wasm-unsafe-eval/);
  const sessionCookie = (await tlsContext.cookies(tlsBase)).find(cookie => cookie.name === '__Host-lsg_session');
  assert.ok(sessionCookie, 'HTTPS создаёт host-only __Host session cookie');
  assert.equal(sessionCookie.httpOnly, true);
  assert.equal(sessionCookie.secure, true);
  assert.equal(sessionCookie.sameSite, 'Strict');
  assert.equal(await tlsPage.evaluate(() => document.cookie.includes('lsg_session')), false);
  const rejectedHost = await tlsPage.request.get(`${tlsBase}/healthz`, {
    headers: { host: 'untrusted.invalid' },
  });
  assert.equal(rejectedHost.status(), 421);
  assert.deepEqual(tlsErrors, []);
  const tlsViolations = await tlsPage.evaluate(() => window.__lsgCspViolations || []);
  cspViolations.push(...tlsViolations);

  const violations = await page.evaluate(() => window.__lsgCspViolations || []);
  cspViolations.push(...violations);
  assert.deepEqual(pageErrors, [], 'ошибок JavaScript и сообщений CSP быть не должно');
  assert.deepEqual(cspViolations, [], 'CSP не должна блокировать локальные ресурсы');
  assert.deepEqual(externalRequests, [], 'ресурсы интерфейса не должны загружаться с внешних origin');
  console.log('BROWSER_CHECKS=PASS');
  console.log('HTTPS_REGRESSION=PASS');
  console.log(`RULES_API_TOTAL=${demo.rules.length}; INPUT=${demo.chains.map(chain => demo.rules.filter(rule => rule.chain_key === chain.key).length).join(',')}`);
  console.log(`SCREENSHOTS=${evidence}`);
} finally {
  await tlsContext.close().catch(() => {});
  await browser.close().catch(() => {});
}
