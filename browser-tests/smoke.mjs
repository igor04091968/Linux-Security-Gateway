import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { chromium } from 'playwright';

const normalBase = process.env.LSG_URL_NORMAL;
const demoBase = process.env.LSG_URL_DEMO;
assert.ok(normalBase, 'LSG_URL_NORMAL должен указывать на локальный обычный режим');
assert.ok(demoBase, 'LSG_URL_DEMO должен указывать на локальный demo-режим');
for (const value of [normalBase, demoBase]) {
  const url = new URL(value);
  assert.equal(url.protocol, 'http:');
  assert.equal(url.hostname, '127.0.0.1', 'браузерные тесты работают только с loopback');
}

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const evidence = path.join(root, 'docs', 'evidence');
await mkdir(evidence, { recursive: true });
const browser = await chromium.launch({ headless: process.env.CI === 'true' });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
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

async function noHorizontalOverflow(page, label) {
  const widths = await page.evaluate(() => ({
    client: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  assert.ok(widths.document <= widths.client, `${label}: горизонтальная прокрутка страницы ${JSON.stringify(widths)}`);
}

async function take(page, name) {
  await page.screenshot({ path: path.join(evidence, name) });
}

try {
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', error => pageErrors.push(error.message));
  page.on('console', message => {
    if (message.type() === 'error') {
      pageErrors.push(message.text());
    }
  });

  // Обычный режим: состояния процесса доступны, сетевой источник явно отключён.
  await page.goto(normalBase, { waitUntil: 'networkidle' });
  assert.equal(await page.locator('.demo-badge').count(), 0);
  await page.getByText('Сбор данных о сетевых интерфейсах и правилах отключён.', { exact: false }).waitFor();
  const normalHealth = await page.request.get(`${normalBase}/healthz`);
  assert.equal(normalHealth.status(), 200);
  assert.equal((await normalHealth.json()).status, 'ok');
  const normalRulesResponse = await page.request.get(`${normalBase}/api/v1/firewall/rules`);
  const normalRules = await normalRulesResponse.json();
  assert.equal(normalRulesResponse.status(), 200);
  assert.equal(normalRules.state, 'source_disabled');
  assert.deepEqual(normalRules.rules, []);
  await take(page, 'task001-dashboard-normal-1440x900.png');
  await noHorizontalOverflow(page, 'обычный dashboard 1440x900');

  await page.goto(`${normalBase}/firewall/rules`, { waitUntil: 'networkidle' });
  await page.getByText('Источник данных отключён', { exact: true }).waitFor();
  assert.equal(await page.locator('.rules-table').count(), 0);
  await page.reload({ waitUntil: 'networkidle' });
  await page.getByText('Источник данных отключён', { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(normalBase, { waitUntil: 'networkidle' });
  await take(page, 'task001-dashboard-normal-390x844.png');
  await noHorizontalOverflow(page, 'обычный dashboard 390x844');

  // Неизвестный API route остаётся JSON 404.
  const unknown = await page.request.get(`${normalBase}/api/v1/not-a-route`);
  assert.equal(unknown.status(), 404);
  assert.match(unknown.headers()['content-type'], /application\/json/);
  assert.equal((await unknown.json()).code, 'api_route_not_found');

  // Demo-режим: цепочки, фильтр до пагинации, порядок и opaque object.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(demoBase, { waitUntil: 'networkidle' });
  await page.locator('.demo-badge').waitFor();
  await take(page, 'task001-dashboard-demo-1440x900.png');
  await noHorizontalOverflow(page, 'demo dashboard 1440x900');
  const demoResponse = await page.request.get(`${demoBase}/api/v1/firewall/rules`);
  const demo = await demoResponse.json();
  assert.equal(demoResponse.status(), 200);
  assert.equal(demo.mode, 'demo');
  assert.equal(demo.rules.length, 14);
  assert.deepEqual(demo.chains.map(chain => demo.rules.filter(rule => rule.chain_key === chain.key).length), [8, 6]);

  await page.goto(`${demoBase}/firewall/rules`, { waitUntil: 'networkidle' });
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
  await page.goto(demoBase, { waitUntil: 'networkidle' });
  await take(page, 'task001-dashboard-demo-390x844.png');
  await noHorizontalOverflow(page, 'demo dashboard 390x844');
  await page.goto(`${demoBase}/firewall/rules`, { waitUntil: 'networkidle' });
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
  await failurePage.goto(`${normalBase}/firewall/rules`, { waitUntil: 'networkidle' });
  await failurePage.getByRole('alert').getByText('Не удалось загрузить правила.').waitFor();
  assert.equal(await failurePage.locator('.demo-badge').count(), 0, 'ошибка обычного режима не включает demo');
  await failurePage.unroute(`${normalBase}/api/v1/firewall/rules`);
  await failurePage.getByRole('button', { name: 'Повторить' }).click();
  await failurePage.getByText('Источник данных отключён', { exact: true }).waitFor();
  assert.equal(await failurePage.locator('#chain-select').count(), 0);
  assert.equal(await failurePage.locator('.demo-badge').count(), 0);
  assert.deepEqual(failureJsErrors, []);
  await failurePage.close();

  const violations = await page.evaluate(() => window.__lsgCspViolations || []);
  cspViolations.push(...violations);
  assert.deepEqual(pageErrors, [], 'ошибок JavaScript и сообщений CSP быть не должно');
  assert.deepEqual(cspViolations, [], 'CSP не должна блокировать локальные ресурсы');
  assert.deepEqual(externalRequests, [], 'ресурсы интерфейса не должны загружаться с внешних origin');
  console.log('BROWSER_CHECKS=PASS');
  console.log(`RULES_API_TOTAL=${demo.rules.length}; INPUT=${demo.chains.map(chain => demo.rules.filter(rule => rule.chain_key === chain.key).length).join(',')}`);
  console.log(`SCREENSHOTS=${evidence}`);
} finally {
  await browser.close();
}
