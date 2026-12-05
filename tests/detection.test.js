/**
 * ============================================================================
 * FILE: tests/detection.test.js
 * ============================================================================
 * PURPOSE:
 *   Unified automated test suite verifying PhishGuard's simplified detection
 *   engine (src/detector.js) and Chrome MV3 background worker (background.js).
 *
 * WHAT THIS FILE TESTS:
 *   1. Legitimate & unfamiliar domains classify as SAFE (no stored databases).
 *   2. Harmless technical domains (a11y.dev, html5.org, localhost) stay SAFE.
 *   3. Digit substitutions (g00gle, amaz0n, paypa1) flag SUSPICIOUS -> PHISHING.
 *   4. Punycode/Unicode homographs flag PHISHING; valid IDNs (bücher.de) stay SAFE.
 *   5. IP addresses, authority "@", double encoding, and open redirects flag PHISHING.
 *   6. Exempt schemes (chrome://, about:blank, file://, PDF viewer) stay EXEMPT.
 *   7. Invalid/empty/javascript URLs fail safely to UNVERIFIED.
 *   8. background.js redirects phishing tabs to index.html?mode=warning&... and
 *      handles popup/scanner messages cleanly in a mocked Chrome runtime.
 *
 * PROJECT MAP:
 *   Run with: npm test (or node --test tests/detection.test.js)
 *   Tests:    src/detector.js + background.js
 * ============================================================================
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..');
const Detector = require(path.join(ROOT, 'src', 'detector.js'));

function assertValidRules(res, urlLabel) {
  assert.ok(Array.isArray(res.rules), `${urlLabel}: missing rules array`);
  for (const r of res.rules) {
    assert.ok(typeof r.ruleId === 'string' && r.ruleId.length > 0, `${urlLabel}: empty ruleId`);
    assert.ok(typeof r.ruleName === 'string' && r.ruleName.length > 0, `${urlLabel}: empty ruleName`);
    assert.ok(typeof r.category === 'string' && r.category.length > 0, `${urlLabel}: empty category`);
    assert.ok(['low', 'medium', 'high'].includes(r.severity), `${urlLabel}: invalid severity`);
    assert.ok(['weak', 'medium', 'strong'].includes(r.indicatorStrength), `${urlLabel}: invalid strength`);
    assert.equal(typeof r.weight, 'number');
  }
}

test('Legitimate, unfamiliar, and harmless HTTP/tech URLs classify as SAFE without stored brand lists', () => {
  assert.equal(Detector.BRAND_CATALOG, undefined);
  assert.equal(Detector.URL_SHORTENERS, undefined);

  const safeUrls = [
    'https://google.com/',
    'https://www.google.com/',
    'https://myaccount.google.com/security',
    'https://paypal.com/',
    'https://example.com/',
    'https://en.wikipedia.org/wiki/Phishing',
    'https://unknown-local-bakery.org/menu',
    'https://unfamiliar-small-business-store.com/products/coffee-beans?page=2',
    'https://node2.com/',
    'https://shop24.com/',
    'https://web3.dev/',
    'https://my-blog.example.com/',
    'https://a11y.dev/',
    'https://i18n.example.org/',
    'https://w3c.org/',
    'https://html5.org/',
    'https://base64.org/',
    'https://github.com/login',
    'http://localhost:3000/login',
    'https://app.example.com/oauth/authorize?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback',
  ];

  for (const url of safeUrls) {
    const res = Detector.analyzeUrl(url);
    assertValidRules(res, url);
    assert.equal(res.classification, 'SAFE', `Expected SAFE for ${url}, got ${res.classification} (${res.riskScore})`);
    assert.equal(res.uiState, 'safe');
    assert.equal(res.shouldBlock, false);
  }

  const httpRes = Detector.analyzeUrl('http://example.com/');
  assert.equal(httpRes.classification, 'SAFE');
  assert.ok(httpRes.checks.some((c) => c.name === 'Unencrypted HTTP connection' && c.status === 'Not Secure'));
});

test('Digit substitution detects lookalike domains and escalates to PHISHING with lure context', () => {
  for (const url of ['https://qa1am.com/', 'https://g00gle.com/', 'https://amaz0n.com/', 'https://paypa1.com/', 'https://0utlook.com/']) {
    const res = Detector.analyzeUrl(url);
    assertValidRules(res, url);
    assert.equal(res.classification, 'SUSPICIOUS', `Expected SUSPICIOUS for bare ${url}`);
    assert.equal(res.uiState, 'phishing');
    assert.equal(res.shouldBlock, true);
  }

  for (const url of [
    'http://qa1am.tk/login',
    'https://qa1am.com/verify-account/login.php',
    'https://g00gle.com/login',
    'https://amaz0n.com/signin',
    'https://paypa1.com/login',
    'http://paypa1.tk/verify-account/login.php',
  ]) {
    const res = Detector.analyzeUrl(url);
    assertValidRules(res, url);
    assert.equal(res.classification, 'PHISHING', `Expected PHISHING for ${url}, got ${res.classification} (${res.riskScore})`);
    assert.equal(res.riskLevel, 'High Risk');
    assert.equal(res.shouldBlock, true);
  }
});

test('Punycode and mixed-script Unicode homographs trigger PHISHING while valid single-script IDNs stay SAFE', () => {
  for (const badIdn of [
    'https://p\u0430ypal.com/',
    'https://p\u0430ypal.com/login',
    'https://xn--microsft-sbh.com/login',
    'https://xn--pypal-4ve.com/login',
  ]) {
    const res = Detector.analyzeUrl(badIdn);
    assertValidRules(res, badIdn);
    assert.equal(res.classification, 'PHISHING', `Expected PHISHING for ${badIdn}`);
    assert.ok(res.rules.some((r) => r.ruleId === 'mixed_scripts_in_domain'));
    assert.ok(res.rules.some((r) => r.ruleId === 'idn_homoglyph_mimicry'));
  }

  assert.equal(Detector.decodePunycodeDomain('xn--bcher-kva.de'), 'bücher.de');
  const validIdn = Detector.analyzeUrl('https://xn--bcher-kva.de/');
  assert.equal(validIdn.classification, 'SAFE');
  assert.equal(validIdn.shouldBlock, false);
});

test('IP hosts, subdomain mimicry, authority "@", encoding, and redirects classify accurately', () => {
  assert.equal(Detector.analyzeUrl('http://45.33.32.156/').classification, 'SUSPICIOUS');
  assert.equal(Detector.analyzeUrl('https://microsoftonline.com.attacker.com/').classification, 'SUSPICIOUS');

  const highRiskUrls = [
    'http://45.33.32.156/verify-account',
    'http://[2001:db8::1]/account/login/verify',
    'http://3325256746/verify-login.php',
    'http://0xc6.0x33.0x64.0x2a/signin',
    'https://login.microsoftonline.com.evil.com/',
    'https://accounts.google.com.evil.com/',
    'https://paypal.com.example.org/verify',
    'https://secure.account.verify.update.billing.example-portal.top/signin',
    'https://login.example.com@evil-login.tk/verify',
    'https://example.org%40evil.com/login',
    'https://verify-account.example.org/%70%61%79/%2e%2e%25%32%46login.php?u=aHR0cHM6Ly9leGFtcGxlLm9yZw==',
    'https://example.org/redirect?next=https://evil-verify.tk/go?target=https%3A%2F%2Fexample.net%2Flogin',
    'https://login-check.example.top/#aHR0cHM6Ly9leGFtcGxlLm9yZw==',
    'http://https-login.example.org:8443/http://target/signin',
  ];

  for (const url of highRiskUrls) {
    const res = Detector.analyzeUrl(url);
    assertValidRules(res, url);
    assert.equal(res.classification, 'PHISHING', `Expected PHISHING for ${url}, got ${res.classification} (${res.riskScore})`);
    assert.equal(res.shouldBlock, true);
  }
});

test('Invalid/empty inputs resolve to UNVERIFIED and internal browser/PDF/local URLs stay EXEMPT', () => {
  for (const bad of ['', null, undefined, 'javascript:alert(1)', 'not a valid ::: url']) {
    const res = Detector.analyzeUrl(bad);
    assert.equal(res.classification, 'UNVERIFIED');
    assert.equal(res.statusTitle, 'Unable to Verify URL');
    assert.equal(res.shouldBlock, true);
  }

  for (const exemptUrl of [
    'chrome://extensions',
    'edge://settings/privacy',
    'about:blank',
    'chrome-extension://mhjfbmdgcfjbbpaeojofohoefgiehjai/index.html',
    'file:///C:/Users/demo/report.pdf',
  ]) {
    const res = Detector.analyzeUrl(exemptUrl);
    assert.equal(res.classification, 'EXEMPT');
    assert.equal(res.exempt, true);
    assert.equal(res.shouldBlock, false);
    assert.equal(res.uiState, 'neutral');
    assert.equal(res.rules.length, 0);
  }

  const freshPhish = Detector.analyzeUrl('https://fresh-lure.example/login/password/verify', {
    registrationInfo: { domainAgeDays: 4 },
  });
  assert.equal(freshPhish.classification, 'PHISHING');
  assert.ok(freshPhish.rules.some((r) => r.ruleId === 'very_recent_domain'));
});

test('Background service worker evaluates tabs, redirects phishing URLs, and answers scanner/status messages', async () => {
  const listeners = {};
  const tabUrls = new Map([[1, 'https://example.com/']]);
  const tabUpdates = [];

  const mockChrome = {
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p || ''}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: (fn) => { listeners.onMessage = fn; } },
    },
    storage: {
      session: {
        _store: {},
        async get(k) { return { [k]: this._store[k] }; },
        async set(obj) { Object.assign(this._store, obj); },
      },
    },
    action: {
      setIcon: async () => {},
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
      setTitle: async () => {},
      setPopup: async () => {},
      onClicked: { addListener: () => {} },
    },
    webNavigation: {
      onBeforeNavigate: { addListener: () => {} },
      onCommitted: { addListener: () => {} },
      onHistoryStateUpdated: { addListener: () => {} },
      onReferenceFragmentUpdated: { addListener: () => {} },
      onErrorOccurred: { addListener: () => {} },
    },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      get: async (id) => ({ id, url: tabUrls.get(id) || '' }),
      query: async () => [],
      update: async (id, patch) => {
        if (patch.url) tabUrls.set(id, patch.url);
        tabUpdates.push({ id, ...patch });
        return { id, url: tabUrls.get(id) };
      },
      create: async (props) => ({ id: 99, ...props }),
    },
  };

  const sandbox = {
    console,
    URL,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    chrome: mockChrome,
    self: null,
    importScripts: (...paths) => {
      for (const rel of paths) {
        vm.runInContext(fs.readFileSync(path.join(ROOT, rel), 'utf8'), ctx);
      }
    },
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8'), ctx);

  // 1. Safe site allows browsing without warning redirect
  const safeRes = await ctx.evaluateTabNavigation(1, 'https://example.com/');
  assert.equal(safeRes.classification, 'SAFE');
  assert.equal(safeRes.blocked, false);

  // 2. Phishing URL triggers redirect to index.html?mode=warning...
  const phishRes = await ctx.evaluateTabNavigation(1, 'https://g00gle.com/login');
  assert.equal(phishRes.classification, 'PHISHING');
  assert.equal(phishRes.blocked, true);
  assert.ok(tabUrls.get(1).startsWith('chrome-extension://mock-ext-id/index.html?mode=warning'));

  // 3. Manual scan message evaluates URL cleanly without mutating tabs
  const scanReply = await new Promise((resolve) => {
    listeners.onMessage({ type: 'PHISHGUARD_MANUAL_SCAN', url: 'https://paypa1.com/login' }, {}, resolve);
  });
  assert.equal(scanReply.ok, true);
  assert.equal(scanReply.result.classification, 'PHISHING');

  // 4. Back to safety restores last safe URL
  const safetyReply = await new Promise((resolve) => {
    listeners.onMessage({ type: 'PHISHGUARD_BACK_TO_SAFETY', tabId: 1 }, {}, resolve);
  });
  assert.equal(safetyReply.ok, true);
  assert.equal(safetyReply.navigatedTo, 'https://example.com/');
  assert.ok(tabUpdates.length >= 2);
});
