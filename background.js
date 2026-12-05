/**
 * ============================================================================
 * FILE: background.js
 * ============================================================================
 * PURPOSE:
 *   Chrome Manifest V3 Background Service Worker for PhishGuard.
 *   Monitors browser tab navigation in real time, runs the detection engine on
 *   visited URLs, updates toolbar icons/badges, and blocks dangerous sites.
 *
 * WHAT THIS FILE DOES:
 *   1. Loads src/detector.js via importScripts().
 *   2. Persists per-tab security verdicts & dismissed hostnames in
 *      chrome.storage.session (survives MV3 service worker restarts).
 *   3. Listens to webNavigation and tabs events to scan URLs automatically.
 *   4. Redirects suspicious/phishing tabs to index.html?mode=warning&...
 *   5. Updates the toolbar icon/badge (Safe / Warning / Danger / Default).
 *   6. Responds to messages from content.js and src/app.js.
 *
 * PROJECT MAP & MESSAGE FLOW:
 *   Imports:     src/detector.js (PhishGuardDetector.analyzeUrl / normalizeUrl)
 *   Talks to:
 *     - content.js  -> PHISHGUARD_CONTENT_URL, PHISHGUARD_PAGE_SIGNALS
 *     - src/app.js  -> PHISHGUARD_GET_TAB_STATUS, PHISHGUARD_GET_LAST_TARGET_TAB,
 *                      PHISHGUARD_REANALYZE_URL, PHISHGUARD_BACK_TO_SAFETY,
 *                      PHISHGUARD_DISMISS_WARNING, PHISHGUARD_REENABLE_PROTECTION,
 *                      PHISHGUARD_MANUAL_SCAN
 * ============================================================================
 */
importScripts('./src/detector.js');

'use strict';

// ============================================================================
// SECTION 1: CONSTANTS, URL HELPERS & VERIFICATION FALLBACKS
// ============================================================================

const SESSION_STORAGE_KEY = 'phishguard_tab_states_v1';
const DETECTOR_ENGINE_VERSION = 8;
const POPUP_PAGE_PATH = 'index.html?mode=popup';
const REDIRECT_LOCK_MS = 350;

const ICON_SETS = {
  default: { 16: 'icons/icon-default-16.png', 32: 'icons/icon-default-32.png', 48: 'icons/icon-default-48.png', 128: 'icons/icon-default-128.png' },
  safe:    { 16: 'icons/icon-safe-16.png',    32: 'icons/icon-safe-32.png',    48: 'icons/icon-safe-48.png',    128: 'icons/icon-safe-128.png' },
  warning: { 16: 'icons/icon-warning-16.png', 32: 'icons/icon-warning-32.png', 48: 'icons/icon-warning-48.png', 128: 'icons/icon-warning-128.png' },
  danger:  { 16: 'icons/icon-danger-16.png',  32: 'icons/icon-danger-32.png',  48: 'icons/icon-danger-48.png',  128: 'icons/icon-danger-128.png' },
};

const tabStates = new Map();
const redirectLocks = new Map();
let hydrationPromise = null;
let lastSourceTab = { tabId: null, url: '' };

function getUiBaseUrl() {
  return chrome.runtime.getURL('index.html');
}

function isUiPageUrl(url) {
  return typeof url === 'string' && url.startsWith(getUiBaseUrl());
}

function isExtensionUiPageUrl(url) {
  if (typeof url !== 'string') return false;
  const extRoot = chrome.runtime.getURL('');
  return isUiPageUrl(url) || (Boolean(extRoot) && url.startsWith(extRoot));
}

function parseUiParams(url) {
  try {
    const parsed = new URL(url);
    const rawTab = parsed.searchParams.get('tabId') ?? parsed.searchParams.get('targetTabId');
    return {
      mode: parsed.searchParams.get('mode') || '',
      targetUrl: parsed.searchParams.get('url') || parsed.searchParams.get('targetUrl') || '',
      tabId: rawTab !== null && rawTab !== '' && !Number.isNaN(Number(rawTab)) ? Number(rawTab) : null,
    };
  } catch (_) {
    return { mode: '', targetUrl: '', tabId: null };
  }
}

function buildStatusTabUrl(targetTabId, targetUrl) {
  const params = new URLSearchParams({ mode: 'status' });
  if (typeof targetTabId === 'number' && !Number.isNaN(targetTabId)) params.set('targetTabId', String(targetTabId));
  if (targetUrl) params.set('targetUrl', targetUrl);
  return `${getUiBaseUrl()}?${params.toString()}`;
}

function getHostnameForUrl(rawUrl) {
  const normalized = PhishGuardDetector.normalizeUrl(rawUrl);
  return normalized ? normalized.hostname.toLowerCase() : '';
}

function isExemptResult(result) {
  return Boolean(result && (result.exempt || result.isInternalBrowserPage || result.classification === 'EXEMPT'));
}

function extractOutcome(result) {
  if (!result || typeof result !== 'object') return 'UNVERIFIED';
  if (isExemptResult(result)) return 'EXEMPT';
  const raw = typeof result.outcome === 'string' ? result.outcome : result.classification;
  if (['SAFE', 'SUSPICIOUS', 'PHISHING', 'UNVERIFIED'].includes(raw)) return raw;
  return 'UNVERIFIED';
}

function shouldWarnForOutcome(outcome) {
  return outcome !== 'SAFE'; // Warn on SUSPICIOUS, PHISHING, or UNVERIFIED
}

function buildExtensionUiMeta(titleLabel) {
  return {
    supported: false, exempt: true, valid: false, isInternalBrowserPage: true, isExtensionUiPage: true,
    uiState: 'neutral', extensionTitle: titleLabel || 'PhishGuard – Extension Interface',
    outcome: 'EXEMPT', classification: 'EXEMPT', riskLevel: 'Exempt', riskBadge: 'EXEMPT',
  };
}

function buildVerificationFailedResult(targetUrl, reason) {
  const host = getHostnameForUrl(targetUrl);
  return {
    supported: true, valid: false, verificationFailed: true,
    url: String(targetUrl || ''), displayUrl: String(targetUrl || 'Unverified URL'),
    domain: host, detectedDomain: host, hostname: host, impersonatedBrand: null,
    uiState: 'phishing', outcome: 'UNVERIFIED', classification: 'UNVERIFIED', riskBadge: 'UNVERIFIED',
    shouldBlock: true, riskScore: 0, riskLevel: 'Unverified', severity: 'unknown',
    headerSubtitle: '⚠️ Caution: Verification Failed',
    statusTitle: 'Unable to Verify URL',
    statusDetail: reason || 'URL verification failed due to a technical error or insufficient data.',
    checksHeading: 'Verification details',
    checks: [
      { name: 'URL verification', status: 'Failed', type: 'passed' },
      { name: 'Confirmed phishing indicators', status: 'None confirmed', type: 'passed' },
    ],
    recommendation: 'Verification could not complete. Confirm the website destination before entering sensitive details.',
    indicators: [], rules: [],
  };
}

// ============================================================================
// SECTION 2: SESSION STORAGE PERSISTENCE
// ============================================================================

function createEmptyTabState() {
  return {
    currentUrl: '', lastAnalyzedUrl: '', lastAnalyzedAt: 0,
    lastResult: null, lastSafeUrl: '', dismissedHostnames: [],
    pendingWarning: null, pageSignals: null,
  };
}

function getOrCreateTabState(tabId) {
  if (!tabStates.has(tabId)) tabStates.set(tabId, createEmptyTabState());
  return tabStates.get(tabId);
}

async function ensureHydrated() {
  if (hydrationPromise) return hydrationPromise;
  hydrationPromise = (async () => {
    try {
      if (!chrome.storage || !chrome.storage.session) return;
      const stored = await chrome.storage.session.get(SESSION_STORAGE_KEY);
      const data = stored && stored[SESSION_STORAGE_KEY];
      if (!data || typeof data !== 'object') return;

      const sameVersion = data._meta && data._meta.detectorEngineVersion === DETECTOR_ENGINE_VERSION;
      if (data._meta && data._meta.lastSourceTab) {
        lastSourceTab = {
          tabId: data._meta.lastSourceTab.tabId ?? null,
          url: data._meta.lastSourceTab.url || '',
        };
      }
      for (const [key, val] of Object.entries(data)) {
        if (key === '_meta' || !val || typeof val !== 'object') continue;
        const tabId = Number(key);
        if (Number.isNaN(tabId)) continue;
        const restored = { ...createEmptyTabState(), ...val };
        if (!sameVersion) {
          restored.lastAnalyzedUrl = '';
          restored.lastResult = null;
          restored.pendingWarning = null;
        }
        tabStates.set(tabId, restored);
      }
    } catch (_) {
      // Fall back to in-memory state if session storage is unavailable
    }
  })();
  return hydrationPromise;
}

async function persistTabStates() {
  try {
    if (!chrome.storage || !chrome.storage.session) return;
    const out = { _meta: { lastSourceTab, detectorEngineVersion: DETECTOR_ENGINE_VERSION } };
    for (const [tabId, st] of tabStates.entries()) {
      out[String(tabId)] = {
        ...st,
        lastResult: st.lastResult ? { ...st.lastResult, features: undefined } : null,
        pendingWarning: st.pendingWarning
          ? { ...st.pendingWarning, result: st.pendingWarning.result ? { ...st.pendingWarning.result, features: undefined } : null }
          : null,
      };
    }
    await chrome.storage.session.set({ [SESSION_STORAGE_KEY]: out });
  } catch (_) {}
}

// ============================================================================
// SECTION 3: TOOLBAR ICON, BADGE & POPUP CONTROL
// ============================================================================

async function updateActionForTab(tabId, result, isDismissed, options) {
  if (typeof tabId !== 'number' || tabId < 0) return;

  // Suppress popup when warning page is active so clicking toolbar focuses warning instead
  if (chrome.action && chrome.action.setPopup) {
    try {
      const isWarningTab = Boolean(options && options.isWarningTab);
      const isExempt = isExemptResult(result);
      const shouldWarn = !isExempt && shouldWarnForOutcome(extractOutcome(result));
      const suppress = isWarningTab || (!isExempt && shouldWarn && !isDismissed);
      await chrome.action.setPopup({ tabId, popup: suppress ? '' : POPUP_PAGE_PATH });
    } catch (_) {}
  }

  try {
    if (!result || isExemptResult(result)) {
      if (chrome.action.setIcon) await chrome.action.setIcon({ tabId, path: ICON_SETS.default });
      await chrome.action.setBadgeText({ tabId, text: '' });
      await chrome.action.setTitle({ tabId, title: (result && (result.extensionTitle || result.statusTitle)) || 'PhishGuard – Exempt page (not scanned)' });
      return;
    }

    const outcome = extractOutcome(result);
    if (outcome === 'PHISHING') {
      if (chrome.action.setIcon) await chrome.action.setIcon({ tabId, path: ICON_SETS.danger });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
      await chrome.action.setBadgeText({ tabId, text: isDismissed ? '!' : '' });
      await chrome.action.setTitle({ tabId, title: isDismissed ? 'PhishGuard – Phishing Warning Dismissed' : 'PhishGuard – Phishing Indicators Detected' });
    } else if (outcome === 'SUSPICIOUS') {
      if (chrome.action.setIcon) await chrome.action.setIcon({ tabId, path: ICON_SETS.warning });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
      await chrome.action.setBadgeText({ tabId, text: '' });
      await chrome.action.setTitle({ tabId, title: 'PhishGuard – Suspicious URL Indicators Detected' });
    } else if (outcome === 'SAFE') {
      if (chrome.action.setIcon) await chrome.action.setIcon({ tabId, path: ICON_SETS.safe });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#15803d' });
      await chrome.action.setBadgeText({ tabId, text: '' });
      await chrome.action.setTitle({ tabId, title: 'PhishGuard – Safe: No Suspicious Indicators Found' });
    } else {
      if (chrome.action.setIcon) await chrome.action.setIcon({ tabId, path: ICON_SETS.warning });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
      await chrome.action.setBadgeText({ tabId, text: '?' });
      await chrome.action.setTitle({ tabId, title: 'PhishGuard – Unverified: Verification Failed' });
    }
  } catch (_) {}
}

// ============================================================================
// SECTION 4: URL EVALUATION, WARNING REDIRECT & BACK TO SAFETY
// ============================================================================

async function redirectTabToWarning(tabId, targetUrl) {
  const now = Date.now();
  const lock = redirectLocks.get(tabId);
  if (lock && lock.targetUrl === targetUrl && now - lock.at < REDIRECT_LOCK_MS) return false;
  redirectLocks.set(tabId, { targetUrl, at: now });

  try {
    const liveTab = await chrome.tabs.get(tabId);
    if (liveTab && isUiPageUrl(liveTab.url) && parseUiParams(liveTab.url).targetUrl === targetUrl) return false;
  } catch (_) {}

  const warningUrl = `${getUiBaseUrl()}?mode=warning&tabId=${encodeURIComponent(String(tabId))}&url=${encodeURIComponent(targetUrl)}`;
  try {
    await chrome.tabs.update(tabId, { url: warningUrl });
    return true;
  } catch (_) {
    return false;
  }
}

async function evaluateTabNavigation(tabId, rawUrl, options = {}) {
  if (typeof tabId !== 'number' || tabId < 0) return null;
  await ensureHydrated();
  const state = getOrCreateTabState(tabId);

  // If tab hit chrome-error while a pending warning existed, restore warning page
  if (typeof rawUrl === 'string' && rawUrl.startsWith('chrome-error://') && state.pendingWarning && state.pendingWarning.targetUrl) {
    const blockedUrl = state.pendingWarning.targetUrl;
    const res = PhishGuardDetector.analyzeUrl(blockedUrl);
    const host = (res && res.hostname) || getHostnameForUrl(blockedUrl);
    const dismissed = Boolean(host && state.dismissedHostnames.includes(host));
    if (shouldWarnForOutcome(extractOutcome(res)) && !dismissed && !options.skipRedirect) {
      await redirectTabToWarning(tabId, blockedUrl);
    }
    return res;
  }

  // Skip detection on PhishGuard's own UI pages (?mode=warning|status|scanner)
  if (isUiPageUrl(rawUrl)) {
    const params = parseUiParams(rawUrl);
    if (params.mode === 'scanner') {
      await updateActionForTab(tabId, buildExtensionUiMeta('PhishGuard – Manual URL Scanner'), false);
      return null;
    }
    const isWarningTab = params.mode === 'warning';
    const targetState = typeof params.tabId === 'number' ? tabStates.get(params.tabId) : null;
    const underlyingUrl = params.targetUrl || (targetState && targetState.currentUrl) || (state.pendingWarning && state.pendingWarning.targetUrl) || '';
    if (underlyingUrl && !isExtensionUiPageUrl(underlyingUrl)) {
      const evaluated = PhishGuardDetector.analyzeUrl(underlyingUrl);
      const host = (evaluated && evaluated.hostname) || getHostnameForUrl(underlyingUrl);
      const dismissed = Boolean(host && targetState && targetState.dismissedHostnames.includes(host));
      await updateActionForTab(tabId, evaluated, dismissed, { isWarningTab });
      return evaluated;
    }
    await updateActionForTab(tabId, buildExtensionUiMeta(), false, { isWarningTab });
    return null;
  }

  if (isExtensionUiPageUrl(rawUrl)) {
    await updateActionForTab(tabId, buildExtensionUiMeta('PhishGuard – Manual URL Scanner'), false);
    return null;
  }

  // Handle exempt internal browser pages or unsupported URLs
  const scope = PhishGuardDetector.classifyExemptUrl(rawUrl);
  if (scope.isExempt || !PhishGuardDetector.isSupportedUrl(rawUrl)) {
    const empty = !rawUrl || typeof rawUrl !== 'string' || !rawUrl.trim();
    const res = PhishGuardDetector.analyzeUrl(rawUrl);
    state.currentUrl = rawUrl || '';
    state.lastAnalyzedUrl = rawUrl || '';
    state.lastAnalyzedAt = Date.now();
    state.lastResult = res;
    state.pendingWarning = null;
    redirectLocks.delete(tabId);

    if (empty || scope.isExempt || isExemptResult(res)) {
      await updateActionForTab(tabId, empty ? buildExtensionUiMeta() : res, false);
      await persistTabStates();
      return { ...res, dismissed: false, blocked: false };
    }
    if (!options.skipRedirect) {
      state.pendingWarning = { targetUrl: rawUrl || '', result: res, createdAt: Date.now() };
      await redirectTabToWarning(tabId, rawUrl || '');
      await updateActionForTab(tabId, res, false);
      await persistTabStates();
      return { ...res, dismissed: false, blocked: true };
    }
    await updateActionForTab(tabId, res, false);
    await persistTabStates();
    return res;
  }

  // Analyze supported HTTP/HTTPS URL
  const normalizedUrl = PhishGuardDetector.normalizeUrl(rawUrl)?.href || rawUrl;
  const pageSignals =
    options.pageSignals && options.pageSignalsUrl === normalizedUrl
      ? options.pageSignals
      : state.pageSignals && state.pageSignals.url === normalizedUrl
        ? state.pageSignals
        : null;

  let result;
  try {
    result = PhishGuardDetector.analyzeUrl(rawUrl, { pageSignals });
  } catch (err) {
    result = buildVerificationFailedResult(rawUrl, err && err.message);
  }

  const outcome = extractOutcome(result);
  const host = (result && result.hostname) || getHostnameForUrl(normalizedUrl);
  const dismissed = Boolean(host && state.dismissedHostnames.includes(host));

  state.currentUrl = normalizedUrl;
  state.lastAnalyzedUrl = normalizedUrl;
  state.lastAnalyzedAt = Date.now();
  state.lastResult = result;

  if (outcome === 'SAFE') {
    state.lastSafeUrl = normalizedUrl;
    state.pendingWarning = null;
    await updateActionForTab(tabId, result, false);
    await persistTabStates();
    return { ...result, dismissed: false, blocked: false };
  }

  if (!dismissed && !options.skipRedirect) {
    state.pendingWarning = { targetUrl: rawUrl, result, createdAt: Date.now() };
    await redirectTabToWarning(tabId, rawUrl);
    await updateActionForTab(tabId, result, false);
    await persistTabStates();
    return { ...result, dismissed: false, blocked: true };
  }

  state.pendingWarning = null;
  await updateActionForTab(tabId, result, dismissed);
  await persistTabStates();
  return { ...result, dismissed, blocked: false };
}

async function navigateBackToSafety(tabId) {
  await ensureHydrated();
  const state = getOrCreateTabState(tabId);
  let safeTarget = '';

  if (state.lastSafeUrl && PhishGuardDetector.isSupportedUrl(state.lastSafeUrl)) {
    const check = PhishGuardDetector.analyzeUrl(state.lastSafeUrl);
    if (!shouldWarnForOutcome(extractOutcome(check))) safeTarget = state.lastSafeUrl;
  }

  state.pendingWarning = null;
  state.lastAnalyzedUrl = '';
  redirectLocks.delete(tabId);
  await persistTabStates();

  for (const dest of [safeTarget, 'chrome://newtab/', 'about:blank'].filter(Boolean)) {
    try {
      await chrome.tabs.update(tabId, { url: dest });
      return dest;
    } catch (_) {}
  }
  return '';
}

// ============================================================================
// SECTION 5: BROWSER NAVIGATION, ACTION & LIFECYCLE LISTENERS
// ============================================================================

chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId === 0) evaluateTabNavigation(d.tabId, d.url, { source: 'onBeforeNavigate' });
});
chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId === 0) evaluateTabNavigation(d.tabId, d.url, { source: 'onCommitted' });
});
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => {
  if (d.frameId === 0) evaluateTabNavigation(d.tabId, d.url, { source: 'onHistoryStateUpdated' });
});
chrome.webNavigation.onReferenceFragmentUpdated.addListener((d) => {
  if (d.frameId === 0) evaluateTabNavigation(d.tabId, d.url, { source: 'onReferenceFragmentUpdated' });
});
if (chrome.webNavigation.onErrorOccurred) {
  chrome.webNavigation.onErrorOccurred.addListener((d) => {
    if (d.frameId === 0 && d.url && PhishGuardDetector.isSupportedUrl(d.url)) {
      evaluateTabNavigation(d.tabId, d.url, { source: 'onErrorOccurred' });
    }
  });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    evaluateTabNavigation(tabId, changeInfo.url, { source: 'tabs.onUpdated.url' });
  } else if ((changeInfo.status === 'loading' || changeInfo.status === 'complete') && tab && tab.url) {
    evaluateTabNavigation(tabId, tab.url, { source: `tabs.onUpdated.${changeInfo.status}` });
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  await ensureHydrated();
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !tab.url) return;
    if (!isExtensionUiPageUrl(tab.url)) lastSourceTab = { tabId, url: tab.url };
    await evaluateTabNavigation(tabId, tab.url, { source: 'tabs.onActivated' });
  } catch (_) {}
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  await ensureHydrated();
  tabStates.delete(tabId);
  redirectLocks.delete(tabId);
  await persistTabStates();
});

if (chrome.action && chrome.action.onClicked) {
  chrome.action.onClicked.addListener(async (clickedTab) => {
    await ensureHydrated();
    const url = (clickedTab && clickedTab.url) || '';
    if (clickedTab && isExtensionUiPageUrl(url)) return;
    if (clickedTab && typeof clickedTab.id === 'number') {
      lastSourceTab = { tabId: clickedTab.id, url };
      const res = await evaluateTabNavigation(clickedTab.id, url, { source: 'action_click', skipRedirect: true });
      const st = getOrCreateTabState(clickedTab.id);
      const host = (res && res.hostname) || getHostnameForUrl(url);
      if (PhishGuardDetector.isSupportedUrl(url) && shouldWarnForOutcome(extractOutcome(res)) && !st.dismissedHostnames.includes(host)) {
        await redirectTabToWarning(clickedTab.id, url);
        return;
      }
      await chrome.tabs.create({ url: buildStatusTabUrl(clickedTab.id, url), active: true });
    }
  });
}

async function scanExistingOpenTabs() {
  await ensureHydrated();
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (tab && typeof tab.id === 'number' && tab.url) {
        await evaluateTabNavigation(tab.id, tab.url, { source: 'startup_scan', skipRedirect: true });
      }
    }
  } catch (_) {}
}

chrome.runtime.onInstalled.addListener(scanExistingOpenTabs);
chrome.runtime.onStartup.addListener(scanExistingOpenTabs);

// ============================================================================
// SECTION 6: MESSAGE ROUTER (content.js <-> background.js <-> src/app.js)
// ============================================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') return false;

  (async () => {
    await ensureHydrated();

    switch (message.type) {
      case 'PHISHGUARD_CONTENT_URL': {
        const tabId = sender.tab && typeof sender.tab.id === 'number' ? sender.tab.id : null;
        if (tabId === null || (sender.frameId !== undefined && sender.frameId !== 0)) {
          sendResponse({ ok: false });
          return;
        }
        const url = message.url || sender.tab.url || '';
        const result = await evaluateTabNavigation(tabId, url, { source: 'content_url' });
        sendResponse({ ok: true, result });
        return;
      }

      case 'PHISHGUARD_PAGE_SIGNALS': {
        const tabId = sender.tab && typeof sender.tab.id === 'number' ? sender.tab.id : null;
        if (tabId === null || (sender.frameId !== undefined && sender.frameId !== 0)) {
          sendResponse({ ok: false });
          return;
        }
        const url = message.url || sender.tab.url || '';
        if (!url || !PhishGuardDetector.isSupportedUrl(url) || PhishGuardDetector.classifyExemptUrl(url).isExempt) {
          sendResponse({ ok: true, exempt: true });
          return;
        }
        const st = getOrCreateTabState(tabId);
        st.pageSignals = {
          url,
          hasPasswordField: Boolean(message.signals && message.signals.hasPasswordField),
          hasCrossOriginForm: Boolean(message.signals && message.signals.hasCrossOriginForm),
        };
        const result = await evaluateTabNavigation(tabId, url, {
          source: 'page_signals',
          pageSignals: st.pageSignals,
          pageSignalsUrl: url,
        });
        sendResponse({ ok: true, result });
        return;
      }

      case 'PHISHGUARD_GET_LAST_TARGET_TAB': {
        let tabId = lastSourceTab.tabId;
        let url = lastSourceTab.url || '';
        if (tabId !== null) {
          try {
            const live = await chrome.tabs.get(tabId);
            if (live && live.url && !isExtensionUiPageUrl(live.url)) url = live.url;
            else { tabId = null; url = ''; }
          } catch (_) { tabId = null; url = ''; }
        }
        sendResponse({ ok: true, targetTabId: tabId, targetUrl: url });
        return;
      }

      case 'PHISHGUARD_GET_TAB_STATUS': {
        const tabId = typeof message.tabId === 'number' ? message.tabId : null;
        let targetUrl = message.url || '';
        let fromWarning = Boolean(message.fromWarningPage);

        if (isUiPageUrl(targetUrl)) {
          const parsed = parseUiParams(targetUrl);
          if (parsed.mode === 'warning') fromWarning = true;
          if (parsed.mode === 'scanner') {
            sendResponse({ ok: true, result: buildExtensionUiMeta('PhishGuard – Manual URL Scanner'), dismissed: false });
            return;
          }
          targetUrl = parsed.targetUrl || '';
        }

        if (tabId === null) {
          sendResponse({ ok: true, result: PhishGuardDetector.analyzeUrl(targetUrl), dismissed: false });
          return;
        }

        const st = getOrCreateTabState(tabId);
        if (!targetUrl && st.pendingWarning) targetUrl = st.pendingWarning.targetUrl;
        if (message.fromStatusTab && !targetUrl && st.currentUrl) targetUrl = st.currentUrl;

        const result = await evaluateTabNavigation(tabId, targetUrl, {
          source: 'popup_or_warning',
          skipRedirect: fromWarning || Boolean(message.fromStatusTab),
        });
        const host = (result && result.hostname) || getHostnameForUrl(targetUrl);
        sendResponse({
          ok: true,
          result,
          dismissed: Boolean(host && st.dismissedHostnames.includes(host)),
          lastSafeUrl: st.lastSafeUrl || '',
        });
        return;
      }

      case 'PHISHGUARD_REANALYZE_URL': {
        const tabId = typeof message.tabId === 'number' ? message.tabId : null;
        const url = message.url || '';
        if (tabId === null) {
          sendResponse({ ok: true, result: PhishGuardDetector.analyzeUrl(url) });
          return;
        }
        const result = await evaluateTabNavigation(tabId, url, { skipRedirect: Boolean(message.skipRedirect) });
        const st = getOrCreateTabState(tabId);
        const host = (result && result.hostname) || getHostnameForUrl(url);
        sendResponse({ ok: true, result, dismissed: Boolean(host && st.dismissedHostnames.includes(host)) });
        return;
      }

      case 'PHISHGUARD_BACK_TO_SAFETY': {
        if (typeof message.tabId !== 'number') {
          sendResponse({ ok: false, error: 'Missing tabId' });
          return;
        }
        const navigatedTo = await navigateBackToSafety(message.tabId);
        sendResponse({ ok: true, navigatedTo });
        return;
      }

      case 'PHISHGUARD_DISMISS_WARNING': {
        const tabId = typeof message.tabId === 'number' ? message.tabId : null;
        const targetUrl = message.url || '';
        if (tabId === null || !targetUrl) {
          sendResponse({ ok: false, error: 'Missing tabId or target URL' });
          return;
        }
        const st = getOrCreateTabState(tabId);
        const host = getHostnameForUrl(targetUrl);
        if (host && !st.dismissedHostnames.includes(host)) st.dismissedHostnames.push(host);
        st.pendingWarning = null;
        redirectLocks.delete(tabId);
        await persistTabStates();

        await updateActionForTab(tabId, PhishGuardDetector.analyzeUrl(targetUrl), true);
        let redirected = false;
        try {
          const tab = await chrome.tabs.get(tabId);
          if (tab && isUiPageUrl(tab.url)) {
            await chrome.tabs.update(tabId, { url: targetUrl });
            redirected = true;
          }
        } catch (_) {}
        sendResponse({ ok: true, dismissed: true, redirected });
        return;
      }

      case 'PHISHGUARD_REENABLE_PROTECTION': {
        const tabId = typeof message.tabId === 'number' ? message.tabId : null;
        const targetUrl = message.url || '';
        if (tabId === null) {
          sendResponse({ ok: false, error: 'Missing tabId' });
          return;
        }
        const st = getOrCreateTabState(tabId);
        const host = getHostnameForUrl(targetUrl);
        st.dismissedHostnames = st.dismissedHostnames.filter((h) => h !== host);
        st.pendingWarning = null;
        redirectLocks.delete(tabId);
        await persistTabStates();

        const result = await evaluateTabNavigation(tabId, targetUrl, { source: 'reenable_protection' });
        sendResponse({ ok: true, result });
        return;
      }

      case 'PHISHGUARD_MANUAL_SCAN': {
        const candidateUrl = typeof message.url === 'string' ? message.url.trim() : '';
        if (!candidateUrl || isExtensionUiPageUrl(candidateUrl) || candidateUrl.toLowerCase().startsWith('chrome-extension://')) {
          sendResponse({ ok: false, error: 'Invalid or internal extension URL.' });
          return;
        }
        sendResponse({ ok: true, result: PhishGuardDetector.analyzeUrl(candidateUrl) });
        return;
      }

      default:
        sendResponse({ ok: false, error: 'Unknown message type' });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: err && err.message ? err.message : 'Internal error' });
  });

  return true;
});
