/**
 * ============================================================================
 * FILE: content.js
 * ============================================================================
 * PURPOSE:
 *   Lightweight Content Script injected into http:// and https:// web pages
 *   when PhishGuard is loaded as a Chrome Extension.
 *
 * WHAT THIS FILE DOES:
 *   1. Reports top-level page URL changes (initial load, SPA popstate,
 *      hashchange, and browser back/forward cache restore) to background.js.
 *   2. Checks the DOM for two simple page signals:
 *      - Password input fields on unencrypted HTTP pages
 *      - Forms submitting to an external (cross-origin) domain
 *
 * PROJECT MAP:
 *   Registered in: manifest.json ("content_scripts")
 *   Sends messages to: background.js
 *     - PHISHGUARD_CONTENT_URL
 *     - PHISHGUARD_PAGE_SIGNALS
 * ============================================================================
 */
(function () {
  'use strict';

  // Only inspect the top-level window (skip embedded iframes)
  if (window !== window.top) return;

  let lastReportedUrl = '';
  let signalsSentForUrl = '';

  function safeSendMessage(payload) {
    if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.id) return;
    try {
      const p = chrome.runtime.sendMessage(payload);
      if (p && typeof p.catch === 'function') p.catch(function () {});
    } catch (_) {
      // Ignore if extension was reloaded while tab is open
    }
  }

  function reportCurrentUrl(eventType) {
    const currentUrl = window.location.href;
    if (!currentUrl || (!currentUrl.startsWith('http://') && !currentUrl.startsWith('https://'))) return;
    if (eventType !== 'pageshow' && currentUrl === lastReportedUrl) return;
    lastReportedUrl = currentUrl;
    safeSendMessage({ type: 'PHISHGUARD_CONTENT_URL', url: currentUrl, event: eventType });
  }

  function inspectPageFormSignals() {
    const currentUrl = window.location.href;
    if (!currentUrl || signalsSentForUrl === currentUrl) return;
    if (!currentUrl.startsWith('http://') && !currentUrl.startsWith('https://')) return;

    const hasPasswordField = Boolean(document.querySelector('input[type="password"]'));
    let hasCrossOriginForm = false;
    const currentHost = window.location.hostname.toLowerCase();

    document.querySelectorAll('form[action]').forEach(function (form) {
      if (hasCrossOriginForm) return;
      const rawAction = form.getAttribute('action');
      if (!rawAction || rawAction.startsWith('#') || rawAction.startsWith('/')) return;
      try {
        const actionUrl = new URL(rawAction, currentUrl);
        if (
          (actionUrl.protocol === 'http:' || actionUrl.protocol === 'https:') &&
          actionUrl.hostname.toLowerCase() !== currentHost
        ) {
          hasCrossOriginForm = true;
        }
      } catch (_) {}
    });

    if ((hasPasswordField && window.location.protocol === 'http:') || hasCrossOriginForm) {
      signalsSentForUrl = currentUrl;
      safeSendMessage({
        type: 'PHISHGUARD_PAGE_SIGNALS',
        url: currentUrl,
        signals: { hasPasswordField, hasCrossOriginForm },
      });
    }
  }

  reportCurrentUrl('load');
  window.addEventListener('popstate', function () { reportCurrentUrl('popstate'); });
  window.addEventListener('hashchange', function () { reportCurrentUrl('hashchange'); });
  window.addEventListener('pageshow', function (evt) { if (evt.persisted) reportCurrentUrl('pageshow'); });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', inspectPageFormSignals, { once: true });
  } else {
    inspectPageFormSignals();
  }
})();
