/**
 * ============================================================================
 * FILE: src/app.js
 * ============================================================================
 * PURPOSE:
 *   Unified UI controller for PhishGuard. Drives all 3 views inside index.html
 *   (Status View, Dismiss Confirmation View, and Manual URL Scanner View) and
 *   supports both Chrome Extension mode and standalone Web Preview mode.
 *
 * WHAT THIS FILE DOES:
 *   1. Applies early popup CSS classes (pg-popup, pg-hydrating) safely without
 *      inline HTML scripts (Chrome Manifest V3 CSP compliant).
 *   2. Coordinates smooth CSS transitions between Status, Confirmation, and
 *      Manual Scanner views inside #panelStage without reloading the page.
 *   3. Renders live website verdicts (SAFE, SUSPICIOUS, PHISHING, UNVERIFIED,
 *      EXEMPT) and updates icons, badges, domain fields, checks, and videos.
 *   4. Handles Manual URL Scanner input validation, offline scanning via
 *      PhishGuardDetector, and feature-chip rendering.
 *   5. Connects to background.js via chrome.runtime.sendMessage when running as
 *      a Chrome extension, or switches to interactive preview mode on the web.
 *
 * PROJECT MAP & CALL FLOW:
 *   Loaded by: index.html (<script src="./src/app.js"></script>)
 *   Uses:      src/detector.js  -> window.PhishGuardDetector.analyzeUrl(...)
 *   Talks to:  background.js    -> PHISHGUARD_GET_TAB_STATUS,
 *                                  PHISHGUARD_REANALYZE_URL,
 *                                  PHISHGUARD_BACK_TO_SAFETY,
 *                                  PHISHGUARD_DISMISS_WARNING,
 *                                  PHISHGUARD_REENABLE_PROTECTION,
 *                                  PHISHGUARD_MANUAL_SCAN
 *
 *   Boot Flow:
 *     DOMContentLoaded -> initElements() -> setupEventListeners()
 *       ├── Chrome Extension -> loadExtensionState() (?mode=scanner|warning|status|popup)
 *       └── Web Preview      -> loadStandalonePreviewState() (interactive toggle + scanner)
 * ============================================================================
 */
(function () {
  'use strict';

  // Apply popup sizing/hydration classes early (MV3 forbids inline <script> in HTML)
  try {
    const bootParams = new URLSearchParams(window.location.search);
    if (bootParams.get('mode') === 'popup' && document.documentElement) {
      document.documentElement.classList.add('pg-popup', 'pg-hydrating');
    }
  } catch (_) {
    // Ignore malformed query string
  }

  // ==========================================================================
  // SECTION 1: CONSTANTS, ICONS & SHARED THEME CONFIGURATION
  // ==========================================================================

  const STATES = {
    SAFE: 'safe',
    PHISHING: 'phishing',
    NEUTRAL: 'neutral',
  };

  const VALID_OUTCOMES = new Set(['SAFE', 'SUSPICIOUS', 'PHISHING', 'UNVERIFIED']);

  const DEFAULT_PREVIEW_URLS = {
    [STATES.PHISHING]: 'https://account-verify-portal.top/login',
    [STATES.SAFE]: 'https://www.example.com',
  };

  const ICONS = {
    statusPhishing: `
      <svg class="status-icon status-icon-warning" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 2L1 21h22L12 2z" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        <line x1="12" y1="9" x2="12" y2="13" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>
        <circle cx="12" cy="17" r="1.3" fill="currentColor"/>
      </svg>
    `,
    statusNeutral: `
      <svg class="status-icon status-icon-neutral" viewBox="0 0 24 24" aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="rgba(148, 163, 184, 0.14)" stroke="#94a3b8" stroke-width="2"/>
        <line x1="12" y1="10.5" x2="12" y2="16" stroke="#cbd5e1" stroke-width="2" stroke-linecap="round"/>
        <circle cx="12" cy="7.5" r="1.15" fill="#cbd5e1"/>
      </svg>
    `,
    statusSafe: `
      <svg class="status-icon status-icon-safe" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path class="pg-safe-circle" d="M 12 3 a 9 9 0 1 1 0 18 a 9 9 0 1 1 0 -18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        <path class="pg-safe-check" d="M 8.85 12.15 L 10.95 14.25 L 15.15 9.75" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    `,
    checkDanger: `
      <svg class="check-icon check-icon-danger" viewBox="0 0 24 24" aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/>
        <line x1="12" y1="8" x2="12" y2="12" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
        <circle cx="12" cy="16" r="1" fill="currentColor"/>
      </svg>
    `,
    checkPassed: `
      <svg class="check-icon check-icon-passed" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M5 13l4 4L19 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    `,
  };

  const STATE_THEME = {
    [STATES.PHISHING]: {
      pageTitle: 'PhishGuard – Phishing Detected',
      statusClass: 'status-phishing',
      statusIcon: ICONS.statusPhishing,
      bgVideoSrc: './spam_bg.mp4',
      panelBgVideoSrc: './spam_central_bg.mp4',
      showActions: true,
    },
    [STATES.SAFE]: {
      pageTitle: 'PhishGuard – Safe Site',
      statusClass: 'status-safe',
      statusIcon: ICONS.statusSafe,
      bgVideoSrc: './Citron.mp4',
      panelBgVideoSrc: './blend.mp4',
      showActions: false,
    },
    [STATES.NEUTRAL]: {
      pageTitle: 'PhishGuard – Exempt Page (Not Scanned)',
      statusClass: 'status-neutral',
      statusIcon: ICONS.statusNeutral,
      bgVideoSrc: '',
      panelBgVideoSrc: '',
      showActions: false,
    },
  };

  // Application state
  let currentState = STATES.NEUTRAL;
  let currentDetectionResult = null;
  let currentScannerResult = null;
  let lastScannedUrl = '';
  let activeTabId = null;
  let activeTargetUrl = '';
  let isWarningPageMode = false;
  let isFullTabStatusMode = false;
  let isPopupMode = false;
  let isDismissedForTab = false;
  let activeInterface = 'status'; // 'status' | 'confirmation' | 'scanner'
  let hasHydratedInitialState = false;
  let lastVisualSignature = '';
  let lastThemeTone = 'neutral';

  const el = {};

  function initElements() {
    el.body = document.body;
    el.panel = document.querySelector('.extension-panel');
    el.panelAccentWash = document.getElementById('panelAccentWash');
    el.panelStage = document.getElementById('panelStage');
    el.bgVideo = document.getElementById('bgVideo');
    el.bgVideoSafe = document.getElementById('bgVideoSafe');
    el.panelBgVideo = document.getElementById('panelBgVideo');
    el.panelBgVideoSafe = document.getElementById('panelBgVideoSafe');
    el.headerSubtitle = document.getElementById('headerSubtitle');
    el.statusHeaderControls = document.getElementById('statusHeaderControls');
    el.scannerHeaderControls = document.getElementById('scannerHeaderControls');
    el.panelFooterText = document.getElementById('panelFooterText');

    // Status view elements
    el.panelBody = document.getElementById('panelBody');
    el.urlField = document.getElementById('currentUrlField');
    el.statusSection = document.getElementById('statusSection');
    el.statusIconWrapper = document.getElementById('statusIconWrapper');
    el.statusTitle = document.getElementById('statusTitle');
    el.statusDetail = document.getElementById('statusDetail');
    el.riskLevel = document.getElementById('riskLevel');
    el.detectedDomainField = document.getElementById('detectedDomainField');
    el.impersonatedBrandItem = document.getElementById('impersonatedBrandItem');
    el.impersonatedBrandField = document.getElementById('impersonatedBrandField');
    el.checksHeading = document.getElementById('checksHeading');
    el.checksList = document.getElementById('checksList');
    el.recBody = document.getElementById('recBody');
    el.actionSection = document.getElementById('actionSection');
    el.avoidBtn = document.getElementById('avoidBtn');
    el.closeBtn = document.getElementById('closeBtn');

    // Header buttons
    el.openScannerBtn = document.getElementById('openScannerBtn');
    el.btnStatePhishing = document.getElementById('btnStatePhishing');
    el.btnStateSafe = document.getElementById('btnStateSafe');
    el.settingsIcon = document.getElementById('settingsIcon');
    el.openInTabBtn = document.getElementById('openInTabBtn');
    el.backToTabBtn = document.getElementById('backToTabBtn');

    // Confirmation view elements
    el.confirmationView = document.getElementById('confirmationView');
    el.btnBackToSafety = document.getElementById('btnBackToSafety');
    el.btnDismissAnyway = document.getElementById('btnDismissAnyway');

    // Manual Scanner view elements
    el.scannerView = document.getElementById('scannerView');
    el.scannerForm = document.getElementById('scannerForm');
    el.scannerUrlInput = document.getElementById('scannerUrlInput');
    el.scanUrlBtn = document.getElementById('scanUrlBtn');
    el.clearScannerBtn = document.getElementById('clearScannerBtn');
    el.scannerError = document.getElementById('scannerValidationError');
    el.scannerOutputStage = document.getElementById('scannerOutputStage');
    el.scannerLoading = document.getElementById('scannerLoadingState');
    el.scannerEmptyHint = document.getElementById('scannerEmptyHint');
    el.scannerResults = document.getElementById('scannerResults');
    el.scannerVerdictCard = document.getElementById('scannerVerdictCard');
    el.scannerIconWrapper = document.getElementById('scannerStatusIconWrapper');
    el.classificationBadge = document.getElementById('classificationBadge');
    el.scannerVerdictTitle = document.getElementById('scannerVerdictTitle');
    el.scannerVerdictDesc = document.getElementById('scannerVerdictExplanation');
    el.detectedUrlDisplay = document.getElementById('detectedUrlDisplay');
    el.detectedDomainDisplay = document.getElementById('detectedDomainDisplay');
    el.impersonatedBrandRow = document.getElementById('impersonatedBrandRow');
    el.impersonatedBrandDisplay = document.getElementById('impersonatedBrandDisplay');
    el.scannerRec = document.getElementById('scannerRecommendation');
    el.scannerReasonsHeading = document.getElementById('scannerReasonsHeading');
    el.reasonsList = document.getElementById('reasonsList');
    el.featuresGrid = document.getElementById('suspiciousFeaturesList');
  }

  // ==========================================================================
  // SECTION 2: SIMPLE ANIMATION, VIDEO & EXTENSION MESSAGING HELPERS
  // ==========================================================================

  function isExtensionRuntime() {
    return typeof chrome !== 'undefined' && Boolean(chrome.runtime && chrome.runtime.id);
  }

  function isFullTabMode() {
    return !isPopupMode && (isWarningPageMode || isFullTabStatusMode);
  }

  function prefersReducedMotion() {
    return (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  function playVideo(videoEl) {
    if (!videoEl) return;
    videoEl.muted = true;
    videoEl.defaultMuted = true;
    try {
      const p = videoEl.play();
      if (p && typeof p.catch === 'function') p.catch(function () {});
    } catch (_) {
      // Autoplay restrictions handled silently
    }
  }

  function playAllVideos() {
    document.querySelectorAll('.bg-video, .panel-background-video').forEach(playVideo);
  }

  function triggerAccentWash(tone) {
    if (!el.panelAccentWash || prefersReducedMotion()) return;
    const wash = el.panelAccentWash;
    wash.classList.remove('is-animating', 'tone-safe', 'tone-suspicious', 'tone-phishing', 'tone-neutral');
    void wash.offsetWidth;
    wash.classList.add(`tone-${tone || 'safe'}`, 'is-animating');
    clearTimeout(wash._washTimer);
    wash._washTimer = setTimeout(function () {
      wash.classList.remove('is-animating');
    }, 390);
  }

  function pulseElement(target, className, durationMs) {
    if (!target || prefersReducedMotion()) return;
    target.classList.remove(className);
    void target.offsetWidth;
    target.classList.add(className);
    clearTimeout(target._pulseTimer);
    target._pulseTimer = setTimeout(function () {
      target.classList.remove(className);
    }, (durationMs || 260) + 30);
  }

  /** Smoothly swaps views inside a stage container without page reloads. */
  function switchStageView(stageEl, fromView, toView, options) {
    const opts = options || {};
    const displayMode = opts.displayMode || 'flex';
    const skipAnim = Boolean(opts.skipAnimation) || prefersReducedMotion();

    if (!stageEl || !toView) {
      if (opts.onBeforeSwap) opts.onBeforeSwap();
      return;
    }

    // Cancel pending hide timers on this stage
    clearTimeout(stageEl._leaveTimer);
    clearTimeout(stageEl._enterTimer);
    Array.from(stageEl.children).forEach(function (child) {
      child.classList.remove('panel-view-entering', 'panel-view-leaving');
      if (child !== toView && child !== fromView) {
        child.style.display = 'none';
        child.setAttribute('aria-hidden', 'true');
      }
    });

    if (opts.onBeforeSwap) opts.onBeforeSwap();

    toView.style.display = displayMode;
    toView.setAttribute('aria-hidden', 'false');

    if (skipAnim) {
      if (fromView && fromView !== toView) {
        fromView.style.display = 'none';
        fromView.setAttribute('aria-hidden', 'true');
      }
      return;
    }

    if (fromView && fromView !== toView) {
      fromView.setAttribute('aria-hidden', 'true');
      void fromView.offsetWidth;
      fromView.classList.add('panel-view-leaving');
      stageEl._leaveTimer = setTimeout(function () {
        fromView.classList.remove('panel-view-leaving');
        fromView.style.display = 'none';
      }, 250);
    }

    void toView.offsetWidth;
    toView.classList.add('panel-view-entering');
    stageEl._enterTimer = setTimeout(function () {
      toView.classList.remove('panel-view-entering');
    }, 340);
  }

  function sendRuntimeMessage(payload) {
    return new Promise(function (resolve) {
      if (!isExtensionRuntime()) {
        resolve(null);
        return;
      }
      try {
        chrome.runtime.sendMessage(payload, function (response) {
          resolve(chrome.runtime.lastError ? null : response || null);
        });
      } catch (_) {
        resolve(null);
      }
    });
  }

  function queryActiveTab() {
    return new Promise(function (resolve) {
      if (!isExtensionRuntime() || !chrome.tabs || !chrome.tabs.query) {
        resolve(null);
        return;
      }
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        resolve(!chrome.runtime.lastError && tabs && tabs.length ? tabs[0] : null);
      });
    });
  }

  function getTabById(tabId) {
    return new Promise(function (resolve) {
      if (!isExtensionRuntime() || typeof tabId !== 'number' || !chrome.tabs || !chrome.tabs.get) {
        resolve(null);
        return;
      }
      try {
        chrome.tabs.get(tabId, function (tab) {
          resolve(!chrome.runtime.lastError && tab ? tab : null);
        });
      } catch (_) {
        resolve(null);
      }
    });
  }

  function isOwnExtensionUrl(urlStr) {
    if (!urlStr) return false;
    const lower = String(urlStr).trim().toLowerCase();
    if (lower.startsWith('chrome-extension://')) return true;
    if (isExtensionRuntime() && chrome.runtime.getURL) {
      const extRoot = chrome.runtime.getURL('').toLowerCase();
      return Boolean(extRoot && lower.startsWith(extRoot));
    }
    return false;
  }

  function extractOutcome(result) {
    if (!result || typeof result !== 'object') return 'UNVERIFIED';
    if (result.exempt || result.isInternalBrowserPage || result.classification === 'EXEMPT' || result.outcome === 'EXEMPT') {
      return 'EXEMPT';
    }
    const raw = typeof result.outcome === 'string' ? result.outcome : result.classification;
    if (VALID_OUTCOMES.has(raw)) return raw;
    if (result.riskLevel === 'Safe') return 'SAFE';
    if (result.classification === 'phishing' || result.riskLevel === 'High Risk') return 'PHISHING';
    if (result.classification === 'suspicious' || result.riskLevel === 'Suspicious') return 'SUSPICIOUS';
    return 'UNVERIFIED';
  }

  function resolveUiState(result) {
    const outcome = extractOutcome(result);
    if (outcome === 'SAFE') return STATES.SAFE;
    if (outcome === 'EXEMPT') return STATES.NEUTRAL;
    return STATES.PHISHING;
  }

  function getToneForOutcome(outcome) {
    if (outcome === 'SAFE') return 'safe';
    if (outcome === 'EXEMPT') return 'neutral';
    if (outcome === 'SUSPICIOUS' || outcome === 'UNVERIFIED') return 'suspicious';
    return 'phishing';
  }

  function buildUnverifiedResult(url, reason) {
    return {
      supported: false,
      valid: false,
      verificationFailed: true,
      url: url || '',
      displayUrl: url || 'Unverified URL',
      detectedDomain: '—',
      impersonatedBrand: null,
      uiState: STATES.PHISHING,
      outcome: 'UNVERIFIED',
      classification: 'UNVERIFIED',
      riskLevel: 'Unverified',
      riskBadge: 'UNVERIFIED',
      headerSubtitle: '⚠️ Caution: Verification Failed',
      statusTitle: 'Unable to Verify URL',
      statusDetail:
        reason ||
        'URL verification could not be completed. PhishGuard cannot confirm whether this site is safe or phishing.',
      checksHeading: 'Verification details',
      checks: [
        { name: 'URL verification', status: 'Failed', type: 'passed' },
        { name: 'Confirmed phishing indicators', status: 'None confirmed', type: 'passed' },
      ],
      recommendation:
        'Verification failed before analysis could complete. Confirm the website destination independently before sharing sensitive details.',
      indicators: [],
    };
  }

  function applyBodyAndPanelClasses(uiState, isMedium) {
    [el.body, el.panel].forEach(function (node) {
      if (!node) return;
      node.classList.toggle('state-neutral', uiState === STATES.NEUTRAL);
      node.classList.toggle('state-safe', uiState === STATES.SAFE);
      node.classList.toggle('state-phishing', uiState === STATES.PHISHING);
      node.classList.toggle('state-medium', Boolean(isMedium));
    });
  }

  // ==========================================================================
  // SECTION 3: STATUS VIEW, CONFIRMATION DIALOG & EXTENSION ACTIONS
  // ==========================================================================

  function setChromeHeaderAndFooter(mode, animateControls) {
    const isScanner = mode === 'scanner';
    if (el.statusHeaderControls) {
      el.statusHeaderControls.style.display = isScanner ? 'none' : 'flex';
      if (!isScanner && animateControls) pulseElement(el.statusHeaderControls, 'controls-entering');
    }
    if (el.scannerHeaderControls) {
      el.scannerHeaderControls.style.display = isScanner ? 'flex' : 'none';
      if (isScanner && animateControls) pulseElement(el.scannerHeaderControls, 'controls-entering');
    }
    if (el.panelFooterText) {
      el.panelFooterText.textContent = isScanner
        ? 'PhishGuard • Manual URL Inspection (No network requests sent to scanned URLs)'
        : 'PhishGuard • URL Security';
    }
  }

  function setToggleButtonState(btn, isVisible) {
    if (!btn) return;
    btn.hidden = !isVisible;
    btn.disabled = !isVisible;
    btn.setAttribute('aria-hidden', isVisible ? 'false' : 'true');
    btn.tabIndex = isVisible ? 0 : -1;
    btn.style.display = isVisible ? 'inline-flex' : 'none';
    btn.classList.toggle('active', isVisible);
  }

  function renderCheckList(listEl, items, defaultDanger) {
    if (!listEl) return;
    listEl.textContent = '';
    (Array.isArray(items) ? items : []).forEach(function (item) {
      const isDanger = item.type ? item.type === 'danger' : Boolean(defaultDanger);
      const li = document.createElement('li');
      li.className = `check-item check-item-${isDanger ? 'danger' : 'passed'}`;

      const left = document.createElement('div');
      left.className = 'check-left';
      left.innerHTML = isDanger ? ICONS.checkDanger : ICONS.checkPassed;

      const labelSpan = document.createElement('span');
      labelSpan.className = 'check-name';
      labelSpan.textContent = item.label || item.name || '';
      left.appendChild(labelSpan);

      const badge = document.createElement('span');
      badge.className = `check-status status-badge-${isDanger ? 'danger' : 'passed'}`;
      badge.textContent = item.status || item.statusText || (isDanger ? 'Flagged' : 'Passed');

      li.appendChild(left);
      li.appendChild(badge);
      listEl.appendChild(li);
    });
  }

  function removeExistingAlertBanner() {
    if (!el.panel) return;
    el.panel.querySelectorAll('.safety-alert-banner').forEach(function (node) {
      node.remove();
    });
  }

  function writeStatusDom(inputResult, opts) {
    const result = inputResult && typeof inputResult === 'object'
      ? inputResult
      : buildUnverifiedResult(activeTargetUrl);
    const outcome = extractOutcome(result);
    const targetState = resolveUiState(result);
    const theme = STATE_THEME[targetState];
    const isMedium = targetState === STATES.PHISHING && (outcome === 'SUSPICIOUS' || outcome === 'UNVERIFIED');
    const nextTone = getToneForOutcome(outcome);
    const prevSubtitle = el.headerSubtitle ? el.headerSubtitle.textContent : '';

    currentState = targetState;
    isDismissedForTab = Boolean(opts && opts.dismissed);

    document.title =
      outcome === 'UNVERIFIED'
        ? 'PhishGuard – Verification Failed'
        : targetState === STATES.PHISHING && outcome === 'SUSPICIOUS'
          ? 'PhishGuard – Suspicious URL'
          : theme.pageTitle;

    applyBodyAndPanelClasses(targetState, isMedium);

    if (targetState === STATES.NEUTRAL) {
      setToggleButtonState(el.btnStatePhishing, false);
      setToggleButtonState(el.btnStateSafe, false);
    } else {
      const isSafe = targetState === STATES.SAFE;
      setToggleButtonState(el.btnStatePhishing, !isSafe);
      setToggleButtonState(el.btnStateSafe, isSafe);
    }

    if (opts && opts.animateAccent && nextTone !== lastThemeTone) {
      triggerAccentWash(nextTone);
    }
    lastThemeTone = nextTone;

    if (theme.bgVideoSrc) playAllVideos();

    const nextSubtitle =
      result.headerSubtitle ||
      (targetState === STATES.SAFE
        ? 'URL Security Extension'
        : outcome === 'EXEMPT'
          ? 'Exempt Page • Not Scanned'
          : outcome === 'UNVERIFIED'
            ? '⚠️ Caution: Verification Failed'
            : '⚠️ Caution: Suspicious URL Patterns');

    if (el.headerSubtitle) {
      el.headerSubtitle.textContent = nextSubtitle;
      if (opts && opts.animateHeader && nextSubtitle !== prevSubtitle) {
        pulseElement(el.headerSubtitle, 'subtitle-entering');
      }
    }

    const displayUrl = result.displayUrl || result.url || 'Unavailable';
    if (el.urlField) {
      el.urlField.textContent = displayUrl;
      el.urlField.setAttribute('title', displayUrl);
    }

    if (el.statusSection) {
      el.statusSection.className = `status-card ${theme.statusClass}`;
    }
    if (el.statusIconWrapper) {
      const expectedSel =
        targetState === STATES.SAFE ? '.status-icon-safe'
          : targetState === STATES.NEUTRAL ? '.status-icon-neutral' : '.status-icon-warning';
      if (!(opts && opts.preserveStatusIcon && el.statusIconWrapper.querySelector(expectedSel))) {
        el.statusIconWrapper.innerHTML = theme.statusIcon;
      }
    }
    if (el.statusTitle) el.statusTitle.textContent = result.statusTitle || 'Website Security Status';
    if (el.statusDetail) el.statusDetail.textContent = result.statusDetail || '';

    if (el.riskLevel) {
      const badgeMap = {
        SAFE: ['SAFE', 'risk-badge-low'],
        EXEMPT: ['EXEMPT', 'risk-badge-neutral'],
        PHISHING: ['HIGH RISK', 'risk-badge-high'],
        SUSPICIOUS: ['SUSPICIOUS', 'risk-badge-medium'],
      };
      const [defaultBadge, badgeCls] = badgeMap[outcome] || ['UNVERIFIED', 'risk-badge-neutral'];
      el.riskLevel.className = `risk-badge ${badgeCls}`;
      el.riskLevel.textContent = result.riskBadge || defaultBadge;
    }

    if (el.detectedDomainField) {
      const dom = result.detectedDomain || result.hostname || result.domain || '—';
      el.detectedDomainField.textContent = dom;
      el.detectedDomainField.setAttribute('title', dom);
    }

    if (el.impersonatedBrandItem && el.impersonatedBrandField) {
      if (result.impersonatedBrand && result.impersonatedBrand.name) {
        el.impersonatedBrandField.textContent = `${result.impersonatedBrand.name} (${result.impersonatedBrand.canonicalDomain})`;
        el.impersonatedBrandItem.style.display = 'flex';
      } else {
        el.impersonatedBrandField.textContent = '—';
        el.impersonatedBrandItem.style.display = 'none';
      }
    }

    if (el.checksHeading) {
      el.checksHeading.textContent =
        result.checksHeading || (targetState === STATES.SAFE ? 'Security checks' : 'Detected reasons');
    }
    renderCheckList(el.checksList, result.checks, false);

    if (el.recBody) el.recBody.textContent = result.recommendation || '';
    if (el.actionSection) el.actionSection.style.display = theme.showActions ? 'flex' : 'none';

    if (isDismissedForTab && targetState === STATES.PHISHING) {
      showDismissedBanner();
    }
  }

  function applyDetectionResult(result, options) {
    const resolved = result && typeof result === 'object' ? result : buildUnverifiedResult(activeTargetUrl);
    const opts = options || {};
    currentDetectionResult = resolved;

    if (activeInterface === 'scanner' && !opts.exitScanner) {
      return;
    }

    const outcome = extractOutcome(resolved);
    const targetState = resolveUiState(resolved);
    const nextSignature = `${outcome}::${targetState}::${resolved.displayUrl || resolved.url || ''}::${Boolean(opts.dismissed)}`;
    const comingFromOtherView = activeInterface !== 'status';
    const shouldPreserveIcon =
      !comingFromOtherView &&
      !opts.forceTransition &&
      !opts.forceIconReplay &&
      hasHydratedInitialState &&
      nextSignature === lastVisualSignature;
    const shouldAnimate =
      !opts.skipTransition &&
      (comingFromOtherView || (hasHydratedInitialState && (opts.forceTransition || nextSignature !== lastVisualSignature)));

    const fromView =
      activeInterface === 'scanner' ? el.scannerView
        : activeInterface === 'confirmation' ? el.confirmationView : el.panelBody;

    switchStageView(el.panelStage, fromView, el.panelBody, {
      skipAnimation: !shouldAnimate,
      onBeforeSwap: function () {
        removeExistingAlertBanner();
        setChromeHeaderAndFooter('status', comingFromOtherView);
        activeInterface = 'status';
        writeStatusDom(resolved, {
          dismissed: opts.dismissed,
          animateAccent: shouldAnimate,
          animateHeader: shouldAnimate,
          preserveStatusIcon: shouldPreserveIcon,
        });
      },
    });

    hasHydratedInitialState = true;
    lastVisualSignature = nextSignature;
    document.documentElement.classList.remove('pg-hydrating');
    if (el.body && el.body.classList.contains('pg-booting')) {
      requestAnimationFrame(function () {
        requestAnimationFrame(function () {
          el.body.classList.remove('pg-booting');
        });
      });
    }
  }

  function setState(state, customUrl) {
    if (state !== STATES.SAFE && state !== STATES.PHISHING) return;
    const url = customUrl || DEFAULT_PREVIEW_URLS[state];
    if (window.PhishGuardDetector) {
      applyDetectionResult(window.PhishGuardDetector.analyzeUrl(url), { exitScanner: true });
    }
  }

  function showLoadingPlaceholder() {
    removeExistingAlertBanner();
    activeInterface = 'status';
    currentState = STATES.NEUTRAL;
    setChromeHeaderAndFooter('status', false);
    applyBodyAndPanelClasses(STATES.NEUTRAL, false);
    if (el.confirmationView) el.confirmationView.style.display = 'none';
    if (el.scannerView) el.scannerView.style.display = 'none';
    if (el.panelBody) el.panelBody.style.display = 'flex';
    if (el.headerSubtitle) el.headerSubtitle.textContent = 'Analyzing current website...';
    if (el.urlField) el.urlField.textContent = 'Checking active tab URL...';
    if (el.statusSection) el.statusSection.className = 'status-card status-neutral';
    if (el.statusIconWrapper) el.statusIconWrapper.innerHTML = ICONS.statusNeutral;
    if (el.statusTitle) el.statusTitle.textContent = 'Checking Website Security';
    if (el.statusDetail) el.statusDetail.textContent = 'Evaluating URL structure and risk indicators...';
    if (el.riskLevel) {
      el.riskLevel.className = 'risk-badge risk-badge-neutral';
      el.riskLevel.textContent = 'CHECKING';
    }
    if (el.detectedDomainField) el.detectedDomainField.textContent = '—';
    if (el.impersonatedBrandItem) el.impersonatedBrandItem.style.display = 'none';
    if (el.checksHeading) el.checksHeading.textContent = 'Security checks';
    if (el.checksList) el.checksList.textContent = '';
    if (el.recBody) el.recBody.textContent = 'Inspecting current destination before displaying classification details.';
    if (el.actionSection) el.actionSection.style.display = 'none';
    setToggleButtonState(el.btnStatePhishing, false);
    setToggleButtonState(el.btnStateSafe, false);
  }

  function showConfirmation() {
    if (!el.confirmationView || !el.panelBody || activeInterface === 'confirmation') return;
    const fromView = activeInterface === 'scanner' ? el.scannerView : el.panelBody;
    switchStageView(el.panelStage, fromView, el.confirmationView, {
      onBeforeSwap: function () {
        activeInterface = 'confirmation';
        setChromeHeaderAndFooter('confirmation', false);
        if (el.headerSubtitle) {
          el.headerSubtitle.textContent = '⚠️ Confirm: Dismiss Security Warning';
          pulseElement(el.headerSubtitle, 'subtitle-entering');
        }
      },
    });
  }

  function hideConfirmation() {
    if (!el.confirmationView || !el.panelBody) return;
    if (activeInterface !== 'confirmation') {
      el.confirmationView.style.display = 'none';
      el.confirmationView.setAttribute('aria-hidden', 'true');
      return;
    }
    switchStageView(el.panelStage, el.confirmationView, el.panelBody, {
      onBeforeSwap: function () {
        activeInterface = 'status';
        setChromeHeaderAndFooter('status', false);
        if (el.headerSubtitle && currentDetectionResult) {
          el.headerSubtitle.textContent = currentDetectionResult.headerSubtitle || '';
          pulseElement(el.headerSubtitle, 'subtitle-entering');
        }
      },
    });
  }

  function showNavigatingBanner() {
    removeExistingAlertBanner();
    const banner = document.createElement('div');
    banner.className = 'safety-alert-banner';
    banner.innerHTML = `
      <div class="alert-content">
        <strong>Navigating away to safety...</strong>
        <span>Closing unsafe page. Stay protected with PhishGuard.</span>
      </div>
    `;
    el.panel.appendChild(banner);
    return banner;
  }

  function showDismissedBanner() {
    removeExistingAlertBanner();
    const banner = document.createElement('div');
    banner.className = 'safety-alert-banner';
    banner.innerHTML = `
      <div class="alert-content">
        <strong>Warning Dismissed</strong>
        <span>You have chosen to dismiss this warning. The website remains unverified and high risk.</span>
        <button type="button" class="confirm-btn back-safety-btn" id="btnRecheck" style="margin-top: 8px; align-self: center;">
          Re-enable Protection
        </button>
      </div>
    `;
    el.panel.appendChild(banner);

    const recheckBtn = banner.querySelector('#btnRecheck');
    if (recheckBtn) {
      recheckBtn.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        if (isExtensionRuntime() && activeTabId !== null && activeTargetUrl) {
          sendRuntimeMessage({
            type: 'PHISHGUARD_REENABLE_PROTECTION',
            tabId: activeTabId,
            url: activeTargetUrl,
          }).then(function () {
            banner.remove();
            isDismissedForTab = false;
            hideConfirmation();
            if (!isWarningPageMode) {
              if (chrome.tabs && chrome.tabs.update && typeof activeTabId === 'number') {
                try { chrome.tabs.update(activeTabId, { active: true }); } catch (_) {}
              }
              window.close();
            }
          });
          return;
        }
        banner.remove();
        hideConfirmation();
      });
    }
  }

  function handleBackToSafety(e) {
    if (e) {
      e.preventDefault();
      e.stopPropagation();
    }
    const banner = showNavigatingBanner();

    if (isExtensionRuntime() && activeTabId !== null) {
      sendRuntimeMessage({
        type: 'PHISHGUARD_BACK_TO_SAFETY',
        tabId: activeTabId,
        url: activeTargetUrl,
      }).then(function () {
        if (!isWarningPageMode) {
          if (chrome.tabs && chrome.tabs.update && typeof activeTabId === 'number') {
            try { chrome.tabs.update(activeTabId, { active: true }); } catch (_) {}
          }
          setTimeout(function () { window.close(); }, 350);
        }
      });
      return;
    }

    setTimeout(function () {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        banner.remove();
      }
    }, 900);
  }

  function handleDismissAnyway(e) {
    if (e) {
      e.preventDefault();
      e.stopPropagation();
    }
    if (isExtensionRuntime() && activeTabId !== null && activeTargetUrl) {
      sendRuntimeMessage({
        type: 'PHISHGUARD_DISMISS_WARNING',
        tabId: activeTabId,
        url: activeTargetUrl,
      }).then(function (resp) {
        if (resp && resp.redirected && isWarningPageMode) return;
        isDismissedForTab = true;
        showDismissedBanner();
      });
      return;
    }
    showDismissedBanner();
  }

  // ==========================================================================
  // SECTION 4: MANUAL URL SCANNER VIEW (MERGED FROM scanner.js)
  // ==========================================================================

  function validateUserUrlInput(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) {
      return { valid: false, error: 'Please enter a URL to check (for example: https://example.com).' };
    }
    if (isOwnExtensionUrl(trimmed)) {
      return { valid: false, error: 'Cannot scan an internal PhishGuard extension URL. Please enter an external http:// or https:// website URL.' };
    }
    if (/\s/.test(trimmed)) {
      return { valid: false, error: 'URL cannot contain spaces. Please check the address and try again.' };
    }

    const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z\d+\-.]*):/);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toLowerCase();
      if (scheme !== 'http' && scheme !== 'https') {
        return {
          valid: false,
          error: `Unsupported URL scheme "${scheme}:". Manual scanning only evaluates external http:// or https:// web URLs.`,
        };
      }
    }

    const detector = window.PhishGuardDetector;
    if (!detector) {
      return { valid: false, error: 'URL analyzer module is unavailable.' };
    }

    const normalized = detector.normalizeUrl(trimmed);
    if (!normalized || !detector.isSupportedUrl(normalized.href)) {
      return { valid: false, error: 'The entered text does not appear to be a valid web URL.' };
    }

    const host = normalized.hostname;
    if (!schemeMatch && host !== 'localhost' && !host.includes('.') && !host.includes(':')) {
      return { valid: false, error: 'Please enter a complete domain name or URL (for example: suspicious-site.tk/login).' };
    }
    return { valid: true, normalizedUrl: normalized.href, rawUrl: trimmed };
  }

  function applyScannerTheme(classification, result, explicitSubtitle) {
    const outcome = result ? extractOutcome(result) : (classification || 'idle');
    const isIdleOrScanning = !result && (outcome === 'idle' || outcome === 'scanning' || outcome === 'neutral');
    const isSafe = !isIdleOrScanning && outcome === 'SAFE';
    const isNeutral = isIdleOrScanning || outcome === 'UNVERIFIED' || outcome === 'EXEMPT';
    const isMed = !isNeutral && !isSafe && outcome === 'SUSPICIOUS';
    const nextTone = isNeutral ? 'neutral' : isSafe ? 'safe' : isMed ? 'suspicious' : 'phishing';

    let nextSubtitle = 'Manual URL Scanner';
    if (outcome === 'scanning') nextSubtitle = 'Manual URL Scanner • Scanning...';
    else if (outcome === 'EXEMPT') nextSubtitle = 'Manual URL Scanner • Exempt Page';
    else if (isSafe) nextSubtitle = 'Manual URL Scanner • Safe';
    else if (outcome === 'PHISHING') {
      nextSubtitle = result && result.impersonatedBrand
        ? `⚠️ Manual Scan: Probable ${result.impersonatedBrand.name} Impersonation`
        : '⚠️ Manual Scan: Phishing Indicators Detected';
    } else if (outcome === 'SUSPICIOUS') {
      nextSubtitle = '⚠️ Manual Scan: Suspicious Indicators Detected';
    } else if (!isIdleOrScanning) {
      nextSubtitle = '⚠️ Manual Scan: Unable to Verify URL';
    }
    if (explicitSubtitle) nextSubtitle = explicitSubtitle;

    if (activeInterface !== 'scanner') return;

    const prevTone = lastThemeTone;
    const prevSubtitle = el.headerSubtitle ? el.headerSubtitle.textContent : '';

    applyBodyAndPanelClasses(isNeutral ? STATES.NEUTRAL : isSafe ? STATES.SAFE : STATES.PHISHING, isMed);
    if (nextTone !== prevTone) triggerAccentWash(nextTone);
    lastThemeTone = nextTone;
    if (isSafe || !isNeutral) playAllVideos();

    if (el.headerSubtitle) {
      el.headerSubtitle.textContent = nextSubtitle;
      if (nextSubtitle !== prevSubtitle) pulseElement(el.headerSubtitle, 'subtitle-entering');
    }
  }

  function renderFeatureChips(result) {
    if (!el.featuresGrid) return;
    el.featuresGrid.textContent = '';
    const f = result.features;
    if (!f || !f.valid) return;

    const { structure, domain, patterns } = f;
    const chips = [
      {
        text: `Protocol: ${f.protocol.replace(':', '').toUpperCase()}`,
        tone:
          f.isHttp && (patterns.keywords.allUniqueKeywords.length > 0 || domain.hasMisleadingDomain || structure.isPublicIp)
            ? 'flagged' : f.isHttp ? 'caution' : 'safe',
      },
      { text: `Length: ${structure.urlLength} chars`, tone: patterns.isVeryLongUrl ? 'caution' : 'neutral' },
      { text: `Domain: ${domain.registrableDomain || f.hostname}`, tone: domain.hasMisleadingDomain ? 'flagged' : 'neutral' },
      { text: `Subdomains: ${structure.subdomainCount}`, tone: domain.hasExcessiveSubdomains ? 'flagged' : 'neutral' },
      { text: `Hyphens: ${structure.hyphenCountInHost} host / ${structure.hyphenCountTotal} URL`, tone: patterns.hasExcessiveHyphens ? 'caution' : 'neutral' },
      { text: `Params: ${structure.queryParamCount} • Path segs: ${structure.pathSegmentCount}`, tone: 'neutral' },
      { text: `Special chars: ${structure.specialCharCount}`, tone: structure.specialCharCount >= 18 ? 'caution' : 'neutral' },
    ];

    if (structure.hasIpAddress) {
      chips.push({ text: structure.isPrivateOrLocalIp ? 'Private/Local IP host' : 'Public raw IP address', tone: structure.isPrivateOrLocalIp ? 'caution' : 'flagged' });
    }
    if (domain.hasPunycode || domain.rawHostHasNonAscii) chips.push({ text: 'Punycode / IDN', tone: 'caution' });
    if (domain.isHighRiskTld) chips.push({ text: `High-risk TLD (.${domain.tld})`, tone: 'flagged' });
    if (patterns.hasAtInAuthority) chips.push({ text: '"@" userinfo redirection', tone: 'flagged' });
    if (patterns.hasHexOrEncodedChars) {
      chips.push({ text: `Encoded bytes: ${patterns.percentEncodedCount}`, tone: patterns.hasExcessivePercentEncoding || patterns.hasHexEscapeInAuthority ? 'flagged' : 'neutral' });
    }
    if (patterns.keywords.allUniqueKeywords.length > 0) {
      chips.push({ text: `Keywords: ${patterns.keywords.allUniqueKeywords.slice(0, 4).join(', ')}`, tone: patterns.keywords.domainCredentialHits.length > 0 ? 'flagged' : 'caution' });
    }

    chips.forEach(function (item) {
      const span = document.createElement('span');
      span.className = 'feature-chip' + (item.tone !== 'neutral' ? ` chip-${item.tone}` : '');
      span.textContent = item.text;
      el.featuresGrid.appendChild(span);
    });
  }

  function renderScanResult(inputResult) {
    const result = inputResult && typeof inputResult === 'object' ? inputResult : buildUnverifiedResult(lastScannedUrl);
    currentScannerResult = result;
    if (el.scanUrlBtn) el.scanUrlBtn.disabled = false;

    const activeOutputChild =
      (el.scannerLoading && el.scannerLoading.style.display !== 'none' && el.scannerLoading) ||
      (el.scannerResults && el.scannerResults.style.display !== 'none' && el.scannerResults) ||
      el.scannerEmptyHint;

    switchStageView(el.scannerOutputStage, activeOutputChild, el.scannerResults, {
      displayMode: 'flex',
      onBeforeSwap: function () {
        applyScannerTheme(result.outcome || result.classification, result);
        const outcome = extractOutcome(result);
        const isSafe = outcome === 'SAFE';

        if (el.scannerVerdictCard) {
          const cardCls = isSafe ? 'status-safe' : (outcome === 'UNVERIFIED' || outcome === 'EXEMPT') ? 'status-neutral' : 'status-phishing';
          el.scannerVerdictCard.className = `status-card scanner-verdict-card ${cardCls}`;
        }
        if (el.scannerIconWrapper) {
          el.scannerIconWrapper.innerHTML = isSafe ? ICONS.statusSafe : ICONS.statusPhishing;
        }
        if (el.classificationBadge) {
          const clsMap = { SAFE: ['SAFE', ''], EXEMPT: ['EXEMPT', 'badge-neutral'], PHISHING: ['HIGH RISK', 'badge-high'], SUSPICIOUS: ['SUSPICIOUS', 'badge-medium'] };
          const [badgeTxt, extraCls] = clsMap[outcome] || ['UNVERIFIED', 'badge-neutral'];
          el.classificationBadge.className = `scanner-classification-badge ${extraCls}`.trim();
          el.classificationBadge.textContent = result.riskBadge || badgeTxt;
        }
        if (el.scannerVerdictTitle) el.scannerVerdictTitle.textContent = result.statusTitle || 'URL Inspection Complete';
        if (el.scannerVerdictDesc) el.scannerVerdictDesc.textContent = result.statusDetail || '';

        const detectedUrl = result.displayUrl || result.url || '';
        if (el.detectedUrlDisplay) {
          el.detectedUrlDisplay.textContent = detectedUrl;
          el.detectedUrlDisplay.setAttribute('title', detectedUrl);
        }
        const detectedDom = result.detectedDomain || result.hostname || result.domain || '—';
        if (el.detectedDomainDisplay) {
          el.detectedDomainDisplay.textContent = detectedDom;
          el.detectedDomainDisplay.setAttribute('title', detectedDom);
        }
        if (el.impersonatedBrandRow && el.impersonatedBrandDisplay) {
          if (result.impersonatedBrand && result.impersonatedBrand.name) {
            el.impersonatedBrandDisplay.textContent = `${result.impersonatedBrand.name} (${result.impersonatedBrand.canonicalDomain})`;
            el.impersonatedBrandRow.style.display = 'flex';
          } else {
            el.impersonatedBrandRow.style.display = 'none';
          }
        }
        if (el.scannerRec) el.scannerRec.textContent = result.recommendation || '';

        const indicators = Array.isArray(result.indicators) ? result.indicators : [];
        const isNonAlert = outcome === 'SAFE' || outcome === 'UNVERIFIED' || outcome === 'EXEMPT';
        if (indicators.length > 0) {
          if (el.scannerReasonsHeading) {
            el.scannerReasonsHeading.textContent = isNonAlert ? 'Noted signals & security checks' : 'Reasons behind classification';
          }
          renderCheckList(el.reasonsList, indicators, !isNonAlert);
        } else {
          if (el.scannerReasonsHeading) el.scannerReasonsHeading.textContent = 'Reasons behind classification';
          renderCheckList(el.reasonsList, result.checks, false);
        }

        renderFeatureChips(result);
      },
    });
  }

  async function runManualScan(targetUrl) {
    if (isExtensionRuntime()) {
      const resp = await sendRuntimeMessage({ type: 'PHISHGUARD_MANUAL_SCAN', url: targetUrl });
      if (resp && resp.ok && resp.result) {
        if (!resp.result.features && window.PhishGuardDetector) {
          resp.result.features = window.PhishGuardDetector.extractFeatures(targetUrl);
        }
        return resp.result;
      }
    }
    return window.PhishGuardDetector ? window.PhishGuardDetector.analyzeUrl(targetUrl) : null;
  }

  async function handleScanSubmit(e) {
    if (e) e.preventDefault();
    if (el.scannerError) {
      el.scannerError.textContent = '';
      el.scannerError.style.display = 'none';
    }

    const validation = validateUserUrlInput(el.scannerUrlInput ? el.scannerUrlInput.value : '');
    if (!validation.valid) {
      if (el.scannerError) {
        el.scannerError.textContent = validation.error;
        el.scannerError.style.display = 'block';
      }
      if (!currentScannerResult) applyScannerTheme('idle', null, 'Manual URL Scanner');
      return;
    }

    const scanInput = validation.rawUrl || validation.normalizedUrl;
    lastScannedUrl = scanInput;
    if (el.scanUrlBtn) el.scanUrlBtn.disabled = true;

    const activeOutput =
      (el.scannerResults && el.scannerResults.style.display !== 'none' && el.scannerResults) ||
      el.scannerEmptyHint;
    switchStageView(el.scannerOutputStage, activeOutput, el.scannerLoading, {
      displayMode: 'flex',
      onBeforeSwap: function () {
        applyScannerTheme('scanning', null, 'Manual URL Scanner • Scanning...');
      },
    });

    try {
      const [result] = await Promise.all([
        runManualScan(scanInput),
        new Promise(function (r) { setTimeout(r, 160); }),
      ]);
      renderScanResult(result || buildUnverifiedResult(scanInput));
    } catch (_) {
      renderScanResult(buildUnverifiedResult(scanInput));
    }
  }

  function openScanner() {
    if (!el.scannerView || !el.panelStage) return;
    if (el.openInTabBtn) {
      el.openInTabBtn.style.display = isExtensionRuntime() && !isFullTabMode() ? 'inline-flex' : 'none';
    }
    if (activeInterface === 'scanner') {
      if (el.scannerUrlInput) el.scannerUrlInput.focus();
      return;
    }

    const fromView = activeInterface === 'confirmation' ? el.confirmationView : el.panelBody;
    switchStageView(el.panelStage, fromView, el.scannerView, {
      onBeforeSwap: function () {
        removeExistingAlertBanner();
        activeInterface = 'scanner';
        setChromeHeaderAndFooter('scanner', true);
        document.title = 'PhishGuard – Check a URL';
        if (currentScannerResult) {
          applyScannerTheme(currentScannerResult.outcome, currentScannerResult);
        } else {
          applyScannerTheme('idle', null, 'Manual URL Scanner');
        }
        document.documentElement.classList.remove('pg-hydrating');
        if (el.body) el.body.classList.remove('pg-booting');
      },
    });
    if (el.scannerUrlInput) el.scannerUrlInput.focus();
  }

  function openTabStatus() {
    if (activeInterface !== 'scanner') return;
    if (currentDetectionResult) {
      applyDetectionResult(currentDetectionResult, {
        dismissed: isDismissedForTab,
        exitScanner: true,
        forceTransition: true,
      });
      return;
    }
    if (window.PhishGuardDetector) {
      const url = activeTargetUrl || DEFAULT_PREVIEW_URLS[STATES.PHISHING];
      applyDetectionResult(window.PhishGuardDetector.analyzeUrl(url), {
        exitScanner: true,
        forceTransition: true,
      });
    }
  }

  // ==========================================================================
  // SECTION 5: MODE INITIALIZATION (EXTENSION VS WEB PREVIEW) & EVENT WIRING
  // ==========================================================================

  function extractWarningParamsFromUrl(urlStr) {
    try {
      const parsed = new URL(urlStr);
      const rawTab = parsed.searchParams.get('tabId') ?? parsed.searchParams.get('targetTabId');
      return {
        mode: parsed.searchParams.get('mode') || '',
        url: parsed.searchParams.get('url') || parsed.searchParams.get('targetUrl') || '',
        tabId: rawTab !== null && rawTab !== '' && !Number.isNaN(Number(rawTab)) ? Number(rawTab) : null,
      };
    } catch (_) {
      return { mode: '', url: '', tabId: null };
    }
  }

  async function syncStatusForTab(tabId, rawUrl, opts) {
    let lookupTabId = tabId;
    let lookupUrl = rawUrl || '';
    let fromWarningUrl = false;

    if (isOwnExtensionUrl(lookupUrl)) {
      const meta = extractWarningParamsFromUrl(lookupUrl);
      if (meta.mode === 'warning') fromWarningUrl = true;
      lookupUrl = meta.url || '';
      if (meta.tabId !== null) lookupTabId = meta.tabId;
      if (isOwnExtensionUrl(lookupUrl)) lookupUrl = '';
    }

    activeTabId = typeof lookupTabId === 'number' ? lookupTabId : activeTabId;
    activeTargetUrl = lookupUrl;

    const bgResponse = await sendRuntimeMessage({
      type: 'PHISHGUARD_GET_TAB_STATUS',
      tabId: activeTabId,
      url: activeTargetUrl,
      fromWarningPage: fromWarningUrl,
      fromStatusTab: isFullTabStatusMode,
    });

    if (bgResponse && bgResponse.ok && 'result' in bgResponse) {
      activeTargetUrl = (bgResponse.result && bgResponse.result.url) || activeTargetUrl;
      applyDetectionResult(bgResponse.result, {
        dismissed: bgResponse.dismissed,
        skipTransition: opts && opts.skipTransition !== undefined ? opts.skipTransition : !hasHydratedInitialState,
        exitScanner: Boolean(opts && opts.exitScanner),
        forceTransition: Boolean(opts && opts.forceTransition),
      });
      if (isPopupMode && bgResponse.result && bgResponse.result.blocked) {
        window.close();
      }
      return;
    }

    const fallback = window.PhishGuardDetector
      ? window.PhishGuardDetector.analyzeUrl(activeTargetUrl)
      : buildUnverifiedResult(activeTargetUrl);
    applyDetectionResult(fallback, {
      skipTransition: opts && opts.skipTransition !== undefined ? opts.skipTransition : !hasHydratedInitialState,
      exitScanner: Boolean(opts && opts.exitScanner),
      forceTransition: Boolean(opts && opts.forceTransition),
    });
  }

  async function loadExtensionState() {
    const params = new URLSearchParams(window.location.search);
    const mode = params.get('mode');
    isPopupMode = mode === 'popup';
    if (isPopupMode) document.documentElement.classList.add('pg-popup');

    // Mode A: Manual URL Scanner (?mode=scanner&scanUrl=...)
    if (mode === 'scanner') {
      isFullTabStatusMode = true;
      openScanner();
      const scanUrl = params.get('scanUrl') || params.get('targetUrl') || params.get('url') || '';
      if (scanUrl && el.scannerUrlInput) {
        el.scannerUrlInput.value = scanUrl;
        await handleScanSubmit();
      }
      return;
    }

    // Mode B: Full-screen Phishing Warning (?mode=warning&tabId=...&url=...)
    if (mode === 'warning') {
      isWarningPageMode = true;
      const paramUrl = params.get('url') || '';
      const rawTabId = params.get('tabId');
      activeTargetUrl = paramUrl;
      activeTabId = rawTabId !== null && !Number.isNaN(Number(rawTabId)) ? Number(rawTabId) : null;

      let localVerdict = '';
      if (paramUrl && window.PhishGuardDetector) {
        const res = window.PhishGuardDetector.analyzeUrl(paramUrl);
        localVerdict = res.outcome || '';
        applyDetectionResult(res, { skipTransition: true });
      } else {
        applyDetectionResult(buildUnverifiedResult(paramUrl), { skipTransition: true });
      }

      if (activeTabId === null) {
        const tab = await queryActiveTab();
        if (tab && typeof tab.id === 'number') activeTabId = tab.id;
      }

      const bgResp = await sendRuntimeMessage({
        type: 'PHISHGUARD_GET_TAB_STATUS',
        tabId: activeTabId,
        url: paramUrl,
        fromWarningPage: true,
      });
      if (bgResp && bgResp.ok && bgResp.result) {
        const changed = extractOutcome(bgResp.result) !== localVerdict || Boolean(bgResp.dismissed);
        applyDetectionResult(bgResp.result, { dismissed: bgResp.dismissed, skipTransition: !changed });
      }
      return;
    }

    // Mode C: Full-tab Status Viewer (?mode=status&targetTabId=...&targetUrl=...)
    if (mode === 'status') {
      isFullTabStatusMode = true;
      const rawId = params.get('targetTabId');
      const targetTabId = rawId !== null && rawId !== '' && !Number.isNaN(Number(rawId)) ? Number(rawId) : null;
      activeTabId = targetTabId;
      activeTargetUrl = params.get('targetUrl') || '';

      if (activeTargetUrl && window.PhishGuardDetector) {
        applyDetectionResult(window.PhishGuardDetector.analyzeUrl(activeTargetUrl), { skipTransition: true });
      } else {
        showLoadingPlaceholder();
      }

      const liveTab = targetTabId !== null ? await getTabById(targetTabId) : null;
      const resolvedUrl = liveTab && liveTab.url && !isOwnExtensionUrl(liveTab.url) ? liveTab.url : activeTargetUrl;
      await syncStatusForTab(targetTabId, resolvedUrl, { skipTransition: true });
      return;
    }

    // Mode D: Toolbar Popup or Direct Launch
    showLoadingPlaceholder();
    const activeTab = await queryActiveTab();
    if (!activeTab) {
      applyDetectionResult(buildUnverifiedResult(''), { skipTransition: true });
      return;
    }

    const tabUrl = activeTab.url || activeTab.pendingUrl || '';
    if (isOwnExtensionUrl(tabUrl)) {
      if (!isPopupMode) isFullTabStatusMode = true;
      const lastTarget = await sendRuntimeMessage({ type: 'PHISHGUARD_GET_LAST_TARGET_TAB' });
      if (lastTarget && lastTarget.ok && lastTarget.targetUrl && !isOwnExtensionUrl(lastTarget.targetUrl)) {
        await syncStatusForTab(lastTarget.targetTabId, lastTarget.targetUrl);
        return;
      }
      applyDetectionResult(
        window.PhishGuardDetector ? window.PhishGuardDetector.analyzeUrl('') : buildUnverifiedResult(''),
        { skipTransition: true }
      );
      return;
    }

    const tabId = typeof activeTab.id === 'number' ? activeTab.id : null;
    if (tabUrl && window.PhishGuardDetector) {
      activeTabId = tabId;
      activeTargetUrl = tabUrl;
      applyDetectionResult(window.PhishGuardDetector.analyzeUrl(tabUrl), { skipTransition: true });
    }
    await syncStatusForTab(tabId, tabUrl);
  }

  function loadStandalonePreviewState() {
    const params = new URLSearchParams(window.location.search);
    const mode = params.get('mode');
    const paramUrl = params.get('url');
    isPopupMode = mode === 'popup';
    if (isPopupMode) document.documentElement.classList.add('pg-popup');

    const previewUrl = paramUrl || DEFAULT_PREVIEW_URLS[STATES.PHISHING];
    if (window.PhishGuardDetector) {
      activeTargetUrl = paramUrl || '';
      applyDetectionResult(window.PhishGuardDetector.analyzeUrl(previewUrl), { skipTransition: true });
    } else {
      applyDetectionResult(buildUnverifiedResult(previewUrl), { skipTransition: true });
    }

    if (mode === 'scanner') {
      openScanner();
      const scanUrl = params.get('scanUrl') || '';
      if (scanUrl && el.scannerUrlInput) {
        el.scannerUrlInput.value = scanUrl;
        handleScanSubmit();
      }
    }
  }

  function setupEventListeners() {
    const liveExt = isExtensionRuntime();

    // Preview Safe / Phishing pills (standalone web preview only)
    if (el.btnStatePhishing) {
      el.btnStatePhishing.addEventListener('click', function () {
        if (!liveExt && !el.btnStatePhishing.disabled) setState(STATES.PHISHING);
      });
    }
    if (el.btnStateSafe) {
      el.btnStateSafe.addEventListener('click', function () {
        if (!liveExt && !el.btnStateSafe.disabled) setState(STATES.SAFE);
      });
    }

    // Settings icon: re-scan active tab in Chrome, or toggle Safe/Phishing in web preview
    if (el.settingsIcon) {
      if (liveExt) {
        el.settingsIcon.setAttribute('title', 'Re-scan current website');
        el.settingsIcon.setAttribute('aria-label', 'Re-scan current website');
      }
      el.settingsIcon.addEventListener('click', function () {
        if (liveExt && activeTabId !== null && activeTargetUrl) {
          sendRuntimeMessage({
            type: 'PHISHGUARD_REANALYZE_URL',
            tabId: activeTabId,
            url: activeTargetUrl,
            skipRedirect: isWarningPageMode,
          }).then(function (resp) {
            if (resp && resp.ok && resp.result) {
              applyDetectionResult(resp.result, { dismissed: resp.dismissed, forceIconReplay: true });
            }
          });
          return;
        }
        setState(currentState === STATES.PHISHING ? STATES.SAFE : STATES.PHISHING);
      });
    }

    // Status & Confirmation buttons
    if (el.openScannerBtn) {
      el.openScannerBtn.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        openScanner();
      });
    }
    if (el.avoidBtn) el.avoidBtn.addEventListener('click', handleBackToSafety);
    if (el.closeBtn) {
      el.closeBtn.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        showConfirmation();
      });
    }
    if (el.btnBackToSafety) el.btnBackToSafety.addEventListener('click', handleBackToSafety);
    if (el.btnDismissAnyway) el.btnDismissAnyway.addEventListener('click', handleDismissAnyway);

    // Scanner form & navigation controls
    if (el.scannerForm) el.scannerForm.addEventListener('submit', handleScanSubmit);
    if (el.clearScannerBtn) {
      el.clearScannerBtn.addEventListener('click', function () {
        if (el.scannerUrlInput) {
          el.scannerUrlInput.value = '';
          el.scannerUrlInput.focus();
        }
        if (el.scannerError) {
          el.scannerError.textContent = '';
          el.scannerError.style.display = 'none';
        }
        if (el.scanUrlBtn) el.scanUrlBtn.disabled = false;
        currentScannerResult = null;
        lastScannedUrl = '';
        const activeOut = (el.scannerResults && el.scannerResults.style.display !== 'none' && el.scannerResults) || el.scannerLoading;
        switchStageView(el.scannerOutputStage, activeOut, el.scannerEmptyHint, {
          displayMode: 'block',
          onBeforeSwap: function () { applyScannerTheme('idle', null, 'Manual URL Scanner'); },
        });
      });
    }
    if (el.backToTabBtn) {
      el.backToTabBtn.addEventListener('click', openTabStatus);
    }
    if (el.openInTabBtn) {
      el.openInTabBtn.addEventListener('click', function () {
        if (!liveExt || !chrome.tabs || !chrome.tabs.create) return;
        const candidate = (el.scannerUrlInput && el.scannerUrlInput.value.trim()) || lastScannedUrl || '';
        if (candidate) {
          const check = validateUserUrlInput(candidate);
          if (!check.valid) {
            if (el.scannerError) {
              el.scannerError.textContent = check.error;
              el.scannerError.style.display = 'block';
            }
            return;
          }
        }
        const query = candidate ? `&scanUrl=${encodeURIComponent(candidate)}` : '';
        chrome.tabs.create({ url: chrome.runtime.getURL(`index.html?mode=scanner${query}`) });
      });
    }

    // Keep full-tab extension status view synced when active tab changes
    if (liveExt && chrome.tabs && chrome.tabs.onUpdated) {
      chrome.tabs.onUpdated.addListener(function (tabId, changeInfo, tab) {
        if (isWarningPageMode || tabId !== activeTabId) return;
        if (changeInfo.url || changeInfo.status === 'complete') {
          const nextUrl = changeInfo.url || (tab && tab.url) || activeTargetUrl;
          if (!isOwnExtensionUrl(nextUrl)) syncStatusForTab(tabId, nextUrl, { skipTransition: false });
        }
      });
    }
    if (liveExt && chrome.runtime && chrome.runtime.onMessage) {
      chrome.runtime.onMessage.addListener(function (msg, _sender, sendResponse) {
        if (!msg || msg.type !== 'PHISHGUARD_SYNC_STATUS_TAB' || isWarningPageMode) return false;
        isFullTabStatusMode = true;
        syncStatusForTab(typeof msg.targetTabId === 'number' ? msg.targetTabId : null, msg.targetUrl || '', {
          exitScanner: true,
          forceTransition: true,
          skipTransition: false,
        });
        sendResponse({ ok: true });
        return false;
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    initElements();
    setupEventListeners();
    if (isExtensionRuntime()) {
      loadExtensionState();
    } else {
      loadStandalonePreviewState();
    }
    playAllVideos();
  });

  // Public helpers for debugging or external scripts
  window.PhishGuard = {
    STATES,
    setState,
    openScanner,
    openTabStatus,
    applyDetectionResult,
    analyzeUrl: function (url) {
      return window.PhishGuardDetector ? window.PhishGuardDetector.analyzeUrl(url) : null;
    },
    getState: function () { return currentState; },
    getLastResult: function () { return currentDetectionResult; },
    getActiveInterface: function () { return activeInterface; },
  };
  window.PhishGuardScanner = {
    validateUserUrlInput,
    scanUrl: handleScanSubmit,
  };
})();
