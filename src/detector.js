/**
 * ============================================================================
 * FILE: src/detector.js
 * ============================================================================
 * PURPOSE:
 *   Unified, zero-dependency Phishing URL Detection & Risk Scoring Engine.
 *   Inspects any URL string offline using algorithmic & structural rules
 *   (no stored brand databases, blacklists, whitelists, or network calls).
 *
 * WHAT THIS FILE DOES:
 *   1. Checks whether a URL is an exempt internal browser/extension/local file.
 *   2. Parses and extracts structural, domain, Unicode/Punycode, keyword,
 *      path/query, redirect, and protocol features from the raw URL.
 *   3. Runs all heuristic detection rules grouped into clear categories.
 *   4. Computes a capped, synergy-adjusted risk score (0-100) and maps it to
 *      one of 4 verdicts: SAFE, SUSPICIOUS, PHISHING, or UNVERIFIED.
 *   5. Formats a UI-ready report (status text, badge, top reasons, checks).
 *
 * PROJECT MAP & CALL FLOW:
 *   Called by:
 *     - background.js  -> PhishGuardDetector.analyzeUrl(tabUrl, { pageSignals })
 *     - src/app.js     -> PhishGuardDetector.analyzeUrl(url) (Status & Scanner)
 *     - tests/detection.test.js -> Detector.analyzeUrl(url)
 *
 *   Internal Execution Flow (top-to-bottom):
 *     analyzeUrl(rawUrl, options)
 *       ├── 1. classifyExemptUrl(rawUrl)          [Section 1: URL Scope]
 *       ├── 2. extractFeatures(rawUrl)            [Section 2: Feature Extraction]
 *       │     ├── decodePunycodeDomain()          (RFC 3492 IDN decoder)
 *       │     ├── detectUnicodeScripts()          (Mixed-script / confusables)
 *       │     ├── detectDigitSubstitutions()      (e.g. g00gle, paypa1)
 *       │     ├── classifyIpAddress()             (IPv4, IPv6, hex/octal/int IP)
 *       │     ├── parseDomainParts()              (PSL suffix, SLD, subdomains)
 *       │     ├── extractKeywordMatches()         (Credential/urgency/payment)
 *       │     └── extractPathAndQuerySignals()    (Extensions, redirects, hash)
 *       ├── 3. evaluateRules(features, context)   [Section 3: Rule Functions]
 *       │     ├── checkUrlComplexityRules()
 *       │     ├── checkCharObfuscationRules()
 *       │     ├── checkHostStructureRules()
 *       │     ├── checkLureKeywordRules()
 *       │     ├── checkPathAndQueryRules()
 *       │     ├── checkRedirectRules()
 *       │     ├── checkProtocolRules()
 *       │     ├── checkDomainReputationRules()
 *       │     ├── checkPageContextRules()
 *       │     └── checkCombinationRules()
 *       ├── 4. scoreFeatures(features, context)   [Section 4: Risk Scoring]
 *       │     └── applyCategoryCaps + synergyBonus + classifyScore()
 *       └── 5. buildUiReport(...)                 [Section 5: UI Formatting]
 * ============================================================================
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.PhishGuardDetector = api;
  // Lightweight aliases kept so UI/scanner feature-chip code can call helpers directly
  root.PhishGuardURLAnalyzer = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const OUTCOMES = {
    SAFE: 'SAFE',
    SUSPICIOUS: 'SUSPICIOUS',
    PHISHING: 'PHISHING',
    UNVERIFIED: 'UNVERIFIED',
  };

  // ==========================================================================
  // SECTION 1: CONSTANTS & URL SCOPE (EXEMPT VS EXTERNAL WEB URL)
  // ==========================================================================

  const SUPPORTED_PROTOCOLS = new Set(['http:', 'https:']);
  const CHROME_PDF_VIEWER_EXTENSION_ID = 'mhjfbmdgcfjbbpaeojofohoefgiehjai';
  const EXEMPT_SCHEMES = new Set([
    'chrome:', 'chrome-extension:', 'extension:', 'chrome-search:',
    'chrome-devtools:', 'chrome-untrusted:', 'devtools:', 'edge:',
    'brave:', 'opera:', 'vivaldi:', 'about:', 'file:',
  ]);
  const UNSUPPORTED_PREFIXES = [
    'chrome://', 'chrome-extension://', 'extension://', 'chrome-search://',
    'chrome-devtools://', 'chrome-untrusted://', 'devtools://', 'edge://',
    'brave://', 'opera://', 'vivaldi://', 'about:', 'view-source:',
    'data:', 'blob:', 'javascript:', 'file://',
  ];

  const MULTI_PART_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk', 'nhs.uk', 'police.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'ad.jp', 'ed.jp', 'go.jp',
    'co.kr', 'ne.kr', 'or.kr', 'go.kr', 'ac.kr',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
    'com.hk', 'edu.hk', 'gov.hk', 'net.hk', 'org.hk',
    'com.tw', 'edu.tw', 'gov.tw', 'net.tw', 'org.tw',
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
    'co.in', 'net.in', 'org.in', 'ac.in', 'edu.in', 'gov.in',
    'com.pk', 'net.pk', 'edu.pk', 'org.pk', 'gov.pk',
    'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
    'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za', 'edu.za',
    'com.mx', 'net.mx', 'org.mx', 'edu.mx', 'gob.mx',
    'com.tr', 'net.tr', 'org.tr', 'edu.tr', 'gov.tr',
    'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
    'com.ar', 'net.ar', 'org.ar', 'gov.ar', 'edu.ar',
    'com.my', 'net.my', 'org.my', 'edu.my', 'gov.my',
    'co.id', 'or.id', 'ac.id', 'go.id',
    'co.th', 'in.th', 'ac.th', 'go.th', 'or.th', 'net.th',
    'com.vn', 'net.vn', 'org.vn', 'edu.vn', 'gov.vn',
    'com.ph', 'net.ph', 'org.ph', 'edu.ph', 'gov.ph',
    'co.il', 'org.il', 'net.il', 'ac.il', 'gov.il',
    'com.sa', 'net.sa', 'org.sa', 'edu.sa', 'gov.sa',
    'com.eg', 'net.eg', 'org.eg', 'edu.eg', 'gov.eg',
    'com.ng', 'net.ng', 'org.ng', 'edu.ng', 'gov.ng',
    'co.ke', 'or.ke', 'ac.ke', 'go.ke',
    'com.ua', 'net.ua', 'org.ua', 'edu.ua', 'gov.ua',
    'com.pl', 'net.pl', 'org.pl', 'edu.pl', 'gov.pl',
    'gc.ca', 'gouv.fr', 'gouv.qc.ca', 'eu.org', 'us.com', 'uk.com', 'de.com',
  ]);

  const HIGH_RISK_TLDS = new Set([
    'tk', 'ml', 'ga', 'cf', 'gq', 'cfd', 'sbs', 'top', 'icu', 'buzz',
    'zip', 'mov', 'click', 'work', 'loan', 'win', 'bid', 'review',
    'country', 'stream', 'download', 'gdn', 'racing', 'party', 'accountant',
    'science', 'xin', 'fit', 'rest', 'quest', 'cyou', 'surf', 'cam', 'kim',
    'bar', 'bond', 'boats', 'autos', 'homes', 'lat',
  ]);

  const MODERATE_RISK_TLDS = new Set([
    'xyz', 'club', 'online', 'site', 'live', 'life', 'vip', 'shop', 'info',
    'support', 'store', 'fun', 'space', 'website', 'tech', 'monster', 'uno',
    'pw', 'cc', 'ws', 'su', 'ru', 'cn', 'ink',
  ]);

  const KEYWORD_GROUPS = {
    credential: [
      'login', 'signin', 'sign-in', 'logon', 'authentication', 'auth',
      'password', 'passcode', 'credential', 'credentials', 'otp', 'pin',
      'webscr', 'session', 'identity', 'access', 'sso', 'oauth',
    ],
    recovery: [
      'verify', 'verification', 'validate', 'validation', 'confirm', 'confirmation',
      'update', 'reset', 'recover', 'recovery', 'unlock', 'reactivate', 'kyc',
    ],
    urgency: [
      'suspended', 'suspend', 'restricted', 'restrict', 'locked', 'urgent',
      'expired', 'expire', 'unusual', 'limited', 'alert',
    ],
    payment: [
      'banking', 'bank', 'payment', 'payments', 'billing', 'invoice', 'wallet',
      'card', 'credit', 'debit', 'transaction', 'refund', 'checkout', 'seedphrase',
    ],
    securityTrust: [
      'secure', 'security', 'account', 'accounts', 'support', 'helpdesk',
      'admin', 'customer', 'delivery', 'tracking', 'document', 'shared',
      'invitation', 'notification', 'portal', 'service', 'official', 'https', 'ssl',
    ],
  };

  const HOST_AFFIX_WORDS = [
    'secure', 'login', 'signin', 'account', 'accounts', 'verify', 'verification',
    'update', 'confirm', 'auth', 'support', 'helpdesk', 'billing', 'unlock',
    'reset', 'recover', 'security',
  ];

  const REDIRECT_PARAM_NAMES = new Set([
    'redirect', 'redirect_uri', 'redirect_url', 'redir', 'next', 'return',
    'return_to', 'returnto', 'continue', 'dest', 'destination', 'callback',
    'cb', 'target', 'goto', 'out', 'forward', 'url', 'u', 'link', 'ref',
    'jump', 'to', 'r', 'q',
  ]);

  const OPEN_REDIRECT_SEGMENTS = new Set([
    'redirect', 'redir', 'out', 'go', 'away', 'bounce', 'forward',
    'exit', 'external', 'url', 'jump', 'transfer',
  ]);

  const EXECUTABLE_EXTS = new Set([
    'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'scr', 'jar',
    'apk', 'hta', 'lnk', 'iso', 'img', 'com', 'pif', 'reg', 'dmg', 'pkg',
  ]);
  const ARCHIVE_EXTS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'cab']);
  const SCRIPT_EXTS = new Set(['php', 'cgi', 'pl', 'asp', 'aspx', 'jsp', 'jspx']);

  const CONFUSABLE_MAP = {
    '\u0430': 'a', '\u0410': 'a', '\u0432': 'b', '\u0412': 'b', '\u0435': 'e', '\u0415': 'e',
    '\u0451': 'e', '\u0401': 'e', '\u043a': 'k', '\u041a': 'k', '\u043c': 'm', '\u041c': 'm',
    '\u043d': 'h', '\u041d': 'h', '\u043e': 'o', '\u041e': 'o', '\u0440': 'p', '\u0420': 'p',
    '\u0441': 'c', '\u0421': 'c', '\u0442': 't', '\u0422': 't', '\u0443': 'y', '\u0423': 'y',
    '\u0445': 'x', '\u0425': 'x', '\u0456': 'i', '\u0406': 'i', '\u0458': 'j', '\u0408': 'j',
    '\u0455': 's', '\u0405': 's', '\u0501': 'd', '\u0500': 'd', '\u04bb': 'h', '\u04ba': 'h',
    '\u051b': 'q', '\u051d': 'w',
    '\u03b1': 'a', '\u0391': 'a', '\u03b2': 'b', '\u0392': 'b', '\u03b5': 'e', '\u0395': 'e',
    '\u03b6': 'z', '\u0396': 'z', '\u03b7': 'n', '\u0397': 'h', '\u03b9': 'i', '\u0399': 'i',
    '\u03ba': 'k', '\u039a': 'k', '\u03bc': 'm', '\u039c': 'm', '\u03bd': 'v', '\u039d': 'n',
    '\u03bf': 'o', '\u039f': 'o', '\u03c1': 'p', '\u03a1': 'p', '\u03c4': 't', '\u03a4': 't',
    '\u03c5': 'u', '\u03a5': 'y', '\u03c7': 'x', '\u03a7': 'x',
    '\u0131': 'i', '\u0261': 'g', '\u217c': 'l', '\u2174': 'v',
  };

  const DIGIT_HINTS = { '0': 'o', '1': 'l/i', '3': 'e', '4': 'a', '5': 's' };
  const SPECIAL_CHAR_RE = /[@?=&#%_+~!$*,;:'"()[\]{}|\\<>^`]/g;
  const PUNCTUATION_RE = /[.\-_/?=&%@!~*+;:,'"`\\|[\]{}()<>^#$]/g;
  const BIDI_RE = /[\u200E\u200F\u202A-\u202E\u2066-\u2069\u061C]/;
  const INVISIBLE_RE = /[\u200B-\u200D\uFEFF\u00AD\u2060\u180E]/;

  /** Identifies internal browser pages, extension UIs, PDF viewer, and local files (exempt from scanning). */
  function classifyExemptUrl(rawUrl) {
    const empty = {
      isExempt: false, isInternalBrowserPage: false, isPdfViewer: false,
      isLocalFile: false, scheme: '', category: 'web', reason: '',
    };
    if (typeof rawUrl !== 'string') return empty;
    const trimmed = rawUrl.trim();
    if (!trimmed) return empty;

    const lower = trimmed.toLowerCase();
    const schemeMatch = lower.match(/^([a-z][a-z\d+\-.]*):/);
    if (!schemeMatch) return empty;

    const scheme = `${schemeMatch[1]}:`;
    if (SUPPORTED_PROTOCOLS.has(scheme)) return { ...empty, scheme };

    if (EXEMPT_SCHEMES.has(scheme)) {
      const hostMatch = lower.match(/^[a-z][a-z\d+\-.]*:\/\/([^/?#]*)/);
      const host = hostMatch ? hostMatch[1] : '';
      const isExt = scheme === 'chrome-extension:' || scheme === 'extension:';
      const isPdf = (isExt && host === CHROME_PDF_VIEWER_EXTENSION_ID) || (scheme === 'edge:' && host === 'pdf');
      const isLocal = scheme === 'file:';

      let category = 'browser_internal';
      let reason = 'Internal browser pages are excluded from website phishing scanning.';
      if (isPdf) {
        category = 'pdf_viewer';
        reason = 'Chrome/browser built-in PDF viewer pages are exempt from website phishing scanning.';
      } else if (isLocal) {
        category = 'local_file';
        reason = 'Local file:// documents are exempt from external website phishing scanning.';
      } else if (isExt) {
        category = 'extension';
        reason = 'Browser extension pages are excluded from external website phishing scanning.';
      }

      return {
        isExempt: true, isInternalBrowserPage: true, isPdfViewer: isPdf,
        isLocalFile: isLocal, scheme, category, reason,
      };
    }

    for (const prefix of ['blob:', 'filesystem:', 'view-source:']) {
      if (lower.startsWith(prefix)) {
        const inner = classifyExemptUrl(trimmed.slice(prefix.length));
        return inner.isExempt ? { ...inner, scheme } : { ...empty, scheme };
      }
    }
    return { ...empty, scheme };
  }

  /** Safely normalizes an http/https URL string into a WHATWG URL object (preserving %40 authority traps). */
  function normalizeUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return null;
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;

    let candidate = trimmed;
    if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(candidate)) {
      candidate = candidate.startsWith('//') ? 'https:' + candidate : 'https://' + candidate;
    }

    const authSplit = candidate.match(/^([a-zA-Z][a-zA-Z\d+\-.]*:\/\/)([^/?#]*)(.*)$/);
    if (authSplit && /%40/i.test(authSplit[2])) {
      candidate = authSplit[1] + authSplit[2].replace(/%40/gi, '@') + authSplit[3];
    }

    try {
      const urlObj = new URL(candidate);
      if (!SUPPORTED_PROTOCOLS.has(urlObj.protocol.toLowerCase()) || !urlObj.hostname) return null;
      return urlObj;
    } catch (_) {
      return null;
    }
  }

  /** Returns true only if rawUrl is a valid external http:// or https:// web URL. */
  function isSupportedUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return false;
    const trimmed = rawUrl.trim();
    if (!trimmed || classifyExemptUrl(trimmed).isExempt) return false;
    const lower = trimmed.toLowerCase();
    if (UNSUPPORTED_PREFIXES.some((p) => lower.startsWith(p))) return false;

    const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z\d+\-.]*):/);
    if (schemeMatch && !SUPPORTED_PROTOCOLS.has(schemeMatch[1].toLowerCase() + ':')) return false;

    const parsed = normalizeUrl(trimmed);
    if (!parsed) return false;
    if (!schemeMatch) {
      const host = parsed.hostname.toLowerCase();
      const rawHost = parseRawSlices(trimmed).rawHost;
      const hasRawIp = /^\d+$/.test(rawHost) || /^0x[0-9a-f]/i.test(rawHost);
      if (host !== 'localhost' && !host.includes('.') && !host.includes(':') && !hasRawIp) return false;
    }
    return SUPPORTED_PROTOCOLS.has(parsed.protocol.toLowerCase());
  }

  // ==========================================================================
  // SECTION 2: PUNYCODE, UNICODE, DIGIT SUBSTITUTION & URL FEATURE EXTRACTION
  // ==========================================================================

  /** Decodes a single RFC 3492 Punycode label (e.g. "xn--pypal-4ve" -> "pаypal"). */
  function decodePunycodeLabel(label) {
    if (typeof label !== 'string' || !label.toLowerCase().startsWith('xn--')) return label;
    const input = label.slice(4);
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72;
    const output = [];

    const delim = input.lastIndexOf('-');
    let pos = 0;
    if (delim > 0) {
      for (let j = 0; j < delim; j++) output.push(input.charCodeAt(j));
      pos = delim + 1;
    }

    const adapt = (delta, numPts, first) => {
      let d = first ? Math.floor(delta / damp) : delta >> 1;
      d += Math.floor(d / numPts);
      let k = 0;
      while (d > ((base - tMin) * tMax) >> 1) {
        d = Math.floor(d / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
    };

    const digitFromChar = (c) =>
      c >= 48 && c <= 57 ? c - 22 : c >= 65 && c <= 90 ? c - 65 : c >= 97 && c <= 122 ? c - 97 : 36;

    try {
      while (pos < input.length) {
        const oldi = i;
        let w = 1;
        for (let k = base; ; k += base) {
          if (pos >= input.length) return label;
          const digit = digitFromChar(input.charCodeAt(pos++));
          if (digit >= base) return label;
          i += digit * w;
          const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
          if (digit < t) break;
          w *= base - t;
        }
        const outLen = output.length + 1;
        bias = adapt(i - oldi, outLen, oldi === 0);
        n += Math.floor(i / outLen);
        i %= outLen;
        output.splice(i, 0, n);
        i++;
      }
      return String.fromCodePoint(...output);
    } catch (_) {
      return label;
    }
  }

  function decodePunycodeDomain(hostname) {
    return hostname ? hostname.split('.').map(decodePunycodeLabel).join('.') : '';
  }

  /** Checks whether any label mixes Unicode scripts (e.g., Latin + Cyrillic homograph). */
  function detectUnicodeScripts(hostname) {
    const labels = String(hostname || '').split('.').filter(Boolean);
    const allScripts = new Set();
    const mixedLabels = [];
    let hasNonAscii = false;

    for (const label of labels) {
      const labelScripts = new Set();
      const decomposed = label.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
      for (const ch of decomposed) {
        if (/^[a-zA-Z]$/.test(ch) || (ch >= '\u00C0' && ch <= '\u024F')) {
          labelScripts.add('Latin');
        } else if (/^[\u0400-\u052F]$/.test(ch)) {
          labelScripts.add('Cyrillic');
          hasNonAscii = true;
        } else if (/^[\u0370-\u03FF]$/.test(ch)) {
          labelScripts.add('Greek');
          hasNonAscii = true;
        } else if (/[^\x00-\x7f]/.test(ch)) {
          labelScripts.add('NonLatin');
          hasNonAscii = true;
        }
      }
      labelScripts.forEach((s) => allScripts.add(s));
      if (labelScripts.size >= 2) mixedLabels.push({ label, scripts: Array.from(labelScripts) });
    }

    return {
      scripts: Array.from(allScripts),
      mixedLabels,
      hasMixedScriptsInLabel: mixedLabels.length > 0,
      hasNonAsciiScript: hasNonAscii || /[^\x00-\x7f]/.test(String(hostname || '')),
    };
  }

  function hasConfusableCharacters(str) {
    if (!str) return false;
    const decomposed = String(str).normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    for (const ch of decomposed) {
      if (CONFUSABLE_MAP[ch] || /[^\x00-\x7f]/.test(ch.toLowerCase())) return true;
    }
    return false;
  }

  function buildSubstitutionVariants(token) {
    const clean = String(token || '').toLowerCase();
    const base = clean
      .replace(/0/g, 'o').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's')
      .replace(/6/g, 'g').replace(/7/g, 't').replace(/8/g, 'b').replace(/9/g, 'g')
      .replace(/@/g, 'a').replace(/\$/g, 's').replace(/!/g, 'i')
      .replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/ii/g, 'u');
    const variants = new Set([base.replace(/1/g, 'l'), base.replace(/1/g, 'i')]);
    variants.delete(clean);
    return Array.from(variants);
  }

  /** Detects lookalike digit-for-letter substitutions (e.g. g00gle, amaz0n, paypa1, 0utlook). */
  function detectDigitSubstitutions(domainParts) {
    const labels = [];
    if (domainParts && domainParts.sld) labels.push(String(domainParts.sld).toLowerCase());
    if (domainParts && Array.isArray(domainParts.nonWwwSubdomains)) {
      labels.push(...domainParts.nonWwwSubdomains.map((s) => String(s).toLowerCase()));
    }

    const medialMatches = [];
    const boundaryMatches = [];
    const seen = new Set();

    for (const label of labels) {
      if (!label || label.startsWith('xn--')) continue;
      for (const tok of label.split(/[-_]+/).filter(Boolean)) {
        if (tok.length < 5 || !/^[a-z0-9]+$/.test(tok) || seen.has(tok)) continue;

        const parts = tok.match(/[a-z]+|\d+/g) || [];
        let letterCount = 0;
        const medialHits = [];
        for (let pi = 0; pi < parts.length; pi++) {
          if (/^[a-z]+$/.test(parts[pi])) {
            letterCount += parts[pi].length;
          } else if (
            pi > 0 && pi < parts.length - 1 &&
            /^(0|00|1|11|3|33|4|44|5|55)$/.test(parts[pi]) &&
            /^[a-z]+$/.test(parts[pi - 1]) && /^[a-z]+$/.test(parts[pi + 1])
          ) {
            medialHits.push({ digits: parts[pi], letterHint: DIGIT_HINTS[parts[pi][0]] || 'letter' });
          }
        }

        if (medialHits.length > 0 && (letterCount >= 4 || (medialHits.length >= 2 && letterCount >= 3))) {
          seen.add(tok);
          medialMatches.push({ token: tok, label, substitutions: medialHits });
          continue;
        }

        const boundary =
          tok.match(/^([a-z]{4,})([01])$/) ||
          tok.match(/^([a-z]{5,})([345])$/) ||
          tok.match(/^([01])([a-z]{4,})$/);
        if (boundary) {
          seen.add(tok);
          const isLeading = /^[01]/.test(tok) && /^[a-z]/.test(boundary[2]);
          const digit = isLeading ? boundary[1] : boundary[2];
          const stem = isLeading ? boundary[2] : boundary[1];
          boundaryMatches.push({
            token: tok, label, position: isLeading ? 'leading' : 'trailing',
            digits: digit, stem, letterHint: DIGIT_HINTS[digit] || 'letter',
          });
        }
      }
    }

    return {
      medial: { detected: medialMatches.length > 0, matches: medialMatches },
      boundary: { detected: boundaryMatches.length > 0, matches: boundaryMatches },
      hasAnyLookalike: medialMatches.length > 0 || boundaryMatches.length > 0,
    };
  }

  function safeDecode(value) {
    try { return decodeURIComponent(value); } catch (_) { return String(value || ''); }
  }

  function safeMultiDecode(value, rounds = 3) {
    let cur = String(value || '');
    for (let i = 0; i < rounds; i++) {
      const next = safeDecode(cur);
      if (next === cur) break;
      cur = next;
    }
    return cur;
  }

  function tryDecodeBase64Url(value) {
    const raw = String(value || '').trim();
    if (!/^aHR0c/i.test(raw) || raw.length < 10 || typeof atob !== 'function') return '';
    try {
      const decoded = atob(raw.replace(/-/g, '+').replace(/_/g, '/'));
      return /^https?:\/\//i.test(decoded) ? decoded : '';
    } catch (_) {
      return '';
    }
  }

  function parseRawSlices(rawUrl) {
    const trimmed = String(rawUrl || '');
    const schemeMatch = trimmed.match(/^\s*([a-zA-Z][a-zA-Z\d+\-.]*):(\/\/)?/);
    const rawScheme = schemeMatch ? schemeMatch[1] : '';
    const afterScheme = schemeMatch ? trimmed.slice(schemeMatch[0].length) : trimmed.replace(/^\/+/, '');
    const authMatch = afterScheme.match(/^(?:([^/?#@]+)@)?([^/?#]*)/);
    const rawUserInfo = authMatch && authMatch[1] ? authMatch[1] : '';
    const rawHostAndPort = authMatch && authMatch[2] ? authMatch[2] : '';
    const rawHost = rawHostAndPort.replace(/:\d+$/, '').toLowerCase();
    const rawAfterAuthority = afterScheme.slice(authMatch ? authMatch[0].length : 0);
    const rawAuthority = rawUserInfo ? `${rawUserInfo}@${rawHostAndPort}` : rawHostAndPort;

    return {
      rawAuthority,
      rawHost,
      rawAfterAuthority,
      isRawNumeric: /^\d+$/.test(rawHost),
      isHexOrOctalIp:
        /^(0x[0-9a-f]+|0[0-7]+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$/i.test(rawHost) ||
        /^0x[0-9a-f]{6,}$/i.test(rawHost),
      leadingWhitespace: /^\s/.test(trimmed),
      hadProtocolRelativeSlash: /^\s*\/\/[^/]/.test(trimmed),
      hadTripleSlashAfterScheme: /^\s*[a-zA-Z][a-zA-Z\d+\-.]*:\/\/\//.test(trimmed),
      mixedCaseScheme: Boolean(rawScheme && rawScheme !== rawScheme.toLowerCase() && rawScheme !== rawScheme.toUpperCase()),
    };
  }

  function classifyIpAddress(hostname, rawInfo) {
    const clean = (hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
    const ipv4 = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    let isIPv4 = false;
    let isPrivateOrLocal = false;

    if (ipv4) {
      const octets = ipv4.slice(1).map(Number);
      isIPv4 = octets.every((o) => o >= 0 && o <= 255);
      if (isIPv4) {
        const [a, b] = octets;
        isPrivateOrLocal =
          a === 127 || a === 10 || a === 0 ||
          (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
      }
    }

    const isIPv6 = clean.includes(':') && /^[0-9a-f:]+$/i.test(clean);
    if (isIPv6 && (clean === '::1' || clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd'))) {
      isPrivateOrLocal = true;
    }

    const isLocalhost = clean === 'localhost' || clean.endsWith('.localhost');
    if (isLocalhost) isPrivateOrLocal = true;

    const hasObfuscatedIp = Boolean(rawInfo && (rawInfo.isRawNumeric || rawInfo.isHexOrOctalIp));
    const hasIpAddress = isIPv4 || isIPv6 || hasObfuscatedIp;

    return {
      hasIpAddress, isIPv4, isIPv6, hasObfuscatedIp, isLocalhost,
      isPrivateOrLocal, isPublicIp: hasIpAddress && !isPrivateOrLocal,
    };
  }

  function parseDomainParts(hostname, ipInfo) {
    const cleanHost = (hostname || '').toLowerCase().replace(/\.$/, '');
    const empty = {
      hostname: cleanHost, tld: '', publicSuffix: '', sld: cleanHost, registrableDomain: cleanHost,
      subdomains: [], nonWwwSubdomains: [], subdomainStr: '', subdomainCount: 0, nonWwwSubdomainCount: 0,
      embeddedDomainsInSubdomain: [], hasEmbeddedDomainInSubdomain: false,
    };
    if (!cleanHost || ipInfo.hasIpAddress || ipInfo.isLocalhost) return empty;

    const labels = cleanHost.split('.').filter(Boolean);
    if (labels.length < 2) return { ...empty, tld: labels[0] || '', publicSuffix: labels[0] || '' };

    const lastTwo = labels.slice(-2).join('.');
    const lastThree = labels.length >= 4 ? labels.slice(-3).join('.') : '';
    const suffixLabels = (lastThree && MULTI_PART_SUFFIXES.has(lastThree)) ? 3 :
      (labels.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo)) ? 2 : 1;

    const publicSuffix = labels.slice(-suffixLabels).join('.');
    const tld = labels[labels.length - 1];
    const sldIndex = Math.max(0, labels.length - suffixLabels - 1);
    const sld = labels[sldIndex] || '';
    const registrableDomain = labels.slice(sldIndex).join('.');
    const subdomains = labels.slice(0, sldIndex);
    const nonWwwSubdomains = subdomains.filter((l) => !/^www\d*$/.test(l));
    const subdomainStr = subdomains.join('.');

    const embeddedDomainsInSubdomain = subdomainStr
      ? Array.from(new Set((subdomainStr.match(/\b[a-z0-9-]{2,}\.(?:com|net|org|edu|gov|co|io|uk|de|info|biz|app)(?=\.|$)/gi) || []).map((d) => d.toLowerCase())))
      : [];

    return {
      hostname: cleanHost, tld, publicSuffix, sld, registrableDomain,
      subdomains, nonWwwSubdomains, subdomainStr,
      subdomainCount: subdomains.length,
      nonWwwSubdomainCount: nonWwwSubdomains.length,
      embeddedDomainsInSubdomain,
      hasEmbeddedDomainInSubdomain: embeddedDomainsInSubdomain.length > 0,
    };
  }

  function computeEntropy(str) {
    if (!str) return 0;
    const freq = Object.create(null);
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    let entropy = 0;
    for (const ch in freq) {
      const p = freq[ch] / str.length;
      entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(3));
  }

  function domainIsSameOrSubdomain(a, b) {
    if (!a || !b) return false;
    const ca = a.toLowerCase();
    const cb = b.toLowerCase();
    return ca === cb || ca.endsWith('.' + cb) || cb.endsWith('.' + ca);
  }

  function extractKeywordMatches(domainParts, pathDecoded, queryDecoded) {
    const subTokens = (domainParts.subdomainStr || '').toLowerCase().split(/[.\-_]+/).filter(Boolean);
    const sldTokens = (domainParts.sld || '').toLowerCase().split(/[.\-_]+/).filter(Boolean);
    const nonSuffixHost = [domainParts.subdomainStr, domainParts.sld].filter(Boolean).join('.').toLowerCase();
    const hostTokens = [...subTokens, ...sldTokens];

    const expand = (str) => {
      const out = [];
      for (const t of String(str || '').toLowerCase().split(/[^a-z0-9-]+/).filter(Boolean)) {
        out.push(t);
        if (t.includes('-')) out.push(...t.split('-').filter(Boolean));
      }
      return out;
    };
    const pathTokens = expand(pathDecoded);
    const queryTokens = expand(queryDecoded);
    const pathQueryTokens = [...pathTokens, ...queryTokens];

    const obfuscatedDomainLures = [];
    const obfTargets = new Set(['login', 'signin', 'verify', 'secure', 'account', 'password', 'update', 'confirm', 'banking', 'wallet', 'support', 'recovery']);
    for (const tok of hostTokens) {
      if (tok.length < 4 || obfTargets.has(tok)) continue;
      const match = buildSubstitutionVariants(tok).find((v) => obfTargets.has(v));
      if (match) obfuscatedDomainLures.push({ rawToken: tok, normalizedWord: match });
    }

    const byCategory = { credential: [], recovery: [], urgency: [], payment: [], securityTrust: [] };
    const subHits = [], sldHits = [], pathHits = [], queryHits = [];

    for (const [cat, words] of Object.entries(KEYWORD_GROUPS)) {
      for (const kw of words) {
        const pluralSkip = (subTokens.includes(kw + 's') || sldTokens.includes(kw + 's')) && !subTokens.includes(kw) && !sldTokens.includes(kw);
        const sHit = subTokens.includes(kw) || (!pluralSkip && kw.length >= 5 && (domainParts.subdomainStr || '').toLowerCase().includes(kw));
        const dHit = sldTokens.includes(kw) || (!pluralSkip && kw.length >= 5 && (domainParts.sld || '').toLowerCase().includes(kw));
        const pHit = kw !== 'https' && kw !== 'ssl' && pathTokens.includes(kw);
        const qHit = kw !== 'https' && kw !== 'ssl' && queryTokens.includes(kw);
        if (sHit) subHits.push(kw);
        if (dHit) sldHits.push(kw);
        if (pHit) pathHits.push(kw);
        if (qHit) queryHits.push(kw);
        if (sHit || dHit || pHit || qHit) byCategory[cat].push(kw);
      }
    }

    const credSet = [...KEYWORD_GROUPS.credential, ...KEYWORD_GROUPS.recovery, ...KEYWORD_GROUPS.urgency, 'wallet'];
    const domainCredentialHits = Array.from(new Set(credSet.filter((kw) => hostTokens.includes(kw) || (kw.length >= 5 && nonSuffixHost.includes(kw)))));
    const pathCredentialHits = Array.from(new Set(credSet.filter((kw) => pathQueryTokens.includes(kw))));
    const allDomainHits = Array.from(new Set([...subHits, ...sldHits]));
    const allUniqueKeywords = Array.from(new Set([...allDomainHits, ...pathHits, ...queryHits]));

    return {
      byLocation: {
        subdomain: Array.from(new Set(subHits)),
        sld: Array.from(new Set(sldHits)),
        path: Array.from(new Set(pathHits)),
        query: Array.from(new Set(queryHits)),
        domain: allDomainHits,
      },
      byCategory: Object.fromEntries(Object.entries(byCategory).map(([k, v]) => [k, Array.from(new Set(v))])),
      obfuscatedDomainLures,
      domainCredentialHits,
      pathCredentialHits,
      allUniqueKeywords,
    };
  }

  function extractPathAndQuerySignals(urlObj, domainParts, rawAfterAuthority) {
    const pathname = urlObj.pathname || '/';
    const search = urlObj.search || '';
    const pathDecoded = safeMultiDecode(pathname, 3);
    const queryDecoded = safeMultiDecode(search, 3);
    const hashDecoded = safeMultiDecode((urlObj.hash || '').replace(/^#/, ''), 3);
    const pathSegments = pathDecoded.split('/').filter(Boolean);
    const leafSegment = (pathSegments[pathSegments.length - 1] || '').toLowerCase();

    const extParts = leafSegment.split('.');
    const leafExtension = extParts.length >= 2 ? extParts[extParts.length - 1] : '';
    const prevExtension = extParts.length >= 3 ? extParts[extParts.length - 2] : '';

    const hasExecutableExtension = EXECUTABLE_EXTS.has(leafExtension);
    const hasArchiveExtension = ARCHIVE_EXTS.has(leafExtension);
    const hasScriptExtension = SCRIPT_EXTS.has(leafExtension);
    const hasDoubleExtension =
      extParts.length >= 3 &&
      ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'png', 'csv'].includes(prevExtension) &&
      (hasExecutableExtension || hasArchiveExtension || hasScriptExtension || ['html', 'htm', 'js', 'mjs'].includes(leafExtension));

    const hasMisleadingDocumentName =
      /(invoice|receipt|statement|remittance|wire|tax|shipping|tracking|document|notice|payroll|bill)/i.test(leafSegment) &&
      (['html', 'htm', 'php', 'asp', 'aspx', 'js', 'zip', 'rar'].includes(leafExtension) || hasExecutableExtension || hasDoubleExtension);

    const hasSuspiciousLoginFilename = /^(login|signin|sign-in|logon|webscr|auth|authenticate|sso|cmd)\.(php|html?|aspx?|jsp|cgi)$/i.test(leafSegment);
    const hasFakeVerificationFilename = /(verify|verification|confirm|confirmation|validate|validation|kyc|unlock|suspend|suspended|security-check).*\.(php|html?|aspx?|jsp|cgi)$/i.test(leafSegment);
    const hasPasswordResetPath = /\/(reset[-_]?password|password[-_]?reset|forgot[-_]?password|recover[-_]?account|password\/recover|account\/recover)\b/i.test(pathDecoded);
    const hasPaymentPath = /\/(payment|payments|billing|invoice|checkout|wallet|card[-_]?update|credit[-_]?card|verify[-_]?card)\b/i.test(pathDecoded);

    const isUuidOrSha = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{32,64}$/i.test(s);
    let hasLongRandomPathSegment = false;
    let maxPathSegmentLength = 0;
    for (const seg of pathSegments) {
      if (seg.length > maxPathSegmentLength) maxPathSegmentLength = seg.length;
      if (seg.length >= 28 && !isUuidOrSha(seg)) {
        const stripped = seg.replace(/[^a-z0-9]/gi, '');
        if (stripped.length >= 24 && computeEntropy(stripped.toLowerCase()) >= 3.85 && /[a-z]/i.test(stripped) && /\d/.test(stripped)) {
          hasLongRandomPathSegment = true;
        }
      }
    }

    const rawPairs = search.replace(/^\?/, '').split('&').filter(Boolean);
    let maxQueryValueLength = 0, randomLookingQueryCount = 0, encodedQueryParamCount = 0, emailPrefillCount = 0;
    let nestedRedirectCount = 0, encodedExternalRedirectCount = 0, hasSuspiciousExternalRedirectTarget = false;
    const redirectParams = [];
    const externalUrlParams = [];
    const isOpenRedirectPath = pathSegments.some((s) => OPEN_REDIRECT_SEGMENTS.has(s.toLowerCase()));

    for (const pair of rawPairs) {
      const eq = pair.indexOf('=');
      const keyLower = safeDecode(eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase();
      const rawVal = eq >= 0 ? pair.slice(eq + 1) : '';
      const valDeep = safeMultiDecode(rawVal, 3);
      const base64Decoded = tryDecodeBase64Url(valDeep);
      const inspectedVal = base64Decoded || valDeep;

      if (valDeep.length > maxQueryValueLength) maxQueryValueLength = valDeep.length;
      if (/%[0-9a-fA-F]{2}|%3D|={1,2}$/i.test(rawVal) && rawVal.length >= 8) encodedQueryParamCount++;
      if (valDeep.length >= 28 && /(?=.*[a-z])(?=.*[A-Z0-9])/i.test(valDeep)) {
        const cleanVal = valDeep.replace(/[^a-z0-9]/gi, '');
        if (cleanVal.length >= 24 && computeEntropy(cleanVal.toLowerCase()) >= 3.85) randomLookingQueryCount++;
      }
      if ((keyLower === 'email' || keyLower === 'user' || keyLower === 'userid') && /@/.test(valDeep)) emailPrefillCount++;

      const urlMatches = inspectedVal.match(/(?:https?:\/\/|\/\/)[^\s"'<>]+/gi) || [];
      const isRedirectKey = REDIRECT_PARAM_NAMES.has(keyLower);
      if (urlMatches.length > 0 && (isRedirectKey || keyLower !== 'q')) {
        externalUrlParams.push({ key: keyLower, targets: urlMatches });
      }

      if (isRedirectKey && (urlMatches.length > 0 || /^(?:https?%3a|\/\/|%2f%2f)/i.test(rawVal) || Boolean(base64Decoded))) {
        let targetHost = '';
        let isSameSite = false;
        for (const targetRaw of urlMatches) {
          const parsedTarget = normalizeUrl(targetRaw);
          if (!parsedTarget) continue;
          targetHost = parsedTarget.hostname.toLowerCase();
          if (targetHost === domainParts.hostname || domainIsSameOrSubdomain(domainParts.hostname, targetHost)) {
            isSameSite = true;
          }
          let targetHasRedirect = false;
          parsedTarget.searchParams.forEach((_, k) => { if (REDIRECT_PARAM_NAMES.has(k.toLowerCase())) targetHasRedirect = true; });
          if (targetHasRedirect || /(?:https?:\/\/|https?%3a)/i.test(parsedTarget.search || '')) nestedRedirectCount++;

          const chainHosts = new Set([targetHost]);
          for (const hm of inspectedVal.matchAll(/(?:https?:\/\/|\/\/)([a-zA-Z0-9.\-:\[\]]+)/g)) {
            chainHosts.add(hm[1].toLowerCase().replace(/:\d+$/, ''));
          }
          for (const chHost of chainHosts) {
            if (!chHost || chHost === domainParts.hostname || domainIsSameOrSubdomain(domainParts.hostname, chHost)) continue;
            const tIp = classifyIpAddress(chHost);
            const tParts = parseDomainParts(chHost, tIp);
            if (
              HIGH_RISK_TLDS.has(tParts.tld) || tIp.isPublicIp || tIp.hasObfuscatedIp ||
              tParts.hasEmbeddedDomainInSubdomain ||
              (MODERATE_RISK_TLDS.has(tParts.tld) && /(login|signin|verify|auth|password|account|confirm|billing)/i.test(targetRaw))
            ) {
              hasSuspiciousExternalRedirectTarget = true;
            }
          }
        }
        if (urlMatches.length >= 2) nestedRedirectCount++;
        const wasEncoded =
          Boolean(base64Decoded) || /%25(?:3a|2f)|%2e/i.test(rawVal) ||
          (/https?%3a|%2f%2f/i.test(rawVal) && (isOpenRedirectPath || hasSuspiciousExternalRedirectTarget || nestedRedirectCount > 0));
        if (wasEncoded && !isSameSite) encodedExternalRedirectCount++;

        redirectParams.push({ key: keyLower, targetHost, isSameSite, isExternalUnrelated: Boolean(targetHost && !isSameSite), wasEncoded });
      }
    }

    // Fragment (#hash) inspection for hidden victim email or Base64/URL redirects
    let fragmentRedirectOrEmailDetected = false;
    if (hashDecoded) {
      if (/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(hashDecoded)) {
        emailPrefillCount++;
        fragmentRedirectOrEmailDetected = true;
      }
      const hashTargets = [];
      for (const tok of hashDecoded.split(/[&#=?/\s]+/).filter(Boolean)) {
        const b64 = tryDecodeBase64Url(tok);
        if (b64) {
          hashTargets.push(b64);
          fragmentRedirectOrEmailDetected = true;
          encodedExternalRedirectCount++;
        }
      }
      hashTargets.push(...(hashDecoded.match(/(?:https?:\/\/|\/\/)[^\s"'<>]+/gi) || []));
      if (hashTargets.length > 0) {
        fragmentRedirectOrEmailDetected = true;
        externalUrlParams.push({ key: '#fragment', targets: hashTargets });
        for (const tRaw of hashTargets) {
          const parsedT = normalizeUrl(tRaw);
          if (!parsedT) continue;
          const tHost = parsedT.hostname.toLowerCase();
          if (tHost && !domainIsSameOrSubdomain(domainParts.hostname, tHost)) {
            const tIp = classifyIpAddress(tHost);
            const tParts = parseDomainParts(tHost, tIp);
            if (HIGH_RISK_TLDS.has(tParts.tld) || tIp.isPublicIp || tIp.hasObfuscatedIp || tParts.hasEmbeddedDomainInSubdomain) {
              hasSuspiciousExternalRedirectTarget = true;
            }
          }
        }
      }
    }

    const externalRedirectParams = redirectParams.filter((r) => r.isExternalUnrelated);
    const queryAndHashNoEmail = (queryDecoded + ' ' + hashDecoded)
      .replace(/(?:^|[?&#=])(?:email|login_hint|username|user|mail|account)=[^&#\s]+/gi, '')
      .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, '');
    const embeddedMatches = (pathDecoded + ' ' + queryAndHashNoEmail).match(/\b[a-z0-9-]{2,}\.(?:com|net|org|co|io|uk|de|info|biz|tk|ml|ga|cf|gq|top|xyz|app|cfd|sbs)\b/gi) || [];
    const unrelatedEmbeddedDomains = Array.from(new Set(embeddedMatches.map((d) => d.toLowerCase()).filter((d) => d !== domainParts.registrableDomain && d !== domainParts.hostname)));

    return {
      pathDecoded, queryDecoded, hashDecoded, fragmentRedirectOrEmailDetected,
      pathLength: pathDecoded.length, pathSegments, pathSegmentCount: pathSegments.length, maxPathSegmentLength,
      leafSegment, leafExtension, hasExecutableExtension, hasArchiveExtension, hasScriptExtension, hasDoubleExtension,
      hasMisleadingDocumentName, hasSuspiciousLoginFilename, hasFakeVerificationFilename, hasPasswordResetPath, hasPaymentPath,
      hasLongRandomPathSegment, queryLength: search.length, queryParamCount: rawPairs.length,
      maxQueryValueLength, randomLookingQueryCount, encodedQueryParamCount, emailPrefillCount,
      redirectParams, externalRedirectParams, externalUrlParams, nestedRedirectCount, encodedExternalRedirectCount,
      hasSuspiciousExternalRedirectTarget,
      isOpenRedirectStructure: isOpenRedirectPath && externalRedirectParams.length > 0,
      unrelatedEmbeddedDomains,
      hasProtocolInPath: /(?:https?:\/\/|https?:%2f%2f)/i.test(pathname),
      hasDoubleSlashAfterHost: /\/\//.test(rawAfterAuthority.split(/[?#]/)[0] || ''),
      hasExtensionWithSuspiciousQuery:
        Boolean(leafExtension) && (hasScriptExtension || leafExtension === 'html' || leafExtension === 'htm') &&
        (emailPrefillCount > 0 || externalRedirectParams.length > 0 || /cmd=|session=|token=/i.test(search)),
    };
  }

  /** Extracts all URL features used by the rule engine and the Scanner UI feature chips. */
  function extractFeatures(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') {
      return { valid: false, supported: false, rawUrl: String(rawUrl || ''), error: 'Empty or invalid URL input' };
    }

    const exemptInfo = classifyExemptUrl(rawUrl);
    if (exemptInfo.isExempt) {
      return {
        valid: false, supported: false, exempt: true, isInternalBrowserPage: true,
        isPdfViewer: exemptInfo.isPdfViewer, isLocalFile: exemptInfo.isLocalFile,
        exemptCategory: exemptInfo.category, exemptScheme: exemptInfo.scheme,
        rawUrl, error: exemptInfo.reason,
      };
    }

    const supported = isSupportedUrl(rawUrl);
    const urlObj = normalizeUrl(rawUrl);
    if (!urlObj) return { valid: false, supported: false, rawUrl, error: 'Malformed URL' };

    const rawInfo = parseRawSlices(rawUrl);
    const normalizedUrl = urlObj.href;
    const protocol = urlObj.protocol.toLowerCase();
    const isHttps = protocol === 'https:';
    const isHttp = protocol === 'http:';
    const hostname = urlObj.hostname.toLowerCase();
    const port = urlObj.port || '';
    const hasNonStandardPort = Boolean(port) && !((isHttp && port === '80') || (isHttps && port === '443'));

    const userinfoStr = [urlObj.username, urlObj.password].filter(Boolean).join(':');
    const atCount = (rawUrl.match(/@/g) || []).length;
    const hasAtInAuthority = Boolean(userinfoStr) || rawInfo.rawAuthority.includes('@') || /%40/i.test(rawInfo.rawAuthority);

    const ipInfo = classifyIpAddress(hostname, rawInfo);
    const domainParts = parseDomainParts(hostname, ipInfo);

    const hostLabels = hostname.split('.');
    const nonPunyLabels = hostLabels.map((l) => (l.startsWith('xn--') ? l.slice(4) : l));
    const nonPunyHost = nonPunyLabels.join('.');
    const nonPunySld = domainParts.sld.startsWith('xn--') ? domainParts.sld.slice(4) : domainParts.sld;

    const urlLength = normalizedUrl.length;
    const domainLength = hostname.length;
    const hyphenCountInHost = (nonPunyHost.match(/-/g) || []).length;
    const hyphenCountInSld = (nonPunySld.match(/-/g) || []).length;
    const hyphenCountTotal = (normalizedUrl.match(/-/g) || []).length;
    const underscoreCountInHost = (hostname.match(/_/g) || []).length;
    const digitsInSld = (nonPunySld.match(/\d/g) || []).length;
    const digitRatioInSld = nonPunySld.length ? digitsInSld / nonPunySld.length : 0;

    let alnumTransitionsHost = 0;
    if (!ipInfo.hasIpAddress) {
      for (const lbl of nonPunyLabels) {
        for (let i = 1; i < lbl.length; i++) {
          const dPrev = lbl[i - 1] >= '0' && lbl[i - 1] <= '9', dCur = lbl[i] >= '0' && lbl[i] <= '9';
          const aPrev = lbl[i - 1] >= 'a' && lbl[i - 1] <= 'z', aCur = lbl[i] >= 'a' && lbl[i] <= 'z';
          if ((dPrev && aCur) || (aPrev && dCur)) alnumTransitionsHost++;
        }
      }
    }

    const specialCharCount = (normalizedUrl.match(SPECIAL_CHAR_RE) || []).length;
    const specialCharRatio = urlLength > 0 ? Number((specialCharCount / urlLength).toFixed(3)) : 0;
    const nonSchemeUrl = normalizedUrl.replace(/^https?:\/\//i, '');
    const punctuationDensity = nonSchemeUrl.length > 0 ? Number(((nonSchemeUrl.match(PUNCTUATION_RE) || []).length / nonSchemeUrl.length).toFixed(3)) : 0;

    const sldEntropy = computeEntropy(nonPunySld);
    const alphaCountSld = (nonPunySld.match(/[a-z]/gi) || []).length;
    const vowelCountSld = (nonPunySld.match(/[aeiouy]/gi) || []).length;
    const sldVowelRatio = alphaCountSld > 0 ? Number((vowelCountSld / alphaCountSld).toFixed(3)) : 1;
    const sldWords = nonPunySld.split('-').filter(Boolean);
    const hasRandomSubToken = sldWords.some((tok) => {
      if (tok.length < 10) return false;
      const alnum = tok.replace(/[^a-z0-9]/gi, '');
      const a = (tok.match(/[a-z]/gi) || []).length;
      const v = (tok.match(/[aeiouy]/gi) || []).length;
      return computeEntropy(alnum.toLowerCase()) >= 3.7 || (a >= 10 && v / a < 0.16);
    });
    const isReadableMultiWordSld = sldWords.length >= 2 && sldVowelRatio >= 0.22 && !hasRandomSubToken;
    const hasHighDomainEntropy = !ipInfo.hasIpAddress && nonPunySld.length >= 12 && !isReadableMultiWordSld && sldEntropy >= 3.6;
    const hasRandomLookingDomain = !ipInfo.hasIpAddress && nonPunySld.length >= 10 && !isReadableMultiWordSld &&
      (sldEntropy >= 3.65 || (alphaCountSld >= 10 && sldVowelRatio < 0.16) || hasRandomSubToken);

    const percentEncodedMatches = rawUrl.match(/%[0-9a-fA-F]{2}/g) || [];
    const nonSpaceEncodedCount = percentEncodedMatches.filter((m) => m.toUpperCase() !== '%20').length;
    const hasDoubleEncoding = /%25(?:[0-9a-fA-F]{2}|%[0-9a-fA-F]{2})/i.test(rawUrl);
    const rawBeforeQuery = rawUrl.replace(/^\s*https?:\/\//i, '').split('?')[0] || '';
    const hasEncodedDot = /%2e/i.test(rawUrl);
    const hasEncodedSlash = /%2f/i.test(rawUrl);
    const hasHexEscapeInAuthority = /%[0-9a-fA-F]{2}/.test(rawInfo.rawHost || '');
    const rawHostHasNonAscii = /[^\x00-\x7f]/.test(rawInfo.rawHost || '');
    const hasPunycode = hostLabels.some((l) => l.startsWith('xn--'));

    const decodedHost = decodePunycodeDomain(hostname);
    const decodedRawHost = rawHostHasNonAscii ? rawInfo.rawHost : decodedHost;
    const scriptInfo = detectUnicodeScripts(decodedRawHost);
    const hasConfusableCharsInHost =
      hasConfusableCharacters(decodePunycodeDomain(domainParts.sld)) ||
      hasConfusableCharacters(decodePunycodeDomain(domainParts.subdomainStr));
    const digitSubs = detectDigitSubstitutions(domainParts);

    const suspiciousDomainPrefixes = [];
    const suspiciousDomainSuffixes = [];
    for (const label of [nonPunySld, ...domainParts.nonWwwSubdomains]) {
      const parts = label.split('-').filter(Boolean);
      if (parts.length >= 2) {
        if (HOST_AFFIX_WORDS.includes(parts[0])) suspiciousDomainPrefixes.push(`${parts[0]}-`);
        if (HOST_AFFIX_WORDS.includes(parts[parts.length - 1])) suspiciousDomainSuffixes.push(`-${parts[parts.length - 1]}`);
      }
    }

    const labelFreq = Object.create(null);
    const repeatedDomainLabels = [];
    for (const lbl of domainParts.nonWwwSubdomains) {
      labelFreq[lbl] = (labelFreq[lbl] || 0) + 1;
      if (labelFreq[lbl] === 2) repeatedDomainLabels.push(lbl);
    }
    if (domainParts.nonWwwSubdomains.includes(domainParts.sld) && domainParts.sld.length >= 4) repeatedDomainLabels.push(domainParts.sld);

    const pathDecoded = safeMultiDecode(urlObj.pathname || '/', 3);
    const queryDecoded = safeMultiDecode(urlObj.search || '', 3);
    const keywords = extractKeywordMatches(domainParts, pathDecoded, queryDecoded);
    const pathAndQuery = extractPathAndQuerySignals(urlObj, domainParts, rawInfo.rawAfterAuthority);

    const protocolMatches = (rawUrl.match(/https?(?::\/\/|%3a%2f%2f)/gi) || []).length;
    const benignCallback =
      protocolMatches === 2 && pathAndQuery.redirectParams.length === 1 &&
      !pathAndQuery.hasProtocolInPath && !pathAndQuery.fragmentRedirectOrEmailDetected &&
      !pathAndQuery.nestedRedirectCount && !pathAndQuery.hasSuspiciousExternalRedirectTarget && !hasDoubleEncoding;

    const hasHttpsKeywordInDomain =
      domainParts.subdomainStr.includes('https') || domainParts.sld.includes('https') ||
      domainParts.subdomainStr.includes('http-') || domainParts.sld.includes('http-') ||
      domainParts.subdomainStr.includes('ssl-') || domainParts.sld.includes('ssl-');

    const isHighRiskTld = HIGH_RISK_TLDS.has(domainParts.tld);
    const isModerateRiskTld = MODERATE_RISK_TLDS.has(domainParts.tld);
    const hasDomainShapedUserinfo = Boolean(userinfoStr && /[a-z0-9-]{2,}\.[a-z]{2,}/i.test(userinfoStr));
    const hasNumericHeavyDomain = !ipInfo.hasIpAddress && nonPunySld.length >= 6 && digitRatioInSld >= 0.45;
    const hasConsecutiveHyphensInHost = nonPunyLabels.some((l) => l.includes('--'));

    const hasMisleadingDomain =
      Boolean(domainParts.hasEmbeddedDomainInSubdomain) || digitSubs.hasAnyLookalike ||
      hasDomainShapedUserinfo || hasAtInAuthority || hasPunycode || rawHostHasNonAscii || scriptInfo.hasMixedScriptsInLabel;

    return {
      valid: true, supported, rawUrl, normalizedUrl, protocol, isHttps, isHttp, hostname, port, hasNonStandardPort,
      domainParts, ipInfo,
      structure: {
        urlLength, domainLength,
        subdomainStrLength: domainParts.subdomainStr.length,
        maxSubdomainLabelLength: domainParts.subdomains.reduce((m, l) => Math.max(m, l.length), 0),
        maxDomainLabelLength: nonPunyLabels.reduce((m, l) => Math.max(m, l.length), 0),
        pathLength: pathAndQuery.pathLength, pathSegmentCount: pathAndQuery.pathSegmentCount,
        queryParamCount: pathAndQuery.queryParamCount, maxQueryValueLength: pathAndQuery.maxQueryValueLength,
        fragmentCount: (rawUrl.match(/#/g) || []).length, fragmentLength: (urlObj.hash || '').length,
        subdomainCount: domainParts.subdomainCount, nonWwwSubdomainCount: domainParts.nonWwwSubdomainCount,
        dotCountInHost: (hostname.match(/\./g) || []).length, dotCountTotal: (normalizedUrl.match(/\./g) || []).length,
        hyphenCountInHost, hyphenCountInSld, hyphenCountTotal,
        underscoreCountInHost, underscoreCountTotal: (normalizedUrl.match(/_/g) || []).length,
        digitCountUrl: (normalizedUrl.match(/\d/g) || []).length,
        digitsInHost: (nonPunyHost.match(/\d/g) || []).length, digitsInSld,
        alnumTransitionsHost, specialCharCount, specialCharRatio, punctuationDensity,
        hasConsecutiveSeparators: hasConsecutiveHyphensInHost || normalizedUrl.includes('__') || rawInfo.rawHost.includes('..') || (urlObj.pathname || '').includes('..'),
        hostRepeatedChar: /(.)\1{3,}/i.test(nonPunyHost),
        pathRepeatedChar: /(.)\1{4,}|([a-z]{2,3})\2{2,}/i.test(urlObj.pathname || ''),
        hasRepeatedSpecialChars: /([!?&_~*$=-])\1{2,}|\?\?|\&\&|==/i.test(rawUrl.replace(/^\s*https?:\/\//i, '')),
        hasIpAddress: ipInfo.hasIpAddress, isIPv4: ipInfo.isIPv4, isIPv6: ipInfo.isIPv6,
        isPublicIp: ipInfo.isPublicIp, isPrivateOrLocalIp: ipInfo.isPrivateOrLocal,
        hasObfuscatedIp: ipInfo.hasObfuscatedIp, isLocalhost: ipInfo.isLocalhost,
      },
      domain: {
        registrableDomain: domainParts.registrableDomain, sld: domainParts.sld, tld: domainParts.tld,
        decodedHost: decodedRawHost,
        hasExcessiveSubdomains: !ipInfo.hasIpAddress && domainParts.nonWwwSubdomainCount >= 3,
        isHighRiskTld, isModerateRiskTld, hasSuspiciousTld: isHighRiskTld || isModerateRiskTld,
        hasMisleadingDomain, hasPunycode, rawHostHasNonAscii, scriptInfo, hasConfusableCharsInHost,
        sldEntropy, hasHighDomainEntropy, hasRandomLookingDomain, hasNumericHeavyDomain, hasConsecutiveHyphensInHost,
        suspiciousDomainPrefixes: Array.from(new Set(suspiciousDomainPrefixes)),
        suspiciousDomainSuffixes: Array.from(new Set(suspiciousDomainSuffixes)),
        repeatedDomainLabels: Array.from(new Set(repeatedDomainLabels)),
        hasNumericTld: /^\d+$/.test(domainParts.tld),
        hasEmptyLabelDots: /\.\./.test(rawInfo.rawHost || ''),
        hasLeadingOrTrailingHyphen: hostLabels.some((l) => l.startsWith('-') || l.endsWith('-')),
        hasUnderscoreInHost: underscoreCountInHost > 0,
        embeddedDomainsInSubdomain: domainParts.embeddedDomainsInSubdomain,
        hasEmbeddedDomainInSubdomain: domainParts.hasEmbeddedDomainInSubdomain,
        medialDigitSubstitutions: digitSubs.medial, boundaryDigitSubstitutions: digitSubs.boundary,
        hasMedialDigitSubstitution: digitSubs.medial.detected,
        hasBoundaryDigitSubstitution: digitSubs.boundary.detected,
        hasLookalikeDigitSubstitution: digitSubs.hasAnyLookalike,
        unrelatedEmbeddedDomains: pathAndQuery.unrelatedEmbeddedDomains,
      },
      patterns: {
        atCount, hasMultipleAt: atCount >= 2, hasAtInAuthority, hasDomainShapedUserinfo,
        hasExcessiveHyphens: hyphenCountInHost >= 3 || hyphenCountTotal >= 7,
        percentEncodedCount: percentEncodedMatches.length, nonSpaceEncodedCount, hasDoubleEncoding,
        hasEncodedDot, hasEncodedSlash,
        hasEncodedDotOrSlashInPath: /%2e|%2f/i.test(rawBeforeQuery) || hasEncodedDot || /%25(?:2e|2f)/i.test(rawUrl),
        hasEncodedAt: /%40/i.test(rawInfo.rawAuthority || ''),
        hasHexEscapeInAuthority,
        hasHexSequences: /0x[0-9a-f]{4,}/i.test(rawUrl) || hasHexEscapeInAuthority || /\/[0-9a-f]{24,}(?:\/|$)/i.test(urlObj.pathname || ''),
        hasHexOrEncodedChars: percentEncodedMatches.length > 0 || ipInfo.hasObfuscatedIp || hasDoubleEncoding,
        hasExcessivePercentEncoding: nonSpaceEncodedCount >= 6 || hasDoubleEncoding,
        hasBidiChars: BIDI_RE.test(rawUrl) || BIDI_RE.test(decodedHost) || /%E2%80%A[A-E]|%E2%81%A[6-9]|%E2%80%[89][E-F]/i.test(rawUrl),
        hasInvisibleUnicode: INVISIBLE_RE.test(rawUrl) || INVISIBLE_RE.test(decodedHost) || /%E2%80%8[B-D]|%EF%BB%BF|%C2%AD/i.test(rawUrl),
        hasTilde: rawUrl.includes('~'),
        hasBackslash: rawUrl.includes('\\') || /%5c/i.test(rawUrl),
        hasBackslashInAuthority: /[\\]|%5c/i.test(rawInfo.rawAuthority || ''),
        hasHttpsKeywordInDomain,
        hasProtocolInPath: pathAndQuery.hasProtocolInPath,
        hasMultipleProtocolStrings: protocolMatches >= 2 && !benignCallback,
        hasDoubleSlashAfterHost: pathAndQuery.hasDoubleSlashAfterHost,
        unusualProtocolFormatting: rawInfo.leadingWhitespace || rawInfo.hadProtocolRelativeSlash || rawInfo.hadTripleSlashAfterScheme || rawInfo.mixedCaseScheme,
        keywords, pathAndQuery,
        isUnusuallyLongUrl: urlLength > 100, isVeryLongUrl: urlLength > 160,
      },
    };
  }

  // ==========================================================================
  // SECTION 3: TRANSPARENT RULE FUNCTIONS (CALLED BY evaluateRules)
  // ==========================================================================

  /** Helper used by every rule category to record a triggered rule consistently. */
  function createRuleRecorder(rules) {
    return function addRule(category, ruleId, label, weight, strength, evidence) {
      const severity = strength === 'strong' ? 'high' : strength === 'medium' ? 'medium' : 'low';
      rules.push({
        ruleId,
        id: ruleId,
        ruleName: label,
        category,
        severity,
        indicatorStrength: strength, // 'weak' | 'medium' | 'strong'
        weight,
        statusText: severity === 'high' ? 'Detected' : severity === 'medium' ? 'Flagged' : 'Noted',
        label,
        evidence: evidence || label,
      });
    };
  }

  // Stage 1: URL Length & Character Complexity
  function checkUrlComplexityRules(f, add) {
    const s = f.structure, d = f.domain;
    if (s.urlLength >= 250) add('urlComplexity', 'url_length_excessive', `Excessively long URL (${s.urlLength} chars)`, 9, 'medium');
    else if (s.urlLength >= 160) add('urlComplexity', 'url_length_long', `Extended URL length (${s.urlLength} chars)`, 6, 'weak');
    else if (s.urlLength >= 101) add('urlComplexity', 'url_length_moderate', `Long URL (${s.urlLength} chars)`, 3, 'weak');

    if (s.domainLength >= 55) add('urlComplexity', 'domain_length_extreme', `Very long domain (${s.domainLength} chars)`, 9, 'medium');
    else if (s.domainLength >= 36) add('urlComplexity', 'domain_length_long', `Long domain (${s.domainLength} chars)`, 4, 'weak');

    if (s.maxSubdomainLabelLength >= 28) add('urlComplexity', 'subdomain_label_extreme', `Oversized subdomain label (${s.maxSubdomainLabelLength} chars)`, 8, 'medium');
    else if (s.subdomainStrLength >= 30) add('urlComplexity', 'subdomain_section_long', 'Extended subdomain section', 4, 'weak');

    if (s.pathLength >= 140) add('urlComplexity', 'path_length_excessive', `Excessively long URL path (${s.pathLength} chars)`, 5, 'weak');
    else if (s.pathLength >= 85) add('urlComplexity', 'path_length_long', `Long URL path (${s.pathLength} chars)`, 3, 'weak');

    if (s.pathSegmentCount >= 7) add('urlComplexity', 'path_segments_excessive', `Deep path hierarchy (${s.pathSegmentCount} levels)`, 6, 'medium');
    else if (s.pathSegmentCount >= 5) add('urlComplexity', 'path_segments_deep', `Multi-level URL path (${s.pathSegmentCount} levels)`, 3, 'weak');

    if (s.queryParamCount >= 10) add('urlComplexity', 'query_params_excessive', `Excessive query parameters (${s.queryParamCount})`, 6, 'medium');
    else if (s.queryParamCount >= 6) add('urlComplexity', 'query_params_many', `Many query parameters (${s.queryParamCount})`, 3, 'weak');

    if (s.maxQueryValueLength >= 150) add('urlComplexity', 'query_param_value_extreme', 'Very long query parameter value', 5, 'medium');
    else if (s.maxQueryValueLength >= 90) add('urlComplexity', 'query_param_value_long', 'Long query parameter value', 3, 'weak');

    if (s.fragmentCount >= 2) add('urlComplexity', 'multiple_url_fragments', 'Multiple "#" fragments in URL', 8, 'medium');
    else if (s.fragmentLength >= 60) add('urlComplexity', 'long_url_fragment', `Long URL fragment (${s.fragmentLength} chars)`, 4, 'weak');

    if (s.dotCountInHost >= 6 || s.dotCountTotal >= 9) add('urlComplexity', 'excessive_dots_high', `Excessive dots in URL (${s.dotCountInHost} in host)`, 8, 'medium');
    else if (s.dotCountInHost >= 4 || s.dotCountTotal >= 6) add('urlComplexity', 'elevated_dots', `Elevated dot count (${s.dotCountInHost} in host)`, 3, 'weak');

    if (!d.hasPunycode) {
      if (s.hyphenCountInHost >= 4) add('urlComplexity', 'host_hyphens_four_plus', `Excessive hyphens in domain (${s.hyphenCountInHost})`, 12, 'medium');
      else if (s.hyphenCountInHost === 3) add('urlComplexity', 'host_hyphens_three', 'Multiple hyphens in domain (3)', 4, 'weak');
      else if (s.hyphenCountInHost === 2) add('urlComplexity', 'host_hyphens_two', 'Two hyphens in domain', 2, 'weak');
    }

    if (s.underscoreCountInHost > 0) add('urlComplexity', 'underscore_in_hostname', 'Underscore character inside hostname', 9, 'medium');
    else if (s.underscoreCountTotal >= 5) add('urlComplexity', 'excessive_underscores_url', `Repeated underscores in URL (${s.underscoreCountTotal})`, 3, 'weak');

    if (s.digitCountUrl >= 32) add('urlComplexity', 'excessive_digits_high', `High digit count in URL (${s.digitCountUrl})`, 5, 'weak');
    else if (s.digitCountUrl >= 18) add('urlComplexity', 'excessive_digits_moderate', `Elevated digits in URL (${s.digitCountUrl})`, 2, 'weak');

    if (!s.hasIpAddress && !d.hasPunycode) {
      if (s.alnumTransitionsHost >= 5) add('urlComplexity', 'alphanumeric_clutter_host', 'Heavy letter-digit mixing inside domain', 9, 'medium');
      else if (s.alnumTransitionsHost >= 2 && (d.hasLookalikeDigitSubstitution || s.digitsInHost >= 3)) {
        add('urlComplexity', 'alphanumeric_mix_host', 'Mixed letters and digits within hostname', 4, 'weak');
      }
    }

    if (s.hasRepeatedSpecialChars) add('urlComplexity', 'repeated_special_chars', 'Repeated special characters in URL', 5, 'weak');
    if (s.specialCharRatio >= 0.22) add('urlComplexity', 'high_special_char_ratio', 'High special-character density', 7, 'medium');
    else if (s.specialCharRatio >= 0.14) add('urlComplexity', 'elevated_special_char_ratio', 'Elevated special-character density', 3, 'weak');
    if (s.punctuationDensity >= 0.28) add('urlComplexity', 'high_punctuation_density', 'High punctuation density across URL', 4, 'weak');
    if (s.maxDomainLabelLength >= 40) add('urlComplexity', 'domain_label_extreme', `Very long hostname label (${s.maxDomainLabelLength} chars)`, 9, 'medium');
    else if (s.maxDomainLabelLength >= 28) add('urlComplexity', 'domain_label_long', `Long hostname label (${s.maxDomainLabelLength} chars)`, 4, 'weak');
    if (s.hasConsecutiveSeparators) add('urlComplexity', 'consecutive_separators', 'Consecutive separators (--, __, or ..)', 8, 'medium');
    if (s.hostRepeatedChar || s.pathRepeatedChar) add('urlComplexity', 'repeated_char_sequences', 'Unusual repeated character sequence', 4, 'weak');
    if (d.hasHighDomainEntropy) add('urlComplexity', 'domain_high_entropy', 'Random-looking domain characters (high entropy)', 12, 'medium');
  }

  // Stage 2: Character Manipulation, Encoding & Homoglyphs
  function checkCharObfuscationRules(f, add) {
    const p = f.patterns, d = f.domain, s = f.structure;
    if (p.hasAtInAuthority) add('charManipulation', 'at_in_authority', '"@" symbol in URL authority masks real host', 34, 'strong');
    if (p.hasMultipleAt) add('charManipulation', 'multiple_at_symbols', 'Multiple "@" symbols detected in URL', 16, 'medium');
    if (p.hasEncodedAt) add('charManipulation', 'encoded_at_symbol', 'Percent-encoded "@" (%40) in authority', 18, 'strong');
    if (p.hasHexEscapeInAuthority) add('charManipulation', 'hex_in_authority', 'Hex-encoded characters inside hostname', 18, 'strong');
    if (p.hasDoubleEncoding) add('charManipulation', 'double_encoding', 'Double percent-encoding (%25xx) obfuscation', 16, 'strong');
    if (p.hasEncodedDotOrSlashInPath) add('charManipulation', 'encoded_dots_or_slashes', 'Encoded dots/slashes (%2E / %2F) in URL', 10, 'medium');

    if (p.nonSpaceEncodedCount >= 15) add('charManipulation', 'heavy_percent_encoding', `Heavy percent-encoding (${p.nonSpaceEncodedCount} sequences)`, 12, 'medium');
    else if (p.nonSpaceEncodedCount >= 6) add('charManipulation', 'excessive_percent_encoding', `Elevated percent-encoding (${p.nonSpaceEncodedCount} sequences)`, 7, 'weak');
    else if (p.nonSpaceEncodedCount >= 2) add('charManipulation', 'percent_encoding_present', 'Percent-encoded characters in URL', 2, 'weak');

    if (p.hasHexSequences) add('charManipulation', 'hex_sequences', 'Hexadecimal byte sequences in URL', 6, 'medium');
    if (d.hasPunycode) add('charManipulation', 'punycode_idn', `Internationalized Punycode domain (xn-- -> ${d.decodedHost})`, 12, 'medium');
    if (d.rawHostHasNonAscii) add('charManipulation', 'unicode_domain_chars', 'Non-ASCII Unicode characters inside domain', 10, 'medium');
    if (d.scriptInfo && d.scriptInfo.hasMixedScriptsInLabel) add('charManipulation', 'mixed_scripts_in_domain', 'Mixed Unicode scripts in domain (homograph attack)', 34, 'strong');
    if (d.hasConfusableCharsInHost) add('charManipulation', 'confusable_unicode_chars', 'Lookalike non-Latin characters in domain', 18, 'strong');
    if (p.hasBidiChars) add('charManipulation', 'bidi_unicode_chars', 'Hidden bidirectional Unicode control characters', 42, 'strong');
    if (p.hasInvisibleUnicode) add('charManipulation', 'invisible_unicode_chars', 'Invisible zero-width Unicode characters in URL', 36, 'strong');
    if (p.hasTilde) add('charManipulation', 'unusual_tilde', 'Tilde (~) character in URL path', 5, 'weak');
    if (p.hasBackslashInAuthority) add('charManipulation', 'backslash_in_authority', 'Backslash ("\\") in URL authority', 28, 'strong');
    else if (p.hasBackslash) add('charManipulation', 'backslash_in_url', 'Backslash ("\\") character in URL', 12, 'medium');
    if (p.hasDoubleSlashAfterHost) add('charManipulation', 'multiple_slashes_path', 'Multiple consecutive slashes ("//") in path', 9, 'medium');
    if (p.keywords.obfuscatedDomainLures.length > 0) add('charManipulation', 'obfuscated_lure_keyword', 'Obfuscated security keyword inside domain', 34, 'strong');
    if (d.hasMedialDigitSubstitution) {
      const m = d.medialDigitSubstitutions.matches[0];
      add('charManipulation', 'medial_digit_substitution', `Lookalike digit substitution in domain ("${m.token}")`, 32, 'strong');
    }
    if (d.hasBoundaryDigitSubstitution) {
      const b = d.boundaryDigitSubstitutions.matches[0];
      add('charManipulation', 'boundary_digit_substitution', `Trailing/leading lookalike digit substitution ("${b.token}")`, 30, 'strong');
    }
    if (p.hasDomainShapedUserinfo) add('charManipulation', 'domain_shaped_userinfo', 'Domain-like username before "@" in authority', 14, 'medium');

    // Structural mimicry (IDN homoglyph)
    if ((d.hasPunycode || d.rawHostHasNonAscii) && (d.scriptInfo.hasMixedScriptsInLabel || d.hasConfusableCharsInHost)) {
      add('brandImpersonation', 'idn_homoglyph_mimicry', `IDN homoglyph mimicry ("${d.decodedHost}")`, 22, 'strong');
    }
    void s;
  }

  // Stage 3: Domain & Host Structure
  function checkHostStructureRules(f, add) {
    const s = f.structure, d = f.domain;
    if (s.hasObfuscatedIp) add('hostStructure', 'obfuscated_ip', 'Obfuscated numeric/hex/octal IP address host', 34, 'strong');
    else if (s.isIPv6 && s.isPublicIp) add('hostStructure', 'ip_ipv6', `Public IPv6 address used instead of domain (${f.hostname})`, 30, 'strong');
    else if (s.isPublicIp) add('hostStructure', 'ip_ipv4', `Raw public IP address used instead of domain (${f.hostname})`, 30, 'strong');
    else if (s.isPrivateOrLocalIp) {
      const hasRiskyCtx = f.patterns.keywords.allUniqueKeywords.length > 0 && !s.isLocalhost;
      add('hostStructure', 'localhost_or_private_ip', hasRiskyCtx ? 'Private IP hosting login/credential keywords' : 'Localhost or private network host', hasRiskyCtx ? 28 : 2, hasRiskyCtx ? 'medium' : 'weak');
    }

    if (s.nonWwwSubdomainCount >= 5) add('hostStructure', 'subdomains_five_plus', `Excessive subdomain nesting (${s.nonWwwSubdomainCount} levels)`, 22, 'strong');
    else if (s.nonWwwSubdomainCount >= 3) add('hostStructure', 'subdomains_three_four', `Deep subdomain structure (${s.nonWwwSubdomainCount} levels)`, 12, 'medium');
    else if (s.nonWwwSubdomainCount === 2) add('hostStructure', 'subdomains_two', 'Multi-level subdomains (2 levels)', 2, 'weak');

    if (d.repeatedDomainLabels.length > 0) add('hostStructure', 'repeated_domain_labels', 'Repeated labels inside hostname', 10, 'medium');
    if (d.suspiciousDomainPrefixes.length > 0) add('hostStructure', 'suspicious_domain_prefix', `Lure prefix in domain (${d.suspiciousDomainPrefixes[0]})`, 10, 'medium');
    if (d.suspiciousDomainSuffixes.length > 0) add('hostStructure', 'suspicious_domain_suffix', `Lure suffix in domain (${d.suspiciousDomainSuffixes[0]})`, 9, 'medium');

    const sldHyphens = s.hyphenCountInSld;
    if (sldHyphens >= 3) add('hostStructure', 'multi_hyphen_registered_domain', `Multiple hyphens in registered domain (${sldHyphens})`, 10, 'medium');
    else if (sldHyphens >= 2) add('hostStructure', 'multi_hyphen_registered_domain', 'Hyphenated multi-word registered domain', 4, 'weak');

    if (d.hasNumericHeavyDomain) add('hostStructure', 'numeric_heavy_domain', 'Digit-heavy registered domain name', 11, 'medium');
    if (d.hasNumericTld || d.hasEmptyLabelDots || d.hasLeadingOrTrailingHyphen) {
      add('hostStructure', 'unusual_hostname_formatting', 'Abnormal hostname label formatting', 12, 'medium');
    }
    if (d.hasEmbeddedDomainInSubdomain) {
      add('hostStructure', 'embedded_domain_in_subdomain', `Domain "${d.embeddedDomainsInSubdomain[0]}" embedded inside subdomain`, 34, 'strong');
    }
    if (d.unrelatedEmbeddedDomains.length > 0) {
      add('hostStructure', 'multiple_domain_strings', `External domain string in path/query (${d.unrelatedEmbeddedDomains[0]})`, 11, 'medium');
    }
  }

  // Stage 4: Suspicious Lure Keywords
  function checkLureKeywordRules(f, add) {
    const kw = f.patterns.keywords;
    const domainKw = kw.byLocation.domain || [];
    const totalKw = kw.allUniqueKeywords || [];
    const urgencyCount = (kw.byCategory.urgency || []).length;
    const pwdInDomain = domainKw.some((x) => ['password', 'passcode', 'credential', 'credentials', 'otp', 'pin', 'seedphrase'].includes(x));
    const pwdInPath = (kw.byLocation.path || []).concat(kw.byLocation.query || []).some((x) => ['password', 'passcode', 'credential', 'credentials', 'otp', 'pin', 'seedphrase'].includes(x));
    const payKw = kw.byCategory.payment || [];
    const hasRiskyDomain = f.domain.hasMisleadingDomain || f.domain.hasSuspiciousTld || f.domain.hasExcessiveSubdomains || f.structure.isPublicIp;

    if (totalKw.length >= 3) add('lureKeywords', 'keywords_three_plus', `Multiple security/login keywords (${totalKw.slice(0, 4).join(', ')})`, domainKw.length >= 1 ? 18 : 11, domainKw.length >= 1 ? 'medium' : 'weak');
    else if (totalKw.length === 2) add('lureKeywords', 'keywords_two', `Credential/security keywords (${totalKw.join(', ')})`, domainKw.length >= 1 ? 11 : 5, domainKw.length >= 1 ? 'medium' : 'weak');
    else if (totalKw.length === 1) add('lureKeywords', 'keywords_one', `Security keyword present (${totalKw[0]})`, domainKw.length >= 1 ? 5 : 2, 'weak');

    if (urgencyCount >= 2) add('lureKeywords', 'multiple_urgency_keywords', 'Urgency/account-suspension scare terms', 14, 'medium');
    if (pwdInDomain) add('lureKeywords', 'password_keyword_unrelated_domain', 'Password/PIN keyword inside domain name', 14, 'medium');
    else if (pwdInPath && hasRiskyDomain) add('lureKeywords', 'password_keyword_unrelated_domain', 'Password term on suspicious host', 7, 'weak');
    if (payKw.length > 0 && hasRiskyDomain) add('lureKeywords', 'payment_keyword_suspicious_domain', `Payment keyword (${payKw[0]}) on flagged host`, 12, 'medium');
  }

  // Stage 5: Path, Filenames & Query Manipulation
  function checkPathAndQueryRules(f, add) {
    const pq = f.patterns.pathAndQuery;
    const d = f.domain;
    const hasSuspHost = d.hasMisleadingDomain || d.hasSuspiciousTld || d.hasExcessiveSubdomains || f.structure.isPublicIp || d.suspiciousDomainPrefixes.length > 0 || d.suspiciousDomainSuffixes.length > 0;
    const hasLoginKw = (f.patterns.keywords.byCategory.credential || []).some((k) => ['login', 'signin', 'sign-in', 'logon', 'auth'].includes(k));

    if ((hasLoginKw || pq.hasSuspiciousLoginFilename) && hasSuspHost) add('pathAndQuery', 'login_path_on_suspicious_domain', 'Login workflow hosted on suspicious domain', 12, 'medium');
    if (pq.hasSuspiciousLoginFilename) add('pathAndQuery', 'suspicious_login_filename', `Scripted login page (${pq.leafSegment})`, hasSuspHost ? 11 : 5, hasSuspHost ? 'medium' : 'weak');
    if (pq.hasFakeVerificationFilename) add('pathAndQuery', 'fake_verification_filename', `Suspicious verification page (${pq.leafSegment})`, 10, 'medium');
    if (pq.hasPasswordResetPath && hasSuspHost) add('pathAndQuery', 'suspicious_password_reset_path', 'Password-reset path on suspicious domain', 9, 'medium');
    if (pq.hasPaymentPath && hasSuspHost) add('pathAndQuery', 'payment_checkout_unrelated_domain', 'Billing/checkout path on suspicious domain', 11, 'medium');
    if (pq.hasLongRandomPathSegment) add('pathAndQuery', 'long_random_path_segment', 'Long high-entropy path segment', 4, 'weak');
    if (pq.randomLookingQueryCount >= 2) add('pathAndQuery', 'random_looking_query_values', 'Multiple random-looking query values', 6, 'weak');
    else if (pq.randomLookingQueryCount === 1) add('pathAndQuery', 'random_looking_query_values', 'Long random-looking query value', 3, 'weak');
    if (pq.encodedQueryParamCount >= 2) add('pathAndQuery', 'excessive_encoded_query_params', 'Multiple encoded/Base64 query parameters', 7, 'medium');
    if (pq.hasDoubleExtension) add('pathAndQuery', 'misleading_double_extension', `Deceptive double file extension (${pq.leafSegment})`, 38, 'strong');
    else if (pq.hasExecutableExtension) add('pathAndQuery', 'executable_extension', `Direct executable file download (.${pq.leafExtension})`, 22, 'strong');
    else if (pq.hasArchiveExtension) add('pathAndQuery', 'archive_extension', `Archive download (.${pq.leafExtension})`, 7, 'weak');
    if (pq.hasMisleadingDocumentName) add('pathAndQuery', 'misleading_document_filename', `Lure document filename (${pq.leafSegment})`, 14, 'medium');
    if (pq.hasScriptExtension && !pq.hasSuspiciousLoginFilename && !pq.hasFakeVerificationFilename) add('pathAndQuery', 'suspicious_script_page_extension', `Server script page (.${pq.leafExtension})`, 5, 'weak');
    if (pq.hasExtensionWithSuspiciousQuery) add('pathAndQuery', 'extension_with_suspicious_query', 'Script/HTML file paired with prefilled victim/redirect params', 10, 'medium');
    if (pq.externalUrlParams.length > 0 && pq.redirectParams.length === 0) add('pathAndQuery', 'query_contains_complete_url', 'Query/fragment embeds full external URL', 5, 'weak');
  }

  // Stage 6: Redirect & Forwarding Patterns
  function checkRedirectRules(f, add) {
    const pq = f.patterns.pathAndQuery;
    if (pq.nestedRedirectCount > 0) add('redirectPatterns', 'nested_redirect_urls', 'Nested multi-hop redirect chain', 18, 'strong');
    if (pq.redirectParams.length >= 2) add('redirectPatterns', 'multiple_redirect_params', `Multiple redirect parameters (${pq.redirectParams.length})`, 14, 'medium');
    if (pq.encodedExternalRedirectCount > 0) add('redirectPatterns', 'encoded_external_redirect', 'Encoded/Base64 external redirect target', 12, 'medium');
    if (pq.isOpenRedirectStructure) add('redirectPatterns', 'open_redirect_structure', 'Open-redirect endpoint forwarding off-site', 12, 'medium');
    else if (pq.externalRedirectParams.length > 0) add('redirectPatterns', 'redirect_to_unrelated_domain', `Redirects to external domain (${pq.externalRedirectParams[0].targetHost})`, 10, 'medium');
  }

  // Stage 7: Transport & Protocol Context
  function checkProtocolRules(f, add) {
    const p = f.patterns, s = f.structure;
    const hasCredCtx = p.keywords.domainCredentialHits.length > 0 || p.keywords.pathCredentialHits.length > 0 || p.pathAndQuery.hasSuspiciousLoginFilename || p.pathAndQuery.hasFakeVerificationFilename;
    if (f.isHttp && !s.isPrivateOrLocalIp) {
      if (hasCredCtx) add('transportAndProtocol', 'http_with_credentials', 'Unencrypted HTTP on credential/login page', 16, 'medium');
      else add('transportAndProtocol', 'http_plain', 'Unencrypted HTTP connection (no TLS)', 4, 'weak');
    } else if (f.isHttps && (f.domain.hasMisleadingDomain || f.domain.isHighRiskTld)) {
      add('transportAndProtocol', 'https_on_suspicious_impersonation', 'HTTPS does not guarantee domain legitimacy', 0, 'weak');
    }
    if (f.hasNonStandardPort && !s.isPrivateOrLocalIp) add('transportAndProtocol', 'non_standard_port', `Non-standard network port (:${f.port})`, 11, 'medium');
    if (p.unusualProtocolFormatting) add('transportAndProtocol', 'unusual_protocol_format', 'Irregular URL scheme formatting', 6, 'weak');
    if (p.hasHttpsKeywordInDomain) add('transportAndProtocol', 'https_in_domain', 'Misleading "https/http/ssl" word inside domain', 11, 'medium');
    if (p.hasProtocolInPath) add('transportAndProtocol', 'protocol_in_path', 'Embedded "http(s)://" inside URL path', 10, 'medium');
    if (p.hasMultipleProtocolStrings) add('transportAndProtocol', 'multiple_protocol_strings', 'Multiple protocol prefixes inside URL', 10, 'medium');
  }

  // Stage 8: TLD & Optional Domain Age Context
  function checkDomainReputationRules(f, context, add) {
    const d = f.domain;
    if (d.isHighRiskTld) add('domainReputation', 'high_risk_tld', `High-abuse top-level domain (.${d.tld})`, 18, 'medium');
    else if (d.isModerateRiskTld) add('domainReputation', 'moderate_risk_tld', `Uncommon TLD (.${d.tld})`, 7, 'weak');

    const reg = context && context.registrationInfo;
    if (reg && typeof reg.domainAgeDays === 'number' && reg.domainAgeDays >= 0) {
      if (reg.domainAgeDays <= 14) add('domainReputation', 'very_recent_domain', `Domain registered ${reg.domainAgeDays} days ago`, 24, 'strong');
      else if (reg.domainAgeDays <= 90) add('domainReputation', 'newly_registered_domain', `Newly registered domain (${reg.domainAgeDays} days old)`, 14, 'medium');
    }
  }

  // Stage 9: Optional DOM Page Signals (from content.js)
  function checkPageContextRules(f, context, add) {
    const sig = context && context.pageSignals;
    if (!sig || typeof sig !== 'object') return;
    if (sig.hasPasswordField && f.isHttp && !f.structure.isPrivateOrLocalIp) {
      add('pageContext', 'password_over_http', 'Password input on unencrypted HTTP page', 12, 'strong');
    }
    if (sig.hasCrossOriginForm && (f.domain.hasMisleadingDomain || f.domain.isHighRiskTld || f.patterns.keywords.domainCredentialHits.length > 0)) {
      add('pageContext', 'cross_origin_form', 'Form submits data to an external domain', 10, 'medium');
    }
  }

  // Stage 10: High-Confidence Multi-Indicator Combination Rules
  function checkCombinationRules(f, context, add) {
    const s = f.structure, d = f.domain, p = f.patterns, pq = p.pathAndQuery, kw = p.keywords;
    const domainKw = kw.byLocation.domain || [];
    const hasLogin = (kw.byCategory.credential || []).some((x) => ['login', 'signin', 'sign-in', 'logon', 'auth', 'authentication'].includes(x)) || pq.hasSuspiciousLoginFilename;
    const hasVerify = (kw.byCategory.recovery || []).some((x) => ['verify', 'verification', 'validate', 'confirm', 'confirmation'].includes(x)) || pq.hasFakeVerificationFilename;
    const hasReset = (kw.byCategory.recovery || []).some((x) => ['reset', 'recover', 'recovery', 'unlock'].includes(x)) || pq.hasPasswordResetPath;
    const hasUrgency = (kw.byCategory.urgency || []).length > 0;

    if ((s.isPublicIp || s.hasObfuscatedIp) && (hasLogin || hasVerify || hasReset || (kw.byCategory.credential || []).length > 0 || (kw.byCategory.payment || []).length > 0)) {
      add('indicatorCombinations', 'combo_ip_plus_credential', 'Login/credential workflow on raw IP address', 22, 'strong');
    }
    if ((d.hasPunycode || d.scriptInfo.hasMixedScriptsInLabel || d.rawHostHasNonAscii) && (d.scriptInfo.hasMixedScriptsInLabel || d.hasConfusableCharsInHost || hasLogin || hasVerify || hasReset || d.hasSuspiciousTld)) {
      add('indicatorCombinations', 'combo_punycode_plus_lure', 'Punycode/Unicode obfuscation paired with spoofing or credential cues', 22, 'strong');
    }
    if (d.hasRandomLookingDomain && kw.allUniqueKeywords.length >= 2) {
      add('indicatorCombinations', 'combo_random_domain_plus_keywords', 'Random-looking domain paired with multiple phishing keywords', 20, 'strong');
    }
    if (pq.encodedExternalRedirectCount > 0 && (hasLogin || hasVerify || hasReset || d.unrelatedEmbeddedDomains.length > 0 || pq.emailPrefillCount > 0 || pq.hasSuspiciousExternalRedirectTarget)) {
      add('indicatorCombinations', 'combo_encoded_redirect_plus_lure', 'Encoded external redirect combined with credential/domain lure', 22, 'strong');
    }
    const reg = context && context.registrationInfo;
    if (reg && typeof reg.domainAgeDays === 'number' && reg.domainAgeDays <= 90 && kw.allUniqueKeywords.length >= 2) {
      add('indicatorCombinations', 'combo_keywords_plus_new_domain', 'Multiple security keywords on newly registered domain', 20, 'strong');
    }
    if (s.queryParamCount >= 5 && pq.encodedExternalRedirectCount > 0) {
      add('indicatorCombinations', 'combo_params_plus_encoded_external_url', 'Dense query parameters concealing encoded redirect', 14, 'medium');
    }

    const hasAuthTrick = p.hasAtInAuthority || p.hasBackslashInAuthority || p.hasEncodedAt || p.hasMultipleAt || p.hasHexEscapeInAuthority;
    if (hasAuthTrick && (p.hasDomainShapedUserinfo || d.hasEmbeddedDomainInSubdomain || hasLogin || hasVerify || d.isHighRiskTld || pq.externalRedirectParams.length > 0 || p.hasEncodedAt)) {
      add('indicatorCombinations', 'combo_authority_deception', 'URL authority deception paired with decoy host or login cue', 26, 'strong');
    }

    const hasWorkflow = pq.hasSuspiciousLoginFilename || pq.hasFakeVerificationFilename || pq.hasPaymentPath || pq.emailPrefillCount > 0;
    const hasHostTrick = d.hasLookalikeDigitSubstitution || d.hasEmbeddedDomainInSubdomain;
    if (
      (d.isHighRiskTld && (hasLogin || hasVerify || hasReset || hasWorkflow || hasHostTrick || hasUrgency || kw.allUniqueKeywords.length >= 2)) ||
      (d.isModerateRiskTld && (domainKw.length >= 1 || hasHostTrick) && (hasLogin || hasVerify || hasWorkflow || kw.allUniqueKeywords.length >= 2))
    ) {
      add('indicatorCombinations', 'combo_risky_tld_plus_lure', `Elevated-risk TLD (.${d.tld}) paired with phishing cues`, 20, 'strong');
    }

    const hasAffix = d.suspiciousDomainPrefixes.length > 0 || d.suspiciousDomainSuffixes.length > 0;
    if (
      domainKw.length >= 4 ||
      (domainKw.length >= 3 && s.nonWwwSubdomainCount >= 3) ||
      (domainKw.length >= 2 && s.nonWwwSubdomainCount >= 2 && hasLogin && hasVerify) ||
      (hasAffix && (pq.hasSuspiciousLoginFilename || pq.hasFakeVerificationFilename || pq.emailPrefillCount > 0 || (hasLogin && hasVerify))) ||
      (hasHostTrick && (domainKw.length >= 1 || hasLogin || hasVerify || hasReset || pq.emailPrefillCount > 0 || hasUrgency))
    ) {
      add('indicatorCombinations', 'combo_deceptive_host_lures', 'Deceptive host structure combined with credential/trust cues', 22, 'strong');
    }

    if (pq.fragmentRedirectOrEmailDetected && (hasLogin || hasVerify || d.hasSuspiciousTld || hasAffix || hasHostTrick || d.unrelatedEmbeddedDomains.length > 0)) {
      add('indicatorCombinations', 'combo_hidden_fragment_payload', 'Hidden "#" fragment redirect or victim email paired with lure cues', 20, 'strong');
    }

    if (pq.hasSuspiciousExternalRedirectTarget && (pq.isOpenRedirectStructure || pq.externalRedirectParams.length > 0)) {
      add('indicatorCombinations', 'combo_open_redirect_to_suspicious_target', 'Open redirect forwarding to high-risk external destination', 22, 'strong');
    }

    const obfuscationCount = [
      p.hasAtInAuthority || p.hasEncodedAt,
      p.hasDoubleEncoding,
      p.hasEncodedDotOrSlashInPath,
      p.hasHexEscapeInAuthority || s.hasObfuscatedIp,
      p.hasBackslash,
      p.hasBidiChars || p.hasInvisibleUnicode,
      d.scriptInfo && d.scriptInfo.hasMixedScriptsInLabel,
      pq.nestedRedirectCount > 0 || pq.encodedExternalRedirectCount > 0,
      p.hasDoubleSlashAfterHost,
      p.nonSpaceEncodedCount >= 15,
    ].filter(Boolean).length;

    if (obfuscationCount >= 2) {
      add('indicatorCombinations', 'combo_multiple_obfuscations', `Multiple obfuscation techniques stacked (${obfuscationCount})`, 26, 'strong');
    }
    return obfuscationCount;
  }

  /** Runs all 10 rule stages in order and returns the triggered rules + obfuscation count. */
  function evaluateRules(features, context) {
    if (!features || !features.valid) return { rules: [], obfuscationTechniques: 0 };
    const rules = [];
    const add = createRuleRecorder(rules);

    checkUrlComplexityRules(features, add);
    checkCharObfuscationRules(features, add);
    checkHostStructureRules(features, add);
    checkLureKeywordRules(features, add);
    checkPathAndQueryRules(features, add);
    checkRedirectRules(features, add);
    checkProtocolRules(features, add);
    checkDomainReputationRules(features, context, add);
    checkPageContextRules(features, context, add);
    const obfuscationTechniques = checkCombinationRules(features, context, add);

    return { rules, obfuscationTechniques };
  }

  // ==========================================================================
  // SECTION 4: RISK SCORING & FINAL VERDICT CLASSIFICATION
  // ==========================================================================

  const CATEGORY_CAPS = {
    urlComplexity: 20, charManipulation: 48, hostStructure: 38,
    brandImpersonation: 85, lureKeywords: 30, pathAndQuery: 42,
    redirectPatterns: 38, transportAndProtocol: 24, domainReputation: 32,
    indicatorCombinations: 40, pageContext: 16,
  };

  /**
   * Aggregates rule weights using per-category caps + multi-category synergy bonus,
   * then classifies into SAFE (<30), SUSPICIOUS (30-59), or PHISHING (>=60).
   */
  function scoreFeatures(features, context) {
    if (!features || !features.valid || !features.supported) {
      return { score: 0, outcome: OUTCOMES.UNVERIFIED, classification: OUTCOMES.UNVERIFIED, riskLevel: 'Unverified', severity: 'unknown', verificationFailed: true, indicators: [], rules: [] };
    }

    const { rules, obfuscationTechniques } = evaluateRules(features, context || {});
    const categorySums = {};
    let strongCount = 0;
    let mediumCount = 0;

    for (const r of rules) {
      categorySums[r.category] = (categorySums[r.category] || 0) + r.weight;
      if (r.indicatorStrength === 'strong') strongCount++;
      else if (r.indicatorStrength === 'medium') mediumCount++;
    }

    let cappedTotal = 0;
    let significantCategoryCount = 0;
    const categoryScores = {};

    for (const [cat, rawSum] of Object.entries(categorySums)) {
      const capped = Math.min(rawSum, CATEGORY_CAPS[cat] ?? 30);
      categoryScores[cat] = capped;
      cappedTotal += capped;
      if (cat !== 'indicatorCombinations' && capped >= 10) significantCategoryCount++;
    }

    const synergyAdded =
      significantCategoryCount >= 4 ? 20 :
      significantCategoryCount === 3 ? 14 :
      significantCategoryCount === 2 ? 6 : 0;

    let finalScore = Math.max(0, Math.min(100, Math.round(cappedTotal + synergyAdded)));
    let overrideApplied = null;
    if (obfuscationTechniques >= 2 && finalScore < 48) {
      finalScore = 48;
      overrideApplied = 'multi_obfuscation';
    }

    let outcome = OUTCOMES.SAFE, riskLevel = 'Safe', severity = 'low';
    if (finalScore >= 60 && (strongCount >= 1 || mediumCount >= 2 || significantCategoryCount >= 2)) {
      outcome = OUTCOMES.PHISHING;
      riskLevel = 'High Risk';
      severity = 'high';
    } else if (finalScore >= 30 && (strongCount + mediumCount >= 1 || significantCategoryCount >= 2 || overrideApplied)) {
      outcome = OUTCOMES.SUSPICIOUS;
      riskLevel = 'Suspicious';
      severity = 'medium';
    }

    rules.sort((a, b) => b.weight - a.weight);

    return {
      score: finalScore, outcome, classification: outcome, riskLevel, severity,
      verificationFailed: false, indicators: rules, rules, categoryScores, synergyAdded, overrideApplied,
    };
  }

  // ==========================================================================
  // SECTION 5: UI PRESENTATION FORMATTER & PUBLIC analyzeUrl() ENTRY POINT
  // ==========================================================================

  function buildUnsupportedResult(rawUrl, reason, meta) {
    const isExempt = Boolean(meta && (meta.exempt || meta.isInternalBrowserPage));
    const exemptTitle = meta && meta.isPdfViewer ? 'Browser PDF Viewer (Exempt)'
      : meta && meta.isLocalFile ? 'Local File Document (Exempt)' : 'Internal Browser Page (Exempt)';

    return {
      supported: false, exempt: isExempt, isInternalBrowserPage: isExempt,
      valid: false, verificationFailed: !isExempt,
      url: String(rawUrl || ''),
      displayUrl: String(rawUrl || (isExempt ? 'Browser internal or local page' : 'Unverified URL')),
      domain: '', detectedDomain: '', hostname: '', impersonatedBrand: null,
      uiState: isExempt ? 'neutral' : 'phishing',
      outcome: isExempt ? 'EXEMPT' : OUTCOMES.UNVERIFIED,
      classification: isExempt ? 'EXEMPT' : OUTCOMES.UNVERIFIED,
      riskBadge: isExempt ? 'EXEMPT' : 'UNVERIFIED',
      shouldBlock: !isExempt, riskScore: 0,
      riskLevel: isExempt ? 'Exempt' : 'Unverified',
      headerSubtitle: isExempt ? 'Exempt Page • Not Scanned' : '⚠️ Caution: Verification Failed',
      statusTitle: isExempt ? exemptTitle : 'Unable to Verify URL',
      statusDetail: reason || (isExempt
        ? 'Browser-internal, extension, built-in PDF viewer, and local file URLs are exempt from website phishing detection.'
        : 'URL verification could not be completed. PhishGuard cannot confirm whether this site is safe or phishing.'),
      checksHeading: 'Verification details',
      checks: isExempt
        ? [{ name: 'URL scheme scope', status: 'Exempt', type: 'passed' }, { name: 'Phishing rules executed', status: 'Skipped (0 rules)', type: 'passed' }]
        : [{ name: 'URL verification', status: 'Failed', type: 'passed' }, { name: 'Confirmed phishing indicators', status: 'None confirmed', type: 'passed' }],
      recommendation: isExempt
        ? 'PhishGuard only analyzes external HTTP/HTTPS websites.'
        : 'Verification failed before analysis could complete. Confirm this URL manually before entering sensitive information.',
      indicators: [], rules: [], features: null, analyzedAt: Date.now(),
    };
  }

  function buildChecksForUI(features, scoreResult) {
    if (scoreResult.classification === OUTCOMES.SAFE) {
      const checks = [
        { name: 'URL structure', status: !features.structure.hasIpAddress && !features.patterns.isVeryLongUrl ? 'Passed' : 'Noted', type: 'passed' },
        { name: 'Domain indicators', status: !features.domain.hasMisleadingDomain && !features.domain.isHighRiskTld ? 'Passed' : 'Noted', type: 'passed' },
        { name: 'Suspicious characters', status: !features.patterns.hasAtInAuthority && !features.patterns.hasDoubleEncoding ? 'Passed' : 'Noted', type: 'passed' },
      ];
      if (features.isHttp && !features.structure.isPrivateOrLocalIp) {
        checks[2] = { name: 'Unencrypted HTTP connection', status: 'Not Secure', type: 'passed' };
      } else if (scoreResult.indicators.length > 0 && scoreResult.score >= 12) {
        checks[2] = { name: scoreResult.indicators[0].label, status: scoreResult.indicators[0].statusText || 'Noted', type: 'passed' };
      }
      return checks;
    }

    const top = scoreResult.indicators.slice(0, 4);
    if (top.length === 0) return [{ name: 'Heuristic risk threshold exceeded', status: 'Flagged', type: 'danger' }];
    return top.map((ind) => ({ name: ind.label, status: ind.statusText || 'Flagged', type: 'danger' }));
  }

  /**
   * Main Public API: Analyzes any URL string and returns a complete UI-ready classification report.
   * Called by background.js (for active tabs), src/app.js (for preview/scanner), and unit tests.
   */
  function analyzeUrl(rawUrl, options = {}) {
    if (!rawUrl || typeof rawUrl !== 'string') {
      return buildUnsupportedResult('', 'Insufficient URL data provided for analysis.');
    }

    try {
      const exempt = classifyExemptUrl(rawUrl);
      if (exempt.isExempt) {
        return buildUnsupportedResult(rawUrl, exempt.reason, { exempt: true, isPdfViewer: exempt.isPdfViewer, isLocalFile: exempt.isLocalFile });
      }
      if (!isSupportedUrl(rawUrl)) {
        return buildUnsupportedResult(rawUrl, 'Unsupported URL scheme prevented automated verification.');
      }

      const features = extractFeatures(rawUrl);
      if (!features || !features.valid) {
        return buildUnsupportedResult(rawUrl, (features && features.error) || 'Malformed URL.');
      }

      const scored = scoreFeatures(features, { pageSignals: options.pageSignals || null, registrationInfo: options.registrationInfo || null });
      const outcome = scored.classification;

      const copyMap = {
        SAFE: {
          uiState: 'safe', shouldBlock: false, riskBadge: 'SAFE',
          headerSubtitle: 'URL Security Extension',
          statusTitle: 'Website Appears Safe',
          statusDetail: 'No suspicious or phishing indicators were found during rule analysis.',
          checksHeading: 'Security checks',
          recommendation: 'No suspicious indicators were found. Continue browsing with standard caution.',
        },
        SUSPICIOUS: {
          uiState: 'phishing', shouldBlock: true, riskBadge: 'SUSPICIOUS',
          headerSubtitle: '⚠️ Caution: Suspicious URL Patterns',
          statusTitle: 'Suspicious URL Detected',
          statusDetail: 'Meaningful suspicious indicators were detected, though there is insufficient evidence for a confirmed phishing classification.',
          checksHeading: 'Detected reasons',
          recommendation: 'Exercise caution before signing in or sharing personal details. Verify the exact domain spelling carefully.',
        },
        PHISHING: {
          uiState: 'phishing', shouldBlock: true, riskBadge: 'HIGH RISK',
          headerSubtitle: '⚠️ Threat Warning: Phishing Website Detected',
          statusTitle: 'Potential Phishing Detected',
          statusDetail: 'Strong phishing or deceptive structural indicators were detected by the rule engine.',
          checksHeading: 'Detected reasons',
          recommendation: 'Do not enter passwords, payment details, or other personal information on this website.',
        },
      };
      const copy = copyMap[outcome] || copyMap.SUSPICIOUS;

      return {
        supported: true, valid: true, verificationFailed: false,
        url: features.normalizedUrl, displayUrl: features.normalizedUrl,
        domain: features.domain.registrableDomain || features.hostname,
        detectedDomain: features.hostname, hostname: features.hostname, impersonatedBrand: null,
        uiState: copy.uiState, outcome, classification: outcome,
        riskBadge: copy.riskBadge, shouldBlock: copy.shouldBlock,
        riskScore: scored.score, riskLevel: scored.riskLevel, severity: scored.severity,
        headerSubtitle: copy.headerSubtitle, statusTitle: copy.statusTitle, statusDetail: copy.statusDetail,
        checksHeading: copy.checksHeading, checks: buildChecksForUI(features, scored),
        recommendation: copy.recommendation,
        indicators: scored.indicators, rules: scored.rules, features, analyzedAt: Date.now(),
      };
    } catch (err) {
      return buildUnsupportedResult(rawUrl, `Technical error during URL analysis: ${(err && err.message) || 'unexpected failure'}.`);
    }
  }

  return {
    OUTCOMES,
    HIGH_RISK_TLDS,
    MODERATE_RISK_TLDS,
    classifyExemptUrl,
    isSupportedUrl,
    normalizeUrl,
    decodePunycodeDomain,
    extractFeatures,
    evaluateRules,
    scoreFeatures,
    analyzeUrl,
  };
});
