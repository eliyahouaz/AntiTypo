// ============================================================
//  AntiTyposquat - background.js
//  Core logic: Levenshtein + Google Safe Browsing + VirusTotal
// ============================================================

// API keys are entered by the user via the extension popup and stored in chrome.storage.local.
// Never hardcode keys here if you plan to share or publish this extension.
const SAFE_BROWSING_API_KEY_DEFAULT = ""; // set via popup
const VT_API_KEY_DEFAULT = "";            // set via popup

// Top trusted domains reference list
const TRUSTED_DOMAINS = [
  "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
  "linkedin.com", "amazon.com", "amazon.fr", "ebay.com", "ebay.fr",
  "paypal.com", "apple.com", "microsoft.com", "netflix.com", "spotify.com",
  "github.com", "reddit.com", "wikipedia.org", "whatsapp.com", "tiktok.com",
  "snapchat.com", "pinterest.com", "tumblr.com", "twitch.tv", "discord.com",
  "outlook.com", "gmail.com", "yahoo.com", "bing.com", "duckduckgo.com",
  "notion.so", "slack.com", "zoom.us", "dropbox.com", "drive.google.com",
  "icloud.com", "office.com", "adobe.com", "canva.com", "figma.com",
  "shopify.com", "alibaba.com", "aliexpress.com", "etsy.com", "leboncoin.fr",
  "airbnb.com", "booking.com", "tripadvisor.com", "uber.com", "lyft.com",
  "coinbase.com", "binance.com", "kraken.com", "stripe.com", "wise.com",
  "ledger.com", "trezor.io", "metamask.io", "exodus.com", "phantom.app",
  "revolut.com", "n26.com", "bnpparibas.fr", "creditagricole.fr", "societegenerate.fr",
  "impots.gouv.fr", "ameli.fr", "service-public.fr", "caf.fr", "pole-emploi.fr",
  "orange.fr", "sfr.fr", "free.fr", "bouygues.com", "sncf.com",
  "laposte.fr", "fnac.com", "darty.com", "cdiscount.com", "manomano.fr",
  "steam.com", "steampowered.com", "epicgames.com", "ea.com", "ubisoft.com",
  "wordpress.com", "wix.com", "squarespace.com", "godaddy.com", "cloudflare.com",
  "stackoverflow.com", "medium.com", "substack.com", "producthunt.com", "hackernews.com"
];

// Common homoglyphs used by typosquatters
const HOMOGLYPHS = {
  '0': ['o', 'ο'],
  '1': ['l', 'i', '|'],
  '3': ['e'],
  '4': ['a'],
  '5': ['s'],
  '6': ['b'],
  '8': ['b'],
  '@': ['a'],
  'rn': ['m'],
  'vv': ['w'],
  'cl': ['d'],
  'ii': ['n'],
};

// Suspicious prefixes/suffixes added by typosquatters
const SUSPICIOUS_AFFIXES = [
  'secure-', 'login-', 'account-', 'verify-', 'update-', 'support-',
  'help-', 'service-', 'official-', 'safe-', 'new-', 'my-', 'web-',
  '-secure', '-login', '-account', '-verify', '-update', '-support',
  '-help', '-service', '-official', '-safe', '-online', '-web', '-app'
];

// Suspicious keywords commonly found in phishing URLs
const PHISHING_KEYWORDS = [
  'login', 'signin', 'sign-in', 'secure', 'verify', 'verification',
  'account', 'update', 'confirm', 'banking', 'wallet', 'crypto',
  'ledger', 'trezor', 'metamask', 'coinbase', 'binance',
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix',
  'support', 'helpdesk', 'recover', 'recovery', 'password',
  'suspended', 'unusual', 'activity', 'alert', 'security',
  'live', 'desktop', 'download', 'install', 'setup', 'official'
];

// TLDs frequently used for phishing
const SUSPICIOUS_TLDS = [
  '.help', '.click', '.xyz', '.top', '.club', '.online', '.site',
  '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.work',
  '.loan', '.win', '.bid', '.stream', '.download', '.racing'
];

// Well-known brands frequently impersonated
const IMPERSONATED_BRANDS = [
  'ledger', 'trezor', 'metamask', 'paypal', 'apple', 'microsoft',
  'google', 'amazon', 'netflix', 'facebook', 'instagram', 'twitter',
  'coinbase', 'binance', 'kraken', 'stripe', 'wise', 'revolut',
  'samsung', 'adobe', 'dropbox', 'linkedin', 'whatsapp', 'telegram'
];

// Cache to avoid re-checking the same domains
const checkedDomains = new Map();

// ---- Levenshtein algorithm ----
function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = [];
  for (let i = 0; i <= m; i++) {
    dp[i] = [i];
    for (let j = 1; j <= n; j++) {
      dp[i][j] = i === 0 ? j :
        a[i-1] === b[j-1] ? dp[i-1][j-1] :
        1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
    }
  }
  return dp[m][n];
}

// ---- Normalize homoglyphs in a domain ----
function normalizeHomoglyphs(domain) {
  let normalized = domain.toLowerCase();
  for (const [fake, reals] of Object.entries(HOMOGLYPHS)) {
    for (const real of reals) {
      normalized = normalized.replaceAll(real, fake);
    }
  }
  normalized = normalized.replace(/rn/g, 'm').replace(/vv/g, 'w');
  return normalized;
}

// ---- Extract root and TLD ----
function extractRootAndTLD(domain) {
  const parts = domain.split('.');
  if (parts.length >= 2) {
    return {
      root: parts.slice(0, -1).join('.'),
      tld: parts[parts.length - 1]
    };
  }
  return { root: domain, tld: '' };
}

// ---- Check if domain is trusted or an official subdomain of a trusted domain ----
// e.g. "accounts.google.com" → trusted (subdomain of "google.com")
function isTrustedDomain(domain) {
  return TRUSTED_DOMAINS.some(trusted =>
    domain === trusted || domain.endsWith('.' + trusted)
  );
}

// ---- Strip suspicious affixes ----
function stripSuspiciousAffixes(domain) {
  let stripped = domain;
  for (const affix of SUSPICIOUS_AFFIXES) {
    if (stripped.startsWith(affix)) stripped = stripped.slice(affix.length);
    if (stripped.endsWith(affix)) stripped = stripped.slice(0, -affix.length);
  }
  return stripped;
}

// ---- Detection by suspicious keywords and patterns ----
function checkSuspiciousPatterns(fullDomain, fullUrl) {
  const domainLower = fullDomain.toLowerCase();

  // Skip official subdomains of trusted sites (e.g. accounts.google.com, pay.amazon.com)
  if (isTrustedDomain(domainLower)) return null;

  // 1. Suspicious TLD combined with keyword
  for (const tld of SUSPICIOUS_TLDS) {
    if (domainLower.endsWith(tld)) {
      const keywordFound = PHISHING_KEYWORDS.find(k => domainLower.includes(k));
      const brandFound = IMPERSONATED_BRANDS.find(b => domainLower.includes(b));
      if (keywordFound || brandFound) {
        return {
          type: 'suspicious_pattern',
          reason: `Suspicious TLD "${tld}" combined with keyword "${keywordFound || brandFound}"`,
          severity: 'warning'
        };
      }
      if (['.tk', '.ml', '.ga', '.cf', '.gq'].includes(tld)) {
        return {
          type: 'suspicious_tld',
          reason: `TLD "${tld}" is very commonly used for phishing`,
          severity: 'warning'
        };
      }
    }
  }

  // 2. Known brand in subdomain (classic phishing technique) — exact + fuzzy match
  const parts = domainLower.split('.');
  const firstLabel = parts[0]; // e.g. "ledgr" in "ledgr.kb.help"

  // 2a. Exact brand substring anywhere
  if (parts.length >= 3) {
    const subdomain = parts.slice(0, -2).join('.');
    for (const brand of IMPERSONATED_BRANDS) {
      if (subdomain.includes(brand)) {
        return {
          type: 'brand_in_subdomain',
          suspectedTarget: brand,
          reason: `Brand "${brand}" found in subdomain — classic phishing technique`,
          severity: 'warning'
        };
      }
    }
  }

  // 2b. Fuzzy first-label vs brand (catches "ledgr" → "ledger", "paypa1" → "paypal")
  if (firstLabel.length >= 4) {
    for (const brand of IMPERSONATED_BRANDS) {
      if (brand.length >= 4) {
        const dist = levenshtein(normalizeHomoglyphs(firstLabel), normalizeHomoglyphs(brand));
        const labelThreshold = Math.max(1, Math.floor(brand.length * 0.2));
        if (dist > 0 && dist <= labelThreshold) {
          return {
            type: 'brand_typosquat',
            suspectedTarget: brand,
            reason: `"${firstLabel}" is a typo of the brand "${brand}"`,
            severity: 'warning'
          };
        }
      }
    }
  }

  // 3. Multiple suspicious keywords (2+ = very suspicious)
  const foundKeywords = PHISHING_KEYWORDS.filter(k => domainLower.includes(k));
  if (foundKeywords.length >= 2) {
    return {
      type: 'keyword_accumulation',
      reason: `Suspicious keywords detected in URL: "${foundKeywords.slice(0,3).join('", "')}"`,
      severity: 'warning'
    };
  }

  // 4. Abnormally long domain with many hyphens
  if (domainLower.length > 40 && (domainLower.match(/-/g) || []).length >= 3) {
    return {
      type: 'long_hyphenated',
      reason: `Abnormally long domain with excessive hyphens`,
      severity: 'info'
    };
  }

  return null;
}

// ---- Check typosquatting locally ----
function checkTyposquatting(domain) {
  const cleanDomain = domain.replace(/^www\./, '').toLowerCase();

  // Skip exact matches AND official subdomains (e.g. mail.google.com)
  if (isTrustedDomain(cleanDomain)) return null;

  const normalizedInput = normalizeHomoglyphs(cleanDomain);
  const strippedInput = stripSuspiciousAffixes(cleanDomain);
  const { root: inputRoot } = extractRootAndTLD(cleanDomain);

  // First label = "ledgr" in "ledgr.kb.help"
  const inputFirstLabel = normalizeHomoglyphs(cleanDomain.split('.')[0]);

  let bestMatch = null;
  let bestScore = Infinity;

  for (const trusted of TRUSTED_DOMAINS) {
    const normalizedTrusted = normalizeHomoglyphs(trusted);
    const { root: trustedRoot } = extractRootAndTLD(trusted);
    const trustedFirstLabel = normalizeHomoglyphs(trusted.split('.')[0]);

    const threshold = Math.max(1, Math.floor(trusted.length * 0.2));

    const dist1 = levenshtein(normalizedInput, normalizedTrusted);
    const dist2 = levenshtein(normalizeHomoglyphs(strippedInput), normalizedTrusted);
    const dist3 = levenshtein(normalizeHomoglyphs(inputRoot), normalizeHomoglyphs(trustedRoot));

    // dist4: compare first labels only — catches "ledgr" vs "ledger", "paypa1" vs "paypal"
    // Only apply when both labels are at least 4 chars (avoids false positives on short names)
    let dist4 = Infinity;
    if (inputFirstLabel.length >= 4 && trustedFirstLabel.length >= 4) {
      const labelThreshold = Math.max(1, Math.floor(trustedFirstLabel.length * 0.2));
      const d = levenshtein(inputFirstLabel, trustedFirstLabel);
      if (d > 0 && d <= labelThreshold) dist4 = d;
    }

    const minDist = Math.min(dist1, dist2, dist3, dist4);

    if (minDist > 0 && minDist < Infinity && minDist <= threshold && minDist < bestScore) {
      bestScore = minDist;
      bestMatch = {
        suspectedTarget: trusted,
        distance: minDist,
        method: dist4 <= Math.min(dist1, dist2, dist3) ? 'first-label' :
                dist1 <= dist2 && dist1 <= dist3 ? 'levenshtein' :
                dist2 <= dist3 ? 'affix' : 'tld-swap'
      };
    }
  }

  return bestMatch;
}

// ---- Google Safe Browsing API call ----
async function checkSafeBrowsing(url) {
  const { apiKey: storedKey } = await chrome.storage.local.get("apiKey");
  const apiKey = storedKey || SAFE_BROWSING_API_KEY_DEFAULT;
  if (!apiKey || apiKey === "YOUR_API_KEY_HERE") return null;

  try {
    const response = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "antityposquat", clientVersion: "1.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }]
          }
        })
      }
    );

    const data = await response.json();
    if (data.matches && data.matches.length > 0) {
      return {
        threatType: data.matches[0].threatType,
        source: 'google_safe_browsing'
      };
    }
  } catch (err) {
    console.warn("Safe Browsing API error:", err);
  }
  return null;
}

// ---- VirusTotal API call ----
async function checkVirusTotal(url) {
  const { vtKey: storedKey } = await chrome.storage.local.get("vtKey");
  const apiKey = storedKey || VT_API_KEY_DEFAULT;
  if (!apiKey || apiKey === "YOUR_VT_KEY_HERE") return null;

  try {
    // VT URL ID = base64url encoding of the URL (no padding)
    const urlId = btoa(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

    const response = await fetch(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      { headers: { 'x-apikey': apiKey } }
    );

    // 404 = URL not in VT database yet — submit it silently for future checks
    if (response.status === 404) {
      fetch('https://www.virustotal.com/api/v3/urls', {
        method: 'POST',
        headers: { 'x-apikey': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `url=${encodeURIComponent(url)}`
      }).catch(() => {});
      return null;
    }

    if (!response.ok) return null;

    const data = await response.json();
    const stats = data?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;

    const total = (stats.malicious || 0) + (stats.suspicious || 0) +
                  (stats.undetected || 0) + (stats.harmless || 0) + (stats.timeout || 0);

    // Flag if 2+ engines detect it as malicious
    if (stats.malicious >= 2) {
      return {
        malicious:  stats.malicious,
        suspicious: stats.suspicious || 0,
        total,
        source: 'virustotal'
      };
    }
  } catch (err) {
    console.warn("VirusTotal API error:", err);
  }
  return null;
}

// ---- Send alert notification ----
function sendAlert(tabId, domain, result, sbResult, vtResult) {
  let title, message, urgency;

  if (vtResult) {
    title = "🚨 DANGER: Malicious site detected!";
    message = `"${domain}" flagged by ${vtResult.malicious}/${vtResult.total} engines on VirusTotal. Leave immediately!`;
    urgency = "critical";
  } else if (sbResult) {
    title = "🚨 DANGER: Malicious site detected!";
    message = `"${domain}" is flagged by Google Safe Browsing (${sbResult.threatType}). Leave immediately!`;
    urgency = "critical";
  } else if (result?.type === 'brand_typosquat') {
    title = "⚠️ Phishing attempt detected!";
    message = `"${domain}" is impersonating "${result.suspectedTarget}". This is not the real site!`;
    urgency = "warning";
  } else if (result?.type === 'brand_in_subdomain') {
    title = "⚠️ Phishing attempt detected!";
    message = `"${domain}" — ${result.reason}`;
    urgency = "warning";
  } else if (result?.type === 'suspicious_pattern' || result?.type === 'keyword_accumulation') {
    title = "⚠️ Suspicious site detected!";
    message = `"${domain}" — ${result.reason}`;
    urgency = "warning";
  } else {
    title = "⚠️ Possible typosquatting!";
    message = `"${domain}" looks like "${result?.suspectedTarget}". Double-check the URL!`;
    urgency = "warning";
  }

  chrome.notifications.create(`alert-${tabId}-${Date.now()}`, {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title,
    message,
    priority: 2,
    requireInteraction: true
  });

  chrome.tabs.sendMessage(tabId, {
    type: "TYPOSQUAT_ALERT",
    domain,
    result,
    sbResult,
    vtResult,
    urgency
  }).catch(() => {});
}

// ---- Save alert history ----
async function saveAlert(domain, result, sbResult, vtResult) {
  const { alertHistory = [] } = await chrome.storage.local.get("alertHistory");
  alertHistory.unshift({
    domain,
    result,
    sbResult,
    vtResult,
    timestamp: Date.now(),
    date: new Date().toLocaleString('en-GB')
  });
  if (alertHistory.length > 50) alertHistory.splice(50);
  await chrome.storage.local.set({ alertHistory });
}

// ---- Core check function (shared by both listeners) ----
async function analyzeTab(tabId, tabUrl) {
  if (!tabUrl || !tabUrl.startsWith("http")) return;

  let domain;
  try {
    domain = new URL(tabUrl).hostname.replace(/^www\./, '').toLowerCase();
  } catch {
    return;
  }

  // Only cache flagged domains — safe domains are never cached so they're
  // always re-checked (avoids missing detections after a cold API failure)
  if (checkedDomains.has(domain)) {
    const cached = checkedDomains.get(domain);
    sendAlert(tabId, domain, cached.result || cached.patternResult, cached.sbResult, cached.vtResult);
    return;
  }

  const [localResult, sbResult, patternResult, vtResult] = await Promise.all([
    Promise.resolve(checkTyposquatting(domain)),
    checkSafeBrowsing(tabUrl),
    Promise.resolve(checkSuspiciousPatterns(domain, tabUrl)),
    checkVirusTotal(tabUrl)
  ]);

  // Only cache if a threat was found
  if (localResult || sbResult || patternResult || vtResult) {
    checkedDomains.set(domain, { result: localResult, sbResult, patternResult, vtResult });
    setTimeout(() => checkedDomains.delete(domain), 5 * 60 * 1000);
    sendAlert(tabId, domain, localResult || patternResult, sbResult, vtResult);
    await saveAlert(domain, localResult || patternResult, sbResult, vtResult);
  }

  chrome.action.setBadgeText({
    text: (localResult || sbResult || patternResult || vtResult) ? "!" : "",
    tabId
  });
  chrome.action.setBadgeBackgroundColor({
    color: (sbResult || vtResult) ? "#ff0000" : "#ff8800",
    tabId
  });
}

// ---- Main listener: tabs.onUpdated (fallback if tab.url is available) ----
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;

  // tab.url can be undefined in MV3 — fetch it explicitly if needed
  let url = tab.url;
  if (!url) {
    try {
      const fullTab = await chrome.tabs.get(tabId);
      url = fullTab.url;
    } catch {
      return;
    }
  }

  await analyzeTab(tabId, url);
});

// ---- webNavigation listener (more reliable than tabs.onUpdated) ----
chrome.webNavigation.onCompleted.addListener(async ({ tabId, url, frameId }) => {
  if (frameId !== 0) return; // main frame only
  await analyzeTab(tabId, url);
});

// ---- Reset badge on tab switch ----
chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.action.setBadgeText({ text: "", tabId });
});
