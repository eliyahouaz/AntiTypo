# 🛡️ AntiTyposquat — Real-Time Phishing & Brand Impersonation Detector

> Chrome extension built to detect **typosquatting**, **brand impersonation**, and **malicious URLs** in real time, combining local heuristics with multi-source threat intelligence APIs.

---

## 🎯 Why This Project

Typosquatting and phishing via lookalike domains are among the most prevalent initial access vectors used by threat actors today. This project was built to tackle this at the browser level — the last line of defense before a user submits credentials or downloads malware.

The extension mirrors real-world CTI analyst workflows:
- **IOC detection** on domains and URLs
- **Multi-source intelligence correlation** (local heuristics + Google + VirusTotal)
- **Brand impersonation tracking** across 70+ known targets
- **Real-time alerting** with actionable context

---

## 🌲 Detection Techniques — Architecture Tree

```
AntiTyposquat
│
├── 🔍 LOCAL ANALYSIS (instant, no API)
│   │
│   ├── Levenshtein Distance
│   │   ├── Compares visited domain against 80+ trusted domains
│   │   ├── Threshold: 20% of trusted domain length
│   │   └── Example: "paypa1.com" → "paypal.com" (dist: 1)
│   │
│   ├── First-Label Comparison
│   │   ├── Isolates the meaningful label ("ledgr" in "ledgr.kb.help")
│   │   ├── Compares against trusted domain first labels only
│   │   └── Example: "ledgr" → "ledger" (dist: 1) ✓
│   │
│   ├── Homoglyph Normalization
│   │   ├── Maps visually similar characters before comparison
│   │   ├── 0→o, 1→l/i, 3→e, rn→m, vv→w, cl→d ...
│   │   └── Example: "g00gle.com" → normalized → "google.com"
│   │
│   ├── Suspicious Affix Stripping
│   │   ├── Removes known phishing prefixes/suffixes before comparison
│   │   ├── secure-, login-, -verify, -account, -online ...
│   │   └── Example: "secure-paypal.com" → stripped → "paypal.com"
│   │
│   └── Pattern & Keyword Analysis
│       ├── Suspicious TLD + keyword combo (.xyz, .top, .help + "login")
│       ├── Brand name in subdomain (paypal.attacker.com)
│       ├── Fuzzy brand matching on first label ("ledgr" ≈ "ledger")
│       ├── Keyword accumulation (2+ phishing keywords in one domain)
│       └── Abnormal domain structure (length > 40 + 3+ hyphens)
│
├── 🌐 GOOGLE SAFE BROWSING API (remote)
│   ├── Threat types: MALWARE, SOCIAL_ENGINEERING,
│   │   UNWANTED_SOFTWARE, POTENTIALLY_HARMFUL_APPLICATION
│   └── Trusted subdomain whitelist prevents false positives
│       └── Example: accounts.google.com → skip (legit subdomain)
│
└── 🦠 VIRUSTOTAL API (remote, 70+ engines)
    ├── URL lookup via base64url-encoded endpoint
    ├── Flags if ≥ 2 engines report malicious
    ├── Auto-submits unknown URLs for future analysis
    └── Displays engine count in alert: "15/90 engines flagged this"
```

---

## ⚙️ How It Works

```
User navigates to a URL
        │
        ▼
chrome.webNavigation.onCompleted fires
        │
        ▼
    analyzeTab()
        │
        ├──► checkTyposquatting()     — Levenshtein + homoglyphs + affixes
        ├──► checkSuspiciousPatterns() — TLDs, keywords, brand fuzzy match
        ├──► checkSafeBrowsing()      — Google Threat Intelligence API
        └──► checkVirusTotal()        — 70+ AV engines via VT API v3
                        │
                        ▼
              Threat found? ──► sendAlert()
                                    │
                                    ├── Chrome desktop notification
                                    ├── Visual overlay injected into page
                                    └── Logged to alert history (popup)
```

---

## 🧠 Threat Coverage

| Attack Type | Detection Method |
|---|---|
| Typosquatting (`goog1e.com`) | Levenshtein + homoglyph normalization |
| Lookalike domain (`ledgr.kb.help`) | First-label fuzzy match |
| Subdomain phishing (`paypal.evil.com`) | Brand-in-subdomain detection |
| Phishing prefix (`secure-amazon.com`) | Suspicious affix stripping |
| Keyword accumulation (`login-verify-account.xyz`) | Multi-keyword scoring |
| Malware / drive-by (`malware.xyz`) | Google Safe Browsing |
| Known phishing URLs | VirusTotal (70+ engines) |
| Homoglyph substitution (`аррӏе.com`) | Unicode normalization |

---

## 🔧 Stack & APIs

| Component | Technology |
|---|---|
| Extension runtime | Chrome MV3 — Service Worker |
| Local detection | Vanilla JS — Levenshtein DP algorithm |
| Threat Intel #1 | Google Safe Browsing API v4 |
| Threat Intel #2 | VirusTotal API v3 |
| Browser APIs | `webNavigation`, `tabs`, `storage`, `notifications` |
| UI | HTML/CSS injected overlay + popup |

---

## 📁 Project Structure

```
antityposquat/
├── manifest.json       # MV3 config — permissions, content scripts
├── background.js       # Service worker — all detection logic
│                         Levenshtein · homoglyphs · patterns
│                         Google Safe Browsing · VirusTotal
├── content.js          # Injected into pages — visual alert overlay
├── popup.html/js       # Extension popup — status, history, API keys
└── icons/              # Extension icons (16, 48, 128px)
```

---

## 🚀 Setup

1. Clone the repository
2. Go to `chrome://extensions` → enable **Developer mode**
3. Click **Load unpacked** → select this folder
4. Open the extension popup and enter your API keys:

| Key | Get it here | Free tier |
|---|---|---|
| Google Safe Browsing | [console.cloud.google.com](https://console.cloud.google.com) | ✅ Free |
| VirusTotal | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) | ✅ 500 req/day |

> Keys are stored in `chrome.storage.local` — they never leave your browser.

---

## 👤 Author

**Eliyahou Azran** — Cybersecurity project  
Built as a practical demonstration of real-time threat detection at the browser level.
