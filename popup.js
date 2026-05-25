// ============================================================
//  AntiTyposquat - popup.js
// ============================================================

const TRUSTED_DOMAINS = [
  "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
  "linkedin.com", "amazon.com", "amazon.fr", "paypal.com", "apple.com",
  "microsoft.com", "netflix.com", "github.com", "reddit.com", "wikipedia.org"
];

async function init() {
  const { alertHistory = [], apiKey = "", vtKey = "" } = await chrome.storage.local.get(["alertHistory", "apiKey", "vtKey"]);

  // Pre-fill API key fields if already saved
  if (apiKey) document.getElementById("gsb-key-input").value = apiKey;
  if (vtKey)  document.getElementById("vt-key-input").value  = vtKey;

  // Display current site
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url) {
    try {
      const domain = new URL(tab.url).hostname.replace(/^www\./, '');
      document.getElementById("current-domain").textContent = domain;

      // Determine badge
      const isKnown = TRUSTED_DOMAINS.includes(domain);
      const hasAlert = alertHistory.some(a => a.domain === domain);

      const badge = document.getElementById("current-badge");
      if (hasAlert) {
        const alertData = alertHistory.find(a => a.domain === domain);
        if (alertData?.vtResult) {
          badge.textContent = "Danger";
          badge.className = "badge danger";
          setStatus("danger", "Detected by VirusTotal!", `${alertData.vtResult.malicious}/${alertData.vtResult.total} antivirus engines flagged this site`);
        } else if (alertData?.sbResult) {
          badge.textContent = "Danger";
          badge.className = "badge danger";
          setStatus("danger", "Site flagged by Google!", "Leave this site immediately");
        } else {
          badge.textContent = "Suspect";
          badge.className = "badge warning";
          setStatus("warning", "Typosquatting detected",
            alertData?.result?.suspectedTarget
              ? `Looks like "${alertData.result.suspectedTarget}"`
              : (alertData?.result?.reason || "Suspicious domain pattern"));
        }
      } else if (isKnown) {
        badge.textContent = "Verified";
        badge.className = "badge safe";
        setStatus("safe", "Legitimate site", "This domain is recognized as safe");
      } else {
        badge.textContent = "Unverified";
        badge.className = "badge unknown";
        setStatus("safe", "Protection active", "Levenshtein + Google Safe Browsing");
      }
    } catch {}
  }

  // History
  renderHistory(alertHistory);

  // Counter
  document.getElementById("alert-count").textContent =
    `${alertHistory.length} alert(s) detected`;
}

function setStatus(type, label, sub) {
  const dot = document.getElementById("status-dot");
  dot.className = "status-dot" + (type !== "safe" ? ` ${type}` : "");
  document.getElementById("status-label").textContent = label;
  document.getElementById("status-sub").textContent = sub;
}

function renderHistory(alertHistory) {
  const list = document.getElementById("history-list");

  if (!alertHistory.length) {
    list.innerHTML = '<div class="empty-history">No alerts so far ✅</div>';
    return;
  }

  list.innerHTML = alertHistory.map(alert => {
    const isCritical = !!alert.sbResult || (alert.vtResult?.malicious >= 2);
    let desc;
    if (alert.vtResult) {
      desc = `VirusTotal: ${alert.vtResult.malicious}/${alert.vtResult.total} engines flagged this`;
    } else if (alert.sbResult) {
      desc = `Google Safe Browsing: ${formatThreat(alert.sbResult?.threatType)}`;
    } else if (alert.result?.suspectedTarget) {
      desc = `Looks like "${alert.result.suspectedTarget}"`;
    } else {
      desc = alert.result?.reason || "Suspicious domain pattern";
    }

    return `
      <div class="alert-item ${isCritical ? 'critical' : ''}">
        <div class="alert-domain">${alert.domain}</div>
        <div class="alert-meta">${desc} · ${alert.date}</div>
      </div>
    `;
  }).join('');
}

function formatThreat(type) {
  const labels = {
    "MALWARE": "Malware",
    "SOCIAL_ENGINEERING": "Phishing",
    "UNWANTED_SOFTWARE": "Unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "Harmful application"
  };
  return labels[type] || type || "Unknown";
}

// Save Google Safe Browsing key
function makeSaveHandler(inputId, btnId, storageKey) {
  document.getElementById(btnId).addEventListener("click", async () => {
    const key = document.getElementById(inputId).value.trim();
    await chrome.storage.local.set({ [storageKey]: key });
    const btn = document.getElementById(btnId);
    btn.textContent = "✓ Saved";
    btn.className = "btn saved";
    setTimeout(() => { btn.textContent = "Save"; btn.className = "btn"; }, 2000);
  });
}
makeSaveHandler("gsb-key-input", "save-gsb-btn", "apiKey");
makeSaveHandler("vt-key-input",  "save-vt-btn",  "vtKey");

// Clear history
document.getElementById("clear-btn").addEventListener("click", async () => {
  await chrome.storage.local.set({ alertHistory: [] });
  renderHistory([]);
  document.getElementById("alert-count").textContent = "0 alert(s) detected";
});

init();
