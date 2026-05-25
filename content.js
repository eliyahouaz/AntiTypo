// ============================================================
//  AntiTyposquat - content.js
//  Injects a visual warning overlay into the page
// ============================================================

let overlayShown = false;

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type !== "TYPOSQUAT_ALERT" || overlayShown) return;
  overlayShown = true;
  showOverlay(msg);
});

function showOverlay({ domain, result, sbResult, vtResult, urgency }) {
  const existing = document.getElementById("antityposquat-overlay");
  if (existing) existing.remove();

  const isCritical = urgency === "critical";
  const color   = isCritical ? "#dc2626" : "#d97706";
  const bgColor = isCritical ? "#fef2f2" : "#fffbeb";

  const overlay = document.createElement("div");
  overlay.id = "antityposquat-overlay";
  overlay.style.cssText = `
    position: fixed;
    top: 0; left: 0; right: 0;
    z-index: 2147483647;
    background: ${bgColor};
    border-bottom: 4px solid ${color};
    padding: 16px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    font-size: 14px;
    color: #1a1a1a;
    box-shadow: 0 4px 24px rgba(0,0,0,0.15);
    animation: slideDown 0.3s ease;
  `;

  const style = document.createElement("style");
  style.textContent = `
    @keyframes slideDown {
      from { transform: translateY(-100%); opacity: 0; }
      to   { transform: translateY(0);    opacity: 1; }
    }
    #antityposquat-overlay * { box-sizing: border-box; }
  `;
  document.head.appendChild(style);

  const icon = isCritical ? "🚨" : "⚠️";
  const alertLabel = isCritical ? "Critical Alert" : "Security Warning";

  let mainText;
  if (vtResult) {
    mainText = `<strong>Malicious site detected</strong> — <strong>${vtResult.malicious}/${vtResult.total}</strong> antivirus engines on <strong>VirusTotal</strong> flagged this site as dangerous!`;
  } else if (sbResult) {
    mainText = `<strong>Dangerous site detected</strong> — This site is flagged for <strong>${formatThreatType(sbResult.threatType)}</strong> by Google Safe Browsing.`;
  } else if (result?.type === 'brand_typosquat') {
    mainText = `<strong>Phishing attempt</strong> — "<strong>${domain}</strong>" is impersonating <strong>${result.suspectedTarget}</strong>. This is not the official site!`;
  } else if (result?.type === 'brand_in_subdomain') {
    mainText = `<strong>Phishing attempt</strong> — "<strong>${domain}</strong>" is impersonating <strong>${result.suspectedTarget || 'a known brand'}</strong> in its subdomain.`;
  } else if (result?.type === 'suspicious_pattern' || result?.type === 'keyword_accumulation') {
    mainText = `<strong>Suspicious URL</strong> — "<strong>${domain}</strong>" contains patterns commonly used in phishing attacks.`;
  } else if (result?.suspectedTarget) {
    mainText = `<strong>Possible typosquatting</strong> — "<strong>${domain}</strong>" looks like "<strong>${result.suspectedTarget}</strong>". Double-check the URL!`;
  } else {
    mainText = `<strong>Suspicious domain</strong> — "<strong>${domain}</strong>": ${result?.reason || "Matches known phishing patterns."}`;
  }

  overlay.innerHTML = `
    <div style="display:flex; align-items:center; gap:12px; flex:1;">
      <span style="font-size:24px;">${icon}</span>
      <div>
        <div style="color:${color}; font-weight:700; font-size:15px; margin-bottom:2px;">
          AntiTyposquat — ${alertLabel}
        </div>
        <div>${mainText}</div>
      </div>
    </div>
    <div style="display:flex; gap:8px; margin-left:16px; flex-shrink:0;">
      <button id="atq-btn-back" style="
        background:${color}; color:white; border:none; border-radius:6px;
        padding:8px 16px; font-size:13px; font-weight:600;
        cursor:pointer; white-space:nowrap;
      ">← Go back to safety</button>
      <button id="atq-btn-ignore" style="
        background:transparent; color:#666; border:1px solid #ddd; border-radius:6px;
        padding:8px 12px; font-size:13px; cursor:pointer; white-space:nowrap;
      ">Dismiss</button>
    </div>
  `;

  document.documentElement.insertBefore(overlay, document.documentElement.firstChild);
  document.body.style.marginTop = (overlay.offsetHeight + 4) + "px";

  document.getElementById("atq-btn-back").addEventListener("click", () => {
    window.location.href = "https://www.google.com/";
  });

  document.getElementById("atq-btn-ignore").addEventListener("click", () => {
    overlay.remove();
    document.body.style.marginTop = "";
    overlayShown = false;
  });
}

function formatThreatType(type) {
  const labels = {
    "MALWARE":                          "malware",
    "SOCIAL_ENGINEERING":               "phishing / social engineering",
    "UNWANTED_SOFTWARE":                "unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION":  "potentially harmful application"
  };
  return labels[type] || type.toLowerCase().replace(/_/g, ' ');
}
