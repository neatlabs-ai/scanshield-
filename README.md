<div align="center">

# SCANSHIELD
### by NEATLABS™

**Real-Time LinkedIn Telemetry Interceptor & OPSEC Shield**

[![License: MIT](https://img.shields.io/badge/License-MIT-red.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-3.1.0-red.svg)](CHANGELOG.md)
[![Status](https://img.shields.io/badge/Status-Experimental-orange.svg)]()
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue.svg)](extension/manifest.json)
[![Browser](https://img.shields.io/badge/Browser-Chrome%20%7C%20Brave%20%7C%20Edge-blue.svg)]()
[![SDVOSB](https://img.shields.io/badge/SDVOSB-Security%20360%20LLC-darkred.svg)](https://neatlabs.ai)

*Built by a 28-year federal cybersecurity veteran who got tired of watching a social media platform treat the browser like an open intelligence file.*

</div>

---

## ⚠️ Important — Read This First

**SCANSHIELD is an experimental research tool, not a production privacy solution.**

This extension was built to document and demonstrate LinkedIn's covert browser fingerprinting behavior. It is useful for awareness, research, and short-term OPSEC — but it is **not a substitute for genuinely private browsing habits.**

**If you are seriously concerned about this issue, the most effective action you can take is to switch browsers:**

- **Firefox** — LinkedIn's extension scanning code explicitly checks for a Chromium user agent string before executing. On Firefox, **the scan does not run at all.** This is the single most effective mitigation available and requires zero technical setup.
- **Mullvad Browser** — Privacy-hardened Firefox fork, resistant to fingerprinting by design.
- **LibreWolf** — Another hardened Firefox fork with aggressive anti-tracking defaults.

SCANSHIELD only works on Chromium-based browsers (Chrome, Brave, Edge, Arc) — the same browsers that are vulnerable to the scan in the first place. If protecting this data is a genuine concern for your threat model, **switching to Firefox is the right long-term answer.**

Think of SCANSHIELD as a **flashlight, not a shield** — it illuminates what LinkedIn is collecting. The block mode adds a practical layer of protection, but LinkedIn is a well-resourced platform that can and will update its systems over time.

---

## ⚠️ Developer Mode Requirement & Best Practices

Installing SCANSHIELD requires enabling **Chrome Developer Mode**. Understand what this means before proceeding.

**What Developer Mode does:**
- Allows extensions to be loaded directly from your local filesystem, bypassing the Chrome Web Store review process
- Chrome will display a persistent notification banner: *"Developer mode extensions are enabled"* — this is expected and normal
- It does not open any network ports or expose your machine to external access

**Best practices:**
- **When you are done using SCANSHIELD**, turn Developer Mode back off at `chrome://extensions/` — this disables SCANSHIELD without uninstalling it, and removes the warning banner
- **Re-enable Developer Mode** the next time you want to use it — SCANSHIELD will be active again immediately
- Alternatively, **remove SCANSHIELD entirely** after each use and reload it from the unzipped folder when needed
- **If you work in a managed corporate environment**, check your IT policy before enabling Developer Mode — some organizations restrict or monitor this setting
- **Do not load other unknown unpacked extensions** while Developer Mode is enabled — that is where the actual risk lies, not with SCANSHIELD itself

---

## What Is LinkedIn Doing?

Every time you open LinkedIn in a Chromium-based browser, hidden JavaScript silently scans your installed browser extensions, builds an encrypted device fingerprint, and transmits both to LinkedIn's servers and to a third-party surveillance firm called **HUMAN Security** (formerly PerimeterX).

**You are never asked. Never told. It is not in LinkedIn's privacy policy.**

The system — internally called **APFC (Anti-Fraud Platform Features Collection)** or **DNA (Device Network Analysis)** — collects:

- A probe of **2,953–6,000+ Chrome extension IDs** per page load (actively growing ~12 IDs/day)
- **48 distinct device characteristics** including CPU architecture, core count, device RAM, and a canvas/WebGL hardware fingerprint unique to your GPU
- Results **RSA-encrypted** and injected as an HTTP header into every API call for the duration of your session

The extension scan list includes:

| Category | What It Reveals |
|---|---|
| 509 job search tools | You're secretly looking for work — on the platform where your employer can see your profile |
| Religious extensions | Islamic prayer timers, Torah readers, faith-based tools |
| Neurodivergent accessibility tools | ADHD focus aids, dyslexia fonts — protected class data under GDPR |
| Political extensions | Orientation signals covered by GDPR Article 9 |
| OSINT & security tools | Your operational tool stack |
| Competitor products | Apollo, Lusha, ZoomInfo, HubSpot, Salesforce, Pipedrive |

Under EU law (GDPR Article 9), collection of this category of data without explicit consent is not merely regulated — **it is prohibited.**

**Source:** [BrowserGate Investigation — Fairlinked e.V.](https://browsergate.eu) | [Full Extension ID List](https://github.com/fairlinked/linkedin-extension-fingerprinting)

---

## What SCANSHIELD Does

SCANSHIELD is a Chrome/Brave extension that **runs inside LinkedIn's own JavaScript context** to intercept telemetry calls before they leave your browser.

### Live Feed
Catches every call to LinkedIn's `li/track` telemetry endpoint, HUMAN Security pixel, and APFC fingerprint encryption event in real-time — tagged LIVE or BLOCKED.

### Your Exposure
Audits your installed extensions against LinkedIn's known scan list using `chrome.management`. Shows which of your extensions LinkedIn can identify, categorized by risk level (CRITICAL / HIGH / MEDIUM / LOW).

### OPSEC Block Mode
One-click toggle engages Chrome's `declarativeNetRequest` to hard-block:
- `li/track` endpoint (telemetry exfiltration)
- `humanstatics.com` (HUMAN Security pixel)
- `perfdrive.com` (PerimeterX)

---

## Limitations & Caveats

This is experimental software. Know what it can and cannot do before relying on it.

**What it does well:**
- Intercepts `fetch`, `XHR`, and `sendBeacon` calls to known telemetry endpoints in real-time
- Detects the APFC device fingerprint encryption event at the moment it fires
- Audits installed extensions against a curated subset of LinkedIn's scan list
- Blocks known telemetry endpoints via Chrome's native `declarativeNetRequest` API

**What it cannot do:**
- It cannot intercept telemetry that fired before the extension was active on that tab — always use the **↺ Reload Tab** button after opening the popup on a live LinkedIn tab
- It cannot block fingerprinting techniques it doesn't know about — LinkedIn updates their bundle regularly
- It does not make you anonymous on LinkedIn or hide your profile, identity, or posting activity
- The scan list in this repo covers ~30 named extensions — the full list has 2,953–6,000+ IDs. See the [BrowserGate GitHub](https://github.com/fairlinked/linkedin-extension-fingerprinting) for the complete dataset
- Block mode stops known exfiltration paths but LinkedIn may detect blocking behavior and adapt
- This tool was built and tested against LinkedIn's JavaScript as of early 2026. LinkedIn can and will update their implementation — this tool may require updates to remain effective

**The real answer is Firefox.** SCANSHIELD is a useful research instrument and a practical short-term mitigation. It is not a long-term privacy strategy.

---

## Architecture

Previous extension-based approaches fail because content scripts run in Chrome's **isolated world** — a separate JavaScript sandbox. LinkedIn's code runs in the **main world** and ignores overrides made in the isolated world.

SCANSHIELD uses a **two-script architecture** to solve this:

```
content_main.js    ← world: "MAIN" — same JS context as LinkedIn's code
      │                Intercepts fetch, XHR, sendBeacon, Image constructor,
      │                MutationObserver, window.apfcDf
      │
      │  CustomEvent dispatch on window
      ▼
content_relay.js   ← Isolated world — has chrome.runtime access
      │                Receives events, enriches with metadata,
      │                forwards to background service worker
      │
      │  chrome.runtime.sendMessage
      ▼
background.js      ← Service worker
                       webRequest observer, chrome.management audit,
                       declarativeNetRequest block rules, badge, popup state
```

---

## Installation

> **Before you start:** Read the Developer Mode section above.

1. Download the latest release zip from the [Releases](../../releases) page
2. Unzip — you'll get a folder with `manifest.json`, JS files, and `icons/`
3. Open `chrome://extensions/` (or `brave://extensions/`)
4. Toggle **Developer Mode ON** (top right)
5. Click **Load unpacked** → select the unzipped folder
6. SCANSHIELD icon appears in your toolbar

**After installing:** Open LinkedIn → click the SCANSHIELD icon → click **↺ Reload Tab** → watch the live feed populate.

**When done using SCANSHIELD:** Go to `chrome://extensions/` → toggle **Developer Mode OFF**. SCANSHIELD will be inactive until you turn it back on.

### Browser Compatibility

| Browser | Supported | Notes |
|---|---|---|
| Chrome | ✅ | Primary target |
| Brave | ✅ | Brave Shields may block some telemetry before SCANSHIELD sees it |
| Edge | ✅ | Chromium-based |
| Arc | ✅ | Chromium-based |
| **Firefox** | **➡️ Just use Firefox** | **The scan doesn't run on Firefox at all — no extension needed** |
| Safari | ❌ | Different extension architecture |

---

## Permissions Explained

| Permission | Why |
|---|---|
| `webRequest` | Observe LinkedIn network requests at the network layer |
| `declarativeNetRequest` | Block telemetry endpoints in OPSEC mode |
| `management` | Read installed extensions to cross-reference against the scan list |
| `storage` | Persist event log and settings |
| `tabs` | Reload the active LinkedIn tab from the popup |
| Host: `*.linkedin.com` | Monitor LinkedIn pages |
| Host: `*.humanstatics.com`, `*.perfdrive.com` | Detect/block HUMAN Security endpoints |

**SCANSHIELD does not collect, transmit, or store any user data. All processing is local to your browser. It makes no outbound connections.**

---

## Extending the Scan Database

This repo includes a curated subset of LinkedIn's full scan list. For the complete ~2,953–6,000+ extension IDs:

**[fairlinked/linkedin-extension-fingerprinting](https://github.com/fairlinked/linkedin-extension-fingerprinting)**

Add to `EXT_NAMES` in `content_relay.js` and `SCAN_LIST` in `background.js`:

```javascript
'<32-char-extension-id>': { name: 'Extension Name', cat: 'Category', risk: 'HIGH' }
```

Risk levels: `CRITICAL` | `HIGH` | `MEDIUM` | `LOW`

---

## Legal & Disclaimer

SCANSHIELD is a **security research and privacy awareness tool** provided as-is under the MIT License.

Not affiliated with, endorsed by, or connected to LinkedIn Corporation, Microsoft Corporation, or HUMAN Security, Inc.

The BrowserGate investigation was conducted by **Fairlinked e.V.** — credit and gratitude to their team for the foundational research.

Security 360, LLC DBA NEATLABS™ is not liable for any consequences arising from use of this tool.

---

## About NEATLABS™

NEATLABS™ is the research and tooling brand of **Security 360, LLC**, a **Service-Disabled Veteran-Owned Small Business (SDVOSB)** with 28+ years of federal cybersecurity experience.

- 🌐 [neatlabs.ai](https://neatlabs.ai)
- 🐙 [github.com/neatlabs-ai](https://github.com/neatlabs-ai)

---

<div align="center">

**SCANSHIELD** by NEATLABS™ — Copyright © 2026 Security 360, LLC. MIT Licensed.

*Built with intent. Released with purpose.*

</div>
