# Changelog

All notable changes to SCANSHIELD are documented here.

---

## [3.1.0] — 2026-04-04

### Fixed
- `popup.js` duplicate variable declaration (`displayedCount`) causing fatal SyntaxError on load
- Removed overly aggressive event deduplication that was swallowing legitimate `li/track` events

### Added
- **↺ Reload Tab** button — hard-reloads the active LinkedIn tab with cache bypass directly from popup
- **"SCANSHIELD Active"** green feed event confirms content scripts injected correctly on page load
- Yellow warning banner prompts reload when no telemetry detected
- `CONTENT_ALIVE` event type with green styling in live feed

---

## [3.0.0] — 2026-04-04

### Breaking Change — Architecture Rebuilt
- **Root cause fixed:** Previous versions ran all interception code in Chrome's *isolated world*, meaning LinkedIn's JavaScript (running in the *main world*) never saw our overrides. Zero interception was occurring.
- Implemented **two-script architecture**:
  - `content_main.js` — declared `world: "MAIN"` in manifest, runs in LinkedIn's own JS context
  - `content_relay.js` — isolated world, relays intercepted events to background via `chrome.runtime`
  - Communication via `CustomEvent` dispatch on `window`

### Added
- Intercepts `navigator.sendBeacon` (LinkedIn's beacon-based telemetry path)
- Instance-level `Object.defineProperty` on `Image` elements for extension probe detection
- MutationObserver fallback watching all `<img>` elements added to DOM
- `EXT_DETECTED` events when LinkedIn's image probe successfully loads (confirms extension installed)
- `PROBE_BATCH` summary events after each scan wave
- `CONTENT_ALIVE` confirmation event
- `EXT_EXPOSED` events from `chrome.management` audit surfaced directly in feed

---

## [2.0.0] — 2026-04-04

### Added
- `Image.src` interception via `HTMLImageElement.prototype` descriptor override (later found ineffective in isolated world — fixed in v3.0)
- `Element.prototype.setAttribute` fallback intercept
- Global DOM MutationObserver on `document.documentElement`
- Extension probe events: `EXT_PROBE`, `EXT_DETECTED`, `PROBE_BATCH`
- Purple / blue / green event type color coding in live feed

### Fixed
- Chrome MV3 CSP violation: extracted inline `<script>` from `popup.html` into external `popup.js`
- Moved Google Fonts from `@import` (CSP-blocked) to `<link>` tags in `<head>`
- Added `content_security_policy` to manifest allowing Google Fonts CDN

---

## [1.0.0] — 2026-04-03

### Initial Release
- Chrome Manifest V3 extension
- `content.js` wrapping `window.fetch` and `XMLHttpRequest` (isolated world — later found ineffective)
- `background.js` service worker with `webRequest` observer on `li/track` and HUMAN Security endpoints
- `declarativeNetRequest` OPSEC block mode (rules 1–3)
- `chrome.management` extension audit cross-referenced against known scan list
- Three-tab popup: Live Feed, Your Exposure, Settings
- NEATLABS™ dark UI — Barlow Condensed + Share Tech Mono
- `window.apfcDf` property watcher for APFC fingerprint encryption events
