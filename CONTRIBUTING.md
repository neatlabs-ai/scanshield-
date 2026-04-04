# Contributing to SCANSHIELD

Thanks for your interest. SCANSHIELD is a practitioner-built tool maintained by NEATLABS™ / Security 360, LLC.

## What We Welcome

- **Bug reports** — Use the issue template. Include Chrome/Brave version, extension version, and steps to reproduce.
- **Extension ID additions** — If you identify extension IDs on LinkedIn's scan list that aren't in our database, open an issue with the ID, extension name, category, and source (ideally a reference to the BrowserGate data).
- **Browser compatibility** — Reports on Brave, Edge, Arc, or Opera behavior are useful.

## What We Don't Accept

- PRs that change the core architecture without prior discussion
- PRs that add tracking, analytics, or external service calls of any kind
- PRs that alter the NEATLABS™ / SCANSHIELD branding or attribution

## Before Opening an Issue

1. Check the [CHANGELOG](CHANGELOG.md) — your issue may already be addressed
2. Verify you're on the latest version (`chrome://extensions/` → SCANSHIELD → version number)
3. Hard-reload LinkedIn (`Ctrl+Shift+R`) before reporting missing events

## Extension ID Database

The primary source of truth for LinkedIn's scan list is:
**https://github.com/fairlinked/linkedin-extension-fingerprinting**

We maintain a curated subset in `content_relay.js` and `background.js`. If you want to run the full list, pull the IDs from the BrowserGate repo and add them to the `EXT_NAMES` / `SCAN_LIST` objects.

## Code Style

- Vanilla JS only — no build step, no bundler, no dependencies
- All extension code must remain single-origin (no external script loads)
- Comments over cleverness

---

NEATLABS™ | Security 360, LLC | SDVOSB
