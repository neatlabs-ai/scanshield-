/**
 * SCANSHIELD — Real-Time LinkedIn Telemetry Interceptor & OPSEC Shield
 * Copyright (c) 2026 Security 360, LLC DBA NEATLABS™
 * Licensed under the MIT License — see LICENSE for details
 * https://github.com/neatlabs-ai/scanshield
 *
 * NEATLABS™ and SCANSHIELD are trademarks of Security 360, LLC
 * Security 360, LLC is a Service-Disabled Veteran-Owned Small Business (SDVOSB)
 */


const SCAN_LIST = {
  'njjidokbjpjmpmkgkejgjdkfahbhgbhm': { name: 'Apollo.io',           cat: 'Sales Intel',   risk: 'HIGH'     },
  'jgfdngppebhkkmkpajhgknjpgmghbhbn': { name: 'Lusha',               cat: 'Sales Intel',   risk: 'HIGH'     },
  'bibjgkidgpfbblfmfmhjiifkadaienlb': { name: 'ZoomInfo',            cat: 'Sales Intel',   risk: 'HIGH'     },
  'lpcaedmchfhocbbapmcbpinfpgnhiddi': { name: 'Hunter.io',           cat: 'Sales Intel',   risk: 'HIGH'     },
  'oiaalodlfdibnlegdlcldkbjpinibfkk': { name: 'Kaspr',               cat: 'Sales Intel',   risk: 'HIGH'     },
  'nmpgaoofmjlimabncmnmnopjggeolgkn': { name: 'RocketReach',         cat: 'Sales Intel',   risk: 'HIGH'     },
  'enabgbdfcbaehmbigakijjabdpdnimlg': { name: 'Seamless.AI',         cat: 'Sales Intel',   risk: 'HIGH'     },
  'pbcgkefkjgpooafjcfpgjpbhhkfbfhgg': { name: 'Glassdoor',          cat: 'Job Search',    risk: 'CRITICAL' },
  'hgbilkfjlhoadbhiicmeeofbifgfkjae': { name: 'Indeed Apply',        cat: 'Job Search',    risk: 'CRITICAL' },
  'njgehaondchbmjmajphnhlojfnbfokng': { name: 'Huntr Job Tracker',   cat: 'Job Search',    risk: 'CRITICAL' },
  'gecjggfjhkiahjoigobhiaaakgfkmfbl': { name: 'Teal HQ',             cat: 'Job Search',    risk: 'CRITICAL' },
  'cjpalhdlnbpafiamejdnhcphjbkeiagm': { name: 'uBlock Origin',       cat: 'Privacy',       risk: 'MEDIUM'   },
  'pkehgijcmpdhfbdbbnkijodmdjhbjlgp': { name: 'Privacy Badger',      cat: 'Privacy',       risk: 'MEDIUM'   },
  'mlomiejdfkolichcflejclcbmpeaniij': { name: 'Ghostery',            cat: 'Privacy',       risk: 'MEDIUM'   },
  'hdokiejnpimakedhajhdlcegeplioahd': { name: 'LastPass',            cat: 'Security',      risk: 'LOW'      },
  'bmnlcjabgnpnenekpadlanbbkooimhnj': { name: '1Password',           cat: 'Security',      risk: 'LOW'      },
  'nngceckbapebfimnlniiiahkandclblb': { name: 'Bitwarden',           cat: 'Security',      risk: 'LOW'      },
  'pnlccmojcmeohlpggmfnbbiapkmbliob': { name: 'NordPass',            cat: 'Security',      risk: 'LOW'      },
  'ogmhbdkplfekccppfokajdhekmehacnj': { name: 'Beeline Reader',      cat: 'Accessibility', risk: 'CRITICAL' },
  'oclffehlkdgibkakfohgphhmaifdlhkm': { name: 'Read&Write',          cat: 'Accessibility', risk: 'CRITICAL' },
  'ekfcbnbpimgjhgikhjdanmhbhbeifmch': { name: 'OpenDyslexic Font',   cat: 'Accessibility', risk: 'CRITICAL' },
  'hmjkmjkepdijhoojdojkdfohbdgmmhki': { name: 'IslamicFinder',       cat: 'Religious',     risk: 'CRITICAL' },
  'hkgfoiooedgoejojocmhlaklaeopbigb': { name: 'Prayer Times',        cat: 'Religious',     risk: 'CRITICAL' },
  'pdnanlhejbajchmchiodemnghmjhlfic': { name: 'Torah Daily Reading', cat: 'Religious',     risk: 'CRITICAL' },
  'ejnbhnfcecpbljpnmkocfkhlakpkpngo': { name: 'Salesforce',         cat: 'CRM',           risk: 'HIGH'     },
  'eckbellfhbmekbhpkkokajeejnjkmpec': { name: 'HubSpot',             cat: 'CRM',           risk: 'HIGH'     },
  'onoofnbpolkoijmlnhcigoafkcdilmpc': { name: 'Pipedrive',           cat: 'CRM',           risk: 'HIGH'     },
  'dnhpnfgdaliagfnlpcabogfegkbdmjkl': { name: 'Shodan',              cat: 'OSINT',         risk: 'HIGH'     },
  'bfbameneiokkgbdmiekhjnmfkcnldhhm': { name: 'Maltego',             cat: 'OSINT',         risk: 'HIGH'     },
};

const RISK_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

// ── State ──────────────────────────────────────────────────────────────────────
let events       = [];
let blockMode    = false;
let exposedExts  = [];
let totalHits    = 0;

// ── Init from storage ─────────────────────────────────────────────────────────
chrome.storage.local.get(['blockMode', 'events', 'totalHits'], (d) => {
  blockMode = d.blockMode || false;
  events    = d.events    || [];
  totalHits = d.totalHits || 0;
  if (blockMode) applyBlockRules(true);
  refreshBadge();
});

// ── Extension audit ───────────────────────────────────────────────────────────
async function auditExtensions() {
  try {
    const all    = await chrome.management.getAll();
    const active = all.filter(e => e.enabled && e.id !== chrome.runtime.id);
    exposedExts  = active
      .filter(e => SCAN_LIST[e.id])
      .map(e => ({
        id:        e.id,
        name:      e.name,
        scannedAs: SCAN_LIST[e.id].name,
        cat:       SCAN_LIST[e.id].cat,
        risk:      SCAN_LIST[e.id].risk
      }))
      .sort((a, b) => (RISK_ORDER[a.risk] ?? 9) - (RISK_ORDER[b.risk] ?? 9));

    // Push each exposed extension as a feed event (so feed shows something useful)
    for (const ext of exposedExts) {
      pushEvent({
        id:      'audit_' + ext.id,
        ts:      Date.now(),
        type:    'EXT_EXPOSED',
        label:   `Exposed: ${ext.name}`,
        url:     `${ext.cat} · Risk: ${ext.risk}`,
        blocked: false,
        dedup:   'audit_' + ext.id   // deduplicate per session
      });
    }

    return { total: active.length, exposed: exposedExts };
  } catch (_) {
    return { total: 0, exposed: [] };
  }
}

// ── webRequest observer — also catches telemetry at network layer ─────────────
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    const u = details.url;
    const isTrack = u.includes('li/track') || u.includes('li%2Ftrack');
    const isHuman = u.includes('humanstatics') || u.includes('perfdrive');
    if (!isTrack && !isHuman) return;

    pushEvent({
      id:      details.requestId + '_net',
      ts:      Date.now(),
      type:    isTrack ? 'LI_TRACK' : 'HUMAN_SECURITY',
      label:   isTrack ? 'LinkedIn Telemetry (li/track)' : 'HUMAN Security Pixel',
      url:     u.substring(0, 120),
      blocked: blockMode
    });
  },
  { urls: ['*://*.linkedin.com/*', '*://*.licdn.com/*', '*://*.humanstatics.com/*', '*://*.perfdrive.com/*'] }
);

// ── Messages ──────────────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  switch (msg.type) {

    case 'SCANSHIELD_CONTENT_ALIVE':
      pushEvent({
        id:      'alive_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    'CONTENT_ALIVE',
        label:   'SCANSHIELD Active — Monitoring Started',
        url:     msg.href || 'linkedin.com',
        blocked: false
      });
      auditExtensions();
      break;

    case 'SCANSHIELD_INTERCEPT':
      // Content script caught a telemetry call — supplement webRequest events
      pushEvent({
        id:      'cs_' + msg.kind + '_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    msg.kind,
        label:   msg.kind === 'LI_TRACK' ? `LinkedIn Telemetry (${msg.transport})` : `HUMAN Security (${msg.transport})`,
        url:     msg.url,
        blocked: blockMode
      });
      break;

    case 'SCANSHIELD_APFC':
      pushEvent({
        id:      'apfc_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    'APFC_FINGERPRINT',
        label:   'APFC Device Fingerprint Encrypted',
        url:     `RSA-encrypted payload · ${msg.payloadLength} chars`,
        blocked: false
      });
      break;

    case 'SCANSHIELD_EXT_PROBE':
      pushEvent({
        id:      'probe_' + msg.id + '_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    'EXT_PROBE',
        label:   `Probing: ${msg.name}`,
        url:     `${msg.cat} · chrome-extension://${msg.id.substring(0,8)}…`,
        blocked: false
      });
      break;

    case 'SCANSHIELD_EXT_DETECTED':
      pushEvent({
        id:      'det_' + msg.id + '_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    'EXT_DETECTED',
        label:   `✓ CONFIRMED: ${msg.name}`,
        url:     `LinkedIn confirmed this extension is installed`,
        blocked: false
      });
      break;

    case 'SCANSHIELD_PROBE_BATCH':
      pushEvent({
        id:      'batch_' + Date.now(),
        ts:      msg.ts || Date.now(),
        type:    'PROBE_BATCH',
        label:   `Extension Scan Wave Complete`,
        url:     `${msg.uniqueIds} unique IDs probed in this wave`,
        blocked: false
      });
      break;

    case 'GET_STATE':
      auditExtensions().then(extData => {
        reply({
          events:         events.slice(0, 60),
          blockMode,
          totalHits,
          exposedExts:    extData.exposed,
          totalInstalled: extData.total,
          scanListSize:   Object.keys(SCAN_LIST).length
        });
      });
      return true; // async

    case 'SET_BLOCK_MODE':
      blockMode = !!msg.value;
      chrome.storage.local.set({ blockMode });
      applyBlockRules(blockMode);
      broadcast({ type: 'STATE_UPDATE', blockMode });
      break;

    case 'CLEAR_EVENTS':
      events    = [];
      totalHits = 0;
      chrome.storage.local.set({ events, totalHits });
      refreshBadge();
      broadcast({ type: 'EVENTS_CLEARED' });
      break;
  }
});

// ── Helpers ───────────────────────────────────────────────────────────────────
const dedupSet = new Set();

function pushEvent(ev) {
  // Only dedup explicit audit events (chrome.management results)
  if (ev.dedup) {
    if (dedupSet.has(ev.dedup)) return;
    dedupSet.add(ev.dedup);
  }

  events.unshift(ev);
  if (events.length > 150) events.pop();
  if (!ev.dedup) totalHits++;
  chrome.storage.local.set({ events, totalHits });
  refreshBadge();
  broadcast({ type: 'NEW_EVENT', ev });
}

function refreshBadge() {
  const recent = events.filter(e => Date.now() - e.ts < 300000).length;
  if (recent > 0) {
    chrome.action.setBadgeText({ text: String(recent > 99 ? '99+' : recent) });
    chrome.action.setBadgeBackgroundColor({ color: '#e8002d' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}

function broadcast(msg) {
  chrome.runtime.sendMessage(msg).catch(() => {});
}

function applyBlockRules(enable) {
  const rules = enable ? [
    { id: 1, priority: 10, action: { type: 'block' },
      condition: { urlFilter: '*/li/track*', resourceTypes: ['xmlhttprequest','ping','other'] } },
    { id: 2, priority: 10, action: { type: 'block' },
      condition: { urlFilter: '*humanstatics.com*', resourceTypes: ['xmlhttprequest','image','script','ping','other'] } },
    { id: 3, priority: 10, action: { type: 'block' },
      condition: { urlFilter: '*perfdrive.com*', resourceTypes: ['xmlhttprequest','image','script','ping','other'] } }
  ] : [];

  chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [1, 2, 3],
    addRules: rules
  }).catch(() => {});
}
