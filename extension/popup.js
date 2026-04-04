/**
 * SCANSHIELD — Real-Time LinkedIn Telemetry Interceptor & OPSEC Shield
 * Copyright (c) 2026 Security 360, LLC DBA NEATLABS™
 * Licensed under the MIT License — see LICENSE for details
 * https://github.com/neatlabs-ai/scanshield
 *
 * NEATLABS™ and SCANSHIELD are trademarks of Security 360, LLC
 * Security 360, LLC is a Service-Disabled Veteran-Owned Small Business (SDVOSB)
 */

const bg = chrome.runtime;

// ── Tab switching ─────────────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(t => {
  t.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('panel-' + t.dataset.tab).classList.add('active');
  });
});

// ── Helpers ───────────────────────────────────────────────────────────────────
function fmt(ts) {
  return new Date(ts).toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function tagFor(ev) {
  if (ev.blocked)                            return '<span class="tag tag-blocked">BLOCKED</span>';
  if (ev.type === 'EXT_PROBE')               return '<span class="tag tag-probe">PROBE</span>';
  if (ev.type === 'EXT_EXPOSED')             return '<span class="tag tag-exposed">EXPOSED</span>';
  if (ev.type === 'CONTENT_ALIVE')           return '<span class="tag tag-alive">ACTIVE</span>';
  return '<span class="tag tag-live">LIVE</span>';
}

function renderEvent(ev) {
  return `
    <div class="event-item ${esc(ev.type)}${ev.blocked ? ' blocked' : ''}">
      <div class="event-row1">
        <span class="event-type">${esc(ev.label || ev.type)}${tagFor(ev)}</span>
        <span class="event-time">${fmt(ev.ts)}</span>
      </div>
      <div class="event-url">${esc(ev.url || '')}</div>
    </div>`;
}

function renderExtItem(ext) {
  return `
    <div class="ext-item ${esc(ext.risk)}">
      <div>
        <div class="ext-name">${esc(ext.name)}</div>
        <div class="ext-cat">${esc(ext.cat)} · ID: ${esc(ext.id.substring(0,8))}…</div>
      </div>
      <span class="risk-badge ${esc(ext.risk)}">${esc(ext.risk)}</span>
    </div>`;
}

// ── Counter ───────────────────────────────────────────────────────────────────
let displayedCount = 0;
let hasTelemetry   = false;

function updateCounter(n) {
  displayedCount = n;
  const el = document.getElementById('interceptCount');
  el.textContent = n + (n === 1 ? ' EVENT' : ' EVENTS');
  el.classList.toggle('zero', n === 0);
  document.getElementById('statusDot').classList.toggle('inactive', n === 0);
}

function checkTelemetryHint(events) {
  const hasReal = (events || []).some(e => ['LI_TRACK','HUMAN_SECURITY','APFC_FINGERPRINT','EXT_PROBE','EXT_DETECTED','PROBE_BATCH'].includes(e.type));
  const hint = document.getElementById('reloadHint');
  if (hint) hint.style.display = hasReal ? 'none' : 'block';
  hasTelemetry = hasReal;
}

// ── Load state ────────────────────────────────────────────────────────────────
function loadState() {
  bg.sendMessage({ type: 'GET_STATE' }, (state) => {
    if (chrome.runtime.lastError || !state) return;

    const el = document.getElementById('eventList');
    if (state.events && state.events.length > 0) {
      el.innerHTML = state.events.map(renderEvent).join('');
    }
    updateCounter(state.totalHits || 0);
    checkTelemetryHint(state.events);

    document.getElementById('statExposed').textContent  = state.exposedExts?.length ?? 0;
    document.getElementById('statTotal').textContent    = state.totalInstalled ?? 0;
    document.getElementById('statScanList').textContent = state.scanListSize ?? 0;

    const extEl = document.getElementById('extList');
    if (state.exposedExts && state.exposedExts.length > 0) {
      extEl.innerHTML = state.exposedExts.map(renderExtItem).join('');
    } else {
      extEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">✅</div>
          <div class="empty-label">No Matches Found</div>
          <div class="empty-sub">None of your extensions matched the known scan list.<br>Visit LinkedIn to trigger the full audit.</div>
        </div>`;
    }

    document.getElementById('blockToggle').checked = !!state.blockMode;
    document.getElementById('blockWarning').style.display = state.blockMode ? 'block' : 'none';
  });
}

// ── Reload LinkedIn tab ───────────────────────────────────────────────────────
document.getElementById('reloadBtn').addEventListener('click', () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (tabs[0] && tabs[0].url && tabs[0].url.includes('linkedin.com')) {
      chrome.tabs.reload(tabs[0].id, { bypassCache: true });
      // Clear log so we start fresh
      bg.sendMessage({ type: 'CLEAR_EVENTS' }, () => { chrome.runtime.lastError; });
      document.getElementById('eventList').innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🔄</div>
          <div class="empty-label">Reloading...</div>
          <div class="empty-sub">LinkedIn is reloading. Events will appear<br>here within a few seconds.</div>
        </div>`;
      updateCounter(0);
      document.getElementById('reloadHint').style.display = 'none';
    } else {
      document.getElementById('reloadHint').style.display = 'block';
      document.getElementById('reloadHint').textContent = '⚠ Switch to a LinkedIn tab first, then click Reload.';
    }
  });
});

// ── Clear ─────────────────────────────────────────────────────────────────────
document.getElementById('clearBtn').addEventListener('click', () => {
  bg.sendMessage({ type: 'CLEAR_EVENTS' }, () => { chrome.runtime.lastError; });
  document.getElementById('eventList').innerHTML = `
    <div class="empty-state">
      <div class="empty-icon">📡</div>
      <div class="empty-label">Log Cleared</div>
      <div class="empty-sub">Reload LinkedIn to capture fresh events.</div>
    </div>`;
  updateCounter(0);
});

// ── Block toggle ──────────────────────────────────────────────────────────────
document.getElementById('blockToggle').addEventListener('change', function () {
  bg.sendMessage({ type: 'SET_BLOCK_MODE', value: this.checked }, () => { chrome.runtime.lastError; });
  document.getElementById('blockWarning').style.display = this.checked ? 'block' : 'none';
});

// ── Real-time updates ─────────────────────────────────────────────────────────
bg.onMessage.addListener((msg) => {
  if (msg.type === 'NEW_EVENT') {
    const el    = document.getElementById('eventList');
    const empty = el.querySelector('.empty-state');
    if (empty) el.innerHTML = '';
    el.insertAdjacentHTML('afterbegin', renderEvent(msg.ev));
    const items = el.querySelectorAll('.event-item');
    items.forEach((item, i) => { if (i > 49) item.remove(); });
    if (!msg.ev.dedup) updateCounter(displayedCount + 1);
    // Hide hint when real telemetry arrives
    if (['LI_TRACK','HUMAN_SECURITY','APFC_FINGERPRINT','EXT_PROBE','CONTENT_ALIVE'].includes(msg.ev.type)) {
      const hint = document.getElementById('reloadHint');
      if (hint) hint.style.display = 'none';
    }
  }
  if (msg.type === 'EVENTS_CLEARED') updateCounter(0);
  if (msg.type === 'STATE_UPDATE') {
    document.getElementById('blockToggle').checked = !!msg.blockMode;
    document.getElementById('blockWarning').style.display = msg.blockMode ? 'block' : 'none';
  }
});

// ── Init ──────────────────────────────────────────────────────────────────────
loadState();
