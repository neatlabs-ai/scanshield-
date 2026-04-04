/**
 * SCANSHIELD — Real-Time LinkedIn Telemetry Interceptor & OPSEC Shield
 * Copyright (c) 2026 Security 360, LLC DBA NEATLABS™
 * Licensed under the MIT License — see LICENSE for details
 * https://github.com/neatlabs-ai/scanshield
 *
 * NEATLABS™ and SCANSHIELD are trademarks of Security 360, LLC
 * Security 360, LLC is a Service-Disabled Veteran-Owned Small Business (SDVOSB)
 */

(function () {
  'use strict';

  const BUS        = 'ss_bus';           // CustomEvent name
  const EXT_PROTO  = 'chrome-extension://';
  const TRACK_PAT  = ['li/track', 'li%2Ftrack'];
  const HUMAN_PAT  = ['humanstatics.com', 'perfdrive.com', 'px.humanstatics'];

  function isTrack(url)  { return TRACK_PAT.some(p => url.includes(p)); }
  function isHuman(url)  { return HUMAN_PAT.some(p => url.includes(p)); }
  function isExt(url)    { return url.startsWith(EXT_PROTO); }

  function extId(url) {
    const rest  = url.slice(EXT_PROTO.length);
    const slash = rest.indexOf('/');
    const id    = slash > -1 ? rest.slice(0, slash) : rest;
    return /^[a-z]{32}$/.test(id) ? id : null;
  }

  function emit(detail) {
    window.dispatchEvent(new CustomEvent(BUS, { detail }));
  }

  // ── 1. Intercept fetch ────────────────────────────────────────────────────────
  const _fetch = window.fetch;
  window.fetch = async function (...args) {
    const url = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');

    if (isTrack(url)) {
      emit({ type: 'TELEMETRY', kind: 'LI_TRACK', transport: 'fetch', url: url.slice(0, 200), ts: Date.now() });
    } else if (isHuman(url)) {
      emit({ type: 'TELEMETRY', kind: 'HUMAN_SECURITY', transport: 'fetch', url: url.slice(0, 200), ts: Date.now() });
    }

    if (isExt(url)) {
      const id = extId(url);
      if (id) emit({ type: 'EXT_PROBE', id, method: 'fetch', ts: Date.now() });
    }

    return _fetch.apply(this, args);
  };

  // ── 2. Intercept XMLHttpRequest ───────────────────────────────────────────────
  const _open = XMLHttpRequest.prototype.open;
  const _send = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    this.__ss_url = String(url || '');
    return _open.apply(this, [method, url, ...rest]);
  };

  XMLHttpRequest.prototype.send = function (body) {
    const url = this.__ss_url || '';
    if (isTrack(url)) {
      emit({ type: 'TELEMETRY', kind: 'LI_TRACK', transport: 'xhr', url: url.slice(0, 200), ts: Date.now() });
    } else if (isHuman(url)) {
      emit({ type: 'TELEMETRY', kind: 'HUMAN_SECURITY', transport: 'xhr', url: url.slice(0, 200), ts: Date.now() });
    }
    return _send.apply(this, [body]);
  };

  // ── 3. Intercept navigator.sendBeacon ────────────────────────────────────────
  const _beacon = navigator.sendBeacon.bind(navigator);
  navigator.sendBeacon = function (url, data) {
    if (isTrack(url)) {
      emit({ type: 'TELEMETRY', kind: 'LI_TRACK', transport: 'beacon', url: String(url).slice(0, 200), ts: Date.now() });
    }
    return _beacon(url, data);
  };

  // ── 4. Intercept Image constructor — instance-level defineProperty ────────────
  // In MAIN world we can properly override the Image constructor.
  // We define 'src' on each instance (overrides the IDL prototype binding for that object).
  const NativeImage = window.Image;

  function wrapImageElement(el) {
    let _srcVal = '';

    try {
      Object.defineProperty(el, 'src', {
        configurable: true,
        enumerable: true,
        get() {
          return _srcVal;
        },
        set(val) {
          _srcVal = String(val || '');
          // Call native setAttribute to actually load
          try { el.setAttribute('src', _srcVal); } catch (_) {}

          if (_srcVal.startsWith(EXT_PROTO)) {
            const id = extId(_srcVal);
            if (id) {
              emit({ type: 'EXT_PROBE', id, method: 'img.src', ts: Date.now() });

              el.addEventListener('load', function onLoad() {
                emit({ type: 'EXT_DETECTED', id, ts: Date.now() });
                el.removeEventListener('load', onLoad);
              });
            }
          }
        }
      });
    } catch (_) {}
    return el;
  }

  window.Image = function (w, h) {
    return wrapImageElement(new NativeImage(w, h));
  };
  window.Image.prototype = NativeImage.prototype;

  // ── 5. Intercept document.createElement for img tags ─────────────────────────
  const _createElement = Document.prototype.createElement;
  Document.prototype.createElement = function (tag, opts) {
    const el = _createElement.call(this, tag, opts);
    if (typeof tag === 'string' && tag.toLowerCase() === 'img') {
      wrapImageElement(el);
    }
    return el;
  };

  // ── 6. MutationObserver — catch any img with chrome-extension:// src ──────────
  const _mo = new MutationObserver(muts => {
    for (const m of muts) {
      for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        const imgs = n.tagName === 'IMG' ? [n] : Array.from(n.querySelectorAll ? n.querySelectorAll('img') : []);
        for (const img of imgs) {
          const src = img.getAttribute('src') || '';
          if (src.startsWith(EXT_PROTO)) {
            const id = extId(src);
            if (id) emit({ type: 'EXT_PROBE', id, method: 'dom_mutation', ts: Date.now() });
          }
        }
      }
    }
  });
  _mo.observe(document.documentElement || document, { childList: true, subtree: true });

  // ── 7. APFC fingerprint watcher ───────────────────────────────────────────────
  let _apfcVal;
  try {
    Object.defineProperty(window, 'apfcDf', {
      configurable: true,
      enumerable:   true,
      get() { return _apfcVal; },
      set(val) {
        _apfcVal = val;
        emit({ type: 'APFC', payloadLength: val ? String(val).length : 0, ts: Date.now() });
      }
    });
  } catch (_) {}

  // ── Announce ──────────────────────────────────────────────────────────────────
  emit({ type: 'ALIVE', href: window.location.href, ts: Date.now() });

})();
