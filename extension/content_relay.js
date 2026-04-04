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

  const BUS = 'ss_bus';

  const EXT_NAMES = {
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
    'egncdcmmboddminammplgnbcmplhjdij': { name: 'LinkedIn Job Helper',  cat: 'Job Search',    risk: 'CRITICAL' },
    'cjpalhdlnbpafiamejdnhcphjbkeiagm': { name: 'uBlock Origin',       cat: 'Privacy',       risk: 'MEDIUM'   },
    'pkehgijcmpdhfbdbbnkijodmdjhbjlgp': { name: 'Privacy Badger',      cat: 'Privacy',       risk: 'MEDIUM'   },
    'mlomiejdfkolichcflejclcbmpeaniij': { name: 'Ghostery',            cat: 'Privacy',       risk: 'MEDIUM'   },
    'fhnegjjodccfaliddlkbmbf':          { name: 'DuckDuckGo Privacy',  cat: 'Privacy',       risk: 'MEDIUM'   },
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

  let probedIds   = new Set();
  let probeCount  = 0;
  let batchTimer  = null;

  function tx(msg) {
    try { chrome.runtime.sendMessage(msg); } catch (_) {}
  }

  window.addEventListener(BUS, function (e) {
    const d = e.detail;
    if (!d) return;

    switch (d.type) {

      case 'ALIVE':
        tx({ type: 'SCANSHIELD_CONTENT_ALIVE', href: d.href, ts: d.ts });
        break;

      case 'TELEMETRY':
        tx({ type: 'SCANSHIELD_INTERCEPT', kind: d.kind, transport: d.transport, url: d.url, ts: d.ts });
        break;

      case 'APFC':
        tx({ type: 'SCANSHIELD_APFC', payloadLength: d.payloadLength, ts: d.ts });
        break;

      case 'EXT_PROBE': {
        probeCount++;
        probedIds.add(d.id);
        const meta = EXT_NAMES[d.id];
        if (meta) {
          tx({ type: 'SCANSHIELD_EXT_PROBE', id: d.id, name: meta.name, cat: meta.cat, risk: meta.risk, method: d.method, ts: d.ts });
        }
        // Debounced batch summary
        clearTimeout(batchTimer);
        batchTimer = setTimeout(() => {
          tx({ type: 'SCANSHIELD_PROBE_BATCH', count: probeCount, uniqueIds: probedIds.size, ts: Date.now() });
        }, 800);
        break;
      }

      case 'EXT_DETECTED': {
        const meta = EXT_NAMES[d.id];
        tx({ type: 'SCANSHIELD_EXT_DETECTED', id: d.id, name: meta ? meta.name : d.id.substring(0, 8) + '…', ts: d.ts });
        break;
      }
    }
  });

})();
