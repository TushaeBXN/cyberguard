'use strict';

/**
 * feed-ingester.js — extra threat-intel feeds for the local IP blocklist
 *
 *   • Emerging Threats compromised-ips.txt  — keyless, refreshed daily → "inbound"
 *   • AbuseIPDB blacklist (plaintext)       — needs the AbuseIPDB key saved in
 *     Settings → "inbound". Free keys get the top 10,000 IPs at 100% confidence;
 *     paid keys can lower the cut-off with ABUSEIPDB_CONFIDENCE_MIN.
 *
 * Both are official, documented endpoints fetched with a normal HTTPS client that
 * identifies itself as CyberGuard. Entries are merged into blocklist.js as separate
 * feeds (they survive the bitwire refresh) and cached to disk for offline use.
 *
 * Standalone:
 *   node src/threat-intel/feed-ingester.js [--source abuseipdb|emerging-threats] [--cache-dir DIR]
 *   (ABUSEIPDB_KEY env var supplies the key outside Electron.)
 */

const fs   = require('fs');
const os   = require('os');
const path = require('path');

const REFRESH_MS = 24 * 60 * 60 * 1000; // AbuseIPDB free tier allows a few blacklist pulls a day

const FEEDS = {
  'emerging-threats': {
    list: 'inbound',
    url:  () => 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
    headers: () => ({}),
    needsKey: false,
  },
  'abuseipdb': {
    list: 'inbound',
    url: () => {
      const u = new URL('https://api.abuseipdb.com/api/v2/blacklist');
      u.searchParams.set('plaintext', '');
      const min = parseInt(process.env.ABUSEIPDB_CONFIDENCE_MIN || '', 10);
      if (min >= 25 && min <= 100) u.searchParams.set('confidenceMinimum', String(min)); // subscriber feature
      return u.toString();
    },
    headers: key => ({ Key: key, Accept: 'text/plain' }),
    needsKey: true,
  },
};

let cacheDir = null;
const cacheFile = feed => path.join(cacheDir, `blocklist-${feed}-ingested.txt`);

function saveCache(feed, text) {
  if (!cacheDir) return;
  try {
    fs.mkdirSync(cacheDir, { recursive: true });
    const tmp = cacheFile(feed) + '.tmp';
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, cacheFile(feed));
  } catch (e) {
    console.warn(`[feed-ingester] cache write failed (${feed}):`, e.message);
  }
}

function loadCache(blocklist) {
  for (const [feed, cfg] of Object.entries(FEEDS)) {
    try {
      const file = cacheFile(feed);
      if (!fs.existsSync(file)) continue;
      const n = blocklist.inject(feed, cfg.list, fs.readFileSync(file, 'utf8'), fs.statSync(file).mtimeMs);
      if (n) console.log(`[feed-ingester] ${feed}: ${n} cached entries`);
    } catch (e) {
      console.warn(`[feed-ingester] cache load ${feed}:`, e.message);
    }
  }
}

/** Fetch the chosen feeds (default: all) and merge them into the blocklist. */
async function ingest(blocklist, apiKey, sources) {
  const result = {};
  for (const feed of sources || Object.keys(FEEDS)) {
    const cfg = FEEDS[feed];
    if (!cfg) { result[feed] = 'unknown feed'; continue; }
    if (cfg.needsKey && !apiKey) { result[feed] = 'skipped: no API key'; continue; }
    try {
      const text = await blocklist.fetchText(cfg.url(), 30000, 0, cfg.headers(apiKey));
      if (text.trimStart().startsWith('{')) {   // AbuseIPDB reports errors as JSON
        let detail = 'unexpected JSON response';
        try { const b = JSON.parse(text); detail = b.errors?.[0]?.detail || detail; } catch { /* keep default */ }
        throw new Error(detail);
      }
      const n = blocklist.inject(feed, cfg.list, text);
      if (!n) throw new Error('empty list');   // never cache an empty or garbled download
      saveCache(feed, text);
      result[feed] = n;
      console.log(`[feed-ingester] ${feed}: ${n} entries`);
    } catch (e) {
      result[feed] = `error: ${e.message}`;
      console.warn(`[feed-ingester] ${feed}:`, e.message);
    }
  }
  return result;
}

let timer = null;

/**
 * Call once from app.whenReady(), after blocklist.init().
 * @param {string} dir        writable directory (app.getPath('userData'))
 * @param {object} store      credential store; store.get('abuseipdb') is the key
 * @param {object} blocklist  blocklist module (inject, fetchText)
 */
function init(dir, store, blocklist) {
  cacheDir = dir;
  loadCache(blocklist);
  const run = () => ingest(blocklist, store.get('abuseipdb'), null).catch(() => {});
  run();
  timer = setInterval(run, REFRESH_MS);
  timer.unref?.();
}

module.exports = { init, ingest, FEEDS };

if (require.main === module) {
  const args   = process.argv.slice(2);
  const srcIdx = args.indexOf('--source');
  const dirIdx = args.indexOf('--cache-dir');
  cacheDir = dirIdx !== -1 ? args[dirIdx + 1]
           : (process.env.CACHE_DIR || path.join(os.homedir(), '.cyberguard-cache'));
  const blocklist = require('../blocklist');
  ingest(blocklist, process.env.ABUSEIPDB_KEY || null, srcIdx !== -1 ? [args[srcIdx + 1]] : null)
    .then(r => { console.log(r); console.log(blocklist.stats().feeds); })
    .catch(e => { console.error('[feed-ingester]', e.message); process.exit(1); });
}
