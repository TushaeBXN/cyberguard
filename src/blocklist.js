/**
 * blocklist.js — Local IP blocklist (bitwire-it/ipblocklist)
 *
 * Downloads aggregated blocklists (updated upstream every 2 h):
 *   • inbound.txt  — IPs known for scanning, brute-force, exploits (attack sources)
 *   • outbound.txt — C2 servers, botnet controllers, malware drop sites (bad destinations)
 *
 * No API key required. Lists are cached to disk so lookups work offline.
 * Source: https://github.com/bitwire-it/ipblocklist
 * Data licence: CC BY-NC-SA 4.0 (non-commercial) — check before shipping CyberGuard commercially.
 */

'use strict';

const https = require('https');
const fs    = require('fs');
const path  = require('path');

const LISTS = {
  inbound:  'https://raw.githubusercontent.com/bitwire-it/ipblocklist/main/inbound.txt',
  outbound: 'https://raw.githubusercontent.com/bitwire-it/ipblocklist/main/outbound.txt',
};

const REFRESH_MS    = 2 * 60 * 60 * 1000; // upstream updates every 2 h
const MAX_REDIRECTS = 3;
const MAX_BYTES     = 50 * 1024 * 1024;

let cacheDir = null;
// Per list: exact IPs in a Set, CIDR ranges as merged [start, end] pairs sorted by start
const db = {
  inbound:  { exact: new Set(), cidrs: [], updated: 0 },
  outbound: { exact: new Set(), cidrs: [], updated: 0 },
};

// ── IPv4 helpers ──────────────────────────────────────────────────────────────

function ipToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const o of p) {
    if (!/^\d{1,3}$/.test(o)) return null;
    const v = +o;
    if (v > 255) return null;
    n = (n * 256) + v;
  }
  return n;
}

// ── Parsing ───────────────────────────────────────────────────────────────────

function parseList(text) {
  const exact = new Set();
  const cidrs = [];
  for (const rawLine of text.split('\n')) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    if (line.includes('/')) {
      const [ip, bitsStr] = line.split('/');
      const base = ipToInt(ip);
      const bits = +bitsStr;
      if (base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) continue;
      const size = 2 ** (32 - bits);
      const start = Math.floor(base / size) * size;
      cidrs.push([start, start + size - 1]);
    } else if (ipToInt(line) !== null) {
      exact.add(line);
    }
  }
  cidrs.sort((a, b) => a[0] - b[0]);
  // Merge overlapping ranges so the binary search can't miss a covering range.
  const merged = [];
  for (const r of cidrs) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else merged.push([r[0], r[1]]);
  }
  return { exact, cidrs: merged };
}

// ── Download & cache ──────────────────────────────────────────────────────────

function download(url, timeoutMs = 30000, redirects = 0, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'CyberGuard/1.0', ...headers } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirects >= MAX_REDIRECTS) return reject(new Error('too many redirects'));
        const next = new URL(res.headers.location, url);
        if (next.protocol !== 'https:') return reject(new Error('refusing non-https redirect'));
        // Only follow redirects on the same host, so an API key header is never sent elsewhere.
        if (next.host !== new URL(url).host) return reject(new Error('refusing cross-host redirect'));
        return download(next.toString(), timeoutMs, redirects + 1, headers).then(resolve, reject);
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      let data = '';
      res.setEncoding('utf8');
      res.on('data', c => {
        data += c;
        if (data.length > MAX_BYTES) { req.destroy(); reject(new Error('list too large')); }
      });
      res.on('end', () => resolve(data));
    });
    req.setTimeout(timeoutMs, () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

const cachePath = name => path.join(cacheDir, `blocklist-${name}.txt`);

/** Load lists from disk cache (instant, offline-safe). */
function loadFromCache() {
  for (const name of Object.keys(LISTS)) {
    try {
      const file = cachePath(name);
      if (fs.existsSync(file)) {
        db[name] = { ...parseList(fs.readFileSync(file, 'utf8')), updated: fs.statSync(file).mtimeMs };
      }
    } catch (e) {
      console.warn(`[blocklist] cache load ${name}:`, e.message);
    }
  }
}

/** Download fresh copies of both lists and update the cache. */
async function refresh() {
  for (const [name, url] of Object.entries(LISTS)) {
    try {
      const text = await download(url);
      const parsed = parseList(text);
      // An empty or garbled download must not wipe a good cached list.
      if (parsed.exact.size === 0 && parsed.cidrs.length === 0) throw new Error('empty list');
      db[name] = { ...parsed, updated: Date.now() };
      const tmp = cachePath(name) + '.tmp';
      fs.writeFileSync(tmp, text);
      fs.renameSync(tmp, cachePath(name));
      console.log(`[blocklist] ${name}: ${db[name].exact.size} IPs + ${db[name].cidrs.length} ranges`);
    } catch (e) {
      console.warn(`[blocklist] refresh ${name}:`, e.message);
    }
  }
}

/**
 * Load the disk cache now, refresh in the background, then every 2 h.
 * @param {string} dir  writable directory (app.getPath('userData'))
 */
function init(dir) {
  cacheDir = dir;
  loadFromCache();
  refresh();
  setInterval(refresh, REFRESH_MS).unref?.();
}

// ── Lookup ────────────────────────────────────────────────────────────────────

// Extra feeds (AbuseIPDB, Emerging Threats …) merged in by threat-intel/feed-ingester.js.
// Kept apart from `db` so the 2-hourly bitwire refresh never wipes them.
const supplemental = {};   // feed → { list, exact, cidrs, updated }

/**
 * Add or replace an extra feed's entries for one list.
 * @returns {number} entries loaded (0 means the text held no usable IPs and was ignored)
 */
function inject(feed, listName, text, updated = Date.now()) {
  if (!db[listName]) throw new Error(`unknown list ${listName}`);
  const parsed = parseList(String(text || ''));
  const n = parsed.exact.size + parsed.cidrs.length;
  if (n > 0) supplemental[feed] = { list: listName, ...parsed, updated };
  return n;
}

function inRanges(cidrs, ipInt) {
  let lo = 0, hi = cidrs.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [start, end] = cidrs[mid];
    if (ipInt < start) hi = mid - 1;
    else if (ipInt > end) lo = mid + 1;
    else return true;
  }
  return false;
}

function inList(name, ip, ipInt) {
  const { exact, cidrs } = db[name];
  if (exact.has(ip) || inRanges(cidrs, ipInt)) return true;
  return Object.values(supplemental).some(s =>
    s.list === name && (s.exact.has(ip) || inRanges(s.cidrs, ipInt)));
}

/**
 * Check an IPv4 address against the blocklists.
 * @returns {{ listed: boolean, lists: string[] }}
 */
function check(ip) {
  const ipInt = ipToInt(ip);
  if (ipInt === null) return { listed: false, lists: [] };
  const lists = [];
  if (inList('outbound', ip, ipInt)) lists.push('outbound');
  if (inList('inbound', ip, ipInt)) lists.push('inbound');
  return { listed: lists.length > 0, lists };
}

function stats() {
  const out = Object.fromEntries(Object.entries(db).map(([k, v]) => [
    k, { ips: v.exact.size, ranges: v.cidrs.length, updated: v.updated },
  ]));
  out.feeds = Object.fromEntries(Object.entries(supplemental).map(([k, v]) => [
    k, { list: v.list, ips: v.exact.size, ranges: v.cidrs.length, updated: v.updated },
  ]));
  return out;
}

module.exports = { init, refresh, check, stats, inject, fetchText: download, _parseList: parseList };
