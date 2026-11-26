/**
 * netalertx.js — LAN device watch via a local NetAlertX instance
 *
 * Polls NetAlertX's REST API (GET /devices, Bearer API_TOKEN) and raises threats for:
 *   • a device that was not on the network when monitoring started  (high, or low if trusted)
 *   • a device that was online and dropped off                       (medium — disconnect,
 *     ARP spoofing or takedown)
 *
 * Opt-in: it only starts when NETALERTX_TOKEN is set (NetAlertX → Settings → API_TOKEN).
 *   NETALERTX_HOST     default http://127.0.0.1:20212  (NetAlertX's GRAPHQL_PORT)
 *   NETALERTX_TOKEN    required
 *   NETALERTX_TRUSTED  comma-separated MACs that are expected on the network
 *   NETALERTX_POLL_MS  default 60000
 *
 * Boundary: the host must be loopback or a private (RFC 1918) IPv4 literal, so the
 * token and device list never leave this network.
 */

'use strict';

const http  = require('http');
const https = require('https');
const net   = require('net');

const HOST     = process.env.NETALERTX_HOST || 'http://127.0.0.1:20212';
const TOKEN    = process.env.NETALERTX_TOKEN || '';
const POLL_MS  = Math.max(parseInt(process.env.NETALERTX_POLL_MS || '60000', 10) || 60000, 10000);
const MAX_BODY = 5 * 1024 * 1024;

const normMac = m => String(m || '').trim().toUpperCase().replace(/-/g, ':');
const trusted = new Set((process.env.NETALERTX_TRUSTED || '').split(',').map(normMac).filter(Boolean));

function isLocalHost(hostname) {
  const h = String(hostname || '').replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1') return true;
  if (!net.isIPv4(h)) return false;
  const [a, b] = h.split('.').map(Number);
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function fetchJSON(url, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith('https:') ? https : http;
    const req = lib.get(url, { timeout: timeoutMs, headers: { Authorization: `Bearer ${TOKEN}`, Accept: 'application/json' } }, res => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      let body = '';
      res.setEncoding('utf8');
      res.on('data', d => { body += d; if (body.length > MAX_BODY) { req.destroy(); reject(new Error('response too large')); } });
      res.on('end', () => { try { resolve(JSON.parse(body)); } catch (e) { reject(new Error('bad JSON')); } });
    });
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
  });
}

// NetAlertX has used several field spellings across versions; accept them all.
function normalize(d) {
  const present = d.devPresentLastScan ?? d.dev_PresentLastScan ?? d.presentLastScan;
  const status  = String(d.devStatus || d.status || d.Status || '').toLowerCase();
  return {
    mac:    normMac(d.devMac || d.dev_MAC || d.mac || d.MAC),
    ip:     String(d.devLastIP || d.dev_LastIP || d.lastIP || d.ip || d.IP || ''),
    name:   String(d.devName || d.dev_Name || d.name || d.Name || '').trim() || 'Unknown',
    online: present !== undefined ? Number(present) === 1 : (status === 'online' || status === 'on-line'),
  };
}

// ── State ─────────────────────────────────────────────────────────────────────
const devices = new Map();  // mac → { ip, name, online, lastSeen }
let seeded  = false;
let timer   = null;
let onAlert = null;
let lastError = null;

function emit(severity, type, source, detail) {
  onAlert && onAlert({ type, severity, source, detail });
}

async function poll() {
  let list;
  try {
    const data = await fetchJSON(new URL('/devices', HOST).toString());
    list = Array.isArray(data) ? data : (data.devices || data.data || []);
    lastError = null;
  } catch (e) {
    lastError = e.message;   // NetAlertX down or token wrong — not a threat
    return;
  }

  const now = Date.now();
  for (const raw of list) {
    const d = normalize(raw);
    if (!d.mac) continue;
    const prev = devices.get(d.mac);
    devices.set(d.mac, { ip: d.ip, name: d.name, online: d.online, lastSeen: d.online ? now : (prev?.lastSeen || 0) });
    if (!seeded) continue;   // first poll is the baseline: record, don't alert

    if (!prev && d.online) {
      const ok = trusted.has(d.mac);
      emit(ok ? 'low' : 'high', 'New LAN Device', d.mac,
        `${d.name} (${d.mac}, ${d.ip || 'no IP'}) joined the network${ok ? ' — on the trusted list.' : ' and is not on the trusted list. Check it is yours.'}`);
    } else if (prev && prev.online && !d.online) {
      emit('medium', 'LAN Device Dropped', d.mac,
        `${d.name} (${d.mac}, ${d.ip || prev.ip}) went offline. Could be a normal disconnect, ARP spoofing or a takedown.`);
    }
  }
  seeded = true;
}

/** Start polling. Returns false (and does nothing) when not configured or the host isn't local. */
function start(alertFn) {
  if (!TOKEN) return false;
  let hostname;
  try { hostname = new URL(HOST).hostname; } catch { console.error('[NetAlertX] NETALERTX_HOST is not a URL'); return false; }
  if (!isLocalHost(hostname)) {
    console.error(`[NetAlertX] refused: ${hostname} is not loopback or a private IPv4 address.`);
    return false;
  }
  onAlert = alertFn;
  poll().catch(() => {});
  timer = setInterval(() => poll().catch(() => {}), POLL_MS);
  timer.unref?.();
  console.log(`[NetAlertX] polling ${HOST} every ${POLL_MS / 1000}s`);
  return true;
}

function stop() {
  if (timer) clearInterval(timer);
  timer = null; onAlert = null;
}

function status() {
  return {
    enabled: !!timer, host: HOST, error: lastError, baseline: seeded,
    devices: [...devices].map(([mac, d]) => ({ mac, ...d, trusted: trusted.has(mac) })),
  };
}

module.exports = { start, stop, status, _normalize: normalize, _isLocalHost: isLocalHost, _poll: poll };
