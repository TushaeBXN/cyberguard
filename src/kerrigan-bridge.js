'use strict';
/**
 * Kerrigan bridge — spawns a Python FastAPI server wrapping kerrigan.py,
 * proxies chat requests to it from the Electron main process.
 *
 * The server runs on localhost:7432 and is killed when the app closes.
 * Falls back to "offline" mode if kerrigan-fantasma path isn't configured.
 */

const { spawn, execFileSync } = require('child_process');
const crypto    = require('crypto');
const http       = require('http');
const path       = require('path');
const fs         = require('fs');

// ── Config ────────────────────────────────────────────────────────────────────

const PORT         = 7432;
const KERRIGAN_DIR = process.env.KERRIGAN_PATH ||
                     path.join(require('os').homedir(), 'Desktop', 'kerrigan-fantasma');
const SERVER_SCRIPT = path.join(__dirname, 'kerrigan_server.py');

// Random per-launch secret shared only with the Python child process.
const API_TOKEN   = crypto.randomBytes(32).toString('hex');

let serverProcess = null;
let _ready        = false;

// ── Lifecycle ─────────────────────────────────────────────────────────────────

function start() {
  if (serverProcess) return;
  if (!fs.existsSync(KERRIGAN_DIR)) {
    console.warn('[Kerrigan] kerrigan-fantasma not found at', KERRIGAN_DIR);
    return;
  }

  // Kill any stale process holding our port
  try {
    const pids = execFileSync('lsof', ['-ti', `tcp:${PORT}`], { stdio: ['ignore', 'pipe', 'ignore'] })
      .toString().split('\n').map(s => parseInt(s, 10)).filter(n => Number.isInteger(n) && n > 1 && n !== process.pid);
    for (const pid of pids) { try { process.kill(pid, 'SIGKILL'); } catch (_) {} }
  } catch (_) { /* lsof exits non-zero when nothing is listening */ }

  serverProcess = spawn('python3', [SERVER_SCRIPT], {
    cwd:  KERRIGAN_DIR,
    env:  { ...process.env, KERRIGAN_PATH: KERRIGAN_DIR, CYBERGUARD_API_TOKEN: API_TOKEN },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  serverProcess.stdout.on('data', (d) => {
    const line = d.toString().trim();
    if (line.includes('CyberGuard AI server ready')) _ready = true;
    console.log('[Kerrigan]', line);
  });
  serverProcess.stderr.on('data', (d) => console.error('[Kerrigan]', d.toString().trim()));
  serverProcess.on('exit', (code) => {
    console.log('[Kerrigan] server exited', code);
    serverProcess = null;
    _ready = false;
  });
}

function stop() {
  if (serverProcess) { serverProcess.kill(); serverProcess = null; }
  _ready = false;
}

function isReady() { return _ready; }

// ── HTTP helpers ──────────────────────────────────────────────────────────────

function post(endpoint, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req  = http.request({
      hostname: '127.0.0.1',
      port:     PORT,
      path:     endpoint,
      method:   'POST',
      headers:  { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), 'X-CyberGuard-Token': API_TOKEN },
    }, (res) => {
      let raw = '';
      res.on('data', (c) => raw += c);
      res.on('end', () => {
        try { resolve(JSON.parse(raw)); }
        catch { resolve({ error: raw }); }
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function get(endpoint) {
  return new Promise((resolve, reject) => {
    http.get({ hostname: '127.0.0.1', port: PORT, path: endpoint, headers: { 'X-CyberGuard-Token': API_TOKEN } }, (res) => {
      let raw = '';
      res.on('data', (c) => raw += c);
      res.on('end', () => {
        try { resolve(JSON.parse(raw)); }
        catch { resolve({ error: raw }); }
      });
    }).on('error', reject);
  });
}

function del(endpoint) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: PORT, path: endpoint, method: 'DELETE',
                               headers: { 'X-CyberGuard-Token': API_TOKEN } }, (res) => {
      let raw = '';
      res.on('data', (c) => raw += c);
      res.on('end', () => {
        try { resolve(JSON.parse(raw)); }
        catch { resolve({ error: raw }); }
      });
    });
    req.on('error', reject);
    req.end();
  });
}

// ── Public API (called by ipcMain handlers) ───────────────────────────────────

async function chat(message, history = [], system_context = '') {
  if (!_ready) {
    return { reply: '[Kerrigan offline — server not running. Check KERRIGAN_PATH.]', blocked: false };
  }
  try {
    return await post('/chat', { message, history, system_context });
  } catch (e) {
    return { reply: `[Kerrigan error: ${e.message}]`, blocked: false };
  }
}

async function status() {
  try {
    const s = await get('/status');
    return { online: true, ...s };
  } catch {
    return { online: false };
  }
}

module.exports = { start, stop, isReady, chat, status, get, post, del };
