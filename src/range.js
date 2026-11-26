'use strict';
/**
 * Practice Range — starts and stops the deliberately vulnerable target
 * (src/range/target.py) as a local child process and reads its status.
 *
 * The target binds to 127.0.0.1 only. It is never started automatically:
 * the user starts it from the Practice Range panel, and it is stopped when
 * the app quits.
 */
const { spawn } = require('child_process');
const http      = require('http');
const path      = require('path');

const PORT   = 8899;
const URL    = `http://127.0.0.1:${PORT}`;
const SCRIPT = path.join(__dirname, 'range', 'target.py');

let child     = null;
let lastError = '';

function request(method, endpoint, timeoutMs = 1500) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: PORT, path: endpoint, method }, res => {
      let raw = '';
      res.on('data', c => { raw += c; });
      res.on('end', () => { try { resolve(JSON.parse(raw)); } catch (e) { reject(e); } });
    });
    req.setTimeout(timeoutMs, () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
    req.end();
  });
}

async function status() {
  try {
    return { ...(await request('GET', '/__range/status')), url: URL };
  } catch {
    return { running: false, url: URL, error: lastError };
  }
}

async function log() {
  try { return await request('GET', '/__range/log'); }
  catch { return { events: [] }; }
}

async function scoreboard() {
  try { return await request('GET', '/__range/scoreboard'); }
  catch { return { challenges: [], solved: 0, caught: 0, defense_score: 0 }; }
}

async function start() {
  if ((await status()).running) return status();
  lastError = '';
  child = spawn(process.platform === 'win32' ? 'python' : 'python3', [SCRIPT, '--port', String(PORT)], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stderr.on('data', d => { lastError = d.toString().trim().split('\n').pop(); });
  child.on('error', e => { lastError = `Could not start Python: ${e.message}`; child = null; });
  child.on('exit', () => { child = null; });

  // Wait up to ~5 s for the target to answer
  for (let i = 0; i < 25; i++) {
    await new Promise(r => setTimeout(r, 200));
    const s = await status();
    if (s.running) return s;
    if (!child) break;
  }
  return status();
}

async function stop() {
  if (child) { child.kill(); child = null; }
  // Also covers a target left running by an earlier session
  try { await request('POST', '/__range/shutdown'); } catch (_) {}
  return { running: false, url: URL };
}

module.exports = { start, stop, status, log, scoreboard, URL };
