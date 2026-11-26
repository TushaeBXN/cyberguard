'use strict';

const { app, BrowserWindow, ipcMain, Menu, shell, dialog, session, screen } = require('electron');
const { execFileSync } = require('child_process');
const path    = require('path');
const fs      = require('fs');

// The Kerrigan server reads .env itself; the Electron side only needs the
// NETALERTX_* and ABUSEIPDB_* settings, so load just those (real env wins).
try {
  for (const line of fs.readFileSync(path.join(__dirname, '..', '.env'), 'utf8').split('\n')) {
    const m = line.match(/^\s*((?:NETALERTX|ABUSEIPDB)_[A-Z_]+)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
} catch { /* no .env — fine */ }
const si      = require('systeminformation');
const store   = require('./store');
const feeds   = require('./feeds');
const kerrigan = require('./kerrigan-bridge');
const range    = require('./range');
const blocklist = require('./blocklist');
const feedIngester = require('./threat-intel/feed-ingester');

// Real monitors
const connMonitor = require('./monitors/connections');
const authMonitor = require('./monitors/auth');
const portMonitor = require('./monitors/ports');
const netalertx   = require('./monitors/netalertx');

// Real scanners
const ipScanner   = require('./scanners/ip-reputation');
const fileScanner = require('./scanners/file-scan');
const breachCheck = require('./scanners/breach-check');
const urlCheck    = require('./scanners/url-check');

let mainWindow;
let statsInterval;
let monitorInterval;
let feedRefreshInterval;
let honeypotInterval;
let threatCount = 0;
let cachedFeeds = [];

// Dedup: don't flood the same threat within a short window
const recentThreatKeys = new Map(); // key → expiry timestamp
const THREAT_DEDUP_MS  = 5 * 60 * 1000; // 5 minutes

// ── Hardening helpers ─────────────────────────────────────────────────────────

/** Only http(s) URLs may be handed to the OS; blocks file:, smb:, custom schemes. */
function openExternalSafe(url) {
  try {
    const u = new URL(String(url));
    if (u.protocol === 'https:' || u.protocol === 'http:') return shell.openExternal(u.toString());
  } catch { /* fall through */ }
  console.warn('[security] Blocked openExternal for', String(url).slice(0, 100));
}

// NOTE: 'unsafe-inline'/'unsafe-eval' are still needed because the UI compiles JSX
// in the browser (Babel standalone) and Tailwind runs at runtime. Bundling with
// Vite lets you drop both - see README "Security roadmap". Everything else is locked.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://flagcdn.com",
  "connect-src 'self' https://ipapi.co",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
].join('; ');

function hardenSession() {
  const ses = session.defaultSession;
  ses.webRequest.onHeadersReceived((details, cb) => {
    cb({ responseHeaders: { ...details.responseHeaders, 'Content-Security-Policy': [CSP] } });
  });
  ses.setPermissionRequestHandler((_wc, _perm, cb) => cb(false)); // no camera/mic/geolocation/etc.
}

// ── Window ────────────────────────────────────────────────────────────────────

// ── Window position/size persistence ─────────────────────────────────────────
const windowStatePath = () => path.join(app.getPath('userData'), 'window-state.json');

function loadWindowState() {
  try {
    const s = JSON.parse(fs.readFileSync(windowStatePath(), 'utf8'));
    // Ignore a saved position on a display that's no longer connected.
    const visible = screen.getAllDisplays().some(d =>
      s.x >= d.bounds.x && s.x < d.bounds.x + d.bounds.width &&
      s.y >= d.bounds.y && s.y < d.bounds.y + d.bounds.height);
    return visible ? s : null;
  } catch { return null; }
}

function saveWindowState(win) {
  if (!win || win.isMaximized() || win.isMinimized()) return;
  try { fs.writeFileSync(windowStatePath(), JSON.stringify(win.getBounds())); } catch { /* non-fatal */ }
}

function createWindow() {
  const saved = loadWindowState();
  mainWindow = new BrowserWindow({
    width:    saved?.width  ?? 1280,
    height:   saved?.height ?? 820,
    x:        saved?.x,
    y:        saved?.y,
    minWidth: 1000,
    minHeight: 680,
    titleBarStyle: 'hiddenInset',
    trafficLightPosition: { x: 18, y: 20 },
    backgroundColor: '#f5f5f7',
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  // The UI is a local file; it never needs to open windows or navigate away.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    openExternalSafe(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith('file://')) { e.preventDefault(); openExternalSafe(url); }
  });
  mainWindow.webContents.on('will-attach-webview', (e) => e.preventDefault());

  mainWindow.loadFile(path.join(__dirname, 'index.html'));

  const persist = () => saveWindowState(mainWindow);
  mainWindow.on('moved', persist);
  mainWindow.on('resized', persist);

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    startMonitoring();
    refreshFeeds();
  });

  mainWindow.on('closed', () => {
    stopMonitoring();
    mainWindow = null;
  });

  buildMenu();
}

// ── Monitoring ────────────────────────────────────────────────────────────────

function startMonitoring() {
  // Live system stats every 2 s
  statsInterval = setInterval(async () => {
    try {
      const [load, mem, nets] = await Promise.all([
        si.currentLoad(),
        si.mem(),
        si.networkStats(),
      ]);
      const net = nets[0] || {};
      mainWindow?.webContents.send('stats-update', {
        cpu:        Math.round(load.currentLoad),
        ram:        Math.round((mem.used / mem.total) * 100),
        ramUsedGB:  +(mem.used  / 1e9).toFixed(1),
        ramTotalGB: +(mem.total / 1e9).toFixed(1),
        netInKB:    Math.round((net.rx_sec || 0) / 1024),
        netOutKB:   Math.round((net.tx_sec || 0) / 1024),
        timestamp:  Date.now(),
      });
    } catch (_) {}
  }, 2000);

  // Real threat detection every 30 s
  monitorInterval = setInterval(runMonitors, 30_000);
  runMonitors(); // also run immediately on start

  // Refresh intelligence feeds every 30 min
  feedRefreshInterval = setInterval(refreshFeeds, 30 * 60 * 1000);

  // Honeypot hit notifications — poll every 20s, alert on new hits
  let lastHoneypotTotal = 0;
  let lastHoneypotIds   = new Set();
  honeypotInterval = setInterval(async () => {
    try {
      const data = await kerrigan.get('/honeypot/counts');
      if (!data || data.error) return;
      const recent = data.recent || [];
      // Find hits we haven't seen before (by timestamp+ip combo)
      for (const hit of recent) {
        const id = `${hit.honeypot_type}|${hit.attacker_ip}|${hit.created_at}`;
        if (!lastHoneypotIds.has(id)) {
          lastHoneypotIds.add(id);
          if (lastHoneypotTotal > 0) {
            // Only notify after first poll so we don't spam on startup
            mainWindow?.webContents.send('honeypot-hit', {
              type:    hit.honeypot_type,
              ip:      hit.attacker_ip,
              payload: hit.payload || '',
              time:    hit.created_at,
            });
          }
        }
      }
      lastHoneypotTotal = data.total;
    } catch (_) {}
  }, 20_000);
}

function stopMonitoring() {
  clearInterval(statsInterval);
  clearInterval(monitorInterval);
  clearInterval(feedRefreshInterval);
  clearInterval(honeypotInterval);
}

// ── Real threat monitors ──────────────────────────────────────────────────────

async function runMonitors() {
  const [connResult, authResult, portResult] = await Promise.all([
    Promise.resolve().then(() => connMonitor.snapshot()),
    Promise.resolve().then(() => authMonitor.snapshot()),
    Promise.resolve().then(() => portMonitor.snapshot()),
  ]);

  // Push live data to UI
  if (connResult.connections.length > 0) {
    mainWindow?.webContents.send('connections-update', connResult.connections);
  }
  mainWindow?.webContents.send('ports-update', portResult.ports);

  // Live destinations on the C2/malware blocklist
  const blocklistThreats = [];
  for (const c of connResult.connections) {
    const hit = blocklist.check(c.dstIp);
    if (!hit.listed) continue;
    blocklistThreats.push({
      type:     'Blocklisted Destination',
      severity: hit.lists.includes('outbound') ? 'critical' : 'high',
      source:   c.dstIp,
      detail:   `${c.process} (PID ${c.pid}) → ${c.dstIp}:${c.dstPort} is on the ${hit.lists.join(' + ')} blocklist`,
    });
  }

  // Emit deduplicated threat events
  const allThreats = [
    ...connResult.threats,
    ...blocklistThreats,
    ...authResult.threats,
    ...portResult.threats,
  ];

  const now = Date.now();
  for (const [k, exp] of recentThreatKeys) {
    if (now > exp) recentThreatKeys.delete(k);
  }

  for (const t of allThreats) emitThreat(t, now);
}

// Deduplicate, number, send to the UI and log one threat. Also used by the NetAlertX monitor.
function emitThreat(t, now = Date.now()) {
  const key = `${t.type}|${t.source}`;
  if (recentThreatKeys.has(key)) return;
  recentThreatKeys.set(key, now + THREAT_DEDUP_MS);

  threatCount++;
  const event = {
    id:        Date.now() + Math.random(),
    count:     threatCount,
    type:      t.type,
    severity:  t.severity,
    source:    t.source,
    detail:    t.detail || '',
    blocked:   false,
    timestamp: new Date().toISOString(),
  };
  mainWindow?.webContents.send('threat-detected', event);
  logThreat(event);
}

// ── Threat history (append-only JSONL in userData, capped) ───────────────────
let threatLogPath = null;
const THREAT_LOG_MAX_BYTES = 2 * 1024 * 1024;
const THREAT_LOG_KEEP      = 2000;

function readThreatLines() {
  try { return fs.readFileSync(threatLogPath, 'utf8').split('\n').filter(Boolean); }
  catch { return []; }
}

function logThreat(event) {
  if (!threatLogPath) return;
  try {
    fs.appendFileSync(threatLogPath, JSON.stringify(event) + '\n', { mode: 0o600 });
    if (fs.statSync(threatLogPath).size > THREAT_LOG_MAX_BYTES) {
      fs.writeFileSync(threatLogPath, readThreatLines().slice(-THREAT_LOG_KEEP).join('\n') + '\n', { mode: 0o600 });
    }
  } catch { /* non-fatal */ }
}

function readThreatHistory(limit = 200) {
  const n = Math.min(Math.max(parseInt(limit, 10) || 200, 1), THREAT_LOG_KEEP);
  return readThreatLines().slice(-n)
    .map(l => { try { return JSON.parse(l); } catch { return null; } })
    .filter(Boolean).reverse();
}

// ── Intelligence feeds ────────────────────────────────────────────────────────

async function refreshFeeds() {
  try {
    console.log('[feeds] Fetching intelligence feeds…');
    cachedFeeds = await feeds.fetchAll();
    mainWindow?.webContents.send('feeds-updated', cachedFeeds);
    console.log(`[feeds] Got ${cachedFeeds.length} items`);
  } catch (e) {
    console.error('[feeds] Error:', e.message);
  }
}

// ── IPC: System stats ─────────────────────────────────────────────────────────

ipcMain.handle('get-system-stats', async () => {
  const [load, mem, disks, nets, cpu] = await Promise.all([
    si.currentLoad(), si.mem(), si.fsSize(), si.networkStats(), si.cpu(),
  ]);
  const disk = disks.find(d => d.mount === '/') || disks[0] || {};
  const net  = nets[0] || {};
  return {
    cpu:         Math.round(load.currentLoad),
    cpuModel:    cpu.brand || 'Processor',
    cpuCores:    cpu.cores  || 0,
    ram:         Math.round((mem.used / mem.total) * 100),
    ramUsedGB:   +(mem.used  / 1e9).toFixed(1),
    ramTotalGB:  +(mem.total / 1e9).toFixed(1),
    disk:        disk.size ? Math.round((disk.used / disk.size) * 100) : 0,
    diskUsedGB:  disk.used  ? Math.round(disk.used  / 1e9) : 0,
    diskTotalGB: disk.size  ? Math.round(disk.size  / 1e9) : 0,
    netInKB:     Math.round((net.rx_sec || 0) / 1024),
    netOutKB:    Math.round((net.tx_sec || 0) / 1024),
  };
});

// ── IPC: Security checks ──────────────────────────────────────────────────────

ipcMain.handle('get-security-checks', () => {
  const run = (file, args = []) => {
    try { return execFileSync(file, args, { timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); }
    catch { return ''; }
  };
  const ps = script => run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);
  const checks = [];

  if (process.platform === 'darwin') {
    const fw = run('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    checks.push({ id: 'firewall', name: 'Firewall', icon: 'firewall',
      status: fw.includes('enabled') ? 'pass' : 'fail',
      detail: fw.includes('enabled') ? 'Enabled — blocking unsolicited connections' : 'Disabled — your Mac is exposed to the network',
      fix: 'System Settings → Network → Firewall' });

    const fv = run('fdesetup', ['status']);
    checks.push({ id: 'filevault', name: 'FileVault Encryption', icon: 'lock',
      status: fv.includes('On') ? 'pass' : 'warn',
      detail: fv.includes('On') ? 'Disk encryption is active' : 'Disk is unencrypted — data is readable if the device is lost',
      fix: 'System Settings → Privacy & Security → FileVault' });

    const sip = run('csrutil', ['status']);
    checks.push({ id: 'sip', name: 'System Integrity Protection', icon: 'shield',
      status: sip.includes('enabled') ? 'pass' : 'warn',
      detail: sip.includes('enabled') ? 'SIP is protecting system files' : 'SIP is disabled — system files are modifiable',
      fix: 'Re-enable from macOS Recovery (hold Power on Apple Silicon)' });

    const gk = run('spctl', ['--status']);
    checks.push({ id: 'gatekeeper', name: 'Gatekeeper', icon: 'gatekeeper',
      status: gk.includes('enabled') ? 'pass' : 'warn',
      detail: gk.includes('enabled') ? 'Only verified apps are allowed' : 'Unverified apps can run freely',
      fix: 'System Settings → Privacy & Security' });

    const au = run('defaults', ['read', '/Library/Preferences/com.apple.SoftwareUpdate', 'AutomaticCheckEnabled']);
    checks.push({ id: 'updates', name: 'Automatic Updates', icon: 'refresh',
      status: au === '1' ? 'pass' : 'warn',
      detail: au === '1' ? 'macOS checks for security updates automatically' : 'Auto-updates are off — patches must be applied manually',
      fix: 'System Settings → General → Software Update' });

    const sl = run('defaults', ['read', 'com.apple.screensaver', 'idleTime']);
    const idle = parseInt(sl, 10) || 0;
    checks.push({ id: 'screenlock', name: 'Screen Lock', icon: 'screenlock',
      status: idle > 0 && idle <= 300 ? 'pass' : 'warn',
      detail: idle > 0 ? `Screen locks after ${Math.round(idle / 60)} min of inactivity` : 'Screen never locks automatically',
      fix: 'System Settings → Lock Screen' });

  } else if (process.platform === 'win32') {
    const fwStatus = ps('Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled');
    checks.push({ id: 'firewall', name: 'Windows Firewall', icon: 'firewall',
      status: fwStatus.includes('True') ? 'pass' : 'fail',
      detail: fwStatus.includes('True') ? 'Windows Firewall is active' : 'Firewall is OFF — enable it immediately',
      fix: 'Windows Security → Firewall & network protection' });

    const defStatus = ps('(Get-MpComputerStatus).RealTimeProtectionEnabled');
    checks.push({ id: 'defender', name: 'Windows Defender', icon: 'shield',
      status: defStatus.trim() === 'True' ? 'pass' : 'fail',
      detail: defStatus.trim() === 'True' ? 'Real-time protection is active' : 'Defender real-time protection is OFF',
      fix: 'Windows Security → Virus & threat protection' });

    const uacStatus = ps('(Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System).EnableLUA');
    checks.push({ id: 'uac', name: 'User Account Control', icon: 'lock',
      status: uacStatus.trim() === '1' ? 'pass' : 'warn',
      detail: uacStatus.trim() === '1' ? 'UAC is enabled' : 'UAC is disabled — malware can escalate privileges silently',
      fix: 'Control Panel → User Accounts → Change UAC settings' });

    const auStatus = ps('(Get-Service wuauserv).Status');
    checks.push({ id: 'updates', name: 'Windows Update Service', icon: 'refresh',
      status: auStatus.includes('Running') ? 'pass' : 'warn',
      detail: auStatus.includes('Running') ? 'Windows Update service is running' : 'Windows Update service is stopped',
      fix: 'Services → Windows Update → Start' });

    const bitlocker = ps("manage-bde -status C: | Select-String 'Protection Status'");
    checks.push({ id: 'bitlocker', name: 'BitLocker Encryption', icon: 'lock',
      status: bitlocker.includes('Protection On') ? 'pass' : 'warn',
      detail: bitlocker.includes('Protection On') ? 'Drive C: is encrypted with BitLocker' : 'Drive C: is not encrypted',
      fix: 'Control Panel → BitLocker Drive Encryption' });
  }

  return checks;
});

// ── IPC: Network devices ──────────────────────────────────────────────────────

ipcMain.handle('get-network-devices', () => {
  try {
    const raw = execFileSync('arp', ['-a'], { timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).toString();
    return raw.split('\n')
      .filter(l => l.includes('at') && !l.includes('incomplete') && !l.includes('(0.0.0.0)'))
      .map(l => {
        const m = l.match(/^(\S+)\s+\(([^)]+)\)\s+at\s+(\S+)/);
        if (!m) return null;
        return { hostname: m[1] === '?' ? 'Unknown Device' : m[1].replace(/\.$/, ''), ip: m[2], mac: m[3], status: 'online' };
      })
      .filter(Boolean)
      .slice(0, 25);
  } catch { return []; }
});

// ── IPC: Processes ────────────────────────────────────────────────────────────

ipcMain.handle('get-processes', async () => {
  const SUSPICIOUS = ['xmrig','miner','coinminer','cryptominer','keylogger','backdoor',
                      'netcat','ncat','reverse_shell','mimikatz','cobalt','empire','metasploit'];
  try {
    const { list } = await si.processes();
    return list.sort((a, b) => b.cpu - a.cpu).slice(0, 40).map(p => ({
      pid:  p.pid, name: p.name,
      cpu:  +p.cpu.toFixed(1), mem: +p.mem.toFixed(1), user: p.user || '—',
      suspicious: SUSPICIOUS.some(s => p.name.toLowerCase().includes(s)),
    }));
  } catch { return []; }
});

ipcMain.handle('kill-process', async (_, pid) => {
  // Validate in the main process: a compromised renderer must not be able to
  // kill arbitrary processes silently.
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid || pid === process.ppid) {
    return { ok: false, error: 'Refusing to kill that PID' };
  }
  let name = 'unknown';
  try {
    name = process.platform === 'win32'
      ? 'PID ' + pid
      : execFileSync('ps', ['-p', String(pid), '-o', 'comm='], { timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || 'unknown';
  } catch { return { ok: false, error: 'Process not found' }; }
  const { response } = await dialog.showMessageBox(mainWindow, {
    type: 'warning', buttons: ['Cancel', 'Terminate'], defaultId: 0, cancelId: 0,
    message: `Terminate ${name} (PID ${pid})?`,
    detail: 'This sends SIGTERM. Unsaved work in that process may be lost.',
  });
  if (response !== 1) return { ok: false, error: 'Cancelled' };
  try {
    process.kill(pid, 'SIGTERM');
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

// ── IPC: Live connections & ports ─────────────────────────────────────────────

ipcMain.handle('get-connections', () => {
  try { return connMonitor.snapshot().connections; }
  catch { return []; }
});

ipcMain.handle('get-ports', () => {
  try { return portMonitor.snapshot().ports; }
  catch { return []; }
});

// ── IPC: Intelligence feeds ───────────────────────────────────────────────────

ipcMain.handle('get-feeds', () => cachedFeeds);
ipcMain.handle('refresh-feeds', async () => { await refreshFeeds(); return cachedFeeds; });

// ── IPC: Threat history & blocklist ──────────────────────────────────────────

ipcMain.handle('get-threat-history', (_, limit) => readThreatHistory(limit));
ipcMain.handle('clear-threat-history', () => { try { fs.writeFileSync(threatLogPath, ''); } catch {} return true; });
ipcMain.handle('blocklist-stats', () => blocklist.stats());
ipcMain.handle('netalertx-status', () => netalertx.status());
ipcMain.handle('blocklist-check', (_, ip) => blocklist.check(String(ip || '')));

// ── IPC: Credentials ─────────────────────────────────────────────────────────

ipcMain.handle('cred-get-masked', () => store.getMasked());
ipcMain.handle('cred-configured', () => store.getConfiguredKeys());
ipcMain.handle('cred-set',    (_, key, value) => { store.set(key, value); return true; });
ipcMain.handle('cred-delete', (_, key)        => { store.delete(key); return true; });

// ── IPC: Test API connections ─────────────────────────────────────────────────

ipcMain.handle('cred-test', async (_, service) => {
  const key = store.get(service);
  if (!key) return { ok: false, msg: 'No API key configured' };
  try {
    if (service === 'virustotal') {
      const r = await fetchJSON('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', { 'x-apikey': key });
      return r.status === 200 ? { ok: true, msg: 'Connected' } : { ok: false, msg: `HTTP ${r.status}` };
    }
    if (service === 'abuseipdb') {
      const r = await fetchJSON('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90', { 'Key': key, 'Accept': 'application/json' });
      return r.status === 200 ? { ok: true, msg: 'Connected' } : { ok: false, msg: `HTTP ${r.status}` };
    }
    if (service === 'shodan') {
      const r = await fetchJSON(`https://api.shodan.io/api-info?key=${key}`, {});
      return r.status === 200 ? { ok: true, msg: 'Connected' } : { ok: false, msg: `HTTP ${r.status}` };
    }
    if (service === 'hibp') {
      return key.length >= 20 ? { ok: true, msg: 'Key saved (test with a scan)' } : { ok: false, msg: 'Key looks too short' };
    }
    if (service === 'safebrowsing') {
      return key.length >= 30 ? { ok: true, msg: 'Key saved' } : { ok: false, msg: 'Key looks too short' };
    }
    return { ok: false, msg: 'Unknown service' };
  } catch (e) {
    return { ok: false, msg: e.message };
  }
});

// ── IPC: Scanners ─────────────────────────────────────────────────────────────

ipcMain.handle('scan-ip', async (_, ip) => {
  const result = await ipScanner.checkIP(ip, {
    abuseipdb:  store.get('abuseipdb'),
    virustotal: store.get('virustotal'),
  });
  // Local blocklist needs no API key. Not being listed proves nothing, so it
  // only ever raises the verdict.
  const hit = blocklist.check(ip);
  result.blocklist = hit;
  if (hit.listed) {
    result.results = [...(result.results || []),
      { source: 'Local blocklist', ip, lists: hit.lists, verdict: 'malicious' }];
    result.verdict = 'malicious';
    result.summary = `${ip} is on the local ${hit.lists.join(' & ')} blocklist. ${result.summary || ''}`.trim();
  }
  return result;
});

ipcMain.handle('scan-url', async (_, url) => {
  return urlCheck.checkURL(url, {
    virustotal:   store.get('virustotal'),
    safebrowsing: store.get('safebrowsing'),
  });
});

ipcMain.handle('scan-file', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title:       'Select File to Scan',
    properties:  ['openFile'],
    buttonLabel: 'Scan with VirusTotal',
  });
  if (result.canceled || !result.filePaths.length) return { canceled: true };
  return fileScanner.scanFile(result.filePaths[0], store.get('virustotal'));
});

ipcMain.handle('check-email-breach', async (_, email) => {
  return breachCheck.checkEmail(email, store.get('hibp'));
});

ipcMain.handle('check-password-breach', async (_, password) => {
  return breachCheck.checkPassword(password);
});

// ── IPC: App info ─────────────────────────────────────────────────────────────

ipcMain.handle('get-version', () => app.getVersion());
ipcMain.handle('open-url', (_, url) => openExternalSafe(url));

// ── IPC: Practice Range (local, deliberately vulnerable target) ──────────────

ipcMain.handle('range-start',  () => range.start());
ipcMain.handle('range-stop',   () => range.stop());
ipcMain.handle('range-status', () => range.status());
ipcMain.handle('range-log',    () => range.log());
ipcMain.handle('range-scoreboard', () => range.scoreboard());

// ── Kerrigan DB IPC ───────────────────────────────────────────────────────────

// ── Real security tool IPC ────────────────────────────────────────────────────
ipcMain.handle('pentest-headers',  async (_, url) => { try { return await kerrigan.get(`/pentest/headers?url=${encodeURIComponent(url)}`); } catch(e) { return {error:e.message}; }});
ipcMain.handle('pentest-portscan', async (_, target, ports) => { try { return await kerrigan.post('/pentest/portscan', {target, ports}); } catch(e) { return {error:e.message}; }});
ipcMain.handle('pentest-ssl',      async (_, host, port) => { try { return await kerrigan.get(`/pentest/ssl?host=${encodeURIComponent(host)}&port=${encodeURIComponent(parseInt(port, 10) || 443)}`); } catch(e) { return {error:e.message}; }});
ipcMain.handle('pentest-ssh',      async () => { try { return await kerrigan.get('/pentest/ssh-audit'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('network-arp',      async () => { try { return await kerrigan.get('/network/arp'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('network-routes',   async () => { try { return await kerrigan.get('/network/routes'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('scan-cve',         async (_, q) => { try { return await kerrigan.get(`/scan/cve?q=${encodeURIComponent(q)}`); } catch(e) { return {error:e.message}; }});
ipcMain.handle('patcher-status',   async () => { try { return await kerrigan.get('/patcher/status'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('firewall-blocked', async () => { try { return await kerrigan.get('/firewall/blocked'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('firewall-unblock', async (_, ip) => {
  if (!/^[0-9.]+(\/[0-9]{1,2})?$/.test(String(ip))) return { error: 'invalid address' };
  try { return await kerrigan.del(`/firewall/blocked/${encodeURIComponent(ip)}`); } catch(e) { return {error:e.message}; }
});

// Detection pack (src/detections/) — threat rules, profiles, and live matches.
ipcMain.handle('detections-rules',   async ()      => { try { return await kerrigan.get('/detections/rules'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('detections-threats', async ()      => { try { return await kerrigan.get('/detections/threats'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('detections-matches', async (_, n)  => { try { return await kerrigan.get(`/detections/matches?limit=${n||50}`); } catch(e) { return {error:e.message}; }});
ipcMain.handle('detections-scan',    async (_, ev) => { try { return await kerrigan.post('/detections/scan', ev || {}); } catch(e) { return {error:e.message}; }});

// System hardening (src/hardening). The bridge's per-launch token authenticates these calls.
ipcMain.handle('hardening-scan',    async (_, opts = {}) => { try { return await kerrigan.post('/hardening/scan', opts); } catch(e) { return {error:e.message}; }});
ipcMain.handle('hardening-history', async ()             => { try { return await kerrigan.get('/hardening/history'); } catch(e) { return {error:e.message}; }});
ipcMain.handle('hardening-fix',     async (_, scanId, check) => { try { return await kerrigan.post('/hardening/fix', {scan_id: scanId, check}); } catch(e) { return {error:e.message}; }});

ipcMain.handle('honeypot-counts', async () => {
  try { return await kerrigan.get('/honeypot/counts'); }
  catch (e) { return { ssh: 0, web: 0, database: 0, total: 0, recent: [], error: e.message }; }
});

ipcMain.handle('db-memories', async (_, limit = 20, offset = 0) => {
  try {
    const r = await kerrigan.get(`/db/memories?limit=${parseInt(limit, 10) || 20}&offset=${parseInt(offset, 10) || 0}`);
    return r;
  } catch (e) { return { memories: [], total: 0, error: e.message }; }
});

ipcMain.handle('db-crashes', async (_, limit = 20) => {
  try {
    const r = await kerrigan.get(`/db/crashes?limit=${parseInt(limit, 10) || 20}`);
    return r;
  } catch (e) { return { crashes: [], error: e.message }; }
});

ipcMain.handle('db-sessions', async (_, limit = 10) => {
  try {
    const r = await kerrigan.get(`/db/sessions?limit=${parseInt(limit, 10) || 20}`);
    return r;
  } catch (e) { return { sessions: [], error: e.message }; }
});

// ── Kerrigan IPC ──────────────────────────────────────────────────────────────

ipcMain.handle('kerrigan-chat',   async (_, message, history, system_context) => kerrigan.chat(message, history, system_context));
ipcMain.handle('kerrigan-status', async ()                    => kerrigan.status());
ipcMain.handle('kerrigan-hunt',   async (_, targetPath)       => {
  // Goes through the bridge so the per-launch API token is attached.
  try { return await kerrigan.post('/hunt', { path: String(targetPath || '') }); }
  catch { return { error: 'Kerrigan offline' }; }
});
ipcMain.handle('check-for-updates', () => {
  if (app.isPackaged) {
    const { autoUpdater } = require('electron-updater');
    autoUpdater.checkForUpdates();
  }
  return app.getVersion();
});

// ── Fetch helper ──────────────────────────────────────────────────────────────

function fetchJSON(url, headers) {
  const https = require('https');
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve({ status: res.statusCode, body: d }));
    });
    req.setTimeout(8000, () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

// ── App lifecycle ─────────────────────────────────────────────────────────────

app.whenReady().then(() => {
  hardenSession();
  store.init(app.getPath('userData'));
  blocklist.init(app.getPath('userData'));
  feedIngester.init(app.getPath('userData'), store, blocklist);
  netalertx.start(t => emitThreat(t));
  threatLogPath = path.join(app.getPath('userData'), 'threat-history.jsonl');
  kerrigan.start();
  createWindow();

  if (app.isPackaged) {
    const { autoUpdater } = require('electron-updater');
    autoUpdater.checkForUpdatesAndNotify();
    autoUpdater.on('update-available',  () => mainWindow?.webContents.send('update-available'));
    autoUpdater.on('update-downloaded', () => mainWindow?.webContents.send('update-downloaded'));
  }
});

app.on('window-all-closed', () => {
  stopMonitoring();
  kerrigan.stop();
  range.stop();
  if (process.platform !== 'darwin') app.quit();
});

app.on('will-quit', () => { range.stop(); netalertx.stop(); });

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});

// ── Menu ──────────────────────────────────────────────────────────────────────

function buildMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'CyberGuard', submenu: [
      { label: 'About CyberGuard', role: 'about' },
      { type: 'separator' },
      { role: 'hide' }, { role: 'hideOthers' }, { role: 'unhide' },
      { type: 'separator' },
      { role: 'quit' },
    ]},
    { label: 'Edit', submenu: [
      { role: 'undo' }, { role: 'redo' },
      { type: 'separator' },
      { role: 'cut' }, { role: 'copy' }, { role: 'paste' },
      { role: 'pasteAndMatchStyle' },
      { role: 'delete' }, { role: 'selectAll' },
    ]},
    { label: 'View', submenu: [
      { role: 'reload' }, { role: 'toggleDevTools' },
      { type: 'separator' },
      { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' },
      { type: 'separator' }, { role: 'togglefullscreen' },
    ]},
    { label: 'Window', submenu: [
      { role: 'minimize' }, { role: 'zoom' }, { type: 'separator' }, { role: 'front' },
    ]},
  ]));
}
