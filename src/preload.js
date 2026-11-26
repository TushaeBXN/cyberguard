const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('cyberguard', {
  // System
  getSystemStats:    () => ipcRenderer.invoke('get-system-stats'),
  getSecurityChecks: () => ipcRenderer.invoke('get-security-checks'),
  getNetworkDevices: () => ipcRenderer.invoke('get-network-devices'),
  getProcesses:      () => ipcRenderer.invoke('get-processes'),
  killProcess:       (pid) => ipcRenderer.invoke('kill-process', pid),
  honeypotCounts:    () => ipcRenderer.invoke('honeypot-counts'),
  pentestHeaders:    (url) => ipcRenderer.invoke('pentest-headers', url),
  pentestPortscan:   (target, ports) => ipcRenderer.invoke('pentest-portscan', target, ports),
  pentestSsl:        (host, port) => ipcRenderer.invoke('pentest-ssl', host, port),
  pentestSsh:        () => ipcRenderer.invoke('pentest-ssh'),
  networkArp:        () => ipcRenderer.invoke('network-arp'),
  networkRoutes:     () => ipcRenderer.invoke('network-routes'),
  scanCve:           (q) => ipcRenderer.invoke('scan-cve', q),
  patcherStatus:     () => ipcRenderer.invoke('patcher-status'),

  // Detection pack (threat rules, profiles, live matches)
  detectionsRules:   ()   => ipcRenderer.invoke('detections-rules'),
  detectionsThreats: ()   => ipcRenderer.invoke('detections-threats'),
  detectionsMatches: (n)  => ipcRenderer.invoke('detections-matches', n),
  detectionsScan:    (ev) => ipcRenderer.invoke('detections-scan', ev),
  hardeningScan:     (opts) => ipcRenderer.invoke('hardening-scan', opts),
  hardeningHistory:  () => ipcRenderer.invoke('hardening-history'),
  hardeningFix:      (scanId, check) => ipcRenderer.invoke('hardening-fix', scanId, check),
  dbMemories:        (limit, offset) => ipcRenderer.invoke('db-memories', limit, offset),
  dbCrashes:         (limit) => ipcRenderer.invoke('db-crashes', limit),
  dbSessions:        (limit) => ipcRenderer.invoke('db-sessions', limit),
  getVersion:        () => ipcRenderer.invoke('get-version'),
  checkForUpdates:   () => ipcRenderer.invoke('check-for-updates'),
  openUrl:           (url) => ipcRenderer.invoke('open-url', url),

  // Live monitoring data
  getConnections: () => ipcRenderer.invoke('get-connections'),
  getPorts:       () => ipcRenderer.invoke('get-ports'),

  // Intelligence feeds
  getFeeds:     () => ipcRenderer.invoke('get-feeds'),
  refreshFeeds: () => ipcRenderer.invoke('refresh-feeds'),
  getThreatHistory:   (limit) => ipcRenderer.invoke('get-threat-history', limit),
  clearThreatHistory: ()      => ipcRenderer.invoke('clear-threat-history'),
  blocklistStats:     ()      => ipcRenderer.invoke('blocklist-stats'),
  netalertxStatus:    ()      => ipcRenderer.invoke('netalertx-status'),
  blocklistCheck:     (ip)    => ipcRenderer.invoke('blocklist-check', ip),
  firewallBlocked:    ()      => ipcRenderer.invoke('firewall-blocked'),
  firewallUnblock:    (ip)    => ipcRenderer.invoke('firewall-unblock', ip),

  // Practice Range
  rangeStart:  () => ipcRenderer.invoke('range-start'),
  rangeStop:   () => ipcRenderer.invoke('range-stop'),
  rangeStatus: () => ipcRenderer.invoke('range-status'),
  rangeLog:    () => ipcRenderer.invoke('range-log'),
  rangeScoreboard: () => ipcRenderer.invoke('range-scoreboard'),

  // Credentials (encrypted, local only)
  credGetMasked:  ()         => ipcRenderer.invoke('cred-get-masked'),
  credConfigured: ()         => ipcRenderer.invoke('cred-configured'),
  credSet:        (key, val) => ipcRenderer.invoke('cred-set', key, val),
  credDelete:     (key)      => ipcRenderer.invoke('cred-delete', key),
  credTest:       (service)  => ipcRenderer.invoke('cred-test', service),

  // Scanners (real — results from actual APIs)
  scanIP:             (ip)       => ipcRenderer.invoke('scan-ip', ip),
  scanURL:            (url)      => ipcRenderer.invoke('scan-url', url),
  scanFile:           ()         => ipcRenderer.invoke('scan-file'),
  checkEmailBreach:   (email)    => ipcRenderer.invoke('check-email-breach', email),
  checkPasswordBreach:(password) => ipcRenderer.invoke('check-password-breach', password),

  // Real-time push events from main process
  onStatsUpdate:       (cb) => ipcRenderer.on('stats-update',        (_, d) => cb(d)),
  onThreatDetected:    (cb) => ipcRenderer.on('threat-detected',     (_, d) => cb(d)),
  onFeedsUpdated:      (cb) => ipcRenderer.on('feeds-updated',       (_, d) => cb(d)),
  onConnectionsUpdate: (cb) => ipcRenderer.on('connections-update',  (_, d) => cb(d)),
  onPortsUpdate:       (cb) => ipcRenderer.on('ports-update',        (_, d) => cb(d)),
  onUpdateAvailable:   (cb) => ipcRenderer.on('update-available',    ()     => cb()),
  onUpdateDownloaded:  (cb) => ipcRenderer.on('update-downloaded',   ()     => cb()),
  onHoneypotHit:       (cb) => ipcRenderer.on('honeypot-hit',        (_, d) => cb(d)),

  off: (channel) => ipcRenderer.removeAllListeners(channel),

  // Kerrigan AI
  kerriganChat:   (msg, history, ctx) => ipcRenderer.invoke('kerrigan-chat', msg, history, ctx),
  kerriganStatus: ()             => ipcRenderer.invoke('kerrigan-status'),
  kerriganHunt:   (path)        => ipcRenderer.invoke('kerrigan-hunt', path),
});
