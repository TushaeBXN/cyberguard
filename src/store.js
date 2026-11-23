/**
 * Encrypted credential store.
 * Uses AES-256-GCM keyed from the machine's hardware UUID.
 * Credentials are stored in ~/.config/CyberGuard/credentials.enc
 * They never leave the local machine.
 */

const crypto  = require('crypto');
const fs      = require('fs');
const path    = require('path');
const { execFileSync } = require('child_process');

const ALGO = 'aes-256-gcm';

let safeStorage = null;
try { ({ safeStorage } = require('electron')); } catch { /* running outside Electron */ }
function safeStorageAvailable() {
  try { return !!safeStorage && safeStorage.isEncryptionAvailable(); } catch { return false; }
}

// ── Machine-unique key ────────────────────────────────────────────────────────

function getMachineId() {
  try {
    if (process.platform === 'darwin') {
      const out = execFileSync('ioreg', ['-d2', '-c', 'IOPlatformExpertDevice'], { timeout: 3000 }).toString();
      return out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/)?.[1] || 'fallback';
    }
    if (process.platform === 'win32') {
      const out = execFileSync('wmic', ['csproduct', 'get', 'uuid'], { timeout: 3000 }).toString();
      return out.match(/[0-9A-F-]{36}/i)?.[0] || 'fallback';
    }
    // Linux
    return fs.readFileSync('/etc/machine-id', 'utf8').trim();
  } catch {
    return 'cyberguard-fallback-machine-id';
  }
}

function deriveKey() {
  return crypto.createHash('sha256')
    .update(getMachineId() + ':cyberguard-v1')
    .digest();                               // 32 bytes → AES-256
}

// ── Encrypt / Decrypt ─────────────────────────────────────────────────────────

function encrypt(plaintext) {
  const iv  = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(ALGO, deriveKey(), iv);
  const body   = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag    = cipher.getAuthTag();
  return JSON.stringify({
    v:    1,
    iv:   iv.toString('hex'),
    tag:  tag.toString('hex'),
    data: body.toString('hex'),
  });
}

function decrypt(json) {
  const { iv, tag, data } = JSON.parse(json);
  const decipher = crypto.createDecipheriv(ALGO, deriveKey(), Buffer.from(iv, 'hex'));
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  return decipher.update(Buffer.from(data, 'hex')) + decipher.final('utf8');
}

// ── Store class ───────────────────────────────────────────────────────────────

class CredentialStore {
  constructor() {
    this._path = null;
    this._data = {};
  }

  /** Call once after app.getPath('userData') is available */
  init(userDataPath) {
    this._path = path.join(userDataPath, 'credentials.enc');
    this._load();
  }

  _load() {
    try {
      if (fs.existsSync(this._path)) {
        const raw = fs.readFileSync(this._path, 'utf8');
        if (raw.trimStart().startsWith('{')) {
          // Legacy v1 file (key derived from machine ID, which any local process
          // can recompute). Read it once, then re-save under the OS keychain.
          this._data = JSON.parse(decrypt(raw));
          if (safeStorageAvailable()) this._save();
        } else {
          this._data = JSON.parse(safeStorage.decryptString(Buffer.from(raw, 'base64')));
        }
      }
    } catch (e) {
      console.warn('[store] Could not decrypt credentials (first run or key change):', e.message);
      this._data = {};
    }
  }

  _save() {
    try {
      const json = JSON.stringify(this._data);
      if (safeStorageAvailable()) {
        // macOS Keychain / Windows DPAPI / Linux libsecret
        fs.writeFileSync(this._path, safeStorage.encryptString(json).toString('base64'), { mode: 0o600 });
      } else {
        console.warn('[store] OS keychain unavailable - using legacy machine-ID encryption');
        fs.writeFileSync(this._path, encrypt(json), { mode: 0o600 });
      }
    } catch (e) {
      console.error('[store] Save error:', e.message);
    }
  }

  /** Get raw value (only used inside main process for API calls) */
  get(key) { return this._data[key] || null; }

  /** Set and persist */
  set(key, value) { this._data[key] = value; this._save(); }

  /** Delete one key */
  delete(key) { delete this._data[key]; this._save(); }

  /** Return masked map safe to send to renderer */
  getMasked() {
    const out = {};
    for (const [k, v] of Object.entries(this._data)) {
      out[k] = v ? ('•'.repeat(Math.max(0, v.length - 4)) + v.slice(-4)) : '';
    }
    return out;
  }

  /** Which keys have values set */
  getConfiguredKeys() {
    return Object.keys(this._data).filter(k => !!this._data[k]);
  }
}

module.exports = new CredentialStore();
