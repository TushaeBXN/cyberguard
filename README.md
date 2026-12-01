# CyberGuard AI

**Enterprise-grade AI security console for macOS — built by Brian Tushae Thomas**

A standalone Electron desktop app that combines real-time system monitoring, AI-powered threat analysis, vulnerability scanning, and digital forensics into a single elegant interface. Powered by [Kerrigan-Fantasma](https://github.com/TushaeBXN/kerrigan-fantasma) — a custom fine-tuned security AI.

---

## What It Does

The sidebar is grouped by what you're doing:

| Group | Page | What it does |
|---|---|---|
| Overview | **Dashboard** | Security score, urgent threats, next step, grouped detections, service health and quick checks |
| | **Threat Intel** | CISA KEV, recent critical NVD CVEs with EPSS scores, and security news in one feed |
| Protect | **Hardening** | Full scan of exposed ports, SSH, insecure services, updates, firewall and FileVault, plus instant quick checks; Kerrigan explains each issue; one-click fixes after confirmation; scheduled re-scans; Markdown report export |
| | **IDS / IPS** | Detections, honeypot events, protection status, pf block list with unblock, and the detection-pack rules with live matches |
| | **Lookup** | Check an IP (local blocklist + AbuseIPDB/VirusTotal), URL, file hash, email breach or password breach |
| Investigate | **Connections** | Live network connections with process attribution; destinations on the C2/malware blocklist raise a threat |
| | **Network Map** | Device discovery and open port mapping |
| | **Forensics** | Live process inspector with kill (confirmed) |
| | **CVE & Hunt** | NVD CVE search and Kerrigan's AI threat hunt over a folder |
| Test | **Pen Testing** | Port scan, HTTP headers, TLS and SSH audits (limited to `CYBERGUARD_ALLOWED_TARGETS`) |
| | **Practice Range** | Deliberately vulnerable local web app with challenges and a detection scoreboard |
| | **Crypto Audit** | PQC key status, certificates, weak password detection |
| AI | **AI Assistant** | Chat with Kerrigan about *this* machine using live telemetry |
| | **Auto-Patcher** | Training data, crash and session counts, and the opt-in background fuzzer |
| | **Settings** | API keys (Keychain), server feature status, updates, threat-history reset |

---|---|
| **Dashboard** | Live CPU, RAM, Net I/O, threat count, security check status |
| **Threat Intel** | CISA KEV, recent critical NVD CVEs with EPSS scores, and security news in one feed |
| **AI Assistant** | Chat with Kerrigan AI — answers questions about *your actual machine* using live telemetry |
| **AI Auto-Patcher** | Multi-agent fuzzing system (7 agents) — finds and patches vulnerabilities autonomously |
| **Packet Analysis** | Live network connection monitor with process attribution |
| **Hardening** | Scans ports open to the network, SSH settings, insecure services, pending updates, firewall and FileVault; Kerrigan explains each issue; one-click fixes with confirmation |
| **Vuln Scanner** | CVE scanning, IP reputation, URL checking, breach detection |
| **Penetration Testing** | SQL injection, XSS, brute force testing against local services |
| **Practice Range** | Deliberately vulnerable local web app with 8 attack challenges and a live detection log — no VM needed |
| **Crypto Audit** | PQC key status (ML-KEM-768, SLH-DSA), certificate tracking, weak password detection |
| **IDS / IPS** | Real-time threat detection, honeypot activity, adaptive defense rules |
| **Forensics** | Live process inspector with kill capability, threat attribution, distillation attack detection |
| **Network Map** | Device discovery, topology visualization, open port mapping |

---

## Screenshots

**Dashboard** — live CPU, RAM, threat count, and security checks running against a 2013 MacBook Pro on macOS Sequoia via OpenCore Legacy Patcher.

![Dashboard](screenshots/dashboard.png)

**AI Assistant** — Kerrigan answering about the actual machine using live telemetry (CPU%, RAM, top processes, open ports, active threats).

![AI Assistant](screenshots/ai-assistant.png)
![AI Assistant Thinking](screenshots/ai-assistant-thinking.png)

**AI Auto-Patcher** — 7-agent fuzzing system: 6,499 training examples, 2 crashes found, Overmind safety gate active.

![AI Auto-Patcher](screenshots/ai-auto-patcher.png)

**Vuln Scanner** — Live security checks (Firewall, FileVault, SIP, Gatekeeper) + NVD CVE database search + AI Threat Hunter.

![Vuln Scanner](screenshots/vuln-scanner.png)

**Crypto Audit** — Real SSH key scan from `~/.ssh/`, TLS/SSL checker, and Post-Quantum Cryptography status (ML-KEM-768, SLH-DSA via liboqs).

![Crypto Audit](screenshots/crypto-audit.png)

**Incident Report** — Auto-generated threat intelligence report for the first real attacker caught by the honeypot (176.65.148.253, Netherlands, 100% AbuseIPDB confidence).

![Incident Report](screenshots/incident-report.png)

---

## Live Threat Log

The honeypot has been live since June 29, 2026. Real attackers caught so far:

| Date | Attackers | Combined Reports |
|---|---|---|
| June 29, 2026 | 5 confirmed | 8,728 AbuseIPDB reports from 1,784 sources |

**[View full threat log →](incidents/THREAT_LOG.md)**

Full incident reports (DOCX) with attacker profiles, captured payloads, CVE mappings, and global attack timelines are in the [`incidents/`](incidents/) directory.

---

## Requirements

- macOS 10.15+
- Node.js 18+
- Python 3.9+
- A model backend for AI chat — **any** of: [Ollama](https://ollama.ai), LM Studio, vLLM, llama.cpp, or a hosted gateway (see [AI Integration](#ai-integration--bring-your-own-model))
- MySQL 8+ (for persistent memory — optional but recommended)
- [Kerrigan-Fantasma](https://github.com/TushaeBXN/kerrigan-fantasma) cloned to `~/Desktop/kerrigan-fantasma` — optional, only if you use it as the brain

---

## Installation

```bash
# 1. Clone the repo
git clone https://github.com/TushaeBXN/cyberguard.git
cd cyberguard

# 2. Install Node dependencies
npm install

# 3. Install Python dependencies
pip3 install -r requirements.txt

# 4. Set up a model — e.g. a local one via Ollama (or any backend; see AI Integration)
ollama pull llama3.1:8b
cp src/models.example.json src/models.json   # then edit to taste

# 5. Configure database (optional)
cp .env.example .env
# Edit .env with your MySQL credentials
```

---

## Configuration

Create a `.env` file in the project root:

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=cyberguard
DB_PASS=change_me_long_random
DB_NAME=kerrigan_db
```

The app runs fully without MySQL — it just won't persist conversations or memories to the database.

Set the path to your Kerrigan-Fantasma installation:

```bash
export KERRIGAN_PATH=~/Desktop/kerrigan-fantasma
```

Or it defaults to `~/Desktop/kerrigan-fantasma` automatically.

---

## Startup

Four terminals required for full operation:

```bash
# Terminal 1 — Ollama (AI engine)
ollama serve

# Terminal 2 — Kerrigan FastAPI server
cd ~/CyberGuardAI && python3 src/kerrigan_server.py

# Terminal 3 — SSH tunnel to Azure VM (keeps honeypot DB connected)
# Note: Azure sshd requires GatewayPorts yes in /etc/ssh/sshd_config (already configured)
ssh -i ~/Desktop/<your-key>.pem -R 3306:localhost:3306 -N azureuser@<YOUR_VM_IP>

# Terminal 4 — CyberGuard AI Electron app
cd ~/CyberGuardAI && npm start
```

**Azure VM honeypot** (separate SSH session — keeps internet-facing honeypots running):

```bash
ssh -i ~/Desktop/<your-key>.pem azureuser@<YOUR_VM_IP>
python3 ~/honeypot.py
```

The Azure VM (`<YOUR_VM_IP>`) runs honeypots exposed to the open internet on ports 2222 (SSH), 8080 (Web), and 3307 (fake MySQL). Hits tunnel back to `kerrigan_db` on the local machine via reverse SSH port forwarding, appear live in the IDS/IPS panel, and trigger toast notifications in the app.

Honeypots listen on `127.0.0.1` by default. On the VM (and only there), set `HONEYPOT_BIND=0.0.0.0` in its `.env` so they accept outside connections.

That's it. The app launches, starts all monitors, connects to Kerrigan, and begins real-time analysis automatically.

---

## Practice Range

A deliberately vulnerable web app ("Harbor Supply") for practising offense and defense without a VM or Docker. It is plain Python, standard library only.

Start it from the **Practice Range** panel, or on its own:

```bash
python3 src/range/target.py
```

Then attack `http://127.0.0.1:8899` with a browser, `curl`, or your own scripts.

| Challenge | Technique |
|---|---|
| Log in without a password | SQL injection (auth bypass) |
| Read a table you were never shown | SQL injection (UNION) |
| Make the search page run your script | Reflected XSS |
| Leave a script for the next visitor | Stored XSS |
| Read someone else's note | Broken access control (IDOR) |
| Escape the downloads folder | Path traversal |
| Guess the operator's password | Password guessing, no lockout |
| Become a user who cannot log in | Forged session cookie |

Each challenge has a flag that changes every run; a challenge is marked solved when its flag is sent back to you. The panel's **Detection log** shows what the target's detectors caught while you attacked, so every exercise has a defensive half: if an attack worked and nothing was logged, write the rule that would have caught it.

**Safety:** the target binds to `127.0.0.1` only and rejects other `Host` headers. Its database is in-memory SQLite and its "filesystem" is a Python dict, so the vulnerabilities are real but cannot reach real files or run commands. Everything resets on restart. Do not change the bind address or expose the port.

---

## System Hardening

The **Hardening** panel audits this machine and helps close what it finds (merged in from the old `ai-security-agent` repo).

| Check | What it looks at |
|---|---|
| Network | TCP ports reachable from other machines (loopback-only ports and CyberGuard's own honeypots are ignored) |
| Accounts | Effective `sshd` settings (root login, empty passwords, password login, X11), DSA host keys, the macOS root account |
| Services | Telnet, rsh/rlogin/rexec, FTP, TFTP, SNMP, rpcbind, NFS daemons |
| Updates | `softwareupdate`, Homebrew, apt/dnf |
| Firewall | macOS firewall + stealth mode; UFW / firewalld on Linux |
| Encryption | FileVault; LUKS on Linux |

How it stays safe:

- **Scans are read-only** and never use `sudo`.
- **Kerrigan only explains.** Every fix command is written in `src/hardening/fixes.py`; nothing the model or the UI says becomes a command.
- **Fixes run one at a time, after you confirm**, and the admin password goes to the macOS (or polkit) dialog, never to CyberGuard.
- **SSH changes are tested before they apply.** The config is backed up to `*.cyberguard.bak`, checked with `sshd -t`, and restored if sshd rejects it.
- Each fix re-runs its check to confirm it worked. History is kept in `~/.cyberguard/hardening.db`.
- Like every Kerrigan endpoint, scan and fix require the per-launch API token, so a web page in your browser or another program can't trigger them on `localhost:7432`.

Tests: `python3 tests/test_hardening.py`

---

## Optional features (off by default)

Everything that changes your firewall, sends data out, or burns CPU is opt-in. Set these in `.env` and restart; **Settings → Server features** shows what is on.

| Setting | What it turns on |
|---|---|
| `HONEYPOT_BIND=0.0.0.0` | Honeypots accept outside connections. Only on an isolated VM. |
| `HONEYPOT_EXTRA=1` | FTP (2121), SMTP (2525) and RDP (3389) honeypots, on the same bind address. |
| `CYBERGUARD_AUTOBLOCK=1` | Blocks honeypot attackers in macOS `pf`, plus a `/24` after 3 distinct attackers (`CYBERGUARD_SUBNET_THRESHOLD`, 0 to disable). Needs `sudo bash setup_pf.sh` once. Loopback, private, link-local and CGNAT addresses are never blocked; add more with `CYBERGUARD_NEVER_BLOCK`. |
| `ALERT_EMAIL` + `RESEND_API_KEY` | Email (via Resend) on the first hit from each new attacker IP. |
| `CYBERGUARD_FUZZER=1` | Kerrigan's EvolutionaryLoop fuzzer in the background (compiles and runs generated harnesses non-stop). |
| `NETALERTX_TOKEN` | LAN device watch: polls a local [NetAlertX](https://github.com/netalertx/NetAlertX) (`NETALERTX_HOST`, default `http://127.0.0.1:20212`) and raises a threat when an unknown device joins or a device drops off. The first poll is the baseline. List expected devices in `NETALERTX_TRUSTED`. The host must be loopback or a private IPv4 address. |

`setup_pf.sh` installs a root-owned helper (`/usr/local/libexec/cyberguard-pf`) that only accepts `add`/`delete` of a public IPv4 address or range (/16 or narrower) and `show`, a sudoers rule for that helper only, and a pf table appended after Apple's anchors (with a backup and a `pfctl -n` check). `sudo bash setup_pf.sh uninstall` removes it.

The IP blocklist (bitwire-it/ipblocklist, refreshed every 2 h, cached for offline use) is licensed CC BY-NC-SA 4.0 — non-commercial use only. It also merges two daily feeds: Emerging Threats compromised IPs (keyless) and, when an AbuseIPDB key is saved in Settings, the AbuseIPDB blacklist (free keys: top 10,000 IPs). Check both feeds' terms before shipping CyberGuard commercially.

Kerrigan's chat also draws on `src/data/ai_security_tools_corpus.jsonl`, a curated list of 54 open-source AI security tools (fuzzers, scanners, red-team and SOC tools). When a question touches one of their areas, the closest matches are added to its context.

---

## Quick Reference

| Task | Command |
|---|---|
| Start Ollama | `ollama serve` |
| Start app | `cd ~/cyberguard && npm start` |
| Build DMG installer | `npm run dist` |
| Check installed models | `ollama list` |
| Pull a new model | `ollama pull <model-name>` |
| View DB in GUI | Open Querious → kerrigan_db |

---

## Architecture

```
cyberguard/
├── incidents/               # Real attacker incident reports (DOCX)
├── src/
│   ├── main.js              # Electron main process — IPC handlers, monitors, system stats
│   ├── preload.js           # Secure IPC bridge (contextIsolation)
│   ├── index.html           # Full React UI (Babel standalone, no bundler)
│   ├── kerrigan-bridge.js   # HTTP client to Kerrigan FastAPI server
│   ├── kerrigan_server.py   # FastAPI backend — chat, hunt, DB endpoints
│   ├── feeds.js             # Threat intelligence feed aggregator
│   ├── store.js             # Encrypted local credential store
│   ├── range.js             # Starts/stops the Practice Range target
│   ├── hardening/           # System hardening: checks/, fixes.py (fixed fix table), agent.py
│   ├── range/
│   │   └── target.py        # Deliberately vulnerable practice app (127.0.0.1 only)
│   ├── data/
│   │   └── adaptive_defense.jsonl  # Attack rules written by AdaptiveDefense engine
│   ├── monitors/
│   │   ├── connections.js   # Live TCP/UDP connection monitor
│   │   ├── ports.js         # Open port scanner
│   │   └── auth.js          # Auth event monitor
│   ├── scanners/
│   │   ├── breach-check.js  # HaveIBeenPwned integration
│   │   ├── ip-reputation.js # IP reputation lookup
│   │   ├── url-check.js     # URL safety check
│   │   └── file-scan.js     # File hash scanning
│   └── vendor/
│       ├── react.min.js     # React 18 (UMD)
│       ├── react-dom.min.js # ReactDOM 18 (UMD)
│       ├── babel.min.js     # @babel/standalone v7 for JSX
│       └── cyberguard.css   # Hand-written utility CSS (no Tailwind runtime needed)
└── package.json
```

---

## AI Integration — bring your own model

CyberGuard AI is **model-agnostic**. [Kerrigan-Fantasma](https://github.com/TushaeBXN/kerrigan-fantasma)
is the default brain, but you can plug in **any** strong tool-calling model —
a local uncensored/abliterated model, a hosted frontier model, whatever you
prefer. The app just talks to whatever you configure.

- **Any backend**: anything OpenAI-compatible (Ollama, LM Studio, vLLM,
  llama.cpp server, text-generation-webui, LocalAI, OpenRouter, Groq, Together,
  DeepInfra, Fireworks …), native Ollama, or Anthropic. See
  [`src/providers.py`](src/providers.py).
- **Function calling**: the model can call built-in, read-only tools —
  `cve_lookup` (live NVD), `threat_pack_info` (loaded detection pack),
  `system_telemetry` (this machine's live snapshot). See
  [`src/ai_tools.py`](src/ai_tools.py). Dangerous actions (hardening fixes,
  process kill) stay behind the Electron-only gates and are **not** model-callable.
- **Fallback chain**: configure several providers; the first that answers wins,
  the rest are automatic fallbacks.
- **Live context**: every chat message includes your real-time CPU, RAM, open
  ports, active threats, and security checks — the model answers about *your machine*.
- **Memory / safety / PQC / adaptive defense**: unchanged (MySQL memory,
  Overmind output gate, liboqs PQC, `adaptive_defense.jsonl`).

### Configuring a model

Copy the template and edit it (it's gitignored, so your keys stay local):

```bash
cp src/models.example.json src/models.json
# edit src/models.json — delete the providers you don't use
```

Example — point everything at a local uncensored model served by Ollama:

```json
{ "providers": [
  { "name": "local", "kind": "openai",
    "base_url": "http://localhost:11434/v1", "api_key": "ollama",
    "model": "dolphin-llama3:8b", "supports_tools": true }
] }
```

Then check what's live (the server requires its token on every request):

```bash
curl -s -H "x-cyberguard-token: $CYBERGUARD_API_TOKEN" localhost:7432/models | python3 -m json.tool
```

### Choosing a model (tool calling matters most)

The assistant is only as useful as the model's **function calling**. Any model —
censored or uncensored/abliterated — works if it can emit tool calls, and you
choose what to run. Verify a model before relying on it:

```bash
python3 src/check_model.py --model hermes3:latest     # one Ollama model
python3 src/check_model.py                            # everything in models.json
```

It prints PASS only if the model actually called a tool *and* answered. Tested
passing with local Ollama models: `hermes3`, `llama3.1:8b`, and an abliterated
("heretic") LFM2.5 build. Many abliterated fine-tunes lose tool-calling ability;
if one fails, try another build of the same family or set `"supports_tools": false`
(chat works, tools are skipped).

With **no** config file, CyberGuard falls back to the legacy Magnitude→Ollama
chain from environment variables, so existing setups keep working unchanged.
Env knobs (`CYBERGUARD_MODELS_FILE`, `CYBERGUARD_TOOLS`, `CYBERGUARD_PERSONA`,
`OLLAMA_MODEL`, …) are documented in [`.env.example`](.env.example).

> A model's own content filtering is its own; CyberGuard doesn't add or remove
> any. Run only authorized testing against systems and networks you own.

---

## Database Schema (kerrigan_db)

| Table | Contents |
|---|---|
| `conversations` | Every chat message and reply with timestamps |
| `memories` | Q&A pairs stored for future context recall |
| `crashes` | Vulnerabilities found by the fuzzer |
| `sessions` | Fuzzing/training session records |
| `instruct_pairs` | Training data generated during use |
| `corpus_sources` | Data sources pulled for training |

All visible in the **AI Assistant → Memories / Crashes / Sessions** tabs inside the app.

---

## Security Notes

- All processing is local — no data leaves your machine
- `.env` is gitignored — never commit credentials
- Electron runs with `contextIsolation: true` and `nodeIntegration: false`
- Overmind safety gate blocks weaponized output on all AI paths
- For educational and authorized security research only — see [USE_POLICY.md](USE_POLICY.md)

---

## What's Real

Every module shows live data — nothing is hardcoded or faked:

| Module | Real Data Source |
|---|---|
| **Dashboard** | `systeminformation` npm package — live CPU, RAM, net I/O |
| **AI Assistant** | Ollama (`deepseek-coder:6.7b`) with live system telemetry injected per message |
| **AI Auto-Patcher** | Live counts from `kerrigan_db.crashes`, `sessions`, `data/stage4/` files |
| **Packet Analysis** | Live `netstat`/`lsof` connections with process attribution |
| **Vuln Scanner** | Real port scan (asyncio sockets) + NVD CVE API + Kerrigan file threat hunt |
| **Penetration Testing** | Real port scan, real HTTP header analysis, real TLS/SSL check via `openssl`, real SSH key audit |
| **Crypto Audit** | Real `~/.ssh/` key scan via `ssh-keygen -l`, real TLS check, live PQC status |
| **IDS / IPS** | Real asyncio honeypots on ports 2222/8080/3307 logging to `kerrigan_db.honeypot_events` |
| **Forensics** | Live process table via `psutil` with kill capability |
| **Network Map** | Real `arp -a` neighbor discovery + real `netstat -rn` routing table |

## Roadmap

- [ ] Switch default model to trained `kerrigan-fantasma` after RunPod training
- [ ] DMG installer with auto-updater
- [ ] AbuseIPDB API integration for automated attacker reputation scoring
- [ ] Compliance reporting (ISO 27001, NIST CSF, HIPAA, GDPR)
- [ ] Windows and Linux builds

---

## Built By

**Brian Tushae Thomas** — creator of [Kerrigan-Fantasma](https://github.com/TushaeBXN/kerrigan-fantasma), a custom Thought-Token Bifurcated Recurrent Transformer security AI.

---

## License

MIT — see [LICENSE](LICENSE) for details.
Use governed by [USE_POLICY.md](USE_POLICY.md).
