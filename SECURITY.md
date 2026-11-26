# Security Policy

CyberGuard is a personal learning project for monitoring and testing systems and
networks **you own or are explicitly authorized to test**.

## Reporting a vulnerability
Open a private security advisory on GitHub (Security → Advisories) rather than a
public issue.

## Scope & safe use
- Active-testing features (port scan, TLS check, header check) are restricted to
  the ranges in `CYBERGUARD_ALLOWED_TARGETS` (default: loopback + RFC-1918).
  Do **not** widen this to networks you are not authorized to test.
- Honeypots bind to loopback by default. Only expose them (`HONEYPOT_BIND=0.0.0.0`)
  on an isolated VM with no route to the rest of your network.
- The local AI/API server (`kerrigan_server.py`) requires a per-launch token set
  by the Electron app; it rejects unauthenticated requests and refuses non-local
  Host headers.

## Hardening status (Phase 1)
- [x] API token + Host allowlist on the FastAPI server
- [x] Target allowlist for active scans
- [x] `execFile` with argument arrays (no shell string interpolation)
- [x] Electron sandbox, CSP, blocked navigation/new windows, denied permissions
- [x] Credentials stored via OS keychain (`safeStorage`) with legacy migration
- [x] Confirmation dialog + PID validation before killing a process
- [x] CI: gitleaks, npm audit, pip-audit, CodeQL, Dependabot
- [ ] Bundle UI with Vite to drop `unsafe-inline`/`unsafe-eval` from CSP
- [ ] Code signing / notarization for released binaries
