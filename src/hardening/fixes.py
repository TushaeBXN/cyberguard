"""How to fix each finding.

Every command here is written in this file. Nothing the AI says and nothing
the UI sends ever becomes a command: the UI only names a finding, and the
server looks its fix up here from the finding it stored itself.

A fix is either
  {"kind": "auto",   "title", "command", "admin": bool, "warning"?}  — CyberGuard can run it
  {"kind": "manual", "title", "steps"}                                — the user does it
"""
import re
import shlex

from .checks._shell import OS
from .checks.system import SOCKETFILTERFW

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SSH_KEYS = {
    "ssh_root_login": "PermitRootLogin",
    "ssh_empty_passwords": "PermitEmptyPasswords",
    "ssh_password_auth": "PasswordAuthentication",
    "ssh_x11_forwarding": "X11Forwarding",
}
SSH_FILE_OK = re.compile(r"^/etc/ssh/(sshd_config|sshd_config\.d/[\w.-]+\.conf)$")

LINUX_UNITS = {"vsftpd": "vsftpd", "proftpd": "proftpd", "snmpd": "snmpd", "rpcbind": "rpcbind.socket rpcbind"}

MANUAL = {
    "filevault_off": ("Turn on FileVault",
                      "System Settings → Privacy & Security → FileVault → Turn On. Keep the recovery key somewhere safe and offline."),
    "macos_updates_available": ("Install macOS updates", "System Settings → General → Software Update."),
    "homebrew_outdated": ("Update Homebrew packages", "In Terminal: brew update && brew upgrade"),
    "linux_updates_available": ("Install package updates",
                                "In a terminal: sudo apt update && sudo apt upgrade   (Fedora/RHEL: sudo dnf upgrade)"),
    "root_account_enabled": ("Disable the root account",
                             "Directory Utility → Edit → Disable Root User. Or in Terminal: dsenableroot -d"),
    "ssh_dsa_host_key": ("Remove the DSA host key",
                         "In a terminal: sudo rm /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub, "
                         "then remove any HostKey line for it from /etc/ssh/sshd_config."),
    "luks_not_found": ("Encrypt the disk",
                       "Full-disk encryption is set up when Linux is installed. Back up, then reinstall with "
                       "\"Encrypt the new installation\" (LUKS) selected."),
    "firewall_unknown": ("Turn on a firewall",
                         "macOS: System Settings → Network → Firewall. Linux: sudo apt install ufw && sudo ufw enable"),
}


def _ssh_fix(f: dict):
    key, path = SSH_KEYS[f["check"]], f.get("file", "")
    if not SSH_FILE_OK.match(path):
        return None
    ci = "".join(f"[{c.upper()}{c.lower()}]" for c in key)  # BSD sed has no /I flag
    p = shlex.quote(path)
    reload = ("launchctl kickstart -k system/com.openssh.sshd 2>/dev/null || true" if OS == "darwin"
              else "systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true")
    command = (
        f"sed -i.cyberguard.bak -E 's/^([[:space:]]*){ci}[[:space:]].*/\\1{key} no/' {p}"
        # Never leave sshd with a config it can't read: test it, roll back if broken.
        f" && if /usr/sbin/sshd -t; then {reload}; else mv {p}.cyberguard.bak {p}; echo 'sshd rejected the change; restored'; exit 1; fi"
    )
    fix = {"kind": "auto", "title": f"Set {key} to no in {path}", "command": command, "admin": True,
           "backup": f"{path}.cyberguard.bak"}
    if f["check"] == "ssh_password_auth":
        fix["warning"] = ("SSH logins will need a key after this. If you log in to this machine over SSH "
                          "with a password, add your key first or you will be locked out.")
    return fix


def fix_for(f: dict):
    """The fix for a finding, or None if there is nothing to do."""
    check = f.get("check", "")
    if f.get("severity") == "info" or check.endswith("_unknown") or check.endswith("_unsupported"):
        return MANUAL.get(check) and {"kind": "manual", "title": MANUAL[check][0], "steps": MANUAL[check][1]}

    if check == "macos_firewall_off":
        return {"kind": "auto", "title": "Turn on the macOS firewall",
                "command": f"{SOCKETFILTERFW} --setglobalstate on", "admin": True}
    if check == "macos_stealth_off":
        return {"kind": "auto", "title": "Turn on stealth mode",
                "command": f"{SOCKETFILTERFW} --setstealthmode on", "admin": True}
    if check in SSH_KEYS:
        return _ssh_fix(f) or {"kind": "manual", "title": "Edit the SSH config",
                               "steps": f"Set {SSH_KEYS[check]} no in {f.get('file', '/etc/ssh/sshd_config')}."}
    if check == "ufw_off":
        return {"kind": "auto", "title": "Turn on UFW (block incoming, allow outgoing)",
                "command": "ufw default deny incoming && ufw default allow outgoing && ufw --force enable",
                "admin": True,
                "warning": "This blocks all incoming connections. If you reach this machine over SSH, "
                           "run 'sudo ufw allow OpenSSH' first or you will be cut off."}
    if check.endswith("_running"):
        svc = f.get("service", "")
        if OS == "linux" and svc in LINUX_UNITS:
            return {"kind": "auto", "title": f"Stop and disable {svc}",
                    "command": f"systemctl disable --now {LINUX_UNITS[svc]}", "admin": True}
        return {"kind": "manual", "title": f"Turn off {svc}",
                "steps": ("System Settings → General → Sharing, and turn off the matching service."
                          if OS == "darwin" else f"Find its unit with: systemctl list-units | grep {svc}, "
                                                 "then: sudo systemctl disable --now <unit>")}
    if check.startswith("port_") and "port" in f:
        port = int(f["port"])
        return {"kind": "manual", "title": f"Close port {port} or limit it to this machine",
                "steps": f"See what is listening: sudo lsof -nP -iTCP:{port} -sTCP:LISTEN. "
                         "Stop it if you don't need it, or set it to listen on 127.0.0.1 only."}
    if check in MANUAL:
        return {"kind": "manual", "title": MANUAL[check][0], "steps": MANUAL[check][1]}
    return None


def build_plan(findings: list) -> list:
    """Findings sorted most severe first, each with its fix attached."""
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 99))
    return [{**f, "fix": fix_for(f)} for f in ordered]
