"""SSH server settings, weak host keys, and the root account."""
import glob
from pathlib import Path

from ._shell import OS, run, finding

SSHD_CONFIG = Path("/etc/ssh/sshd_config")

# setting -> (bad value, check name, severity, description)
SSH_RULES = {
    "permitrootlogin": ("yes", "ssh_root_login", "critical", "SSH allows logging in as root"),
    "permitemptypasswords": ("yes", "ssh_empty_passwords", "critical", "SSH allows accounts with empty passwords"),
    "passwordauthentication": ("yes", "ssh_password_auth", "high", "SSH accepts passwords (open to password guessing)"),
    "x11forwarding": ("yes", "ssh_x11_forwarding", "low", "SSH X11 forwarding is on"),
}


def effective_sshd_settings(main: Path = SSHD_CONFIG) -> dict:
    """{setting: (value, file)} as sshd reads them: the first value found wins,
    Include files are read where the Include line is, and anything inside a
    Match block is skipped because it only applies to some connections."""
    settings = {}

    def read(path: Path):
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            return
        for line in lines:
            parts = line.split(None, 1)
            if not parts or parts[0].startswith("#"):
                continue
            key = parts[0].lower()
            val = parts[1].split("#")[0].strip() if len(parts) > 1 else ""
            if key == "match":
                return
            if key == "include":
                for pattern in val.split():
                    if not pattern.startswith("/"):
                        pattern = str(main.parent / pattern)
                    for inc in sorted(glob.glob(pattern)):
                        read(Path(inc))
                continue
            settings.setdefault(key, (val.lower(), str(path)))

    read(main)
    return settings


async def scan() -> list:
    findings = []

    if SSHD_CONFIG.exists():
        settings = effective_sshd_settings()
        for key, (bad, check, sev, desc) in SSH_RULES.items():
            val, path = settings.get(key, (None, None))
            if val == bad:
                findings.append(finding("accounts", check, sev, desc, setting=key, file=path))
        if not findings:
            findings.append(finding("accounts", "ssh_config_ok", "info", "SSH server settings look safe"))
        if Path("/etc/ssh/ssh_host_dsa_key").exists():
            findings.append(finding("accounts", "ssh_dsa_host_key", "medium",
                                    "A DSA SSH host key exists (DSA is obsolete and weak)"))
    else:
        findings.append(finding("accounts", "ssh_not_installed", "info", "No SSH server config found"))

    if OS == "darwin":
        # Root is disabled on macOS unless it has a password (ShadowHash authority).
        auth = await run("dscl . -read /Users/root AuthenticationAuthority 2>/dev/null")
        if "ShadowHash" in auth:
            findings.append(finding("accounts", "root_account_enabled", "high",
                                    "The macOS root account is enabled"))
    return findings
