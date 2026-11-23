"""Firewall and disk encryption."""
from pathlib import Path

from ._shell import OS, run, finding

SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


async def scan_firewall() -> list:
    if OS == "darwin":
        state = (await run(f"{SOCKETFILTERFW} --getglobalstate")).lower()
        if "disabled" in state or "state = 0" in state:
            out = [finding("firewall", "macos_firewall_off", "high", "The macOS firewall is off")]
        elif "enabled" in state:
            out = [finding("firewall", "macos_firewall_on", "info", "The macOS firewall is on")]
            stealth = (await run(f"{SOCKETFILTERFW} --getstealthmode")).lower()
            if "disabled" in stealth or "is off" in stealth:
                out.append(finding("firewall", "macos_stealth_off", "low",
                                   "Stealth mode is off (your Mac answers pings and port probes)"))
        else:
            out = [finding("firewall", "firewall_unknown", "medium", "Could not read the macOS firewall state")]
        return out

    if OS == "linux":
        # ufw/iptables status needs root; these two signals don't.
        try:
            if "ENABLED=yes" in Path("/etc/ufw/ufw.conf").read_text():
                return [finding("firewall", "ufw_on", "info", "UFW firewall is on")]
        except OSError:
            pass
        if (await run("systemctl is-active firewalld")).strip() == "active":
            return [finding("firewall", "firewalld_on", "info", "firewalld is running")]
        if Path("/usr/sbin/ufw").exists():
            return [finding("firewall", "ufw_off", "high", "UFW is installed but turned off")]
        return [finding("firewall", "firewall_unknown", "medium",
                        "No active firewall found (checked UFW and firewalld)")]

    return [finding("firewall", "firewall_unsupported", "info", f"Firewall check not supported on {OS}")]


async def scan_encryption() -> list:
    if OS == "darwin":
        status = await run("fdesetup status")
        if "FileVault is On" in status:
            return [finding("encryption", "filevault_on", "info", "FileVault disk encryption is on")]
        if "FileVault is Off" in status:
            return [finding("encryption", "filevault_off", "high",
                            "FileVault is off: anyone with the disk can read your files")]
        return [finding("encryption", "filevault_unknown", "medium", "Could not read FileVault status")]

    if OS == "linux":
        types = (await run("lsblk -rno TYPE")).split()
        if "crypt" in types:
            return [finding("encryption", "luks_on", "info", "Encrypted (LUKS) volumes found")]
        return [finding("encryption", "luks_not_found", "medium",
                        "No encrypted volumes found: the disk may be unencrypted")]

    return [finding("encryption", "encryption_unsupported", "info", f"Encryption check not supported on {OS}")]
