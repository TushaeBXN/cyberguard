"""Insecure network daemons that are running right now.

Uses the process list (readable without root on macOS and Linux) and matches
exact process names, so e.g. "harsh" never counts as "rsh".
"""
import os

from ._shell import OS, run, finding

# process name -> (service, severity, why)
INSECURE = {
    "telnetd": ("telnet", "critical", "sends everything, including passwords, in plain text"),
    "in.telnetd": ("telnet", "critical", "sends everything, including passwords, in plain text"),
    "rshd": ("rsh", "critical", "remote shell with no encryption"),
    "in.rshd": ("rsh", "critical", "remote shell with no encryption"),
    "rlogind": ("rlogin", "critical", "remote login with no encryption"),
    "in.rlogind": ("rlogin", "critical", "remote login with no encryption"),
    "rexecd": ("rexec", "critical", "remote command execution with no encryption"),
    "ftpd": ("ftp", "high", "sends passwords in plain text"),
    "vsftpd": ("vsftpd", "high", "FTP sends passwords in plain text"),
    "proftpd": ("proftpd", "high", "FTP sends passwords in plain text"),
    "tftpd": ("tftp", "high", "file transfer with no authentication at all"),
    "in.tftpd": ("tftp", "high", "file transfer with no authentication at all"),
    "snmpd": ("snmpd", "medium", "SNMP v1/v2 uses guessable community strings"),
    "rpcbind": ("rpcbind", "medium", "RPC portmapper widens the attack surface"),
    "nfsd": ("nfs", "medium", "can expose files to the network if misconfigured"),
}


async def scan() -> list:
    if OS not in ("darwin", "linux"):
        return [finding("services", "services_unsupported", "info", f"Service check not supported on {OS}")]
    out = await run("ps -axo comm=")
    running = {os.path.basename(line.strip().strip("[]")) for line in out.splitlines() if line.strip()}

    findings, seen = [], set()
    for proc in sorted(running & INSECURE.keys()):
        svc, sev, why = INSECURE[proc]
        if svc in seen:
            continue
        seen.add(svc)
        findings.append(finding("services", f"{svc}_running", sev,
                                f"Insecure service running: {svc} ({why})", service=svc))
    if not findings:
        findings.append(finding("services", "services_ok", "info", "No insecure network services running"))
    return findings
