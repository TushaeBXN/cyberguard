"""Listening TCP ports that are reachable from the network.

Ports bound only to loopback (127.0.0.1 / ::1) can't be reached from other
machines, so they are not flagged.
"""
from ._shell import OS, run, finding

RISKY_PORTS = {
    21: ("FTP — sends passwords in plain text", "high"),
    23: ("Telnet — sends everything in plain text", "high"),
    25: ("SMTP — possible open mail relay", "medium"),
    110: ("POP3 — unencrypted mail", "medium"),
    143: ("IMAP — unencrypted mail", "medium"),
    161: ("SNMP — weak community-string auth", "medium"),
    389: ("LDAP — unencrypted directory", "medium"),
    445: ("SMB file sharing", "medium"),
    512: ("rexec — unauthenticated remote exec", "high"),
    513: ("rlogin — insecure remote login", "high"),
    514: ("rsh — insecure remote shell", "high"),
    3306: ("MySQL", "medium"),
    5432: ("PostgreSQL", "medium"),
    5900: ("VNC / Screen Sharing", "medium"),
    6379: ("Redis — often has no password", "high"),
    11434: ("Ollama API — anyone on the network can use your models", "medium"),
    27017: ("MongoDB — often has no password", "high"),
}

# CyberGuard's own listeners: expected, never flagged.
OWN_PORTS = {2222: "SSH honeypot", 8080: "web honeypot", 3307: "DB honeypot",
             7432: "CyberGuard server", 8899: "Practice Range"}


def _is_loopback(addr: str) -> bool:
    addr = addr.strip("[]")
    return addr.startswith("127.") or addr in ("::1", "localhost") or addr.startswith("::ffff:127.")


def parse_listeners(output: str, os_name: str = OS) -> dict:
    """Return {port: exposed_to_network} from netstat (macOS) or ss (Linux) output."""
    ports = {}
    for line in output.splitlines():
        cols = line.split()
        if os_name == "darwin":
            # tcp4  0  0  127.0.0.1.7432  *.*  LISTEN
            if len(cols) < 6 or cols[-1] != "LISTEN":
                continue
            addr, _, port = cols[3].rpartition(".")
        else:
            # LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
            if len(cols) < 5 or cols[0] != "LISTEN":
                continue
            addr, _, port = cols[3].rpartition(":")
            addr = addr.split("%")[0]
        if not port.isdigit():
            continue
        p = int(port)
        ports[p] = ports.get(p, False) or not _is_loopback(addr)
    return ports


async def scan() -> list:
    if OS == "darwin":
        out = await run("netstat -an -p tcp")
    elif OS == "linux":
        out = await run("ss -tlnH")
    else:
        return [finding("network", "network_unsupported", "info", f"Port check not supported on {OS}")]

    listeners = parse_listeners(out)
    exposed = sorted(p for p, ext in listeners.items() if ext and p not in OWN_PORTS)
    findings = []
    for p in exposed:
        if p in RISKY_PORTS:
            label, sev = RISKY_PORTS[p]
            findings.append(finding("network", f"port_{p}_exposed", sev,
                                    f"Port {p} is open to the network: {label}", port=p))
    findings.append(finding(
        "network", "listening_ports", "info",
        f"{len(exposed)} port(s) reachable from the network"
        + (f": {', '.join(map(str, exposed))}" if exposed else ""),
        ports=exposed))
    return findings
