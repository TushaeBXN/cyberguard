"""Hardening checks. Each entry is an async function returning a list of findings."""
from . import accounts, network, services, system, updates

CHECKS = {
    "network": network.scan,
    "accounts": accounts.scan,
    "services": services.scan,
    "updates": updates.scan,
    "firewall": system.scan_firewall,
    "encryption": system.scan_encryption,
}
