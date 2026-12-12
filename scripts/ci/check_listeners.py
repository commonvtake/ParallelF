#!/usr/bin/env python3
"""Threat model #24: with the whole platform running, nothing listens on a
wildcard address except what is meant to be reachable.

    sudo python3 scripts/ci/check_listeners.py

Lists every listening TCP and UDP socket (`ss -H -lntup`) and fails on a
wildcard listener (0.0.0.0, [::], *) that is not allowed below. Loopback
and bridge-address listeners are fine: the bridges have no route from the
LAN. Run it as root so `ss` can name the owning process.
"""

from __future__ import annotations

import re
import subprocess
import sys

# (protocol, port, process or "" for kernel sockets): why it may listen widely.
ALLOWED = {
    ("udp", 51820, ""): "WireGuard: the only service meant for the LAN (kernel socket)",
    ("udp", 67, "dnsmasq"): "libvirt DHCP for VM bridges (needs the wildcard to see broadcasts)",
    ("udp", 68, ""): "the host's own DHCP client",
    ("tcp", 22, "sshd"): "the CI runner's SSH daemon (host infrastructure, not ParallelF)",
}
ALLOWED_PROCESSES = {
    "systemd-resolve": "the host's stub resolver",
    "dhclient": "the host's DHCP client",
    "systemd-network": "the host's network manager (DHCP client)",
    "chronyd": "the host's time sync",
    "hv_kvp_daemon": "the CI VM's hypervisor integration",
    "python3": "the CI runner agent",
    "Runner.Worker": "the CI runner agent",
    "Runner.Listener": "the CI runner agent",
}


def main() -> None:
    out = subprocess.run(
        ["ss", "-H", "-lntup"], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    wildcard, unexpected = 0, []
    for line in out:
        fields = line.split()
        proto, local = fields[0], fields[4]
        process = re.search(r'users:\(\("([^"]+)"', line)
        name = process.group(1) if process else ""
        address, _, port_text = local.rpartition(":")
        address = address.split("%")[0]
        if address not in ("0.0.0.0", "[::]", "*", "[::ffff:0.0.0.0]"):
            continue
        wildcard += 1
        port = int(port_text)
        why = ALLOWED.get((proto, port, name)) or ALLOWED_PROCESSES.get(name)
        verdict = f"allowed: {why}" if why else "UNEXPECTED"
        print(f"  {proto:4} {local:24} {name or '(kernel)':18} {verdict}")
        if not why:
            unexpected.append(f"{proto} {local} {name or '(kernel)'}")
    if unexpected:
        print(f"\nFAIL  {len(unexpected)} unexpected wildcard listener(s): {unexpected}")
        sys.exit(1)
    print(f"\n{len(out)} listening sockets, {wildcard} on a wildcard address, all expected")


if __name__ == "__main__":
    main()
