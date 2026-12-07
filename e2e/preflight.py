#!/usr/bin/env python3
"""Refuse to run the Compose harness on a host whose own IPv4 networks overlap
the test subnets.

Docker creating a bridge network for a range the host is really attached to
takes the host's reachability to that range away: on 2026-12-07 the harness
briefly declared the home LAN 192.168.0.0/24, and the machine lost the router
until it was rebooted. The check reads the subnets from the Compose file and
the host's interfaces, and exits non-zero naming the overlap. It changes
nothing on the host.
"""

import ipaddress
import re
import subprocess
import sys

SUBNET = re.compile(r"^\s*-\s*subnet:\s*(\S+)", re.MULTILINE)
ADDRESS = re.compile(r"^\s*ipv4_address:\s*(\S+)", re.MULTILINE)


def compose_networks(text):
    """Every subnet of the Compose file, and the networks of its fixed addresses."""
    subnets = {ipaddress.ip_network(match.group(1)) for match in SUBNET.finditer(text)}
    addresses = [ipaddress.ip_address(match.group(1)) for match in ADDRESS.finditer(text)]
    return subnets, addresses


def host_networks():
    """The IPv4 networks the host is attached to, from its interfaces."""
    try:
        output = subprocess.run(["ifconfig"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot list the host interfaces: {error}") from error
    networks = []
    interface = ""
    for line in output.splitlines():
        if re.match(r"^[a-z0-9.()]+:", line):
            interface = line.split(":")[0]
        match = re.match(r"^\s*inet (\S+) netmask (0x[0-9a-fA-F]+)", line)
        if match and interface != "lo0":
            address = ipaddress.ip_address(match.group(1))
            mask = ipaddress.ip_address(int(match.group(2), 16))
            networks.append((interface, ipaddress.ip_network(f"{address}/{mask}", strict=False)))
    return networks


def overlaps(compose_text, hosts):
    subnets, addresses = compose_networks(compose_text)
    found = []
    for interface, network in hosts:
        if any(network.overlaps(subnet) for subnet in subnets) or any(
            address in network for address in addresses
        ):
            found.append((interface, network))
    return found


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} COMPOSE_FILE")
    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            compose_text = source.read()
    except OSError as error:
        raise SystemExit(f"cannot read {sys.argv[1]}: {error}") from error
    found = overlaps(compose_text, host_networks())
    if not found:
        return
    print(
        "REFUSING to start: the Compose test networks overlap this host's own networks",
        file=sys.stderr,
    )
    for interface, network in found:
        print(f"  {interface}: {network}", file=sys.stderr)
    print(
        "Docker would take the host's reachability to that range away. "
        "Run the harness on a machine that is not attached to these networks, "
        "or change the test subnets in the Compose file.",
        file=sys.stderr,
    )
    raise SystemExit(1)


if __name__ == "__main__":
    main()
