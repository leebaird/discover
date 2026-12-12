#!/usr/bin/env python3

# by Lee Baird (@discoverscripts)

"""Create targets.txt from every .txt file in the current directory.

Each file is one entry per line.
Blank lines and lines starting with '#' are ignored.
A trailing comment after whitespace and '#' is ignored.
A line containing '/' is a CIDR; any other line is an IP.
A CIDR with host bits is masked to the network address, and a note is printed.
Duplicate CIDRs and IPs are written once.
A CIDR that sits inside another CIDR is left out.
An IP that falls inside any remaining CIDR is left out.
The CIDRs and the remaining IPs are written together, sorted in numeric order.
A file that is not UTF-8 is skipped.
targets.txt itself is not read back in, and it is written as mode 644.
"""

import ipaddress
import re
import sys
from pathlib import Path

COMMENT = re.compile(r"\s+#")


def strip_comment(line):
    return COMMENT.split(line, maxsplit=1)[0].strip()


def load_file(path):
    addresses = []
    networks = []
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        print(f"{path.name}: skipped, file is not UTF-8.", file=sys.stderr)
        return addresses, networks

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = strip_comment(raw.strip())
        if not line or line.startswith("#"):
            continue
        if "/" in line:
            networks.append(parse_network(path.name, lineno, line))
            continue
        try:
            addresses.append(ipaddress.ip_address(line))
        except ValueError as exc:
            print(f"{path.name}:{lineno}: skipped invalid IP {line!r} ({exc})", file=sys.stderr)
    return addresses, [network for network in networks if network is not None]


def parse_network(name, lineno, line):
    try:
        return ipaddress.ip_network(line, strict=True)
    except ValueError as exc:
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            print(f"{name}:{lineno}: skipped invalid CIDR {line!r} ({exc})", file=sys.stderr)
            return None
        print(f"{name}:{lineno}: {line} has host bits set. Using {network}.", file=sys.stderr)
        return network


def collapse_networks(networks):
    kept = []
    for network in networks:
        covered = any(
            other.version == network.version and network != other and network.subnet_of(other)
            for other in networks
        )
        if covered:
            continue
        kept.append(network)
    return kept


def sort_key(item):
    if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return (item.version, int(item.network_address), item.prefixlen)
    return (item.version, int(item), item.max_prefixlen)


def main():
    print()
    directory = Path.cwd()
    out_path = directory / "targets.txt"
    sources = sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and path.suffix.lower() == ".txt" and path.resolve() != out_path.resolve()
    )

    addresses = []
    networks = []
    for path in sources:
        found_addresses, found_networks = load_file(path)
        addresses.extend(found_addresses)
        networks.extend(found_networks)

    unique_addresses = list(dict.fromkeys(addresses))
    unique_networks = list(dict.fromkeys(networks))
    kept_networks = collapse_networks(unique_networks)
    kept = [
        address
        for address in unique_addresses
        if not any(address in network for network in kept_networks)
    ]
    entries = sorted(kept_networks + kept, key=sort_key)
    duplicate_ips = len(addresses) - len(unique_addresses)
    duplicate_cidrs = len(networks) - len(unique_networks)
    nested = len(unique_networks) - len(kept_networks)
    covered = len(unique_addresses) - len(kept)

    out_path.write_text("".join(f"{entry}\n" for entry in entries), encoding="utf-8")
    out_path.chmod(0o644)
    print(f"Wrote {len(kept_networks)} CIDRs and {len(kept)} IPs to {out_path.name}.")
    print(f"{duplicate_ips} duplicate IPs and {duplicate_cidrs} duplicate CIDRs were removed.")
    print(f"{nested} CIDRs were already covered by a larger CIDR.")
    print(f"{covered} IPs were already covered in a CIDR.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
