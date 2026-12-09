#!/usr/bin/env python3
"""Send one ICMP echo request, wrapped in UDP, to a QuicGuard peer.

Usage: inner_ping.py OUTER_DST INNER_SRC INNER_DST
Stands in for the tunnel's send path until the module can transmit.
"""

import socket
import struct
import sys

PORT = 443

def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071) of an even-length buffer."""
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF

def main() -> None:
    outer_dst, inner_src, inner_dst = sys.argv[1:4]

    # ICMP echo request: type 8, code 0, checksum, id, sequence, payload
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x5147, 1) + b"qg-test!"
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]

    # IPv4 header: version 4 + IHL 5, TTL 64, protocol 1 (ICMP)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0,
        socket.inet_aton(inner_src), socket.inet_aton(inner_dst),
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(ip + icmp, (outer_dst, PORT))

if __name__ == "__main__":
    main()
