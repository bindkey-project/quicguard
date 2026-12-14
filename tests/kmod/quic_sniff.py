#!/usr/bin/env python3
"""Capture the tunnel traffic crossing the router and check that it is QUIC.

Usage (on the router VM, as root, started before the ping):
    quic_sniff.py COUNT TIMEOUT

Stops after COUNT tunnel packets (UDP port 443) or TIMEOUT seconds, prints one
line per packet like tcpdump (with the raw UDP payload in hex, for
quic_decrypt.py), then a final line "RESULT OK" or "RESULT FAIL".

Every tunnel packet must:
- start with a QUIC short header: first byte 0b01xxxxxx (RFC 9000 §17.3.1);
- carry one of our connection IDs right after it, in clear (it is not encrypted);
- never contain MARKER, the ping payload pattern: the payload is encrypted.
"""

import socket
import sys
import time

MARKER = b"QuicGuard!"  # sent with: ping -p 51756963477561726421
CIDS = (b"qgclient", b"qgserver")
QG_PORT = 443
ETH_P_IP = 0x0800
IPPROTO_UDP = 17


def check(payload):
    """Returns (ok, description) for one UDP payload."""
    if len(payload) < 1 + 8:
        return False, "too short for a QUIC short header"
    if payload[0] & 0xC0 != 0x40:
        return False, f"first byte {payload[0]:#04x} is not a short header"
    cid = payload[1:9]
    if cid not in CIDS:
        return False, f"unknown connection ID {cid.hex()}"
    if MARKER in payload:
        return False, "ping payload visible in clear"
    return True, f"QUIC short header, dcid={cid.decode()}"


def main():
    count = int(sys.argv[1])
    timeout = float(sys.argv[2])

    # Cooked packet socket: receives IPv4 packets without the Ethernet header.
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
    sock.settimeout(1.0)
    print("capture started", flush=True)

    seen = failed = 0
    end = time.monotonic() + timeout
    while seen < count and time.monotonic() < end:
        try:
            pkt, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        # A forwarded packet is seen twice: once arriving, once leaving. Keep arrivals.
        if addr[2] == socket.PACKET_OUTGOING:
            continue
        ihl = (pkt[0] & 0x0F) * 4
        if len(pkt) < ihl + 8 or pkt[9] != IPPROTO_UDP:
            continue
        sport = int.from_bytes(pkt[ihl:ihl + 2], "big")
        dport = int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
        if QG_PORT not in (sport, dport):
            continue

        payload = pkt[ihl + 8:]
        ok, what = check(payload)
        seen += 1
        failed += not ok
        src = socket.inet_ntoa(pkt[12:16])
        dst = socket.inet_ntoa(pkt[16:20])
        # The raw bytes go last, for quic_decrypt.py on the runner.
        print(f"{addr[0]} {src}:{sport} > {dst}:{dport} udp {len(payload)}: "
              f"{what}{'' if ok else '  <-- FAIL'} hex={payload.hex()}", flush=True)

    if seen < count:
        print(f"RESULT FAIL: {seen}/{count} tunnel packets seen", flush=True)
    elif failed:
        print(f"RESULT FAIL: {failed}/{seen} packets are not encrypted QUIC", flush=True)
    else:
        print(f"RESULT OK: {seen} tunnel packets, all encrypted QUIC", flush=True)


if __name__ == "__main__":
    main()
