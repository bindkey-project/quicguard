#!/usr/bin/env python3
"""Decrypt the tunnel packets captured on the router with aioquic.

Usage (on the CI runner, after the ping):
    quic_decrypt.py SNIFF_LOG

Reads the "hex=" lines written by quic_sniff.py and hands every packet to
aioquic, a third-party QUIC implementation tested for interoperability against
the other QUIC stacks. aioquic derives the keys, removes header protection and
opens the AEAD with its own code: nothing here comes from QuicGuard. If aioquic
finds our pings inside, our packets are QUIC as other implementations read it.

Keys: kernel/conn.rs hard-codes the RFC 9001 Appendix A.1 Initial keys (client
keys for client -> server, server keys for server -> client) until the daemon
exists. aioquic derives the same ones from the RFC connection ID below.
Prints one line per packet and a final "RESULT OK" or "RESULT FAIL" (exit 1).
"""

import sys

from aioquic.buffer import Buffer
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import QuicProtocolVersion

RFC_DCID = bytes.fromhex("8394c8f03e515708")  # RFC 9001 Appendix A.1
CID_LEN = 8
MARKER = b"QuicGuard!"


def receiver(is_client):
    """aioquic endpoint that receives with the RFC 9001 A.1 keys of the peer."""
    pair = CryptoPair()
    pair.setup_initial(cid=RFC_DCID, is_client=is_client, version=QuicProtocolVersion.VERSION_1)
    return pair


# Packets to "qgserver" come from the client: the server side opens them, and back.
RECEIVERS = {b"qgserver": receiver(is_client=False), b"qgclient": receiver(is_client=True)}


def ip_packet(payload):
    """Frames (RFC 9000 §19, RFC 9221) -> HTTP datagram (RFC 9297, RFC 9484)."""
    buf = Buffer(data=payload)
    ftype = buf.pull_uint_var()
    while ftype in (0x00, 0x01):  # PADDING, PING
        ftype = buf.pull_uint_var()
    if ftype == 0x31:  # DATAGRAM with length
        data = buf.pull_bytes(buf.pull_uint_var())
    elif ftype == 0x30:  # DATAGRAM, up to the end of the packet
        data = buf.pull_bytes(buf.capacity - buf.tell())
    else:
        raise ValueError(f"frame type {ftype:#x} is not DATAGRAM")
    dgram = Buffer(data=data)
    qsid = dgram.pull_uint_var()
    context = dgram.pull_uint_var()
    if qsid != 0 or context != 0:
        raise ValueError(f"quarter stream ID {qsid}, context ID {context}")
    return data[dgram.tell():]


def describe_ip(ip):
    ihl = (ip[0] & 0x0F) * 4
    if len(ip) < ihl + 8 or ip[0] >> 4 != 4 or ip[9] != 1:
        raise ValueError("not an IPv4 ICMP packet")
    kind = {8: "echo request", 0: "echo reply"}.get(ip[ihl])
    if kind is None or MARKER not in ip:
        raise ValueError("not our ping")
    src = ".".join(map(str, ip[12:16]))
    dst = ".".join(map(str, ip[16:20]))
    return f"IPv4 {src} > {dst} ICMP {kind}, {len(ip)} bytes, payload has {MARKER.decode()!r}"


def main():
    expected = {cid: 0 for cid in RECEIVERS}  # next packet number, per direction
    ok = failed = 0
    with open(sys.argv[1]) as log:
        for line in log:
            if " hex=" not in line:
                continue
            pkt = bytes.fromhex(line.split(" hex=")[1].strip())
            try:
                if pkt[0] & 0xC0 != 0x40:
                    raise ValueError("not a QUIC short header")
                cid = pkt[1:1 + CID_LEN]
                if cid not in RECEIVERS:
                    raise ValueError(f"unknown connection ID {cid.hex()}")
                header, payload, pn = RECEIVERS[cid].decrypt_packet(
                    pkt, 1 + CID_LEN, expected[cid])
                if header[0] & 0x18:
                    raise ValueError("reserved bits not zero (RFC 9000 §17.3.1)")
                expected[cid] = max(expected[cid], pn + 1)
                what = describe_ip(ip_packet(payload))
                print(f"dcid={cid.decode()} pn={pn}: {what}")
                ok += 1
            except Exception as e:  # report every bad packet, then fail
                print(f"{len(pkt)} bytes: FAIL: {type(e).__name__}: {e}")
                failed += 1

    if ok and not failed:
        print(f"RESULT OK: {ok} packets decrypted by aioquic")
    else:
        print(f"RESULT FAIL: {ok} decrypted, {failed} failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
