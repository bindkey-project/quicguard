#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ask the quicguard module for its netlink interface version (GET_INFO).

Usage: nl_get_info.py
The numbers must match kernel/qg_netlink.h.
"""

import os
import socket
import struct
import sys

# From linux/netlink.h and linux/genetlink.h
NETLINK_GENERIC = 16
NLM_F_REQUEST = 1
NLMSG_ERROR = 2
GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2

# From kernel/qg_netlink.h
QG_GENL_NAME = "quicguard"
QG_GENL_VERSION = 1
QG_CMD_GET_INFO = 1
QG_ATTR_VERSION = 1

NLMSG_HDR = struct.Struct("=IHHII")  # length, type, flags, sequence, port
GENL_HDR = struct.Struct("=BBH")  # command, version, reserved
ATTR_HDR = struct.Struct("=HH")  # length, type


def align4(length):
    """Round up to a multiple of 4, as netlink does for attributes."""
    return (length + 3) & ~3


def build_attr(attr_type, value):
    """Build one attribute: header, value, padding."""
    length = ATTR_HDR.size + len(value)
    return ATTR_HDR.pack(length, attr_type) + value + bytes(align4(length) - length)


def parse_attrs(data):
    """Return the attributes as a {type: value} dictionary."""
    attrs = {}
    while len(data) >= ATTR_HDR.size:
        length, attr_type = ATTR_HDR.unpack_from(data)
        if length < ATTR_HDR.size:
            break
        attrs[attr_type] = data[ATTR_HDR.size : length]
        data = data[align4(length) :]
    return attrs


def request(sock, family_id, command, attrs=b""):
    """Send one command and return the attributes of the reply."""
    length = NLMSG_HDR.size + GENL_HDR.size + len(attrs)
    message = NLMSG_HDR.pack(length, family_id, NLM_F_REQUEST, 1, 0)
    message += GENL_HDR.pack(command, 1, 0) + attrs
    sock.send(message)

    reply = sock.recv(65536)
    length, msg_type, _flags, _seq, _port = NLMSG_HDR.unpack_from(reply)
    if msg_type == NLMSG_ERROR:
        (error,) = struct.unpack_from("=i", reply, NLMSG_HDR.size)
        raise OSError(-error, os.strerror(-error))
    return parse_attrs(reply[NLMSG_HDR.size + GENL_HDR.size : length])


def main():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as sock:
        sock.settimeout(5)
        sock.bind((0, 0))

        # 1. Ask the directory (nlctrl) for the ID of our family
        name = build_attr(CTRL_ATTR_FAMILY_NAME, QG_GENL_NAME.encode() + b"\0")
        attrs = request(sock, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, name)
        (family_id,) = struct.unpack("=H", attrs[CTRL_ATTR_FAMILY_ID])
        print(f"family {QG_GENL_NAME}: id {family_id}")

        # 2. Send GET_INFO to that ID
        attrs = request(sock, family_id, QG_CMD_GET_INFO)
        (version,) = struct.unpack("=I", attrs[QG_ATTR_VERSION])
        print(f"interface version: {version}")

    if version != QG_GENL_VERSION:
        sys.exit(f"RESULT FAIL: expected version {QG_GENL_VERSION}")
    print("RESULT OK: GET_INFO answered")


if __name__ == "__main__":
    main()
