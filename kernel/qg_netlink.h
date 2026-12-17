/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Generic netlink interface between the QuicGuard module and userspace.
 *
 * Numbers are part of the interface: never reorder or reuse them, only add
 * new ones at the end of each enum.
 */
#ifndef QG_NETLINK_H
#define QG_NETLINK_H

#define QG_GENL_NAME	"quicguard"
#define QG_GENL_VERSION	1

/* Commands: what userspace asks for. */
enum qg_cmd {
	QG_CMD_UNSPEC,
	QG_CMD_GET_INFO,	/* reply: QG_ATTR_VERSION */

	__QG_CMD_MAX,
};
#define QG_CMD_MAX	(__QG_CMD_MAX - 1)

/* Attributes: the data carried by a message. */
enum qg_attr {
	QG_ATTR_UNSPEC,
	QG_ATTR_VERSION,	/* u32: QG_GENL_VERSION */

	__QG_ATTR_MAX,
};
#define QG_ATTR_MAX	(__QG_ATTR_MAX - 1)

#endif /* QG_NETLINK_H */
