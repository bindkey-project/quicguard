/* SPDX-License-Identifier: GPL-2.0 */

#ifndef QG_GLUE_H
#define QG_GLUE_H

#include <linux/types.h>

struct net_device;
struct socket;

int qg_netdev_create(u32 peer_ip, u16 peer_port, struct net_device **out);
void qg_netdev_destroy(struct net_device *dev);
int qg_udp_create(u16 port, struct net_device *dev, struct socket **out);
void qg_udp_destroy(struct socket *sock);

#endif
