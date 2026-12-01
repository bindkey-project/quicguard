/* SPDX-License-Identifier: GPL-2.0 */

#ifndef QG_GLUE_H
#define QG_GLUE_H

struct net_device;

int qg_glue_hello(void);
int qg_netdev_create(struct net_device **out);
void qg_netdev_destroy(struct net_device *dev);

#endif