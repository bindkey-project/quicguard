// SPDX-License-Identifier: GPL-2.0

/* Prefix every pr_*() message with the module name, like the Rust side does. */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/if_arp.h>
#include <linux/netdevice.h>
#include <linux/printk.h>

#include "qg_glue.h"

int qg_glue_hello(void)
{
	pr_info("hello from C glue\n");
	return 42;
}

/* Called for every packet the IP stack sends on qg0. Drop it for now. */
static netdev_tx_t qg_xmit(struct sk_buff *skb, struct net_device *dev)
{
	DEV_STATS_INC(dev, tx_dropped);
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops qg_netdev_ops = {
	.ndo_start_xmit = qg_xmit,
};

/* Fill a freshly allocated net_device: layer-3 tunnel, no ARP. */
static void qg_setup(struct net_device *dev)
{
	dev->netdev_ops = &qg_netdev_ops;
	dev->type = ARPHRD_NONE;
	dev->flags = IFF_POINTOPOINT | IFF_NOARP;
	dev->mtu = 1400;
}

int qg_netdev_create(struct net_device **out)
{
	struct net_device *dev;
	int err;

	dev = alloc_netdev(0, "qg%d", NET_NAME_ENUM, qg_setup);
	if (!dev)
		return -ENOMEM;

	err = register_netdev(dev);
	if (err) {
		free_netdev(dev);
		return err;
	}

	*out = dev;
	return 0;
}

void qg_netdev_destroy(struct net_device *dev)
{
	unregister_netdev(dev);
	free_netdev(dev);
}
