// SPDX-License-Identifier: GPL-2.0

/* Prefix every pr_*() message with the module name, like the Rust side does. */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/if_arp.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <net/udp_tunnel.h>

#include "qg_glue.h"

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

/*
 * Called by the kernel for every UDP datagram received on our port,
 * in softirq context: no sleeping. skb->data points at the UDP header,
 * and the UDP checksum has already been verified.
 * The payload is an IPv4 packet: hand it to the stack as received on qg0.
 * Returning 0 means we consumed the skb.
 */
static int qg_udp_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct net_device *dev = rcu_dereference_sk_user_data(sk);

	if (!dev)
		goto drop;

	/* Strip the outer UDP header. */
	if (!pskb_pull(skb, sizeof(struct udphdr)))
		goto drop;

	/* The payload must start with an IPv4 header. */
	skb_reset_network_header(skb);
	if (!pskb_network_may_pull(skb, sizeof(struct iphdr)) ||
	    ip_hdr(skb)->version != 4)
		goto drop;

	/* Forget the outer packet (route, conntrack, mark): it is a new packet now. */
	skb_scrub_packet(skb, false);
	skb_reset_mac_header(skb);
	skb->dev = dev;
	skb->protocol = htons(ETH_P_IP);
	skb->pkt_type = PACKET_HOST;
	skb->ip_summed = CHECKSUM_NONE;

	DEV_STATS_INC(dev, rx_packets);
	DEV_STATS_ADD(dev, rx_bytes, skb->len);
	netif_rx(skb);
	return 0;

drop:
	kfree_skb(skb);
	return 0;
}

int qg_udp_create(u16 port, struct net_device *dev, struct socket **out)
{
	struct udp_port_cfg port_cfg = {
		.family = AF_INET,
		.local_ip.s_addr = htonl(INADDR_ANY),
		.local_udp_port = htons(port),
		.use_udp_checksums = true,
	};
	struct udp_tunnel_sock_cfg tun_cfg = {
		.sk_user_data = dev,
		.encap_type = 1,
		.encap_rcv = qg_udp_rcv,
	};
	struct socket *sock;
	int err;

	err = udp_sock_create(&init_net, &port_cfg, &sock);
	if (err)
		return err;

	setup_udp_tunnel_sock(&init_net, sock->sk, &tun_cfg);
	*out = sock;
	return 0;
}

void qg_udp_destroy(struct socket *sock)
{
	udp_tunnel_sock_release(sock->sk);
}
