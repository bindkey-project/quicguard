// SPDX-License-Identifier: GPL-2.0

/* Prefix every pr_*() message with the module name, like the Rust side does. */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/if_arp.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <net/route.h>
#include <net/udp_tunnel.h>

#include "qg_glue.h"

/*
 * Upper bound of what QUIC adds around one IP packet: short header
 * (1 + connection ID + packet number), DATAGRAM frame prefix, AEAD tag
 * (about 32 bytes with our 8-byte connection IDs).
 */
#define QG_QUIC_OVERHEAD 64

/* Per-interface state, stored right after struct net_device (netdev_priv()). */
struct qg_priv {
	struct socket __rcu *sock;	/* tunnel socket, NULL when there is none */
	__be32 peer_ip;			/* tunnel peer, 0 = none */
	__be16 peer_port;
	void *conn;			/* Rust Conn, outlives qg0 */
};

/*
 * Called for every packet the IP stack sends on qg0, with bottom halves
 * disabled and under rcu_read_lock_bh(): no sleeping.
 * Encrypt the IPv4 packet into a QUIC packet and send it in UDP to the
 * tunnel peer.
 */
static netdev_tx_t qg_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct qg_priv *priv = netdev_priv(dev);
	struct flowi4 fl4 = {
		.daddr = priv->peer_ip,
		.flowi4_proto = IPPROTO_UDP,
	};
	struct sk_buff *nskb;
	struct socket *sock;
	struct rtable *rt;
	unsigned int hlen;
	int len;

	if (skb->protocol != htons(ETH_P_IP) || !priv->peer_ip)
		goto drop;

	sock = rcu_dereference_bh(priv->sock);
	if (!sock)
		goto drop;

	rt = ip_route_output_key(dev_net(dev), &fl4);
	if (IS_ERR(rt))
		goto drop;

	/* A route to the peer through qg0 itself would loop forever. */
	if (rt->dst.dev == dev)
		goto drop_rt;

	/* The engine reads the inner packet as one contiguous buffer. */
	if (skb_linearize(skb))
		goto drop_rt;

	/*
	 * The encrypted packet goes into a new skb, with room in front for the
	 * outer link, IPv4 and UDP headers. It is heap memory, as the AEAD
	 * needs (never the stack).
	 */
	hlen = LL_RESERVED_SPACE(rt->dst.dev) + sizeof(struct iphdr) +
	       sizeof(struct udphdr);
	nskb = alloc_skb(hlen + skb->len + QG_QUIC_OVERHEAD, GFP_ATOMIC);
	if (!nskb)
		goto drop_rt;
	skb_reserve(nskb, hlen);

	len = qg_conn_encap(priv->conn, skb->data, skb->len,
			    skb_tail_pointer(nskb), skb_tailroom(nskb));
	if (len < 0) {
		kfree_skb(nskb);
		goto drop_rt;
	}
	skb_put(nskb, len);
	skb_reset_inner_network_header(nskb);	/* TX stats count the QUIC packet */
	nskb->dev = dev;	/* udp_tunnel_xmit_skb() counts TX stats on it */
	nskb->ignore_df = 1;
	consume_skb(skb);	/* the plaintext packet is no longer needed */

	udp_tunnel_xmit_skb(rt, sock->sk, nskb, fl4.saddr, fl4.daddr, 0,
			    ip4_dst_hoplimit(&rt->dst), 0,
			    inet_sk(sock->sk)->inet_sport, priv->peer_port,
			    false, false, 0);

	return NETDEV_TX_OK;

drop_rt:
	ip_rt_put(rt);
drop:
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
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
}

int qg_netdev_create(u32 peer_ip, u16 peer_port, void *conn,
		     struct net_device **out)
{
	struct net_device *dev;
	struct qg_priv *priv;
	int err;

	dev = alloc_netdev(sizeof(struct qg_priv), "qg%d", NET_NAME_ENUM, qg_setup);
	if (!dev)
		return -ENOMEM;

	priv = netdev_priv(dev);
	priv->peer_ip = htonl(peer_ip);
	priv->peer_port = htons(peer_port);
	priv->conn = conn;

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
 * The payload is a QUIC packet: decrypt it and hand the inner IPv4 packet
 * to the stack as received on qg0.
 * Returning 0 means we consumed the skb.
 */
static int qg_udp_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct net_device *dev = rcu_dereference_sk_user_data(sk);
	struct qg_priv *priv;
	unsigned int ip_off;
	int ip_len;

	if (!dev)
		goto drop;
	priv = netdev_priv(dev);

	/* Strip the outer UDP header. */
	if (!pskb_pull(skb, sizeof(struct udphdr)))
		goto drop;

	/*
	 * The engine decrypts in place, as one contiguous buffer: make the
	 * whole packet linear and private to us (not shared with a clone).
	 */
	if (skb_ensure_writable(skb, skb->len))
		goto drop;

	ip_len = qg_conn_decap(priv->conn, skb->data, skb->len, &ip_off);
	if (ip_len < 0)
		goto drop;		/* forged, corrupted or replayed */
	if (ip_len == 0) {
		consume_skb(skb);	/* nothing for qg0 (no daemon yet) */
		return 0;
	}

	/* Keep only the inner IP packet. */
	__skb_pull(skb, ip_off);
	skb_trim(skb, ip_len);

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

	dev_sw_netstats_rx_add(dev, skb->len);
	netif_rx(skb);
	return 0;

drop:
	if (dev)
		DEV_STATS_INC(dev, rx_dropped);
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
	rcu_assign_pointer(((struct qg_priv *)netdev_priv(dev))->sock, sock);
	*out = sock;
	return 0;
}

void qg_udp_destroy(struct socket *sock)
{
	struct net_device *dev;

	rcu_read_lock();
	dev = rcu_dereference_sk_user_data(sock->sk);
	rcu_read_unlock();

	/* Stop qg_xmit() from using the socket, and wait for running calls. */
	if (dev) {
		RCU_INIT_POINTER(((struct qg_priv *)netdev_priv(dev))->sock, NULL);
		synchronize_net();
	}
	udp_tunnel_sock_release(sock->sk);
}
