/* SPDX-License-Identifier: GPL-2.0 */

#ifndef QG_GLUE_H
#define QG_GLUE_H

#include <linux/types.h>

struct net_device;
struct socket;

int qg_netdev_create(u32 peer_ip, u16 peer_port, void *conn,
		     struct net_device **out);
void qg_netdev_destroy(struct net_device *dev);
int qg_udp_create(u16 port, struct net_device *dev, struct socket **out);
void qg_udp_destroy(struct socket *sock);

/* Implemented in Rust (conn.rs). */
int qg_conn_encap(void *conn, const u8 *ip, unsigned int ip_len,
		  u8 *out, unsigned int out_len);
int qg_conn_decap(void *conn, u8 *packet, unsigned int len,
		  unsigned int *ip_off);

struct qg_hp_key;

int qg_hp_key_new(const u8 *raw_key, struct qg_hp_key **out);
void qg_hp_key_free(struct qg_hp_key *hp);
void qg_hp_mask(const struct qg_hp_key *hp, const u8 *sample, u8 *mask);

struct qg_packet_key;

int qg_packet_key_new(const u8 *raw_key, struct qg_packet_key **out);
void qg_packet_key_free(struct qg_packet_key *pk);
void qg_packet_key_log_driver(const struct qg_packet_key *pk);

int qg_packet_key_seal(const struct qg_packet_key *pk, const u8 *nonce,
		       u8 *packet, unsigned int len, unsigned int header_len);
int qg_packet_key_open(const struct qg_packet_key *pk, const u8 *nonce,
		       u8 *packet, unsigned int len, unsigned int header_len,
		       unsigned int *plain_len);

int qg_netlink_register(void);
void qg_netlink_unregister(void);

#endif
