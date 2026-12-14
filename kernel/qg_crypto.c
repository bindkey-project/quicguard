// SPDX-License-Identifier: GPL-2.0

/* Prefix every pr_*() message with the module name, like the Rust side does. */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <crypto/aead.h>
#include <crypto/aes.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "qg_glue.h"

#define QG_TAG_LEN 16

/* Header protection key (RFC 9001 §5.4.3): AES-128 on a single block. */
struct qg_hp_key {
	struct aes_enckey aes;
};

int qg_hp_key_new(const u8 *raw_key, struct qg_hp_key **out)
{
	struct qg_hp_key *hp;
	int err;

	hp = kzalloc_obj(*hp, GFP_KERNEL);
	if (!hp)
		return -ENOMEM;

	err = aes_prepareenckey(&hp->aes, raw_key, AES_KEYSIZE_128);
	if (err) {
		kfree_sensitive(hp);
		return err;
	}

	*out = hp;
	return 0;
}

void qg_hp_key_free(struct qg_hp_key *hp)
{
	kfree_sensitive(hp);
}

/* Any context. Writes the 5-byte header protection mask for a 16-byte sample. */
void qg_hp_mask(const struct qg_hp_key *hp, const u8 *sample, u8 *mask)
{
	u8 block[AES_BLOCK_SIZE];

	aes_encrypt(&hp->aes, block, sample);
	memcpy(mask, block, 5);
	memzero_explicit(block, sizeof(block));
}

/* Packet protection key (RFC 9001 §5.3): AES-128-GCM with a 16-byte tag. */
/* Packet protection key (RFC 9001 §5.3): AES-128-GCM with a 16-byte tag. */
struct qg_packet_key {
	struct crypto_sync_aead *tfm;
};

int qg_packet_key_new(const u8 *raw_key, struct qg_packet_key **out)
{
	struct qg_packet_key *pk;
	int err;

	pk = kzalloc_obj(*pk, GFP_KERNEL);
	if (!pk)
		return -ENOMEM;

	/* Synchronous implementations only: seal/open must finish before returning. */
	pk->tfm = crypto_alloc_sync_aead("gcm(aes)", 0, 0);
	if (IS_ERR(pk->tfm)) {
		err = PTR_ERR(pk->tfm);
		goto free_pk;
	}

	err = crypto_sync_aead_setkey(pk->tfm, raw_key, AES_KEYSIZE_128);
	if (err)
		goto free_tfm;

	err = crypto_sync_aead_setauthsize(pk->tfm, QG_TAG_LEN);
	if (err)
		goto free_tfm;

	*out = pk;
	return 0;

free_tfm:
	crypto_free_sync_aead(pk->tfm);
free_pk:
	kfree(pk);
	return err;
}

void qg_packet_key_free(struct qg_packet_key *pk)
{
	crypto_free_sync_aead(pk->tfm);
	kfree(pk);
}

/* Logs the implementation the kernel picked, e.g. "generic-gcm-aesni". */
void qg_packet_key_log_driver(const struct qg_packet_key *pk)
{
	pr_info("packet protection driver: %s\n",
		crypto_tfm_alg_driver_name(crypto_sync_aead_tfm(pk->tfm)));
}

/*
 * Any context: synchronous AEAD and request on the stack, no allocation.
 * @packet is header || plaintext || QG_TAG_LEN bytes of room, in linearly
 * mapped memory (kmalloc or skb data, never the stack: CONFIG_VMAP_STACK).
 * The header is authenticated but not encrypted.
 */
int qg_packet_key_seal(const struct qg_packet_key *pk, const u8 *nonce,
		       u8 *packet, unsigned int len, unsigned int header_len)
{
	SYNC_AEAD_REQUEST_ON_STACK(req, pk->tfm);
	struct scatterlist sg;

	if (header_len > len || len - header_len < QG_TAG_LEN)
		return -EINVAL;

	sg_init_one(&sg, packet, len);
	aead_request_set_callback(req, 0, NULL, NULL);
	aead_request_set_ad(req, header_len);
	/* gcm(aes) only reads the IV: dropping const is safe. */
	aead_request_set_crypt(req, &sg, &sg, len - header_len - QG_TAG_LEN,
			       (u8 *)nonce);

	return crypto_aead_encrypt(req);
}

/*
 * Same context and memory rules as qg_packet_key_seal(). @packet is
 * header || ciphertext || tag. On success, writes the plaintext length to
 * @plain_len. Returns -EBADMSG if the tag does not match.
 */
int qg_packet_key_open(const struct qg_packet_key *pk, const u8 *nonce,
		       u8 *packet, unsigned int len, unsigned int header_len,
		       unsigned int *plain_len)
{
	SYNC_AEAD_REQUEST_ON_STACK(req, pk->tfm);
	struct scatterlist sg;
	int err;

	if (header_len > len || len - header_len < QG_TAG_LEN)
		return -EINVAL;

	sg_init_one(&sg, packet, len);
	aead_request_set_callback(req, 0, NULL, NULL);
	aead_request_set_ad(req, header_len);
	aead_request_set_crypt(req, &sg, &sg, len - header_len, (u8 *)nonce);
	err = crypto_aead_decrypt(req);
	if (err)
		return err;

	*plain_len = len - header_len - QG_TAG_LEN;
	return 0;
}
