// SPDX-License-Identifier: GPL-2.0

#include <crypto/aes.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "qg_glue.h"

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
