// SPDX-License-Identifier: GPL-2.0-only
/*
 * Generic netlink family: how userspace talks to the module.
 */
#include <linux/module.h>
#include <net/genetlink.h>

#include "qg_glue.h"
#include "qg_netlink.h"

static struct genl_family qg_genl_family;

/* QG_CMD_GET_INFO: reply with the version of the interface. */
static int qg_nl_get_info(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = genlmsg_new(nla_total_size(sizeof(u32)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;

	hdr = genlmsg_put_reply(reply, info, &qg_genl_family, 0, QG_CMD_GET_INFO);
	if (!hdr)
		goto err_free;

	if (nla_put_u32(reply, QG_ATTR_VERSION, QG_GENL_VERSION))
		goto err_free;

	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);

err_free:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static const struct genl_ops qg_genl_ops[] = {
	{
		.cmd = QG_CMD_GET_INFO,
		.doit = qg_nl_get_info,
	},
};

static struct genl_family qg_genl_family __ro_after_init = {
	.name = QG_GENL_NAME,
	.version = QG_GENL_VERSION,
	.maxattr = QG_ATTR_MAX,
	.module = THIS_MODULE,
	.ops = qg_genl_ops,
	.n_ops = ARRAY_SIZE(qg_genl_ops),
};

int qg_netlink_register(void)
{
	return genl_register_family(&qg_genl_family);
}

void qg_netlink_unregister(void)
{
	genl_unregister_family(&qg_genl_family);
}
