#ifndef _ROOTI_POLICY_H
#define _ROOTI_POLICY_H

#include <linux/skbuff.h>
#include "config.h"

bool rooti_match_packet(struct sk_buff *skb, const struct rooti_net_policy *policy,
                        enum rooti_net_rule_action *action);

#endif
