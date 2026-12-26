#ifndef _ROOTI_CAPABILITIES_NET_H
#define _ROOTI_CAPABILITIES_NET_H

#include <linux/types.h>
#include <linux/socket.h>
#include <linux/skbuff.h>
#include <linux/filter.h>

bool rooti_should_hide_tcp_conn(struct sock *socket);
bool rooti_should_hide_udp_conn(struct sock *socket);

#ifndef ROOTI_CONFIG_PCAP_FILTER_METHOD_BPF
bool rooti_should_hide_packet(struct sk_buff *skb);
#else
int rooti_pcap_filter_inject(struct sock *socket, struct sock_fprog __user *user_fprog);
int rooti_pcap_filter_override(struct sock *socket);
#endif

int rooti_firewall_bypass_enable(void);
void rooti_firewall_bypass_disable(void);

#endif
