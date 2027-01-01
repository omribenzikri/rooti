#ifndef _ROOTI_HIDING_NET_H
#define _ROOTI_HIDING_NET_H

#include <linux/socket.h>
#include <linux/filter.h>

#ifdef ROOTI_CONFIG_PCAP_FILTER_METHOD_BPF
int rooti_inject_packet_filter(struct sock *sock, struct sock_fprog __user *user_fprog);
int rooti_overwrite_packet_filter(struct sock *sock);
#endif

#endif
