#ifndef _ROOTI_CONFIG_H
#define _ROOTI_CONFIG_H

#include <linux/types.h>
#include <linux/filter.h>
#include <linux/array_size.h>

#define ARRAY_DECLARE(type, name) type *name; size_t name##_len;
#define ARRAY_INIT(name, buf) .name = buf, .name##_len = ARRAY_SIZE(buf)

enum rooti_net_rule_action {
    ROOTI_PACKET_DROP,
    ROOTI_PACKET_ACCEPT
};

enum rooti_net_policy_type {
    ROOTI_NET_POLICY_WHITELIST,
    ROOTI_NET_POLICY_BLACKLIST
};

struct rooti_net_addr {
    unsigned long prefix;
    unsigned long mask;
};

struct rooti_net_rule {
    struct rooti_net_addr saddr;
    struct rooti_net_addr daddr;
    unsigned char protocol;
    unsigned short sport;
    unsigned short dport;
    enum rooti_net_rule_action action;
};

struct rooti_net_policy {
    enum rooti_net_policy_type type;
    ARRAY_DECLARE(struct rooti_net_rule, rules);
};

struct rooti_config {
    ARRAY_DECLARE(const char *, hidden_files);
    ARRAY_DECLARE(const char *, hidden_files_prefixes);
    ARRAY_DECLARE(const char *, hidden_files_suffixes);
    ARRAY_DECLARE(const char *, hidden_users);
    ARRAY_DECLARE(unsigned short, hidden_tcp_ports);
    ARRAY_DECLARE(unsigned short, hidden_udp_ports);
#ifndef ROOTI_CONFIG_PCAP_FILTER_METHOD_BPF
    struct rooti_net_policy pcap_policy;
#else
    struct sock_fprog_kern pcap_fprog;
#endif
    struct rooti_net_policy firewall_policy;
};

extern const struct rooti_config rooti_config;

#endif
