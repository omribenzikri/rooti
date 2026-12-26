#include <linux/types.h>
#include <linux/bug.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#include <linux/socket.h>
#include <linux/filter.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include "../config.h"
#include "../utils.h"
#include "net.h"

static bool rooti_network_contains(struct rooti_net_addr *net_addr, unsigned long addr)
{
    return (net_addr->prefix & net_addr->mask) == (addr & net_addr->mask);
}

static bool rooti_matching_addresses(struct rooti_net_rule *rule, struct iphdr *ip_header)
{
    return rooti_network_contains(&rule->saddr, ntohl(ip_header->saddr)) &&
           rooti_network_contains(&rule->daddr, ntohl(ip_header->daddr));
}

static bool rooti_matching_protocol(struct rooti_net_rule *rule, struct iphdr *ip_header)
{
    return ip_header->protocol == rule->protocol;
}

static bool rooti_matching_tcp_ports(struct rooti_net_rule *rule, struct tcphdr *tcp_header)
{
    return (rule->sport == 0 || rule->sport == ntohs(tcp_header->source)) &&
           (rule->dport == 0 || rule->dport == ntohs(tcp_header->dest));
}

static bool rooti_matching_udp_ports(struct rooti_net_rule *rule, struct udphdr *udp_header)
{
    return (rule->sport == 0 || rule->sport == ntohs(udp_header->source)) &&
           (rule->dport == 0 || rule->dport == ntohs(udp_header->dest));
}

static bool rooti_net_rule_match(struct rooti_net_rule *rule, struct sk_buff *skb)
{
    struct iphdr *ip_header;
    struct tcphdr *tcp_header;
    struct udphdr *udp_header;

    // We don't deal with non-IPv4 packets
    if (ntohs(skb->protocol) != ETH_P_IP) return false;

    ip_header = ip_hdr(skb);
    if (!rooti_matching_addresses(rule, ip_header)) return false;
    if (!rooti_matching_protocol(rule, ip_header)) return false;

    switch(ip_header->protocol)
    {
        case IPPROTO_TCP:
            tcp_header = tcp_hdr(skb);
            if (!rooti_matching_tcp_ports(rule, tcp_header))
                return false;
            break;
        case IPPROTO_UDP:
            udp_header = udp_hdr(skb);
            if (!rooti_matching_udp_ports(rule, udp_header))
                return false;
            break;
    }

    return true;
}

static bool rooti_net_policy_match(
    const struct rooti_net_policy *policy, struct sk_buff *skb,
    enum rooti_net_rule_action *out)
{
    struct rooti_net_rule *rule;

    for (int i = 0; i < policy->rules_len; i++) {
        rule = &policy->rules[i];
        if (rooti_net_rule_match(rule, skb)) {
            *out = rule->action;
            return true;
        }
    }

    switch (policy->type)
    {
        case ROOTI_NET_POLICY_WHITELIST:
            *out = ROOTI_PACKET_DROP;
             break;
        case ROOTI_NET_POLICY_BLACKLIST:
            *out = ROOTI_PACKET_ACCEPT;
            break;
        default:
            BUG();
    }

    return false;
}

bool rooti_should_hide_tcp_conn(struct sock *socket)
{
    for (int i = 0; i < rooti_config.hidden_tcp_ports_len; i++) {
        if (rooti_config.hidden_tcp_ports[i] == socket->sk_num)
            return true;
    }

    return false;
}

bool rooti_should_hide_udp_conn(struct sock *socket)
{
    for (int i = 0; i < rooti_config.hidden_udp_ports_len; i++) {
        if (rooti_config.hidden_udp_ports[i] == socket->sk_num)
            return true;
    }

    return false;
}

#ifndef ROOTI_CONFIG_PCAP_FILTER_METHOD_BPF

bool rooti_should_hide_packet(struct sk_buff *skb)
{
    enum rooti_net_rule_action action;
    rooti_net_policy_match(&rooti_config.pcap_policy, skb, &action);

    switch (action)
    {
        case ROOTI_PACKET_DROP:
            return true;
        case ROOTI_PACKET_ACCEPT:
            return false;
        default:
            BUG();
    }
}

#else

static void rooti_fprog_replace_ret(struct sock_fprog_kern *fprog, loff_t program_offset)
{
    loff_t jmp_offset;

    for (int i = 0; i < program_offset; i++) {
        if (BPF_CLASS(fprog->filter[i].code) != BPF_RET || fprog->filter[i].k == 0)
            continue;

        jmp_offset = program_offset - (i + 1);
        fprog->filter[i].code = BPF_JMP | BPF_JA;
        fprog->filter[i].jt = 0;
        fprog->filter[i].jf = 0;
        fprog->filter[i].k = jmp_offset;
    }
}

static int rooti_fprog_merge(
    struct sock_fprog_kern *src_fprog1,
    struct sock_fprog_kern *src_fprog2,
    struct sock_fprog_kern *dst_fprog)
{
    dst_fprog->len = src_fprog1->len + src_fprog2->len;
    dst_fprog->filter = kcalloc(dst_fprog->len, sizeof(struct sock_filter), GFP_KERNEL);
    if (dst_fprog->filter == NULL) {
        ROOTI_DEBUG("failed to allocate memory");
        return -ENOMEM;
    }

    memcpy(dst_fprog->filter, src_fprog1->filter, bpf_classic_proglen(src_fprog1));
    memcpy(dst_fprog->filter + src_fprog1->len,
        src_fprog2->filter, bpf_classic_proglen(src_fprog2));

    rooti_fprog_replace_ret(dst_fprog, src_fprog1->len);

    return 0;
}

static int rooti_fprog_copy_from_user(
    struct sock_fprog_kern *kernel_fprog, struct sock_fprog __user *user_fprog)
{
    size_t user_program_size;
    int err;
    int ret;

    user_program_size = bpf_classic_proglen(user_fprog);

    kernel_fprog->len = user_fprog->len;
    kernel_fprog->filter = kmalloc(user_program_size, GFP_KERNEL);
    if (kernel_fprog->filter == NULL) {
        ROOTI_DEBUG("failed to allocate memory");
        err = -ENOMEM;
        goto error;
    }

    ret = copy_from_user(kernel_fprog->filter, user_fprog->filter, user_program_size);
    if (ret > 0) {
        ROOTI_DEBUG("copy_from_user() failed: %d", ret);
        err = -EFAULT;
        goto error_free_kernel_fprog;
    }

    return 0;

error_free_kernel_fprog:
    kfree(kernel_fprog);
error:
    return err;
}

static int rooti_fprog_attach(struct sock *socket, struct sock_fprog_kern *fprog)
{
    struct bpf_prog *bpf_prog;
    int err;

    err = bpf_prog_create(&bpf_prog, fprog);
    if (err) {
        ROOTI_DEBUG("bpf_prog_create() failed %d", err);
        goto error;
    }

    err = rooti_sym_repo.__sk_attach_prog(bpf_prog, socket);
    if (err) {
        ROOTI_DEBUG("__sk_attach_prog() failed: %d", err);
        goto error_destroy_bpg_prog;
    }

    return 0;

error_destroy_bpg_prog:
    bpf_prog_destroy(bpf_prog);
error:
    return err;
}

int rooti_pcap_filter_inject(struct sock *socket, struct sock_fprog __user *user_fprog)
{
    struct sock_fprog_kern module_fprog = rooti_config.pcap_fprog;
    struct sock_fprog_kern user_fprog_kernel;
    struct sock_fprog_kern merged_fprog;
    int err;

    err = rooti_fprog_copy_from_user(&user_fprog_kernel, user_fprog);
    if (err) {
        ROOTI_DEBUG("rooti_fprog_copy_from_user() failed: %d", err);
        goto out;
    }

    err = rooti_fprog_merge(&module_fprog, &user_fprog_kernel, &merged_fprog);
    if (err) {
        ROOTI_DEBUG("rooti_fprog_merge() failed: %d", err);
        goto out_free_user_fprog;
    }

    err = rooti_fprog_attach(socket, &merged_fprog);
    if (err) {
        ROOTI_DEBUG("rooti_fprog_attach() failed: %d", err);
        goto out_free_merged_fprog;
    }

out_free_merged_fprog:
    kfree(merged_fprog.filter);
out_free_user_fprog:
    kfree(user_fprog_kernel.filter);
out:
    return err;
}

int rooti_pcap_filter_override(struct sock *socket)
{
    struct sock_fprog_kern module_fprog = rooti_config.pcap_fprog;
    int err;

    err = rooti_fprog_attach(socket, &module_fprog);
    if (err) {
        ROOTI_DEBUG("rooti_fprog_attach() failed: %d", err);
        return err;
    }

    return 0;
}

#endif

static unsigned int rooti_nf_hook(
    void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
    bool matched;
    enum rooti_net_rule_action action;

    matched = rooti_net_policy_match(&rooti_config.firewall_policy, skb, &action);
    switch (action)
    {
        case ROOTI_PACKET_DROP:
            return NF_DROP;
        case ROOTI_PACKET_ACCEPT:
            if (matched) {
                // Forcefully send the packet out to the wire / to the user
                state->okfn(state->net, state->sk, skb);
                return NF_STOLEN;
            }
            return NF_ACCEPT;
        default:
            BUG();
    }
}

static const struct nf_hook_ops rooti_nf_hook_ops_in = {
    .hook = rooti_nf_hook,
    .hooknum = NF_INET_LOCAL_IN,
    .pf = PF_INET,
    .priority = NF_IP_PRI_FIRST
};

static const struct nf_hook_ops rooti_nf_hook_ops_out = {
    .hook = rooti_nf_hook,
    .hooknum = NF_INET_LOCAL_OUT,
    .pf = PF_INET,
    .priority = NF_IP_PRI_FIRST
};

int rooti_firewall_bypass_enable(void)
{
    int err;

    err = nf_register_net_hook(&init_net, &rooti_nf_hook_ops_in);
    if (err) {
        ROOTI_DEBUG("nf_register_net_hook() failed: %d", err);
        goto error;
    }

    err = nf_register_net_hook(&init_net, &rooti_nf_hook_ops_out);
    if (err) {
        ROOTI_DEBUG("nf_register_net_hook() failed: %d", err);
        goto error_unregister_inbound;
    }

    return 0;

error_unregister_inbound:
    nf_unregister_net_hook(&init_net, &rooti_nf_hook_ops_in);
error:
    return err;
}

void rooti_firewall_bypass_disable(void)
{
    nf_unregister_net_hook(&init_net, &rooti_nf_hook_ops_in);
    nf_unregister_net_hook(&init_net, &rooti_nf_hook_ops_out);
}
