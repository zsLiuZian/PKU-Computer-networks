#include "../test_utils/common.h"

struct rule_key {
    __u32 ip;
    __u16 port;
    __u8 type;
    __u8 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct rule_key);
    __type(value, __u8);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dbg_cnt SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} tx_devmap SEC(".maps");


SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md *ctx) {

    //return XDP_PASS;

    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if((void *)(eth + 1) > data_end) return XDP_DROP;
    if(eth->h_proto != __builtin_bswap16(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (struct iphdr*)(eth + 1);
    if((void *)(ip + 1) > data_end) return XDP_DROP;
    if(ip->ihl * 4 < sizeof(*ip)) return XDP_DROP;
    if((void *)ip + ip->ihl * 4 > data_end) return XDP_DROP;

    if(ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr *)((void*)ip + ip->ihl * 4);
        if((void*)udp + sizeof(*udp) > data_end) return XDP_DROP;

        struct rule_key rule;
        rule.ip = ip->daddr;
        rule.port = __builtin_bswap16(udp->dest); /* host order */
        rule.type = ip->protocol;
        rule.pad = 0;

        if(__builtin_bswap16(udp->source) == 123) {
            __u8 value = 1;
            bpf_map_update_elem(&rules, &rule, &value, BPF_ANY);
            return XDP_DROP;
        }
        else if(__builtin_bswap16(udp->source) == 124) {
            __u8 value = 0;
            bpf_map_update_elem(&rules, &rule, &value, BPF_ANY);
            return XDP_DROP;
        }
        else {
            __u8 *value = bpf_map_lookup_elem(&rules, &rule);
            if(value == NULL || *value == 0) {
                return bpf_redirect_map(&tx_devmap, 0, 0);
            }
            else {
                __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);

                __u32 dbg_idx = 0;
                __u64 *dbg = bpf_map_lookup_elem(&dbg_cnt, &dbg_idx);
                if (dbg) __sync_fetch_and_add(dbg, 1);
                
                struct ethhdr eth_tmp;
                __builtin_memcpy(&eth_tmp, data, sizeof(eth_tmp));

                __u16 udp_len = __builtin_bswap16(ip->tot_len) + sizeof(struct udphdr);
                __u16 ip_len = __builtin_bswap16(ip->tot_len) + len;
                __u32 ip_source = ip->saddr;

                int rc = bpf_xdp_adjust_head(ctx, -(__s32)len);
                if (rc) return XDP_DROP;
                void *new_data_end = (void *)(long)ctx->data_end;
                void *new_data = (void *)(long)ctx->data;

                if(new_data + sizeof(struct ethhdr) > new_data_end) return XDP_DROP;

                __builtin_memcpy(new_data, &eth_tmp, sizeof(eth_tmp));

                struct ethhdr *new_eth = new_data;
                if((void *)(new_eth + 1) > new_data_end) return XDP_DROP;
                __u8 dst_mac[6] = {0x6e,0xae,0x1c,0xf4,0xd8,0x3e};
                __u8 src_mac[6] = {0x2a,0x83,0xa3,0x48,0xf0,0x3a};
                __builtin_memcpy(new_eth->h_source, src_mac, 6);
                __builtin_memcpy(new_eth->h_dest, dst_mac, 6);
                struct iphdr *new_ip = (struct iphdr *)(new_eth + 1);
                if((void *)(new_ip + 1) > new_data_end) return XDP_DROP;
                struct udphdr *new_udp = (struct udphdr *)(new_ip + 1);
                if((void*)(new_udp + 1) > new_data_end) return XDP_DROP;

                new_udp->source = __builtin_bswap16(12345);
                new_udp->dest = __builtin_bswap16(12345);
                new_udp->len = __builtin_bswap16(udp_len);
                new_udp->check = 0;

                new_ip->version = 4;
                new_ip->ihl = 5;
                new_ip->tos = 0;
                new_ip->tot_len = __builtin_bswap16(ip_len);
                new_ip->id = 0;
                new_ip->frag_off = 0;
                new_ip->ttl = 64;
                new_ip->protocol = IPPROTO_UDP;
                new_ip->check = 0;
                new_ip->saddr = ip_source;
                new_ip->daddr = 0x0a000004;

                __u16 *p = (__u16 *)new_ip;
                __u32 check = (__u32)p[0] + p[1] + p[2] + p[3] + p[4] + p[5] + p[6] + p[7] + p[8] + p[9];
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                new_ip->check = ~check;

                return XDP_TX;
            }
        }
        
    }
    else if(ip->protocol == IPPROTO_TCP) {


        struct tcphdr *tcp = (struct tcphdr *)((void*)ip + ip->ihl * 4);
        if((void*)tcp + sizeof(*tcp) > data_end) return XDP_DROP;

        struct rule_key rule;
        rule.ip = ip->daddr;
        rule.port = __builtin_bswap16(tcp->dest); /* host order */
        rule.type = ip->protocol;
        rule.pad = 0;

        if(__builtin_bswap16(tcp->source) == 123) {
            __u8 value = 1;
            bpf_map_update_elem(&rules, &rule, &value, BPF_ANY);
            return XDP_DROP;
        }
        else if(__builtin_bswap16(tcp->source) == 124) {
            __u8 value = 0;
            bpf_map_update_elem(&rules, &rule, &value, BPF_ANY);
            return XDP_DROP;
        }
        else {
            __u8 *value = bpf_map_lookup_elem(&rules, &rule);
            if(value == NULL || *value == 0) {
                return bpf_redirect_map(&tx_devmap, 0, 0);
            }
            else {
                __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);

                __u32 dbg_idx = 0;
                __u64 *dbg = bpf_map_lookup_elem(&dbg_cnt, &dbg_idx);
                if (dbg) __sync_fetch_and_add(dbg, 1);
                
                struct ethhdr eth_tmp;
                __builtin_memcpy(&eth_tmp, data, sizeof(eth_tmp));

                __u16 udp_len = sizeof(struct udphdr) + __builtin_bswap16(ip->tot_len);
                __u16 ip_len = len + __builtin_bswap16(ip->tot_len);
                __u32 ip_source = ip->saddr;

                int rc = bpf_xdp_adjust_head(ctx, -(__s32)len);
                if (rc) return XDP_DROP;
                void *new_data_end = (void *)(long)ctx->data_end;
                void *new_data = (void *)(long)ctx->data;

                if(new_data + sizeof(struct ethhdr) > new_data_end) return XDP_DROP;

                __builtin_memcpy(new_data, &eth_tmp, sizeof(eth_tmp));

                struct ethhdr *new_eth = new_data;
                if((void *)(new_eth + 1) > new_data_end) return XDP_DROP;
                    __u8 dst_mac[6] = {0x6e,0xae,0x1c,0xf4,0xd8,0x3e};
                    __u8 src_mac[6] = {0x2a,0x83,0xa3,0x48,0xf0,0x3a};
                    __builtin_memcpy(new_eth->h_source, src_mac, 6);
                    __builtin_memcpy(new_eth->h_dest, dst_mac, 6);
                struct iphdr *new_ip = (struct iphdr *)(new_eth + 1);
                if((void *)(new_ip + 1) > new_data_end) return XDP_DROP;
                struct udphdr *new_udp = (struct udphdr *)(new_ip + 1);
                if((void*)(new_udp + 1) > new_data_end) return XDP_DROP;

                new_udp->source = __builtin_bswap16(12345);
                new_udp->dest = __builtin_bswap16(12345);
                new_udp->len = __builtin_bswap16(udp_len);
                new_udp->check = 0;

                new_ip->version = 4;
                new_ip->ihl = 5;
                new_ip->tos = 0;
                new_ip->tot_len = __builtin_bswap16(ip_len);
                new_ip->id = 0;
                new_ip->frag_off = 0;
                new_ip->ttl = 64;
                new_ip->protocol = IPPROTO_UDP;
                new_ip->check = 0;
                new_ip->saddr = ip_source;
                new_ip->daddr = 0x0a000004;

                __u16 *p = (__u16 *)new_ip;
                __u32 check = (__u32)p[0] + p[1] + p[2] + p[3] + p[4] + p[5] + p[6] + p[7] + p[8] + p[9];
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                new_ip->check = ~check;

                return XDP_PASS;
            }
        }
    }
    else {
        return XDP_PASS;
    }
}

char _license[] SEC("license") = "GPL";