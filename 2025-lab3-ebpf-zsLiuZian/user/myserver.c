#include "../test_utils/common.h"

#define DST_IP 0x0300000a
#define SELF_IP 0x0400000a

#define PROXY_PORT 12345

struct proxykey {
    __u32 ip;
    __u16 port;
    __u16 upper_port;
    __u8 type;
    __u8 pad;
    __u16 pad2;
};

struct proxyval {
    __u32 ip;
    __u16 port;
    __u8 type;
    __u8 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct proxykey);
    __type(value, struct proxyval);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} proxymap SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct proxyval);
    __type(value, struct proxykey);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} proxyrevmap SEC(".maps");


SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md* ctx) {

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

        if(__builtin_bswap16(udp->dest) == 12345) {

            __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);
            __u16 upper_port = udp->source;
            struct ethhdr eth_tmp;
            __builtin_memcpy(&eth_tmp, data, sizeof(eth_tmp));

            bpf_xdp_adjust_head(ctx, len);
            void *new_data_end = (void *)(long)ctx->data_end;
            void *new_data = (void *)(long)ctx->data;

            if(new_data + sizeof(struct ethhdr) > new_data_end) return XDP_DROP;
            __builtin_memcpy(new_data, &eth_tmp, sizeof(eth_tmp));

            struct ethhdr *new_eth = new_data;
            if((void *)(new_eth + 1) > new_data_end) return XDP_DROP;
            if(new_eth->h_proto != __builtin_bswap16(ETH_P_IP)) return XDP_PASS;

            struct iphdr *new_ip = (struct iphdr*)(new_eth + 1);
            if((void *)(new_ip + 1) > new_data_end) return XDP_DROP;
            if(new_ip->ihl * 4 < sizeof(*ip)) return XDP_DROP;
            if((void *)new_ip + new_ip->ihl * 4 > new_data_end) return XDP_DROP;

            if(new_ip->protocol == IPPROTO_UDP) {
                struct udphdr *new_udp = (struct udphdr *)((void*)new_ip + new_ip->ihl * 4);
                if((void*)new_udp + sizeof(*new_udp) > new_data_end) return XDP_DROP;
                
                struct proxykey key;
                key.ip = new_ip->saddr;
                key.port = new_udp->source;
                key.upper_port = upper_port;
                key.type = new_ip->protocol;
                key.pad = key.pad2 = 0;

                struct proxyval *value = bpf_map_lookup_elem(&proxymap, &key);
                __u32 rpl_ip;
                __u16 rpl_port;
                if(value == NULL) {
                    rpl_ip = 0x0400000a;
                    rpl_port = bpf_get_prandom_u32() & 0xffff;
                    struct proxyval val;
                    val.ip = rpl_ip;
                    val.port = rpl_port;
                    val.type = key.type;
                    val.pad = 0;
                    bpf_map_update_elem(&proxymap, &key, &val, BPF_ANY);
                    bpf_map_update_elem(&proxyrevmap, &val, &key, BPF_ANY);
                }
                else {
                    rpl_ip = value->ip;
                    rpl_port = value->port;
                }

                __u32 old_saddr = new_ip->saddr;
                __u32 check = (__u32)(~new_ip->check);
                check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                
                new_ip->saddr = rpl_ip;
                new_ip->check = ~check;
                new_udp->check = 0;
                new_udp->source = rpl_port;

                return XDP_PASS;
            }
            else if(new_ip->protocol == IPPROTO_TCP) {
                struct tcphdr *new_tcp = (struct tcphdr *)((void*)new_ip + new_ip->ihl * 4);
                if((void*)new_tcp + sizeof(*new_tcp) > new_data_end) return XDP_DROP;
                
                struct proxykey key;
                key.ip = new_ip->saddr;
                key.port = new_tcp->source;
                key.upper_port = upper_port;
                key.type = new_ip->protocol;
                key.pad = key.pad2 = 0;

                struct proxyval *value = bpf_map_lookup_elem(&proxymap, &key);
                __u32 rpl_ip;
                __u16 rpl_port;
                if(value == NULL) {
                    rpl_ip = 0x0400000a;
                    rpl_port = bpf_get_prandom_u32() & 0xffff;
                    struct proxyval val;
                    val.ip = rpl_ip;
                    val.port = rpl_port;
                    val.type = key.type;
                    val.pad = 0;
                    bpf_map_update_elem(&proxymap, &key, &val, BPF_ANY);
                    bpf_map_update_elem(&proxyrevmap, &val, &key, BPF_ANY);
                }
                else {
                    rpl_ip = value->ip;
                    rpl_port = value->port;
                }

                __u32 old_saddr = new_ip->saddr;
                __u32 old_ports = *(__u32*)new_tcp;
                new_tcp->source = rpl_port;
                __u32 new_ports = *(__u32*)new_tcp;

                __u32 check = (__u32)(~new_tcp->check);
                check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
                check = bpf_csum_diff(&old_ports, 4, &new_ports, 4, check);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                new_tcp->check = ~check;

                check = (__u32)(~new_ip->check);
                check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                
                new_ip->saddr = rpl_ip;
                new_ip->check = ~check;

                return XDP_PASS;
            }
            else {
                return XDP_PASS;
            }

        }
        else {

            struct proxyval val;
            val.ip = ip->daddr;
            val.port = udp->dest;
            val.type = ip->protocol;
            val.pad = 0;

            struct proxykey *value = bpf_map_lookup_elem(&proxyrevmap, &val);
        
            if(value == NULL) {
                return XDP_PASS;
            }
            else {
                __u32 rpl_ip = value->ip;
                __u16 rpl_port = value->port;
                
                __u32 old_daddr = ip->daddr;
                __u32 check = (__u32)(~ip->check);
                check = bpf_csum_diff(&old_daddr, 4, &rpl_ip, 4, check);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);

                ip->daddr = rpl_ip;
                ip->check = ~check;
                udp->check = 0;
                udp->dest = rpl_port;

                __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);
                
                struct ethhdr eth_tmp;
                __builtin_memcpy(&eth_tmp, data, sizeof(eth_tmp));

                __u16 udp_len = __builtin_bswap16(ip->tot_len) + sizeof(struct udphdr);
                __u16 ip_len = __builtin_bswap16(ip->tot_len) + len;

                bpf_xdp_adjust_head(ctx, -(__s32)len);
                void *new_data_end = (void *)(long)ctx->data_end;
                void *new_data = (void *)(long)ctx->data;

                if(new_data + sizeof(struct ethhdr) > new_data_end) return XDP_DROP;

                __builtin_memcpy(new_data, &eth_tmp, sizeof(eth_tmp));

                struct ethhdr *new_eth = new_data;
                if((void *)(new_eth + 1) > new_data_end) return XDP_DROP;
                struct iphdr *new_ip = (struct iphdr *)(new_eth + 1);
                if((void *)(new_ip + 1) > new_data_end) return XDP_DROP;
                struct udphdr *new_udp = (struct udphdr *)(new_ip + 1);
                if((void*)(new_udp + 1) > new_data_end) return XDP_DROP;

                new_udp->source = __builtin_bswap16(12345);
                new_udp->dest = value->upper_port;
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
                new_ip->saddr = 0x0400000a;
                new_ip->daddr = 0x0200000a;

                __u16 *p = (__u16 *)new_ip;
                check = (__u32)p[0] + p[1] + p[2] + p[3] + p[4] + p[5] + p[6] + p[7] + p[8] + p[9];
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                check = (check & 0xffff) + (check >> 16);
                new_ip->check = ~check;

                return XDP_PASS;  
            }   
        }
    }
    else if(ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (struct tcphdr *)((void*)ip + ip->ihl * 4);
        if((void*)tcp + sizeof(*tcp) > data_end) return XDP_DROP;

        struct proxyval val;
        val.ip = ip->daddr;
        val.port = tcp->dest;
        val.type = ip->protocol;
        val.pad = 0;

        struct proxykey *value = bpf_map_lookup_elem(&proxyrevmap, &val);
        
        if(value == NULL) {
            return XDP_PASS;
        }
        else {
            __u32 rpl_ip = value->ip;
            __u16 rpl_port = value->port;

            __u32 old_daddr = ip->daddr;
            __u32 old_ports = *(__u32*)tcp;
            tcp->dest = rpl_port;
            __u32 new_ports = *(__u32*)tcp;

            __u32 check = (__u32)(~tcp->check);
            check = bpf_csum_diff(&old_daddr, 4, &rpl_ip, 4, check);
            check = bpf_csum_diff(&old_ports, 4, &new_ports, 4, check);
            check = (check & 0xffff) + (check >> 16);
            check = (check & 0xffff) + (check >> 16);
            tcp->check = ~check;

            check = (__u32)(~ip->check);
            check = bpf_csum_diff(&old_daddr, 4, &rpl_ip, 4, check);
            check = (check & 0xffff) + (check >> 16);
            check = (check & 0xffff) + (check >> 16);
            
            ip->daddr = rpl_ip;
            ip->check = ~check;

            __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);
                
            struct ethhdr eth_tmp;
            __builtin_memcpy(&eth_tmp, data, sizeof(eth_tmp));

            __u16 udp_len = sizeof(struct udphdr) + __builtin_bswap16(ip->tot_len);
            __u16 ip_len = len + __builtin_bswap16(ip->tot_len);

            bpf_xdp_adjust_head(ctx, -(__s32)len);
            void *new_data_end = (void *)(long)ctx->data_end;
            void *new_data = (void *)(long)ctx->data;

            if(new_data + sizeof(struct ethhdr) > new_data_end) return XDP_DROP;

            __builtin_memcpy(new_data, &eth_tmp, sizeof(eth_tmp));

            struct ethhdr *new_eth = new_data;
            if((void *)(new_eth + 1) > new_data_end) return XDP_DROP;
            struct iphdr *new_ip = (struct iphdr *)(new_eth + 1);
            if((void *)(new_ip + 1) > new_data_end) return XDP_DROP;
            struct udphdr *new_udp = (struct udphdr *)(new_ip + 1);
            if((void*)(new_udp + 1) > new_data_end) return XDP_DROP;

            new_udp->source = __builtin_bswap16(12345);
            new_udp->dest = value->upper_port;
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
            new_ip->saddr = 0x0400000a;
            new_ip->daddr = 0x0200000a;

            __u16 *p = (__u16 *)new_ip;
            check = (__u32)p[0] + p[1] + p[2] + p[3] + p[4] + p[5] + p[6] + p[7] + p[8] + p[9];
            check = (check & 0xffff) + (check >> 16);
            check = (check & 0xffff) + (check >> 16);
            check = (check & 0xffff) + (check >> 16);
            new_ip->check = ~check;

            return XDP_PASS;  
        }
    }
    else {
        return XDP_PASS;
    }
}

char _license[] SEC("license") = "GPL";
