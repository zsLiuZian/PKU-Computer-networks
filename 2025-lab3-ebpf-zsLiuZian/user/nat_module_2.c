#include "../test_utils/common.h"

struct map_key {
    __u32 ip;
    __u16 port;
    __u8 type;
    __u8 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct map_key);
    __type(value, struct map_key);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct map_key);
    __type(value, struct map_key);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} revmap SEC(".maps");

SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if((void *)(eth + 1) > data_end) {
        return XDP_DROP;
    }
    if(eth->h_proto != __builtin_bswap16(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = (struct iphdr*)(eth + 1);
    if((void *)(ip + 1) > data_end) {
        return XDP_DROP;
    }

    if(ip->ihl * 4 < sizeof(*ip))
        return XDP_DROP;

    if((void *)ip + ip->ihl * 4 > data_end) {
        return XDP_DROP;
    }

    if(ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr *)((void*)ip + ip->ihl * 4);
        
        if((void*)udp + sizeof(*udp) > data_end) {
            return XDP_DROP;
        }

        struct map_key revkey;
        revkey.ip = ip->daddr;
        revkey.port = udp->dest;
        revkey.type = ip->protocol;
        revkey.pad = 0;

        struct map_key *value = bpf_map_lookup_elem(&revmap, &revkey);
        
        if(value == NULL) {
            return XDP_PASS;
        }
  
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

        return XDP_PASS;

    }
    else if(ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (struct tcphdr *)((void*)ip + ip->ihl * 4);
        
        if((void*)tcp + sizeof(*tcp) > data_end) {
            return XDP_DROP;
        }

        struct map_key revkey;
        revkey.ip = ip->daddr;
        revkey.port = tcp->dest;
        revkey.type = ip->protocol;
        revkey.pad = 0;

        struct map_key *value = bpf_map_lookup_elem(&revmap, &revkey);
        
        if(value == NULL) {
            return XDP_PASS;
        }
  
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

        return XDP_PASS;
    }
    else {
        return XDP_PASS;
    }

}

char _license[] SEC("license") = "GPL";