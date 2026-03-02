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

SEC("tc_egress")

int tc_egress_func(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if((void *)(eth + 1) > data_end) {
        return TC_ACT_SHOT;
    }
    if(eth->h_proto != __builtin_bswap16(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr *ip = (struct iphdr*)(eth + 1);
    if((void *)(ip + 1) > data_end) {
        return TC_ACT_SHOT;
    }

    if(ip->ihl * 4 < sizeof(*ip))
        return TC_ACT_SHOT;

    if((void *)ip + ip->ihl * 4 > data_end) {
        return TC_ACT_SHOT;
    }

    __u32 daddr = ip->daddr;
    if((daddr & 0x000000ff) != 0x0000000a) {
        return TC_ACT_OK;
    }

    if(ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr *)((void*)ip + ip->ihl * 4);

        if((void*)udp + sizeof(*udp) > data_end) {
            return TC_ACT_SHOT;
        } 

        struct map_key key;
        key.ip = ip->saddr;
        key.port = udp->source;
        key.type = ip->protocol;
        key.pad = 0;

        struct map_key *value = bpf_map_lookup_elem(&map, &key);
        __u32 rpl_ip;
        __u32 rpl_port;
        if(value == NULL) {
            rpl_ip = 0x0200000a;
            rpl_port = bpf_get_prandom_u32() & 0xffff;
            //rpl = (bpf_get_prandom_u32() & 0xffffff00) + 0x0000000a;
            //rpl = __builtin_bswap32(rpl);
            struct map_key revkey = key;
            revkey.ip = rpl_ip;
            revkey.port = rpl_port;

            bpf_map_update_elem(&map, &key, &revkey, BPF_ANY);
            bpf_map_update_elem(&revmap, &revkey, &key, BPF_ANY);
        }
        else {
            rpl_ip = value->ip;
            rpl_port = value->port;
        }
        
        __u32 old_saddr = ip->saddr;
        __u32 check = (__u32)(~ip->check);
        check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
        check = (check & 0xffff) + (check >> 16);
        check = (check & 0xffff) + (check >> 16);
        
        ip->saddr = rpl_ip;
        ip->check = ~check;
        udp->check = 0;
        udp->source = rpl_port;

        return TC_ACT_OK;

    }
    else if(ip->protocol == IPPROTO_TCP) {

        struct tcphdr *tcp = (struct tcphdr *)((void*)ip + ip->ihl * 4);

        if((void*)tcp + sizeof(*tcp) > data_end) {
            //return TC_ACT_OK;
            return TC_ACT_SHOT;
        } 

        struct map_key key;
        key.ip = ip->saddr;
        key.port = tcp->source;
        key.type = ip->protocol;
        key.pad = 0;

        struct map_key *value = bpf_map_lookup_elem(&map, &key);
        __u32 rpl_ip;
        __u16 rpl_port;
        if(value == NULL) {
            rpl_ip = 0x0200000a;
            rpl_port = bpf_get_prandom_u32() & 0xffff;
            //rpl = (bpf_get_prandom_u32() & 0xffffff00) + 0x0000000a;
            //rpl = __builtin_bswap32(rpl);
            struct map_key revkey = key;
            revkey.ip = rpl_ip;
            revkey.port = rpl_port;

            bpf_map_update_elem(&map, &key, &revkey, BPF_ANY);
            bpf_map_update_elem(&revmap, &revkey, &key, BPF_ANY);
        }
        else {
            rpl_ip = value->ip;
            rpl_port = value->port;
        }

        __u32 old_saddr = ip->saddr;

        __u32 old_ports = *(__u32*)tcp;
        tcp->source = rpl_port;
        __u32 new_ports = *(__u32*)tcp;

        __u32 check = (__u32)(~tcp->check);
        check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
        check = bpf_csum_diff(&old_ports, 4, &new_ports, 4, check);
        check = (check & 0xffff) + (check >> 16);
        check = (check & 0xffff) + (check >> 16);
        tcp->check = ~check;

        check = (__u32)(~ip->check);
        check = bpf_csum_diff(&old_saddr, 4, &rpl_ip, 4, check);
        check = (check & 0xffff) + (check >> 16);
        check = (check & 0xffff) + (check >> 16);
        
        ip->saddr = rpl_ip;
        ip->check = ~check;

        return TC_ACT_OK;
    }
    else {
        return TC_ACT_OK;
        //return TC_ACT_SHOT;
    }
}

char _license[] SEC("license") = "GPL";