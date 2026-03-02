#include "../test_utils/common.h"

SEC("tc_egress")
int tc_egress_func(struct __sk_buff* skb) {

    //return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if((void *)(eth + 1) > data_end) return TC_ACT_SHOT;
    if(eth->h_proto != __builtin_bswap16(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *ip = (struct iphdr*)(eth + 1);
    if((void *)(ip + 1) > data_end) return TC_ACT_SHOT;
    if(ip->ihl * 4 < sizeof(*ip)) return TC_ACT_SHOT;
    if((void *)ip + ip->ihl * 4 > data_end) return TC_ACT_SHOT;


    if(ip->saddr == 0x0400000a && ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr *)((void*)ip + ip->ihl * 4);
        if((void*)udp + sizeof(*udp) > data_end) return TC_ACT_SHOT;

        if(__builtin_bswap16(udp->source) == 12345) {
            __u32 len = sizeof(struct iphdr) + sizeof(struct udphdr);
        
            if(bpf_skb_adjust_room(skb, -(__s32)len, BPF_ADJ_ROOM_MAC, 0)) return TC_ACT_SHOT;
        }
        
    }

    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";