#include "rtp.h"
#include "util.h"
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h> 
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include <stdio.h>

#define MAXLINE 1500
#define MAXDATA 1460
#define FILEN 11000000
#define N 21000
#define HDLEN 11
#define ll long long 
#define MAXNUM (1 << 30)

int sockfd, clilen;
struct sockaddr_in addr, cliaddr;

char rcv[N][MAXLINE];
int confirm[N], length[N];

int check(char *buf, int n) {
    struct RtpHeader head;
    memcpy(&head, buf, HDLEN);
    uint32_t s = head.checksum;
    head.checksum = 0;
    memcpy(buf, &head, HDLEN);
    return (s == compute_checksum(buf, n));
}

ll get_time() {
    struct timeval t;
    gettimeofday(&t, NULL);
    return (ll)t.tv_sec * 1000 + (ll)t.tv_usec / 1000;
}

int my_recv(char *buf) {

    ll start_time = get_time();
    int n = -1;
    while(n == -1 && get_time() <= start_time + 5000) {
        clilen = sizeof(cliaddr);
        n = recvfrom(sockfd, buf, MAXLINE, MSG_DONTWAIT, (struct sockaddr *)&cliaddr, &clilen); 
    }
    return n;
}

void my_send(int seq_num, int flags) {
    char buf[MAXLINE];
    struct RtpHeader head;
    head.seq_num = seq_num;
    head.length = 0;
    head.flags = flags;
    head.checksum = 0;
    memcpy(buf, &head, HDLEN);
    head.checksum = compute_checksum(buf, HDLEN);
    memcpy(buf, &head, HDLEN);
    sendto(sockfd, buf, HDLEN, 0, (struct sockaddr *)&cliaddr, sizeof(cliaddr));
}

int main(int argc, char **argv) {
    if (argc != 5) {
        LOG_FATAL("Usage: ./receiver [listen port] [file path] [window size] "
                  "[mode]\n");
    }

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    bzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr  =htonl(INADDR_ANY);
    addr.sin_port = htons(atoi(argv[1]));

    bind(sockfd, (struct sockaddr *)&addr, sizeof(addr));

    int wdsize = atoi(argv[3]);
    int mode = atoi(argv[4]);

    char buf[MAXLINE];
    struct RtpHeader head;

    int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if(fd < 0) {
        LOG_FATAL("Open File Failed\n");
    }

    int exp = -1;
    if(mode) memset(confirm, 0, sizeof(confirm));

    while(1) {
        int n = my_recv(buf);
        if(n == -1) {
            return 0;
        }
        if(!check(buf, n)) continue;
        memcpy(&head, buf, HDLEN);

        if(head.flags == RTP_SYN) {
            my_send(head.seq_num + 1, (RTP_ACK | RTP_SYN));
            if(exp == -1) exp = (head.seq_num + 1) % MAXNUM;
        }
        else if(head.flags == RTP_FIN) {
            my_send(head.seq_num, (RTP_ACK | RTP_FIN));
        }
        else if(head.flags == 0) {
            int n = head.seq_num;
            if(!mode) {
                if(n == exp) {
                    exp = (exp + 1) % MAXNUM;
                    write(fd, buf + HDLEN, head.length);    
                }    
                my_send(exp, RTP_ACK);
            }
            else {
                if((n < exp && n >= exp - wdsize) || (exp - wdsize <= 0 && n - MAXNUM >= exp - wdsize)) {
                    my_send(n, RTP_ACK);
                }
                if((n >= exp && n < exp + wdsize) || (exp + wdsize >= MAXNUM && n < exp + wdsize - MAXNUM)) {
                    my_send(n, RTP_ACK);
                    memcpy(rcv[n % wdsize], buf + HDLEN, head.length);
                    confirm[n % wdsize] = n;
                    length[n % wdsize] = head.length;
                    while(confirm[exp % wdsize] == exp) {
                        write(fd, rcv[exp % wdsize], length[exp % wdsize]);
                        exp = (exp + 1) % MAXNUM;
                    }
                }
            }
        }
    }
    
    close(fd);
    return 0;
}
