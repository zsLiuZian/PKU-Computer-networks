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

int sockfd;
struct sockaddr_in addr;

char sd[N][MAXLINE];
int length[N], sdtime[N], confirm[N];
char tmp[FILEN], file[FILEN];

void my_send(char *buf, int seq_num, int length, int flags, char *data) {
    struct RtpHeader head;
    head.seq_num = seq_num;
    head.length = length;
    head.flags = flags;
    head.checksum = 0;
    memcpy(buf, &head, HDLEN);
    if(data) memcpy(buf + HDLEN, data, length);
    head.checksum = compute_checksum(buf, length + HDLEN);
    memcpy(buf, &head, HDLEN);
    sendto(sockfd, buf, length + HDLEN, 0, (struct sockaddr *)&addr, sizeof(addr));
}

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

int main(int argc, char **argv) {
    if (argc != 6) {
        LOG_FATAL("Usage: ./sender [receiver ip] [receiver port] [file path] "
                  "[window size] [mode]\n");
    }

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    bzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, argv[1], &addr.sin_addr);
    addr.sin_port = htons(atoi(argv[2]));

    int wdsize = atoi(argv[4]);
    int mode = atoi(argv[5]);

    
    char buf[MAXLINE];
    struct RtpHeader head;

    srand(time(0));
    unsigned int x = rand() % 32768;

    int ok = 0, total = 50;

    while(!ok && total--) {
        my_send(buf, x, 0, RTP_SYN, NULL);
        ll send_time = get_time();
        while(!ok && get_time() - send_time <= 100) {
            int n = recvfrom(sockfd, buf, MAXLINE, MSG_DONTWAIT, NULL, NULL);
            if(n > 0 && check(buf, n)) {
                memcpy(&head, buf, HDLEN);
                if(head.flags == (RTP_ACK | RTP_SYN) && head.seq_num == x + 1) ok = 1;
            }
        }
    }
    
    if(!ok) {
        return 0;
    }

    my_send(buf, x + 1, 0, RTP_ACK, NULL);

    int fd = open(argv[3], O_RDONLY);
    if(fd < 0) {
        LOG_FATAL("Open File Failed\n");
    }
    int file_len = 0, suc;
    
    while((suc = read(fd, tmp, MAXLINE)) > 0) {
        memcpy(file + file_len, tmp, suc);
        file_len += suc;
    }


    close(fd);

    int npck = (file_len - 1) / MAXDATA + 1;
    int last = x + npck;
    
    int base = x + 1;
    int len = 0;
    int send_time = get_time();
    if(mode) memset(confirm, 0, sizeof(confirm));

    for(int i = 0; i < wdsize && i < npck; i++) {
        int l = MAXDATA;
        if(len + l > file_len) l = file_len - len;
        my_send(buf, base + i, l, 0, file + len);
        memcpy(sd[(base + i) % wdsize], buf, l + HDLEN);
        length[(base + i) % wdsize] = l + HDLEN;
        if(mode) sdtime[(base + i) % wdsize] = get_time();
        len += l;
    }

    while(base <= last) {
        int n = recvfrom(sockfd, buf, MAXLINE, MSG_DONTWAIT, NULL, NULL);
        if(n > 0 && check(buf, n)) {
            memcpy(&head, buf, HDLEN);
            if(head.flags == RTP_ACK) {
                if(!mode) {
                    int conf = head.seq_num - 1;
                    while(base <= conf) {
                        base++;
                        if(base > last) break;
                        int l = MAXDATA;
                        if(len + l > file_len) l = file_len - len;
                        if(base + wdsize - 1 <= last) {
                            my_send(buf, base + wdsize - 1, l, 0, file + len);
                            memcpy(sd[(base + wdsize - 1) % wdsize], buf, l + HDLEN);
                            length[(base + wdsize - 1) % wdsize] = l + HDLEN;
                        }
                        len += l;
                    }

                }
                else {
                    int conf = head.seq_num;
                    if(conf >= base && conf < base + wdsize) confirm[conf % wdsize] = conf;

                    while(confirm[base % wdsize] == base) {

                        base++;
                        if(base > last) break;

                        int l = MAXDATA;
                        if(len + l > file_len) l = file_len - len;
                        if(base + wdsize - 1 <= last) {
                            my_send(buf, base + wdsize - 1, l, 0, file + len);
                            memcpy(sd[(base + wdsize - 1) % wdsize], buf, l + HDLEN);
                            length[(base + wdsize - 1) % wdsize] = l + HDLEN;
                            sdtime[(base + wdsize - 1) % wdsize] = get_time();
                        }
                        len += l;
                    }
                }
            }
                
        }
        if(!mode) {
            if(get_time() - send_time > 100) {
                for(int i = base; i < base + wdsize && i <= last; i++) {
                    sendto(sockfd, sd[i % wdsize], length[i % wdsize], 0, (struct sockaddr *)&addr, sizeof(addr));
                }
                send_time = get_time();
            }
        }
        else {
            for(int i = base; i < base + wdsize && i <= last; i++) {
                if(get_time() - sdtime[i % wdsize] > 100 && confirm[i % wdsize] != i) {
                    sendto(sockfd, sd[i % wdsize], length[i % wdsize], 0, (struct sockaddr *)&addr, sizeof(addr));
                    sdtime[i % wdsize] = get_time();
                }
            }
        }
    }

    ok = 0, total = 50;
    
    while(!ok && total--) {
        my_send(buf, last + 1, 0, RTP_FIN, NULL);
        ll send_time = get_time();
        while(!ok && get_time() - send_time <= 100) {
            int n = recvfrom(sockfd, buf, MAXLINE, MSG_DONTWAIT, NULL, NULL);
            if(n > 0 && check(buf, n)) {
                memcpy(&head, buf, HDLEN);
                if(head.flags == (RTP_ACK | RTP_FIN) && head.seq_num == last + 1) ok = 1;
            }
        }
    }

    return 0;
}
