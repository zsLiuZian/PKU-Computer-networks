#include<iostream>
#include<sys/socket.h>
#include<unistd.h>
#include<cstring>
#include<cstdio>
#include<netinet/in.h>
#include<arpa/inet.h>
#include<filesystem>
#include<fcntl.h>
#include<pthread.h>

using namespace std;
using namespace filesystem;
#define MAGIC_NUMBER_LENGTH 6
#define MAXLINE 1050000
#define LISTENQ 128

struct Data {
    char m_protocol[MAGIC_NUMBER_LENGTH]; 
    char m_type;                          
    char m_status;                      
    uint32_t m_length;                    
} __attribute__ ((packed));

Data myFTP;
path default_path;
pthread_mutex_t lock;

void Read(int connfd, char * buf, int target) {
    int len = 0, suc;
    while(len < target) {
        if((suc = read(connfd, buf + len, target - len)) == -1) {
            cerr << "Read Failed" << endl;
        }
        len += suc;
    }
}

void Write(int connfd, char * buf, int target) {
    int len = 0, suc;
    while(len < target) {
        if((suc = write(connfd, buf + len, target - len)) == -1) {
            cerr << "Write Failed" << endl;
        }
        len += suc;
    }
}


void handle(int connfd) {

    path now(default_path);
    int connecting = 1;

    while(connecting) {

        Data recv;

        char buf[MAXLINE];

        Read(connfd, buf, 12);
        memcpy(&recv, buf, 12);

        int read_len = ntohl(recv.m_length) - 12, write_len = 12;
        unsigned char type = recv.m_type;

        Read(connfd, buf + 12, read_len);


        pthread_mutex_lock(&lock);
        path old = current_path();
        current_path(now);

        if(type == 0xA1) {
            Data reply = myFTP;
            reply.m_type = 0xA2;
            reply.m_status = 1;
            reply.m_length = htonl(12);

            memcpy(buf, &reply, 12);

        }
        else if(type == 0xA3) {

            Data reply = myFTP;
            reply.m_type = 0xA4;
            reply.m_status = 1;

            char payload[MAXLINE];

            int len = 0;

            FILE *f = popen("ls", "r");  
            if (!f) {
                cerr << "Popen Failed" << endl;
            }
            char temp[MAXLINE];
            while(fgets(temp, sizeof(temp), f) != nullptr) {
                memcpy(payload + len, temp, strlen(temp));
                len += strlen(temp); 
            }
            
            pclose(f); 
            payload[len] = '\0';
            len += 1;
            reply.m_length = htonl(len + 12);
            
            memcpy(buf, &reply, 12);
            memcpy(buf + 12, payload, len);
            
            write_len += len;

        }
        else if(type == 0xA5) {

            cout << current_path() << endl;

            char payload[MAXLINE];
            memcpy(payload, buf + 12, read_len);
            
            Data reply = myFTP;
            reply.m_type = 0xA6;
            reply.m_length = htonl(12);
            reply.m_status = 1;


            if(exists(payload) && is_directory(payload)) {
                path add(payload);
                now = now / add;
            }
            else {
                reply.m_status = 0;
            }

            memcpy(buf, &reply, 12);

        }
        else if(type == 0xA7) {

            Data reply = myFTP;
            reply.m_type = 0xA8;
            reply.m_length = htonl(12);
            reply.m_status = 1;

            Data file = myFTP;
            file.m_type = 0xFF;

            char payload[MAXLINE];
            memcpy(payload, buf + 12, read_len);

            char file_payload[MAXLINE];
            int len = 0;
            if(exists(payload)) {
                int fd = open(payload, O_RDONLY);
                if(fd < 0) {
                    cerr << "Open Failed" << endl;
                }
                char tmp[MAXLINE];
                int suc;
                while((suc = read(fd, tmp, MAXLINE)) > 0) {
                    memcpy(file_payload + len, tmp, suc);
                    len += suc;
                }
                file.m_length = htonl(len + 12);
                close(fd);

                memcpy(buf, &reply, 12);
                memcpy(buf + 12, &file, 12);
                memcpy(buf + 24, &file_payload, len);

                write_len += 12 + len;

            }
            else {
                reply.m_status = 0;
                memcpy(buf, &reply, 12);

            }

        }
        else if(type == 0xA9) {
            
            Data reply = myFTP;
            reply.m_type = 0xAA;
            reply.m_length = htonl(12);

            char payload[MAXLINE];
            memcpy(payload, buf + 12, read_len);

            memcpy(buf, &reply, 12);
            Write(connfd, buf, 12);

            Data file;
            char file_payload[MAXLINE];

            Read(connfd, buf, 12);
            memcpy(&file, buf, 12);

            int file_len = ntohl(file.m_length) - 12;

            Read(connfd, buf + 12, file_len);
            memcpy(file_payload, buf + 12, file_len);

            int fd = open(payload, O_WRONLY | O_CREAT | O_TRUNC, 777);
            if(fd < 0) {
                cerr << "Open Failed" << endl;
            }

            int len = 0;
            while(len < file_len) {
                int suc = write(fd, file_payload + len, file_len - len);
                len += suc;
            }
            close(fd);

            write_len = 0;

        }
        else if(type == 0xAB) {

            Data reply = myFTP;
            reply.m_type = 0xAC;
            reply.m_length = htonl(12);
            reply.m_status = 1;

            Data file = myFTP;
            file.m_type = 0xFF;

            char payload[MAXLINE];
            memcpy(payload, buf + 12, read_len);

            char file_payload[MAXLINE];
            int len = 0;
            if(exists(payload)) {


                FILE *f = popen((string("sha256sum ") + string(payload)).c_str(), "r");  
                if (!f) {
                    cerr << "Popen Failed" << endl;
                }
                char temp[MAXLINE];
                while(fgets(temp, sizeof(temp), f) != nullptr) {
                    memcpy(file_payload + len, temp, strlen(temp));
                    len += strlen(temp); 
                }
                    
                pclose(f); 
                file_payload[len] = '\0';
                len += 1;
                file.m_length = htonl(len + 12);

        
                memcpy(buf, &reply, 12);
                memcpy(buf + 12, &file, 12);
                memcpy(buf + 24, &file_payload, len);

                write_len += 12 + len;

            }
            else {
                reply.m_status = 0;
                memcpy(buf, &reply, 12);
            }


        }
        else if(type == 0xAD) {
            Data reply = myFTP;
            reply.m_type = 0xAE;
            reply.m_length = htonl(12);

            memcpy(buf, &reply, 12);
            connecting = 0;
        }

        current_path(old);
        pthread_mutex_unlock(&lock);

        Write(connfd, buf, write_len);

    }
}

void *thread_func(void *arg) {

    int connfd = *(int *)arg;
    free(arg);
    handle(connfd);
    close(connfd);

}

int main(int argc, char **argv) {

    default_path = current_path();

    const char prot[6] = {'\xc1', '\xa1', '\x10', 'f', 't', 'p'};
    memcpy(myFTP.m_protocol, prot, 6);
    int listenfd, connfd;
    socklen_t clilen;
    struct sockaddr_in cliaddr, servaddr;


    if((listenfd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        cerr << "Socket Failed" << endl;
    }

    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_port = htons(stoi(string(argv[2])));

    inet_pton(AF_INET, argv[1], &servaddr.sin_addr);

    if(bind(listenfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) == -1) {
        cerr << "Bind Failed" << endl;
    }
    if(listen(listenfd, LISTENQ) == -1) {
        cerr << "Listen Failed" << endl;
    }

    pthread_mutex_init(&lock, NULL);

    while(true) {

        clilen = sizeof(cliaddr);
        if((connfd = accept(listenfd, (struct sockaddr *)&cliaddr, &clilen)) == -1) {
            cerr << "Accept Failed" << endl;
        }

        pthread_t tid;
        int *pconn = (int *)malloc(sizeof(int));
        *pconn = connfd;
        pthread_create(&tid, NULL, thread_func, pconn);
        pthread_detach(tid); 

        //handle(connfd);
        //close(connfd);
    }

    return 0;
}