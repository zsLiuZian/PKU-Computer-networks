#include<iostream>
#include<sys/socket.h>
#include<unistd.h>
#include<cstring>
#include<cstdio>
#include<netinet/in.h>
#include<arpa/inet.h>
#include<filesystem>
#include<fcntl.h>
#include<vector>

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

struct Cmd {
    string type;
    vector<string> args;
};

Cmd parse(const string &line) {
    Cmd cmd;
    istringstream input(line);

    input >> cmd.type;

    string arg;
    while(input >> arg) {
        cmd.args.push_back(arg);
    }
    return cmd;
}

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

int Open(Cmd cmd) {

    int sockfd;
    struct sockaddr_in servaddr;
    if((sockfd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        cerr << "Socket Failed" << endl;
    }
    memset(&servaddr, 0, sizeof(servaddr));

    servaddr.sin_family = AF_INET;
    servaddr.sin_port = htons(stoi(cmd.args[1]));
    inet_pton(AF_INET, cmd.args[0].c_str(), &servaddr.sin_addr);

    if((connect(sockfd, (struct sockaddr *)&servaddr, sizeof(servaddr))) == -1) {
        cerr << "Connect Failed" << endl;
    }


    Data req = myFTP, recv;
    req.m_type = 0xA1;
    req.m_length = htonl(12);

    char buf[MAXLINE];
    
    memcpy(buf, &req, 12);
    Write(sockfd, buf, 12);

    Read(sockfd, buf, 12);
    memcpy(&recv, buf, 12);

    return sockfd;
}

void Ls(int sockfd) {

    Data req = myFTP, recv;
    req.m_type = 0xA3;
    req.m_length = htonl(12);

    char buf[MAXLINE];
    memcpy(buf, &req, 12);
    Write(sockfd, buf, 12);

    Read(sockfd, buf, 12);
    memcpy(&recv, buf, 12);

    int read_len = ntohl(recv.m_length) - 12;
    Read(sockfd, buf + 12, read_len);
    cout << (buf + 12) << endl;
}

void Cd(int sockfd, Cmd cmd) {
    Data req = myFTP, recv;
    req.m_type = 0xA5;

    char buf[MAXLINE];
    char payload[MAXLINE];

    memcpy(payload, cmd.args[0].c_str(), cmd.args[0].length());
    int length =cmd.args[0].length();
    payload[length] = '\0';
    length += 1;

    req.m_length = htonl(length + 12);
    memcpy(buf, &req, 12);
    memcpy(buf + 12, payload, length);
    Write(sockfd, buf, length + 12);

    Read(sockfd, buf, 12);
    memcpy(&recv, buf, 12);
}


void Get(int sockfd, Cmd cmd) {
    
    
    Data req = myFTP, recv;
    req.m_type = 0xA7;

    char buf[MAXLINE];
    char payload[MAXLINE];

    memcpy(payload, cmd.args[0].c_str(), cmd.args[0].length());
    int length =cmd.args[0].length();
    payload[length] = '\0';
    length += 1;

    req.m_length = htonl(length + 12);
    memcpy(buf, &req, 12);
    memcpy(buf + 12, payload, length);
    Write(sockfd, buf, length + 12);

    Read(sockfd, buf, 12);
    memcpy(&recv, buf, 12);

    int status = recv.m_status;
    if(status) {

        Data file;

        Read(sockfd, buf + 12, 12);
        memcpy(&file, buf + 12, 12);
        int file_len = ntohl(file.m_length) - 12;
        Read(sockfd, buf + 24, file_len);

        char file_payload[MAXLINE];
        memcpy(file_payload, buf + 24, file_len);

        int fd = open(payload, O_WRONLY | O_CREAT | O_TRUNC, 0777);
        if(fd < 0) {
            cerr << "Open Failed" << endl;
        }

        int len = 0;
        while(len < file_len) {
            int suc = write(fd, file_payload + len, file_len - len);
            len += suc;
        }
        close(fd);

    }
    else {
        cout << payload << " not existed" << endl;
    }
}

void Put(int sockfd, Cmd cmd) {

    Data req = myFTP, recv;
    req.m_type = 0xA9;

    char buf[MAXLINE];
    char payload[MAXLINE];

    memcpy(payload, cmd.args[0].c_str(), cmd.args[0].length());
    int length =cmd.args[0].length();
    payload[length] = '\0';
    length += 1;

    if(exists(payload)) {

        req.m_length = htonl(length + 12);
        memcpy(buf, &req, 12);
        memcpy(buf + 12, payload, length);

        Write(sockfd, buf, length + 12);

        Read(sockfd, buf, 12);
        memcpy(&recv, buf, 12);

        int fd = open(payload, O_RDONLY);
        if(fd < 0) {
            cerr << "Open Failed" << endl;
        }
        char file_payload[MAXLINE], tmp[MAXLINE];
        int suc, len;
        while((suc = read(fd, tmp, MAXLINE)) > 0) {
            memcpy(file_payload + len, tmp, suc);
            len += suc;
        }
        close(fd);
        Data file = myFTP;
        file.m_type = 0xFF;
        file.m_length = htonl(len + 12);

        memcpy(buf, &file, 12);
        memcpy(buf + 12, file_payload, len);
        Write(sockfd, buf, len + 12);

    }
    else {
        cout << payload << " not existed" << endl;
    }
    
}


void Sha256(int sockfd, Cmd cmd) {
    Data req = myFTP, recv;
    req.m_type = 0xAB;

    char buf[MAXLINE];
    char payload[MAXLINE];

    memcpy(payload, cmd.args[0].c_str(), cmd.args[0].length());
    int length =cmd.args[0].length();
    payload[length] = '\0';
    length += 1;

    req.m_length = htonl(length + 12);
    memcpy(buf, &req, 12);
    memcpy(buf + 12, payload, length);
    Write(sockfd, buf, length + 12);

    Read(sockfd, buf, 12);
    memcpy(&recv, buf, 12);

    int status = recv.m_status;
    if(status) {

        Data file;
        Read(sockfd, buf + 12, 12);
        memcpy(&file, buf + 12, 12);
        int file_len = ntohl(file.m_length) - 12;
        Read(sockfd, buf + 24, file_len);
        cout << (buf + 24) << endl;

    }
    else {
        cout << payload << " not existed" << endl;
    }
}

void Quit(int sockfd) {

    Data req = myFTP, recv;
    req.m_type = 0xAD;
    req.m_length = htonl(12);

    char buf[MAXLINE];
    
    memcpy(buf, &req, 12);
    Write(sockfd, buf, 12);

    Read(sockfd, buf, MAXLINE);
    memcpy(&recv, buf, 12);

    close(sockfd);

}


int main() {

    const char prot[6] = {'\xc1', '\xa1', '\x10', 'f', 't', 'p'};
    memcpy(myFTP.m_protocol, prot, 6);

    while(true) {

        cout << "> ";

        int connecting = 0, sockfd;
        string line;
        getline(cin, line);
        Cmd cmd = parse(line);

        if(cmd.type == "open") {
            sockfd = Open(cmd);
            connecting = 1;
            cout << "Connected" << endl;
        }
        else if(cmd.type == "ls") {
            Ls(sockfd);
        }
        else if(cmd.type == "cd") {
            Cd(sockfd, cmd);
        }
        else if(cmd.type == "get") {
            Get(sockfd, cmd);
        }
        else if(cmd.type == "put") {
            Put(sockfd, cmd);
        }
        else if(cmd.type == "sha256") {
            Sha256(sockfd, cmd);
        }
        else if(cmd.type == "quit") {
            if(connecting) {
                Quit(sockfd);
            }
            else break;
        }

    }
    return 0;
}