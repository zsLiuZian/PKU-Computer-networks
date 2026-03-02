#include <cstdio>
#include <iostream>
#include <string>
#include <cstring>

void runCommand(const char *cmd) {
    char payload[2048];
    int length = 0;

    FILE *f = popen("ls", "r");  
    if (!f) {
        //perror("popen failed");
        //return "";
    }

    char temp[2048];
    while(fgets(temp, sizeof(temp), f) != nullptr) {
        memcpy(payload + length, temp, strlen(temp));
        length += strlen(temp); 
    }
    payload[length] = '\0';
    printf("%s", payload);

    pclose(f);  // 关闭管道
}

int main() {
    runCommand("ls");
    return 0;
}