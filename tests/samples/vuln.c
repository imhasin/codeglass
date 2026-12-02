#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win(void) {
    system("/bin/cat flag.txt");
}

int check(const char *pw) {
    return strcmp(pw, "s3cr3t_p4ss") == 0;
}

void vuln(void) {
    char buf[64];
    gets(buf);
    printf(buf);
}

int main(int argc, char **argv) {
    char cmd[128];
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && check(argv[1])) {
        win();
    }
    snprintf(cmd, sizeof cmd, "echo %s", argv[1]);
    system(cmd);
    vuln();
    return 0;
}
