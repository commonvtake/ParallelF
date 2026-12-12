/* vt-02-fmt (FIXED BUILD): the message is an argument, never the format.
 * -Wformat-security turns the original pattern into a compile error. */
#include <stdio.h>
#include <string.h>

static void log_message(const char *msg) {
    printf("[audit] %s\n", msg);
}

int main(void) {
    char line[256];
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        log_message(line);
    }
    return 0;
}
