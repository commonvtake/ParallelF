/* vt-02-fmt (VULNERABLE BUILD): an audit logger that prints each message
 * it receives. The message is used as the format string: CWE-134. A
 * message containing conversion specifiers reads (and with %n writes)
 * memory the caller never passed. */
#include <stdio.h>
#include <string.h>

static void log_message(const char *msg) {
    printf("[audit] ");
    printf(msg); /* BUG: user data as the format */
    printf("\n");
}

int main(void) {
    char line[256];
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        log_message(line);
    }
    return 0;
}
