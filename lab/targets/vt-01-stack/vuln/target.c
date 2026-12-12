/* vt-01-stack (VULNERABLE BUILD): a config-record parser.
 *
 * Reads "key=value" lines from stdin and stores the value of the "name"
 * key in a fixed 32-byte buffer. The copy trusts the input's length:
 * CWE-121, stack-based buffer overflow. Educational target for the
 * ParallelF Security Lab; build and run it only inside the lab. */
#include <stdio.h>
#include <string.h>

struct record {
    char name[32];
    int level;
};

static void parse_line(struct record *r, const char *line) {
    const char *eq = strchr(line, '=');
    if (eq == NULL) return;
    if (strncmp(line, "name", (size_t)(eq - line)) == 0) {
        strcpy(r->name, eq + 1); /* BUG: no bound on the value's length */
    } else if (strncmp(line, "level", (size_t)(eq - line)) == 0) {
        sscanf(eq + 1, "%d", &r->level);
    }
}

int main(void) {
    char line[512];
    struct record r = {"anonymous", 1};
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        char local[32];                /* a neighbour on the stack */
        strcpy(local, "ok");
        parse_line(&r, line);
        (void)local;
    }
    printf("name=%s level=%d\n", r.name, r.level);
    return 0;
}
