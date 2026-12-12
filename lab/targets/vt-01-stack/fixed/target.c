/* vt-01-stack (FIXED BUILD): the value's length is checked against the
 * destination before copying; over-long values are rejected, not
 * truncated silently. */
#include <stdio.h>
#include <string.h>

struct record {
    char name[32];
    int level;
};

/* Returns 0 on success, -1 when the line is rejected. */
static int parse_line(struct record *r, const char *line) {
    const char *eq = strchr(line, '=');
    if (eq == NULL) return 0;
    const char *value = eq + 1;
    if (strncmp(line, "name", (size_t)(eq - line)) == 0) {
        size_t n = strlen(value);
        if (n >= sizeof r->name) return -1;
        memcpy(r->name, value, n + 1);
    } else if (strncmp(line, "level", (size_t)(eq - line)) == 0) {
        if (sscanf(value, "%d", &r->level) != 1) return -1;
    }
    return 0;
}

int main(void) {
    char line[512];
    struct record r = {"anonymous", 1};
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        if (parse_line(&r, line) != 0) {
            fprintf(stderr, "rejected: value too long\n");
            return 2;
        }
    }
    printf("name=%s level=%d\n", r.name, r.level);
    return 0;
}
