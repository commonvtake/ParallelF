/* vt-04-uaf (VULNERABLE BUILD): a toy session manager.
 *
 * Commands on stdin: "open <name>", "close <name>", "touch <name>".
 * "close" frees the session but leaves the pointer in the table, so a
 * later "touch" uses freed memory: CWE-416. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS 8

struct session {
    char name[24];
    int touches;
};

static struct session *table[SLOTS];

static struct session **find(const char *name) {
    for (int i = 0; i < SLOTS; i++)
        if (table[i] != NULL && strcmp(table[i]->name, name) == 0) return &table[i];
    return NULL;
}

int main(void) {
    char cmd[16], name[24];
    while (scanf("%15s %23s", cmd, name) == 2) {
        if (strcmp(cmd, "open") == 0) {
            for (int i = 0; i < SLOTS; i++) {
                if (table[i] == NULL) {
                    table[i] = calloc(1, sizeof **table);
                    if (table[i] == NULL) return 3;
                    strcpy(table[i]->name, name);
                    break;
                }
            }
        } else if (strcmp(cmd, "close") == 0) {
            struct session **s = find(name);
            if (s != NULL) free(*s); /* BUG: the slot still points at it */
        } else if (strcmp(cmd, "touch") == 0) {
            struct session **s = find(name); /* reads the freed session */
            if (s != NULL) (*s)->touches++;
        }
    }
    puts("done");
    return 0;
}
