/* vt-04-uaf (FIXED BUILD): the table owns its sessions; closing frees and
 * clears the slot in one place, so no dangling pointer survives. */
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

static void close_session(struct session **slot) {
    free(*slot);
    *slot = NULL;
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
            if (s != NULL) close_session(s);
        } else if (strcmp(cmd, "touch") == 0) {
            struct session **s = find(name);
            if (s == NULL) {
                fprintf(stderr, "rejected: no session %s\n", name);
                continue;
            }
            (*s)->touches++;
        }
    }
    for (int i = 0; i < SLOTS; i++)
        if (table[i] != NULL) close_session(&table[i]);
    puts("done");
    return 0;
}
