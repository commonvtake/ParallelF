/* vt-03-intovf (FIXED BUILD): the size is computed with an overflow
 * check and bounded before allocating. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TABLE_BYTES (16u * 1024u * 1024u)

int main(void) {
    uint32_t count = 0, size = 0, bytes = 0;
    if (scanf("%u %u", &count, &size) != 2 || size == 0) {
        fprintf(stderr, "bad header\n");
        return 2;
    }
    if (__builtin_mul_overflow(count, size, &bytes) || bytes > MAX_TABLE_BYTES) {
        fprintf(stderr, "rejected: table too large\n");
        return 2;
    }
    unsigned char *table = malloc(bytes ? bytes : 1);
    if (table == NULL) return 3;
    char record[64];
    uint32_t i = 0;
    while (i < count && scanf("%63s", record) == 1) {
        memset(table + (size_t)i * size, record[0], size);
        i++;
    }
    printf("loaded %u records into %u bytes\n", i, bytes);
    free(table);
    return 0;
}
