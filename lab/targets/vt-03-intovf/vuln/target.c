/* vt-03-intovf (VULNERABLE BUILD): a sprite-table loader.
 *
 * Input: a header line "count size" followed by records. The table is
 * allocated as count * size in 32-bit arithmetic, which wraps for large
 * counts (CWE-190), so the allocation is too small and the records are
 * written past its end (CWE-122). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    uint32_t count = 0, size = 0;
    if (scanf("%u %u", &count, &size) != 2 || size == 0) {
        fprintf(stderr, "bad header\n");
        return 2;
    }
    uint32_t bytes = count * size; /* BUG: wraps around */
    unsigned char *table = malloc(bytes ? bytes : 1);
    if (table == NULL) return 3;
    char record[64];
    uint32_t i = 0;
    while (i < count && scanf("%63s", record) == 1) {
        memset(table + (size_t)i * size, record[0], size); /* writes past the allocation */
        i++;
    }
    printf("loaded %u records into %u bytes\n", i, bytes);
    free(table);
    return 0;
}
