/* libFuzzer harness for vt-05-proto: feeds arbitrary frame bodies to
 * handle_frame. Built with -DPF_FUZZ against either version. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct lobby {
    char player[32];
    int admin;
    int kicks;
};

int handle_frame(struct lobby *l, const unsigned char *frame, size_t len, FILE *out);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static FILE *sink;
    if (sink == NULL) sink = fopen("/dev/null", "w");
    struct lobby l = {"fuzz", 0, 0};
    handle_frame(&l, data, size, sink);
    return 0;
}
