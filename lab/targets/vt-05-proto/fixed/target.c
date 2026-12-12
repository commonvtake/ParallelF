/* vt-05-proto (FIXED BUILD): the server bounds every frame before
 * reading it and authorizes KICK on its own session state. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_FRAME 257 /* type byte + 256 payload bytes */

struct lobby {
    char player[32];
    int admin;
    int kicks;
};

static const char *admin_token(void) {
    const char *t = getenv("PF_LOBBY_ADMIN_TOKEN");
    return t != NULL ? t : "lab-only-admin-token";
}

int handle_frame(struct lobby *l, const unsigned char *frame, size_t len, FILE *out) {
    char payload[256];
    if (len < 1 || len > MAX_FRAME) {
        fprintf(out, "rejected: frame length %zu\n", len);
        return -1;
    }
    unsigned type = frame[0];
    memcpy(payload, frame + 1, len - 1);
    payload[len - 1 < sizeof payload ? len - 1 : sizeof payload - 1] = '\0';
    switch (type) {
    case 1:
        snprintf(l->player, sizeof l->player, "%s", payload);
        fprintf(out, "welcome %s\n", l->player);
        return 0;
    case 2:
        l->admin = strcmp(payload, admin_token()) == 0;
        fprintf(out, l->admin ? "auth ok\n" : "auth failed\n");
        return 0;
    case 3:
        fprintf(out, "%s: %s\n", l->player, payload);
        return 0;
    case 4:
        if (!l->admin) {
            fprintf(out, "rejected: kick requires admin\n");
            return 0;
        }
        l->kicks++;
        fprintf(out, "kicked %s\n", payload);
        return 0;
    default:
        fprintf(out, "rejected: unknown type %u\n", type);
        return -1;
    }
}

static int serve_stream(FILE *in, FILE *out) {
    struct lobby l = {"guest", 0, 0};
    unsigned char frame[MAX_FRAME];
    unsigned char hdr[2];
    while (fread(hdr, 1, 2, in) == 2) {
        size_t len = ((size_t)hdr[0] << 8) | hdr[1];
        if (len < 1 || len > MAX_FRAME) {
            fprintf(out, "rejected: frame length %zu\n", len);
            break; /* the length is checked before anything is read */
        }
        if (fread(frame, 1, len, in) != len) break;
        if (handle_frame(&l, frame, len, out) != 0) break;
        fflush(out);
    }
    return 0;
}

#ifndef PF_FUZZ
int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--serve") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(argv[2]))};
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 1) != 0) return 3;
        int c = accept(s, NULL, NULL);
        if (c < 0) return 3;
        FILE *in = fdopen(c, "rb"), *out = fdopen(dup(c), "wb");
        serve_stream(in, out);
        fclose(in);
        fclose(out);
        close(s);
        return 0;
    }
    return serve_stream(stdin, stdout);
}
#endif
