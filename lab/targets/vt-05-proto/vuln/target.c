/* vt-05-proto (VULNERABLE BUILD): a toy game-lobby service.
 *
 * Frames: 2-byte big-endian length L, then L bytes: a type byte and a
 * payload. Types: 1 HELLO <name>, 2 AUTH <token>, 3 CHAT <text>,
 * 4 KICK <player> (admins only).
 *
 * Two bugs, both server-side trust mistakes:
 *  - KICK never checks that the session authenticated as an admin
 *    (CWE-306, missing authentication for a critical function);
 *  - the payload is copied into a 256-byte buffer using the length the
 *    client sent (CWE-770 leading to CWE-787, out-of-bounds write).
 *
 * Reads frames from stdin, or serves one TCP client on 127.0.0.1 with
 * "--serve <port>". Educational target; run it only inside the lab. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct lobby {
    char player[32];
    int admin;
    int kicks;
};

static const char *admin_token(void) {
    const char *t = getenv("PF_LOBBY_ADMIN_TOKEN");
    return t != NULL ? t : "lab-only-admin-token";
}

/* Handles one frame body; returns 0 to continue, -1 to drop the client. */
int handle_frame(struct lobby *l, const unsigned char *frame, size_t len, FILE *out) {
    char payload[256];
    if (len < 1) return -1;
    unsigned type = frame[0];
    memcpy(payload, frame + 1, len - 1); /* BUG: len comes from the client */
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
    case 4: /* BUG: no l->admin check */
        l->kicks++;
        fprintf(out, "kicked %s\n", payload);
        return 0;
    default:
        return -1;
    }
}

static int serve_stream(FILE *in, FILE *out) {
    struct lobby l = {"guest", 0, 0};
    static unsigned char frame[65536];
    unsigned char hdr[2];
    while (fread(hdr, 1, 2, in) == 2) {
        size_t len = ((size_t)hdr[0] << 8) | hdr[1];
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
