/*
 * server.c - PassGen TCP server (IPv4, port 5003)
 *
 * Protocol (one text line per message, terminated by '\n'):
 *   Request : PASSGEN <length> <upper> <lower> <digits> <special>
 *             length = 8..64, each option is 0 or 1
 *   Reply   : OK <password>        on success
 *             ERR <reason>         on failure
 *
 * Build: gcc -Wall -Wextra -o server server.c
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define PORT 5003
#define BACKLOG 5
#define MIN_LEN 8
#define MAX_LEN 64
#define REQ_MAX 128 /* longest request line we accept */

static const char UPPER[]   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char LOWER[]   = "abcdefghijklmnopqrstuvwxyz";
static const char DIGITS[]  = "0123456789";
static const char SPECIAL[] = "!@#$%^&*()-_=+[]{};:,.<>?";

/* ---------- secure random helpers ---------- */

/* Fill buf with len random bytes from the OS (getrandom). 0 = ok, -1 = error */
static int random_bytes(unsigned char *buf, size_t len)
{
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(buf + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* Uniform random number in [0, n) for 1 <= n <= 256.
 * Values that would cause modulo bias are thrown away and redrawn. */
static int random_below(unsigned n, unsigned *out)
{
    unsigned limit = 256 - (256 % n);
    unsigned char b;
    do {
        if (random_bytes(&b, 1) < 0)
            return -1;
    } while (b >= limit);
    *out = b % n;
    return 0;
}

/* Build a password. Returns 0 on success, -1 if the OS random source fails. */
static int generate_password(int length, int up, int low, int dig, int spec,
                             char *out)
{
    const char *sets[4];
    char pool[128];
    int nsets = 0;
    unsigned r;
    int i;

    pool[0] = '\0';
    if (up)   { sets[nsets++] = UPPER;   strcat(pool, UPPER); }
    if (low)  { sets[nsets++] = LOWER;   strcat(pool, LOWER); }
    if (dig)  { sets[nsets++] = DIGITS;  strcat(pool, DIGITS); }
    if (spec) { sets[nsets++] = SPECIAL; strcat(pool, SPECIAL); }

    /* 1. one guaranteed character from every selected category */
    for (i = 0; i < nsets; i++) {
        if (random_below((unsigned)strlen(sets[i]), &r) < 0)
            return -1;
        out[i] = sets[i][r];
    }

    /* 2. remaining characters from the combined pool */
    for (; i < length; i++) {
        if (random_below((unsigned)strlen(pool), &r) < 0)
            return -1;
        out[i] = pool[r];
    }

    /* 3. Fisher-Yates shuffle so the guaranteed characters are not
     *    always at the start */
    for (i = length - 1; i > 0; i--) {
        char tmp;
        if (random_below((unsigned)i + 1, &r) < 0)
            return -1;
        tmp = out[i];
        out[i] = out[r];
        out[r] = tmp;
    }

    out[length] = '\0';
    return 0;
}

/* ---------- reliable socket I/O ---------- */

/* send() may write fewer bytes than asked, so loop until all are sent */
static int send_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

/* TCP is a byte stream: keep calling recv() until '\n' arrives.
 * Returns line length (without '\n'; 0 = empty line), -3 if the client closed
 * without sending anything,
 * -1 on error/timeout, -2 if the line is too long. */
static int recv_line(int fd, char *buf, size_t size)
{
    size_t used = 0;
    while (used < size - 1) {
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return used == 0 ? -3 : -1;
        if (c == '\n') {
            if (used > 0 && buf[used - 1] == '\r')
                used--;
            buf[used] = '\0';
            return (int)used;
        }
        buf[used++] = c;
    }
    return -2;
}

/* ---------- request handling ---------- */

/* Parse a whole-string integer. Returns 0 on success, -1 otherwise. */
static int parse_int(const char *s, long *value)
{
    char *end;
    if (s == NULL || *s == '\0')
        return -1;
    errno = 0;
    *value = strtol(s, &end, 10);
    if (errno != 0 || *end != '\0')
        return -1;
    return 0;
}

/* Validate the request line and fill reply with "OK ..." or "ERR ...". */
static void process_request(char *line, char *reply, size_t reply_size)
{
    char *save = NULL;
    char *tok[6];
    long len, opt[4];
    int i, count = 0;
    char password[MAX_LEN + 1];

    for (char *t = strtok_r(line, " ", &save); t != NULL;
         t = strtok_r(NULL, " ", &save)) {
        if (count == 6) { count = 7; break; }
        tok[count++] = t;
    }

    if (count != 6 || strcmp(tok[0], "PASSGEN") != 0) {
        snprintf(reply, reply_size, "ERR Invalid request format\n");
        return;
    }
    if (parse_int(tok[1], &len) < 0 || len < MIN_LEN || len > MAX_LEN) {
        snprintf(reply, reply_size,
                 "ERR Length must be a number between %d and %d\n",
                 MIN_LEN, MAX_LEN);
        return;
    }
    for (i = 0; i < 4; i++) {
        if (parse_int(tok[2 + i], &opt[i]) < 0 || (opt[i] != 0 && opt[i] != 1)) {
            snprintf(reply, reply_size, "ERR Options must be 0 or 1\n");
            return;
        }
    }
    if (!opt[0] && !opt[1] && !opt[2] && !opt[3]) {
        snprintf(reply, reply_size,
                 "ERR Select at least one character category\n");
        return;
    }
    if (len < opt[0] + opt[1] + opt[2] + opt[3]) {
        snprintf(reply, reply_size, "ERR Length too short for the options\n");
        return;
    }

    if (generate_password((int)len, (int)opt[0], (int)opt[1], (int)opt[2],
                          (int)opt[3], password) < 0) {
        snprintf(reply, reply_size, "ERR Server could not get secure randomness\n");
        return;
    }
    snprintf(reply, reply_size, "OK %s\n", password);
    /* wipe the password from server memory */
    memset(password, 0, sizeof password);
}

static void handle_client(int cfd, const struct sockaddr_in *addr)
{
    char line[REQ_MAX];
    char reply[MAX_LEN + 64];
    char ip[INET_ADDRSTRLEN];
    int n;

    inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof ip);

    n = recv_line(cfd, line, sizeof line);
    if (n == -3) {
        printf("[%s] client closed without sending a request\n", ip);
        return;
    }
    if (n == -1) {
        printf("[%s] receive error or timeout\n", ip);
        return;
    }
    if (n == -2) {
        printf("[%s] request too long, rejected\n", ip);
        send_all(cfd, "ERR Request too long\n", 21);
        return;
    }

    /* log the request but never the generated password */
    printf("[%s] request: %s\n", ip, line);
    process_request(line, reply, sizeof reply);
    printf("[%s] response: %s\n", ip, strncmp(reply, "OK", 2) == 0 ? "OK (password sent)" : "ERR");

    if (send_all(cfd, reply, strlen(reply)) < 0)
        perror("send");
    memset(reply, 0, sizeof reply);
}

int main(void)
{
    int sfd, opt = 1;
    struct sockaddr_in saddr;

    setvbuf(stdout, NULL, _IOLBF, 0); /* show log lines immediately */

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        return 1;
    }
    /* allow quick restart of the server on the same port */
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);

    memset(&saddr, 0, sizeof saddr);
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_ANY);
    saddr.sin_port = htons(PORT);

    if (bind(sfd, (struct sockaddr *)&saddr, sizeof saddr) < 0) {
        perror("bind");
        close(sfd);
        return 1;
    }
    if (listen(sfd, BACKLOG) < 0) {
        perror("listen");
        close(sfd);
        return 1;
    }
    printf("PassGen server listening on port %d ...\n", PORT);

    for (;;) { /* clients are served one after another */
        struct sockaddr_in caddr;
        socklen_t clen = sizeof caddr;
        struct timeval tv = { 10, 0 };
        int cfd = accept(sfd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            perror("accept");
            continue;
        }
        /* a silent client must not block the server forever */
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        handle_client(cfd, &caddr);
        close(cfd);
    }

    close(sfd); /* not reached; stop with Ctrl+C */
    return 0;
}
