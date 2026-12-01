/*
 * client.c - PassGen TCP client
 *
 * Usage: ./client [server_ip]      (default 127.0.0.1, port 5003)
 *
 * Sends:  PASSGEN <length> <upper> <lower> <digits> <special>\n
 * Gets :  OK <password>\n   or   ERR <reason>\n
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define PORT 5003
#define DEFAULT_IP "127.0.0.1"
#define MIN_LEN 8
#define MAX_LEN 64

/* Loop until the whole buffer is sent (send() may send only part of it) */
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

/* Read until '\n' (TCP may deliver the reply in several pieces).
 * Returns length, or -1 on error / connection closed early. */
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
            return -1;
        if (c == '\n') {
            if (used > 0 && buf[used - 1] == '\r')
                used--;
            buf[used] = '\0';
            return (int)used;
        }
        buf[used++] = c;
    }
    return -1;
}

/* Ask for a number in [lo, hi] until the user gives a valid one. */
static int ask_length(int lo, int hi)
{
    char in[64];
    for (;;) {
        char *end;
        long v;
        printf("Enter password length (%d-%d): ", lo, hi);
        if (fgets(in, sizeof in, stdin) == NULL)
            return -1; /* end of input */
        v = strtol(in, &end, 10);
        if (end != in && (*end == '\n' || *end == '\0') && v >= lo && v <= hi)
            return (int)v;
        printf("Invalid length. Please try again.\n");
    }
}

/* Ask a yes/no question. Returns 1 for yes, 0 for no, -1 on end of input. */
static int ask_yes_no(const char *question)
{
    char in[64];
    for (;;) {
        printf("%s (y/n): ", question);
        if (fgets(in, sizeof in, stdin) == NULL)
            return -1;
        if (in[0] == 'y' || in[0] == 'Y')
            return 1;
        if (in[0] == 'n' || in[0] == 'N')
            return 0;
        printf("Please answer y or n.\n");
    }
}

int main(int argc, char *argv[])
{
    const char *server_ip = (argc > 1) ? argv[1] : DEFAULT_IP;
    int length, opt[4];
    char request[64], reply[256];
    struct sockaddr_in saddr;
    int fd;

    printf("=== PassGen - Secure Password Generator ===\n");

    length = ask_length(MIN_LEN, MAX_LEN);
    if (length < 0)
        return 1;
    for (;;) {
        opt[0] = ask_yes_no("Include uppercase letters (A-Z)");
        opt[1] = ask_yes_no("Include lowercase letters (a-z)");
        opt[2] = ask_yes_no("Include digits (0-9)");
        opt[3] = ask_yes_no("Include special characters (!@#$...)");
        if (opt[0] < 0 || opt[1] < 0 || opt[2] < 0 || opt[3] < 0)
            return 1;
        if (opt[0] || opt[1] || opt[2] || opt[3])
            break;
        printf("Select at least one character category.\n");
    }

    snprintf(request, sizeof request, "PASSGEN %d %d %d %d %d\n",
             length, opt[0], opt[1], opt[2], opt[3]);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }

    memset(&saddr, 0, sizeof saddr);
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(PORT);
    if (inet_pton(AF_INET, server_ip, &saddr.sin_addr) != 1) {
        fprintf(stderr, "Invalid server IP address: %s\n", server_ip);
        close(fd);
        return 1;
    }

    if (connect(fd, (struct sockaddr *)&saddr, sizeof saddr) < 0) {
        fprintf(stderr, "Could not connect to server %s:%d (%s). Is it running?\n",
                server_ip, PORT, strerror(errno));
        close(fd);
        return 1;
    }

    if (send_all(fd, request, strlen(request)) < 0) {
        perror("send");
        close(fd);
        return 1;
    }

    if (recv_line(fd, reply, sizeof reply) < 0) {
        fprintf(stderr, "Failed to receive a complete reply from the server.\n");
        close(fd);
        return 1;
    }
    close(fd);

    if (strncmp(reply, "OK ", 3) == 0) {
        printf("\nGenerated password: %s\n", reply + 3);
        return 0;
    }
    if (strncmp(reply, "ERR ", 4) == 0) {
        fprintf(stderr, "\nServer rejected the request: %s\n", reply + 4);
        return 1;
    }
    fprintf(stderr, "\nUnexpected reply from server.\n");
    return 1;
}
