CC     = gcc
CFLAGS = -std=gnu11 -Wall -Wextra -O2

all: server client

server: server.c
	$(CC) $(CFLAGS) -o $@ $<

client: client.c
	$(CC) $(CFLAGS) -o $@ $<

test: all
	bash tests/test.sh

clean:
	rm -f server client

.PHONY: all test clean
