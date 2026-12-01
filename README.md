# PassGen — Socket-Based Secure Password Generator

A client-server application written in **C** using **TCP sockets** (IPv4, port **5003**).
The client asks the user for password requirements and sends them to the server.
The server generates a random password using the operating system's cryptographically
secure random number generator (`getrandom()`) and sends it back.

Made for the Computer Networks (CN) laboratory.

## Features

- TCP client-server architecture (`AF_INET`, `SOCK_STREAM`)
- Password length from 8 to 64 characters
- Choose uppercase, lowercase, digits and/or special characters
- Every selected category appears **at least once** in the password
- Secure randomness from `getrandom()` (no `rand()` / `srand()`), with no modulo bias
- Fisher-Yates shuffle using the same secure source
- Server validates every request and replies with a clear error if it is invalid
- Handles partial `send()` / `recv()` correctly (loops until the whole message is sent / received)
- Serves clients one after another in an endless loop
- Passwords are never written to the server log

## Prerequisites

- Linux, Ubuntu or WSL
- GCC and Make

```bash
sudo apt update && sudo apt install -y build-essential
```

## Compile

```bash
make
```

or manually:

```bash
gcc -Wall -Wextra -o server server.c
gcc -Wall -Wextra -o client client.c
```

## Run

Open **two terminals** in the project folder.

**Terminal 1 — start the server**

```bash
./server
```

**Terminal 2 — run the client** (as many times as you like)

```bash
./client              # connects to 127.0.0.1:5003
./client 192.168.1.10 # optional: connect to a server on another machine
```

## Sample output

Server terminal:

```
PassGen server listening on port 5003 ...
[127.0.0.1] request: PASSGEN 16 1 1 1 1
[127.0.0.1] response: OK (password sent)
[127.0.0.1] request: PASSGEN 12 0 0 1 0
[127.0.0.1] response: OK (password sent)
```

Client terminal:

```
=== PassGen - Secure Password Generator ===
Enter password length (8-64): 16
Include uppercase letters (A-Z) (y/n): y
Include lowercase letters (a-z) (y/n): y
Include digits (0-9) (y/n): y
Include special characters (!@#$...) (y/n): y

Generated password: lq<K_M,g5?}Xfg<Q
```

If the server is not running:

```
Could not connect to server 127.0.0.1:5003 (Connection refused). Is it running?
```

## Request / response format

Plain text, one line per message, ending with `\n`.

| Direction | Message |
|-----------|---------|
| Client → Server | `PASSGEN <length> <upper> <lower> <digits> <special>` (each option is `0` or `1`) |
| Server → Client | `OK <password>` on success |
| Server → Client | `ERR <reason>` on failure |

Example: `PASSGEN 16 1 1 1 0` asks for 16 characters with uppercase, lowercase and digits.

Special characters used: `!@#$%^&*()-_=+[]{};:,.<>?`

## Testing

An automated script starts the server, sends many requests and checks the results:

```bash
make test
```

It covers successful generation, lengths 8/16/32/64, each category alone, all categories
together (200 runs), special characters, invalid lengths, no category selected, malformed
and over-long requests, fragmented requests, server unavailable, and multiple sequential clients.

## Project structure

```
PassGen/
├── client.c
├── server.c
├── Makefile
├── README.md
├── .gitignore
├── docs/
│   └── project_report.md
├── screenshots/
└── tests/
    └── test.sh
```

## Socket functions used

| Server | Client |
|--------|--------|
| `socket()`, `setsockopt()`, `bind()`, `listen()`, `accept()`, `recv()`, `send()`, `close()` | `socket()`, `connect()`, `send()`, `recv()`, `close()` |

## Limitations

- Clients are handled one at a time (sequentially), as required.
- Traffic is **not encrypted** (plain TCP). The generated password is visible to anyone who can
  sniff the connection, so use it on localhost or a trusted network. See the report for TLS as a future enhancement.
- IPv4 only; the port is fixed at 5003.
- Linux-specific (`getrandom()`).
