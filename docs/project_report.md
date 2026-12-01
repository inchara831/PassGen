# PassGen — Socket-Based Secure Password Generator
**Computer Networks Laboratory Project**

## 1. Abstract
PassGen is a client-server application written in C that uses TCP sockets. A client sends password
requirements (length and character types) to a server. The server validates the request, generates a
random password using the Linux kernel's cryptographically secure random source, and returns it to the
client. The project demonstrates TCP socket programming, a simple application-layer protocol, and secure
random number generation.

## 2. Introduction
Strong passwords are important for security, but people often choose weak or predictable ones. A
password generator solves this by producing random passwords. In this project the generator runs as a
network service, so it demonstrates how two processes communicate over TCP using the socket API. The
server listens on port 5003 and the client connects to it, sends a request and prints the reply.

## 3. Problem Statement
Design and implement a TCP client-server system in C where a client requests a password of a given
length and character set, and the server generates and returns a secure random password that satisfies
the request. The system must validate input, handle network errors and handle partial TCP reads and writes.

## 4. Objectives
- Implement a TCP client and server using the standard socket API in C.
- Define a simple, clear request-response protocol.
- Generate passwords with a cryptographically secure random number source (not `rand()`).
- Guarantee that every selected character category appears at least once.
- Validate all requests on the server and report errors clearly.
- Handle partial `send()` and `recv()` correctly.

## 5. Software and Hardware Requirements
**Software**
- Ubuntu / Linux / WSL
- GCC compiler, GNU Make
- Git (for version control)

**Hardware**
- Any computer able to run Linux or WSL (for example 1 GB RAM, 1 GHz processor)
- Network interface (the loopback interface is enough for local testing)

## 6. System Architecture
```
 +-----------+                                   +-----------+
 |  CLIENT   |   1. connect()                    |  SERVER   |
 |           | --------------------------------> | accept()  |
 |  user     |   2. PASSGEN 16 1 1 1 1\n         |           |
 |  input    | --------------------------------> | validate  |
 |           |                                   | generate  |
 |  prints   |   3. OK <password>\n              | (getrandom)|
 |  password | <-------------------------------- |           |
 +-----------+   4. close()                      +-----------+
          TCP / IPv4 / port 5003
```
The server handles clients one after another: it accepts a connection, serves one request, closes
that connection, and waits for the next client.

**Protocol**

| Message | Format |
|---------|--------|
| Request | `PASSGEN <length> <upper> <lower> <digits> <special>\n` |
| Success | `OK <password>\n` |
| Error   | `ERR <reason>\n` |

Each option is `0` (not selected) or `1` (selected). Every message ends with a newline, which tells the
receiver where the message finishes (TCP is a byte stream and has no message boundaries).

## 7. TCP Socket Programming Functions

| Function | Used in | Purpose |
|----------|---------|---------|
| `socket(AF_INET, SOCK_STREAM, 0)` | both | Create a TCP/IPv4 socket |
| `setsockopt(SO_REUSEADDR)` | server | Allow restarting the server immediately on the same port |
| `bind()` | server | Attach the socket to port 5003 |
| `listen()` | server | Mark the socket as passive and start queuing connections |
| `accept()` | server | Take the next client connection; returns a new socket |
| `connect()` | client | Start the TCP handshake with the server |
| `send()` | both | Send data (called in a loop until everything is sent) |
| `recv()` | both | Receive data (called until the newline arrives) |
| `close()` | both | Close the socket |

Helper functions: `htons()`, `htonl()`, `inet_pton()`, `inet_ntop()`.
`getrandom()` (from `<sys/random.h>`) is used to read secure random bytes from the kernel.

## 8. Algorithm

**Client**
1. Ask for the length (8–64) and ask yes/no for each of the four categories; repeat until valid.
2. Build the line `PASSGEN <length> <u> <l> <d> <s>\n`.
3. `socket()` → `connect()` to 127.0.0.1:5003 (print an error and exit if it fails).
4. Send the whole request (loop on `send()`).
5. Receive until a newline arrives (loop on `recv()`).
6. If the reply starts with `OK` print the password, if `ERR` print the reason.
7. `close()` the socket.

**Server**
1. `socket()`, `setsockopt()`, `bind()`, `listen()`.
2. Loop forever: `accept()` a client.
3. Receive one line (loop on `recv()`, reject lines longer than 127 bytes, 10-second timeout).
4. Validate: exactly 6 fields, first is `PASSGEN`, length is a number in 8–64, options are 0 or 1,
   at least one category selected, length is not smaller than the number of categories.
   On failure reply `ERR <reason>`.
5. Generate the password:
   1. Pick **one** random character from each selected category.
   2. Fill the remaining positions with random characters from the combined pool.
   3. Shuffle the whole password with the Fisher-Yates algorithm.
6. Send `OK <password>\n` (loop on `send()`), `close()` the client socket, go back to step 2.

**Secure random numbers.** `getrandom()` returns random bytes from the kernel. To choose a number in
`[0, n)` the server discards bytes that would make some values more likely than others (rejection
sampling), so every character has exactly the same probability (no modulo bias).

## 9. Implementation

| File | Description |
|------|-------------|
| `server.c` | TCP server: socket setup, request parsing/validation, password generation |
| `client.c` | TCP client: user input, request sending, reply printing |
| `Makefile` | `make` builds both programs, `make test` runs the tests, `make clean` removes binaries |
| `tests/test.sh` | Automated test script |

Important points in the code:
- `send_all()` loops until every byte is sent, because `send()` may send only part of the data.
- `recv_line()` loops until `\n` is received, because one `recv()` may return only part of a message.
- `MSG_NOSIGNAL` prevents the server from being killed if a client disconnects while it is sending.
- The server never prints or stores the generated password; it also wipes it from memory after sending.
- Special characters used: `!@#$%^&*()-_=+[]{};:,.<>?`

## 10. Sample Input and Output

**Compile and run**
```
$ make
$ ./server              (terminal 1)
$ ./client              (terminal 2)
```

**Client**
```
=== PassGen - Secure Password Generator ===
Enter password length (8-64): 16
Include uppercase letters (A-Z) (y/n): y
Include lowercase letters (a-z) (y/n): y
Include digits (0-9) (y/n): y
Include special characters (!@#$...) (y/n): y

Generated password: lq<K_M,g5?}Xfg<Q
```

**Digits only, length 12**
```
Generated password: 331124532345
```

**Server log**
```
PassGen server listening on port 5003 ...
[127.0.0.1] request: PASSGEN 16 1 1 1 1
[127.0.0.1] response: OK (password sent)
[127.0.0.1] request: PASSGEN 5 1 1 1 1
[127.0.0.1] response: ERR
```
Reply to the invalid request: `ERR Length must be a number between 8 and 64`

**Server not running**
```
Could not connect to server 127.0.0.1:5003 (Connection refused). Is it running?
```

## 11. Testing
All tests are automated in `tests/test.sh` (`make test`). Result: **31 passed, 0 failed**.

| # | Test | Expected | Result |
|---|------|----------|--------|
| 1 | Valid request, lengths 8, 16, 32, 64 | `OK` with exact length | Pass |
| 2 | Uppercase only / lowercase only / digits only / special only | Only that category | Pass |
| 3 | All four categories, 200 runs at length 8 | Every category present each time | Pass |
| 4 | Special characters (length 40) | Only characters from the special set | Pass |
| 5 | Length 7, 65, 0, -5, `abc`, huge number | `ERR` | Pass |
| 6 | No category selected (`0 0 0 0`) | `ERR` | Pass |
| 7 | Option value 2, missing field, extra field, wrong keyword, empty line | `ERR` | Pass |
| 8 | Over-long request (300 bytes) | `ERR` | Pass |
| 9 | Request sent in small pieces with delays | Password still generated | Pass |
| 10 | Client connects and disconnects without data | Server keeps running | Pass |
| 11 | Server not running | Client prints connection error, exits with non-zero code | Pass |
| 12 | Client re-asks on invalid length / no category | Prompts again, then succeeds | Pass |
| 13 | 10 consecutive client runs | All succeed | Pass |
| 14 | Two passwords of the same settings | Different | Pass |
| 15 | Server log | Contains no passwords | Pass |

Additional checks: the code compiles without warnings using `gcc -Wall -Wextra`; the full test suite also
passes when built with AddressSanitizer and UndefinedBehaviorSanitizer (no errors); 19,200 random digits
were generated and each digit 0–9 appeared roughly 1,920 times (uniform distribution); the source contains no
`rand()` or `srand()`.

## 12. Conclusion
PassGen demonstrates a complete TCP client-server application in C. It uses the standard socket calls,
a simple text protocol, safe handling of partial sends and receives, input validation on the server, and
secure random number generation from the operating system. All planned tests passed.

## 13. Future Enhancements
- Encrypt the connection with TLS (e.g. OpenSSL) so passwords cannot be sniffed on the network.
- Handle many clients at the same time using `fork()`, threads, or `select()`/`poll()`.
- Add IPv6 support and a configurable port and server address.
- Add options such as excluding similar-looking characters (`O`, `0`, `l`, `1`) or a custom symbol set.
- Add authentication and rate limiting on the server.
- Add a graphical or web front end for the client.
