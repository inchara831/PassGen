# PassGen — Socket-Based Secure Password Generator

PassGen is a client-server project written in **C** using **TCP sockets** (IPv4, port 5003).
The client asks the user for a password length and character types and sends them to the server.
The server checks the request, generates a random password and sends it back to the client.

Made for the Computer Networks laboratory.

## Main features

- TCP client and server using `socket()`, `bind()`, `listen()`, `accept()`, `connect()`, `send()`, `recv()` and `close()`
- Password length from 8 to 64 characters
- Choose uppercase letters, lowercase letters, digits and special characters
- Every selected character type appears at least once in the password
- Secure random numbers from the operating system (`getrandom()`), not `rand()`
- The server checks every request and replies with a clear error if it is invalid
- Handles partial `send()` and `recv()` correctly
- Passwords are never written to the server log

## How to compile and run

You need Linux, Ubuntu or WSL with GCC and Make:

```bash
sudo apt update && sudo apt install -y build-essential
```

Compile:

```bash
make
```

Run the server in **terminal 1**:

```bash
./server
```

Run the client in **terminal 2**:

```bash
./client
```

The client connects to `127.0.0.1` by default. To use another computer: `./client <server-ip>`

Example client session:

```
=== PassGen - Secure Password Generator ===
Enter password length (8-64): 16
Include uppercase letters (A-Z) (y/n): y
Include lowercase letters (a-z) (y/n): y
Include digits (0-9) (y/n): y
Include special characters (!@#$...) (y/n): y

Generated password: lq<K_M,g5?}Xfg<Q
```

## How to run tests

```bash
make test
```

This starts the server automatically, sends many valid and invalid requests and prints
`Result: 31 passed, 0 failed` when everything works.

## Limitations

- The connection is not encrypted, so use it on localhost or a trusted network
- The server handles one client at a time
- Works on IPv4 and Linux only, and the port is fixed at 5003

## Folders

- `docs/` — project report
- `screenshots/` — demo screenshots
- `tests/` — automated test script
