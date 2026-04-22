# MessageU

A secure peer-to-peer messaging system built as a university project (Maman 15).  
Clients communicate through a central server using RSA + AES encryption so the server never sees plaintext.

## How it works

1. A client registers with the server, uploading its RSA public key.
2. Before sending a text message, the sender requests the recipient's public key, then sends an AES symmetric key encrypted with that public key.
3. All subsequent text messages are encrypted with the shared AES key.

The server stores only ciphertext and public keys — it cannot read any message content.

## Protocol

Custom binary protocol over TCP. All multi-byte integers are little-endian.

| Direction | Code | Description |
|-----------|------|-------------|
| Client → Server | 700 | Register (name + RSA public key) |
| Client → Server | 701 | Request client list |
| Client → Server | 702 | Request public key of a specific client |
| Client → Server | 703 | Send a message (text / symmetric key / key request) |
| Client → Server | 704 | Pull waiting messages |
| Server → Client | 2100 | Registration success (UUID) |
| Server → Client | 2101 | Client list |
| Server → Client | 2102 | Public key response |
| Server → Client | 2103 | Message delivered confirmation |
| Server → Client | 2104 | Waiting messages |
| Server → Client | 9000 | Error |

## Tech stack

- **Server** — Python 3, standard library only (socket, threading, struct)
- **Client** — C++11, [Boost.Asio](https://www.boost.org/doc/libs/release/libs/asio/) (networking), [Crypto++](https://www.cryptopp.com/) (RSA / AES)

## Project structure

```
Client/          C++ client source
Server/          Python server source
src/             Submission package (original build artifacts)
```

## Running the server

```bash
cd Server
python server.py
```

The server reads the port from `myport.info` (default: 1357).

## Building and running the client

Requires Boost and Crypto++ installed and linked.

The client reads the server address from `server.info` in the working directory:

```
127.0.0.1:1357
```

On first run the client will prompt for a username and create `me.info` with the generated RSA key pair.

## Client menu

```
110) Register
120) Request for clients list
130) Request for public key
140) Request for waiting messages
150) Send a text message
151) Send a request for symmetric key
152) Send your symmetric key
0)   Exit client
```

Typical flow for two users (Alice and Bob):
1. Both register (110)
2. Each requests the client list (120)
3. Alice requests Bob's public key (130)
4. Alice sends Bob a symmetric key (152)
5. Bob pulls his messages (140) — receives the key
6. Both can now exchange encrypted text messages (150)
