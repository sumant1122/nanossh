# nanossh 🦀

[![CI](https://github.com/sumant1122/nanossh/actions/workflows/ci.yml/badge.svg)](https://github.com/sumant1122/nanossh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)

**nanossh** is an ultra-lightweight, encrypted SSH-like remote shell protocol and standalone binary written in Rust. It is engineered specifically for resource-constrained machines (such as older laptops with 1–2 GB RAM, Raspberry Pi Zeros, embedded Linux boards, or minimal containers) connecting to modern Macs or Linux workstations.

---

## Table of Contents

- [Highlights](#-highlights-for-low-spec--2gb-ram-machines)
- [nanossh vs OpenSSH](#-nanossh-vs-openssh)
- [Quickstart](#-quickstart)
- [Architecture & Protocol Specification](#-architecture--protocol-specification)
- [Building & Cross-Compiling](#-building--cross-compiling)
- [Running Tests](#-running-tests)
- [Systemd Service (Auto-Start)](#-systemd-service-for-auto-starting-on-laptop-boot)
- [Contributing & Security](#-contributing--security)

---

## ⚡ Highlights for Low-Spec / 2GB RAM Machines

- **Tiny Memory Footprint:** Consumes only **~2.5 MB Resident Memory (RSS)** at runtime (<0.15% of 2 GB RAM).
- **Fast CPU Cipher without Hardware AES:** Uses **ChaCha20-Poly1305** AEAD, which runs fast on older x86/x86_64 CPUs (Core 2 Duo, Atom, older Celerons) that lack hardware AES-NI instructions.
- **Single Self-Contained Binary:** **1.0 MB** stripped binary with zero external runtime dependencies.
- **1-RTT Handshake:** Connects and opens an interactive shell in a single network round-trip.
- **True Interactive Terminal (PTY):** Real pseudo-terminal support with raw-mode forwarding. Seamlessly runs fullscreen TUIs (`vim`, `htop`, `tmux`, `nano`, `less`), supports tab completion, arrow history, and `Ctrl+C`/`Ctrl+Z` signal propagation.
- **Dynamic Terminal Resize:** Window resize events (`SIGWINCH`) on your client propagate across the wire, automatically adjusting the remote shell size via `ioctl(TIOCSWINSZ)`.
- **Forward-Secret Cryptography:** Ephemeral **X25519** Diffie-Hellman key exchange authenticated with a pre-shared secret token via HMAC-SHA256, deriving independent directional 256-bit encryption keys and monotonic 64-bit sequence counters.

---

## 📊 nanossh vs OpenSSH

| Feature | OpenSSH (`sshd`) | `nanossh` |
| :--- | :--- | :--- |
| **Handshake Latency** | 5 – 7 Round-Trips | **1 Round-Trip** |
| **Resident RAM (RSS)** | ~18 – 30 MB per session | **~2.5 MB** |
| **Binary Size** | ~5 – 10 MB (+ OpenSSL, PAM, zlib) | **1.0 MB** (zero external deps) |
| **Older CPUs (no AES-NI)** | Software AES bottleneck | **Fast ARX ChaCha20-Poly1305** |
| **Configuration** | `sshd_config`, PAM, `known_hosts` | **Zero config files** |
| **Scope** | Full RFC 4254 (SFTP, X11, ProxyJump) | **Focused interactive PTY shell** |

---

## 🚀 Quickstart

### 1. Generate a Shared Secret Token

Run on either machine:
```bash
nanossh keygen
```
*Example output:*
```
54c93347eff231d9ea13491cc34b46e50c761b1aeb013f467cbecbddf3efd7a8
```

You can save this to `~/.nanossh/secret` (recommended: `chmod 600 ~/.nanossh/secret`), or provide it via `--secret` or the `NANOSSH_SECRET` environment variable.

### 2. Start the Server (e.g., on the Old Laptop)

```bash
nanossh server --bind 0.0.0.0:2222 --secret "<YOUR_SECRET_KEY>"
```

### 3. Connect from Client (e.g., from your Mac)

Interactive shell (supports both IP addresses and `.local`/DNS hostnames):
```bash
nanossh client --connect 192.168.1.50:2222 --secret "<YOUR_SECRET_KEY>"
# or using mDNS/hostname:
nanossh client --connect laptop.local:2222 --secret "<YOUR_SECRET_KEY>"
```
Your terminal switches to raw mode and attaches directly to the remote shell!

One-shot command execution (like `ssh host "cmd"`):
```bash
nanossh client --connect laptop.local:2222 --secret "<YOUR_SECRET_KEY>" -- uname -a
```

---

## 📋 Architecture & Protocol Specification

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (Mac)
    participant S as Server (2GB Laptop)
    participant P as Remote PTY Shell

    Note over C,S: Phase 1: 1-RTT Authenticated Handshake
    C->>S: Magic "TSSH" + Ver + Client X25519 PubKey + HMAC-SHA256
    S->>C: Status 0x00 + Server X25519 PubKey + HMAC-SHA256
    Note over C,S: Both sides derive directional ChaCha20-Poly1305 keys

    Note over C,P: Phase 2: PTY Allocation
    C->>S: Encrypted PtyRequest (cols, rows, TERM)
    S->>P: openpty() & spawn($SHELL)

    Note over C,P: Phase 3: Full-Duplex Encrypted Session
    C->>S: Encrypted STDIN / PTY_RESIZE frames
    S->>P: Forward input / ioctl(TIOCSWINSZ)
    P-->>S: Shell stdout (ANSI, TUIs)
    S-->>C: Encrypted STDOUT frames
```

### 1. Wire Framing

Every frame sent over TCP is prefixed with a 4-byte big-endian payload length:
```text
+------------------------+---------------------------------------+
|  Length (4 bytes, BE)  |  Encrypted Ciphertext (Length bytes)  |
+------------------------+---------------------------------------+
```

### 2. Handshake Phase

1. **Client -> Server (`69 bytes`):**
   ```text
   [Magic: "TSSH" (4B)][Version: 0x01 (1B)][Client Ephemeral PubKey (32B)][HMAC-SHA256 Auth Tag (32B)]
   ```
2. **Server Verification:**
   - Server validates the client's HMAC-SHA256 auth tag against the pre-shared secret.
   - If invalid, server sends `0x01` status and closes immediately.
3. **Server -> Client (`65 bytes`):**
   ```text
   [Status: 0x00 (1B)][Server Ephemeral PubKey (32B)][HMAC-SHA256 Auth Tag (32B)]
   ```
4. **Key Derivation (SHA-256):**
   - Both sides compute the shared secret via X25519.
   - Derives two independent 32-byte keys: `Client-to-Server` and `Server-to-Client`.
   - Each frame uses a 12-byte nonce formed by `[Role Prefix (4B)][64-bit Monotonic Sequence Number (8B)]`.

### 3. Encrypted Message Types

| Opcode | Type | Description |
|:---:|:---|:---|
| `0x01` | `PTY_REQUEST` | Initial terminal request: columns, rows, terminal name (`xterm-256color`) |
| `0x02` | `PTY_RESIZE` | Dynamic terminal resize notification: new `cols` and `rows` |
| `0x03` | `STDIN` | Raw keystrokes and data from client to remote PTY |
| `0x04` | `STDOUT` | Terminal output stream from remote PTY to client |
| `0x05` | `PING` | Keepalive heartbeat ping |
| `0x06` | `PONG` | Keepalive heartbeat pong |
| `0x07` | `EXIT` | Shell termination notification with exit code |
| `0x08` | `EXEC_REQUEST` | One-shot command execution request (`cols`, `rows`, `term`, `command`) |

---

## 🛠 Building & Cross-Compiling

### Build for Host (macOS or Linux)
```bash
cargo build --release
```
The optimized 1.0 MB binary is available at `target/release/nanossh`.

### Cross-Compiling for an Old Linux Laptop (from Mac)

If your laptop runs 64-bit Linux (Debian, Ubuntu, Alpine, Arch):
```bash
rustup target add x86_64-unknown-linux-musl
cargo install cross
cross build --target x86_64-unknown-linux-musl --release
```
Copy `target/x86_64-unknown-linux-musl/release/nanossh` directly to the laptop. Because it is statically linked with musl, it runs on any Linux distribution without external dependencies.

For a 32-bit x86 laptop:
```bash
cross build --target i686-unknown-linux-musl --release
```

---

## 🧪 Running Tests

Run unit tests, lints, and the end-to-end validation suite:
```bash
cargo test
cargo build --release
./scripts/test_suite.sh
```

You can also run the automated test suite against a remote server:
```bash
./scripts/test_suite.sh --remote 192.168.1.50:2222 --secret "<YOUR_SECRET_KEY>"
```

---

## 🐧 Systemd Service for Auto-Starting on Laptop Boot

Create `/etc/systemd/system/nanossh.service`:

```ini
[Unit]
Description=nanossh lightweight remote shell daemon
After=network.target

[Service]
Type=simple
User=your_username
Environment="NANOSSH_SECRET=your_generated_secret_key"
ExecStart=/usr/local/bin/nanossh server --bind 0.0.0.0:2222
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and start it:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nanossh
```

---

## 🤝 Contributing & Security

- Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- For cryptographic design details and reporting vulnerabilities, see [SECURITY.md](SECURITY.md).
- Release history is tracked in [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [MIT License](LICENSE).
