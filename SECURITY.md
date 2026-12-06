# Security Policy

## Cryptographic Design

`nanossh` is built around standard, audited cryptographic primitives:

- **Key Exchange:** Ephemeral **X25519** (`x25519-dalek`) for forward secrecy on every session.
- **Authentication:** **HMAC-SHA256** over each party's ephemeral public key using the pre-shared secret token. Connections failing verification are rejected immediately before allocating a PTY.
- **Session Encryption:** **ChaCha20-Poly1305** AEAD (`chacha20poly1305`) with independent directional 256-bit keys (`Client -> Server` and `Server -> Client`) and 12-byte nonces formed from a role prefix + monotonic 64-bit sequence counter.

## Best Practices for Users

- Always generate a strong random secret using `nanossh keygen` (256 bits of entropy) rather than a short dictionary password.
- Store secrets in `~/.nanossh/secret` with `chmod 600 ~/.nanossh/secret` or pass them via `NANOSSH_SECRET` rather than command-line arguments on shared multi-user machines (where `ps` can inspect CLI args).
- Keep the server bound to your local/LAN interface or VPN (e.g., WireGuard/Tailscale) if you do not intend to expose it to the public internet.

## Reporting a Vulnerability

If you discover a security vulnerability in `nanossh`, please **do not** open a public GitHub issue. Instead, report it privately via [GitHub Security Advisories](https://github.com/sumant1122/nanossh/security/advisories/new) or contact the maintainer directly.

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof of concept.
- Affected versions.
