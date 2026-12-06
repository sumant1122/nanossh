# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-10

### Added
- Initial release of `nanossh` in Rust.
- 1-RTT authenticated handshake using ephemeral X25519 Diffie-Hellman and HMAC-SHA256.
- ChaCha20-Poly1305 AEAD encrypted framing with independent directional keys and monotonic sequence nonces.
- Full PTY allocation (`portable-pty`) with raw-mode forwarding and `SIGWINCH` window resize propagation.
- CLI subcommands: `server`, `client`, and `keygen`, with `--secret`, `--secret-file`, `NANOSSH_SECRET`, and `~/.nanossh/secret` support.
- Automated end-to-end validation suite (`scripts/test_suite.sh`).
