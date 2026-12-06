# Contributing to nanossh

Thank you for your interest in contributing to **nanossh**! Our primary design goals are **minimal memory footprint**, **low latency (1-RTT)**, **zero runtime dependencies**, and **clean, auditable Rust**.

## Development Setup

1. Ensure you have a recent stable Rust toolchain installed (`rustup update stable`).
2. Clone the repository:
   ```bash
   git clone https://github.com/sumant1122/nanossh.git
   cd nanossh
   ```

## Running Tests & Checks

Before opening a pull request, please ensure all checks pass:

```bash
# 1. Format code
cargo fmt --all

# 2. Lint with clippy (zero warnings allowed)
cargo clippy --all-targets -- -D warnings

# 3. Run unit tests
cargo test

# 4. Build release binary and run the end-to-end test suite
cargo build --release
./scripts/test_suite.sh
```

## Pull Request Guidelines

- Keep dependencies minimal: avoid adding heavy crates that bloat the binary size or memory footprint.
- Any changes to the wire protocol (`src/protocol.rs` or `src/crypto.rs`) must include unit tests and updated protocol documentation in `README.md`.
- Keep PRs focused on a single bug fix or feature.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
