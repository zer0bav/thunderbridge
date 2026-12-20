# Contributing to thunderbridge

Thanks for helping! Bug reports, testing with different mail clients and pull requests
are all welcome.

## Getting started

```sh
git clone https://github.com/zer0bav/thunderbridge && cd thunderbridge
cargo build
cargo test
```

You need a recent stable Rust toolchain (edition 2024). To try changes in a real mail
client without a Proton account, run `cargo run -- demo` and log in with
`demo@thunderbridge.local` / `demo`. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
explains how the code is laid out.

## Before you open a pull request

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same three checks on Linux, macOS and Windows.

- Keep pull requests focused: one feature or fix per PR.
- Add a test when you change parsing or IMAP/SMTP behaviour.
- Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
- User-facing strings (CLI output, logs, docs) are in English.

## Reporting bugs

Open an issue with the bug template. Please include:

- your OS, mail client and version
- the thunderbridge version or commit
- the relevant part of the log (`thunderbridge serve` prints IMAP/SMTP traffic to stderr)

**Remove personal data from logs before you post them.** Logs can contain email
addresses, subjects and Proton message IDs. Never post your bridge password, session
file or tokens.

## Working against the Proton API

The Proton web API is unofficial and undocumented. When you add an endpoint:

- Test it against a real account, ideally a throwaway free account.
- Keep the request rate close to what the web client does. No tight polling loops.
- Never add anything that solves or bypasses the CAPTCHA automatically.

## Security issues

Do not open a public issue for vulnerabilities. See [SECURITY.md](SECURITY.md).
