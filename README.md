<div align="center">

# thunderbridge

**Use your ProtonMail account in Thunderbird, mutt, Evolution or any IMAP/SMTP client. Free accounts work too.**

[![CI](https://github.com/zer0bav/thunderbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/zer0bav/thunderbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-2024-orange.svg)
![Platform](https://img.shields.io/badge/platform-linux-lightgrey.svg)

</div>

thunderbridge is a small, self-hosted bridge written in Rust. It logs in to the
ProtonMail web API (SRP, 2FA and the human-verification CAPTCHA), unlocks your PGP keys
locally, and serves your mailbox as an ordinary IMAP/SMTP server on `127.0.0.1`.

- 🆓 **Works with free Proton accounts.** The official Proton Bridge needs a paid plan.
- 🔐 **Everything stays local.** PGP decryption and encryption happen on your machine.
  There is no telemetry and no third-party server, and your Proton password is never
  written to disk.
- 📬 **Standard protocols.** Any mail client that speaks IMAP and SMTP can use it.
- 🦀 **One static binary.** Built on tokio, rustls and rPGP.

> [!NOTE]
> thunderbridge is an independent project. It is **not affiliated with or endorsed by
> Proton AG**. It uses Proton's unofficial web API, which can change without notice.

## Quick start

```sh
git clone https://github.com/zer0bav/thunderbridge && cd thunderbridge
cargo build --release

./target/release/thunderbridge auth <proton-username>          # once: prints your bridge password
./target/release/thunderbridge trust-thunderbird               # once: trust the local TLS cert
./target/release/thunderbridge serve --tls                     # run the bridge (every saved account)
```

Then add the account to your mail client:

| Setting             | Value                                          |
|---------------------|------------------------------------------------|
| IMAP                | `127.0.0.1`, port `1993`, SSL/TLS              |
| SMTP                | `127.0.0.1`, port `1465`, SSL/TLS              |
| Authentication      | Normal password                                |
| Username            | your Proton address                            |
| Password            | the **bridge password** from `auth`            |

Plain ports `1143` (IMAP) and `1025` (SMTP) are also available, with connection security
*STARTTLS* (when `--tls` is on) or *None*. That traffic never leaves your machine.

Several Proton accounts can share one bridge: run `auth` once per account. Each account
has its own bridge password, and that password decides which mailbox a login opens.

Full walkthrough: **[Setting up Thunderbird](docs/THUNDERBIRD.md)** ·
**[Solving the CAPTCHA](docs/CAPTCHA.md)**

### Try it without a Proton account

```sh
thunderbridge demo
```

`demo` serves an in-memory mailbox with a few sample messages on the same ports. Log in
with username `demo@thunderbridge.local` and password `demo`, then send yourself a message
to watch it arrive.

## How does it compare?

|                                    | **thunderbridge** | Proton Bridge (official) | hydroxide |
|------------------------------------|:-----------------:|:------------------------:|:---------:|
| Free Proton accounts               | ✅                | ❌ paid plans only       | ✅        |
| Guided CAPTCHA (`9001`) login      | ✅                | ✅                       | ❌        |
| Open source                        | ✅ MIT            | ✅ GPLv3                 | ✅ MIT    |
| Language                           | Rust              | Go + Qt                  | Go        |
| Local PGP, no plaintext on disk    | ✅                | ✅                       | ✅        |
| Headless / CLI only                | ✅                | CLI mode                 | ✅        |
| IDLE push for new mail             | ✅                | ✅                       | ✅        |
| Move / delete / star sync          | ✅                | ✅                       | ✅        |
| CardDAV contacts                   | ❌                | ❌                       | ✅        |
| Official support from Proton       | ❌                | ✅                       | ❌        |

If you have a paid plan, the official Proton Bridge is the most complete option.
thunderbridge is aimed at free accounts, at logins that hit Proton's human-verification
wall, and at people who want a small, auditable Rust codebase.

## Features

| Feature                                                     | Status |
|-------------------------------------------------------------|:------:|
| SRP login, TOTP 2FA, human-verification CAPTCHA             | ✅ |
| Encrypted on-disk session; refresh-token renewal            | ✅ |
| All system and custom folders, RFC 6154 special-use roles   | ✅ |
| Read and decrypt messages (ENVELOPE, BODY, persistent UIDs) | ✅ |
| `\Seen` (read/unread) synced back to Proton                 | ✅ |
| Send mail (Proton recipients and external recipients)       | ✅ |
| Self-signed TLS ports; one-step Thunderbird trust           | ✅ |
| `demo` mode: try any mail client without a Proton account   | ✅ |
| systemd user service                                        | ✅ |
| Real IDLE push for new mail                                 | ✅ |
| Delete (EXPUNGE), MOVE/COPY, `\Flagged` ↔ Starred           | ✅ |
| APPEND (Drafts, no duplicate Sent copies)                   | ✅ |
| Server-side SEARCH                                          | ✅ |
| Attachments (receive and send), exact BODYSTRUCTURE         | ✅ |
| STARTTLS; SMTP SIZE / 8BITMIME                              | ✅ |
| Several accounts in one bridge                              | ✅ |
| macOS and Windows (service + certificate trust)             | 🚧 |
| Prebuilt binaries, AUR, Docker, crates.io                   | 🚧 |

See the [roadmap](#roadmap) and the issues labelled
[`good first issue`](https://github.com/zer0bav/thunderbridge/labels/good%20first%20issue)
if you want to help.

## Usage

```text
thunderbridge auth <user>              Log in and print the bridge password
thunderbridge status                   List saved sessions
thunderbridge logout <user>            Remove a saved session
thunderbridge serve [user...] [--tls]  Run IMAP + SMTP (plain 1143/1025, TLS 1993/1465);
                                       no user: every saved session
thunderbridge imap / smtp [user...]    Run a single server
thunderbridge demo [--tls]             Run against an in-memory demo mailbox
thunderbridge install-service [user...] [--tls]  Install a systemd user service
thunderbridge trust-thunderbird        Trust the TLS cert in every Thunderbird profile
thunderbridge export-cert [--out f]    Write the TLS cert as PEM for other clients
```

`./run.sh auth <user>` and `./run.sh <user>` wrap the build and the two common commands.

### Run at login (systemd)

```sh
thunderbridge install-service --tls        # serves every saved account
systemctl --user daemon-reload
systemctl --user enable --now thunderbridge
journalctl --user -u thunderbridge -f      # logs
```

The service runs the binary you installed it from. After you rebuild, copy the new binary
over the old one and run `systemctl --user restart thunderbridge`.

## FAQ

**Why does Proton ask for a CAPTCHA?**
Logins from third-party clients on free accounts often trigger Proton's human
verification (API error `9001`). You solve it yourself in the browser, and a small
userscript hands the token back to `auth`. Nothing is solved automatically. After the
first login the session is renewed with a refresh token, so the CAPTCHA rarely comes back.
See [docs/CAPTCHA.md](docs/CAPTCHA.md).

**Can my account get banned?**
thunderbridge uses the same web API as the Proton web app, at a similar request rate, and
it does not get around any limits. Still, it is an unofficial client: Proton could change
the API or its policies at any time, and you use it at your own risk.

**What is the bridge password?**
It is a random key generated at login. It encrypts your stored session on disk and is
never saved anywhere itself. Your mail client uses it instead of your Proton password.
Treat it like a password.

**"Can't find a server" in Thunderbird?**
Thunderbird's setup wizard silently rejects self-signed certificates. Quit Thunderbird,
run `thunderbridge trust-thunderbird`, then try again.

**Only the Inbox shows up.**
Thunderbird subscribes to `INBOX` only. Right-click the account → **Subscribe…** and tick
the other folders. See [docs/THUNDERBIRD.md](docs/THUNDERBIRD.md#only-the-inbox-shows-up).

## Security

- All servers bind to `127.0.0.1` by default. `--bind` can expose them (for example in a
  container), and then only the TLS ports are opened.
- The session file (`~/.config/thunderbridge/sessions.json`) is sealed with
  XChaCha20-Poly1305. The key is the bridge password, which is never stored.
- Traffic to Proton uses HTTPS (rustls). Decryption happens in memory.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Roadmap

- [x] Real IDLE push and incremental sync through Proton's event stream
- [x] EXPUNGE, MOVE/COPY, `\Flagged` ↔ Starred, APPEND
- [x] Server-side SEARCH
- [x] Attachments, STARTTLS, several accounts in one bridge
- [x] A `demo` mode with a fake mailbox, for trying the bridge without an account
- [ ] macOS (launchd, Keychain) and Windows (Task Scheduler, cert store) support
- [ ] Prebuilt binaries, Homebrew, AUR, Docker image, `cargo install`

## Contributing

Bug reports, testing with other mail clients and pull requests are all welcome. Start
with [CONTRIBUTING.md](CONTRIBUTING.md). For a tour of the code, see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

If thunderbridge is useful to you, a ⭐ helps other Proton users find it.

## License

MIT. See [LICENSE](LICENSE).
