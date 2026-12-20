# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Added
- Release builds for Linux (x86_64, aarch64), macOS (x86_64, Apple silicon) and Windows
  (x86_64), with shell and PowerShell installers and a Homebrew formula (cargo-dist).
- AUR packages (`thunderbridge-bin`, `thunderbridge-git`) with a systemd user unit, a
  Docker image on ghcr.io (amd64, arm64), and `docs/DOCKER.md`.
- Crate metadata for crates.io; the minimum supported Rust version is 1.88.
- `thunderbridge --version`.
- `thunderbridge demo`: serves an in-memory mailbox, no Proton account needed.
- `--bind` for `serve`, `imap`, `smtp` and `demo`. A non-loopback address requires `--tls`
  and opens only the TLS ports.
- A `Backend`/`Account` abstraction between the IMAP/SMTP front-ends and Proton, and a
  test suite (unit tests plus IMAP and SMTP sessions over TCP against the demo backend).
- CI on Linux, macOS and Windows (fmt, clippy, tests) and a cargo-deny check.
- Real IMAP IDLE and incremental sync: one task follows Proton's event stream and updates
  the cached folder listings, so new mail, flag changes and deletions reach idle clients
  within one poll (20 s), and other connections at their next command.
- STORE of `\Flagged` (the Starred label) and `\Deleted`, with `+FLAGS`, `-FLAGS`,
  `FLAGS` and `.SILENT`.
- EXPUNGE, UID EXPUNGE and CLOSE: messages go to Trash, lose the label, or are deleted for
  good in Trash, Spam and Drafts.
- COPY and MOVE (RFC 6851), with UIDPLUS `COPYUID` responses.
- APPEND (with LITERAL+) into Drafts and other folders, with `APPENDUID`. A copy of a
  message just sent through the SMTP server is not stored in Sent twice.
- SEARCH and UID SEARCH: flags, addresses, subject, dates, sizes, sequence and UID sets,
  `OR`/`NOT`/parentheses, and `HEADER`/`BODY`/`TEXT` (over the newest 300 messages).
- FETCH of `BODY[HEADER.FIELDS (...)]`, `HEADER.FIELDS.NOT`, `TEXT`, MIME parts
  (`BODY[2]`, `BODY[2.MIME]`), partial ranges (`<0.2048>`) and a BODYSTRUCTURE built from
  the message itself.
- Literals in every command, UNSELECT, SUBSCRIBE/UNSUBSCRIBE, `LIST "" ""`, and folder
  names in modified UTF-7.
- Attachments, both ways. Fetched messages are rebuilt as `multipart/mixed` with every
  attachment (inline images keep their `Content-ID`), so BODYSTRUCTURE, `BODY[n]` and
  RFC822.SIZE are exact. Attachments of sent messages and drafts are encrypted, signed and
  uploaded, and their keys go to each recipient. A 64 MiB cache keeps recently built
  messages, so a client's several FETCHes download a message once.
- STARTTLS on the plaintext IMAP and SMTP ports when `--tls` loads a certificate.
- SMTP `SIZE` (25 MiB), `8BITMIME`, `ENHANCEDSTATUSCODES` and `PIPELINING`. 8-bit message
  bodies pass through unchanged.
- macOS and Windows: `install-service` installs a launchd agent (macOS) or a logon
  scheduled task (Windows), and `trust` adds the certificate to the login keychain or the
  user's Root store and turns on `security.enterprise_roots.enabled` in each Thunderbird
  profile. Linux keeps the systemd user service and NSS import, and now also finds Snap
  profiles.
- `thunderbridge setup`: log in, trust the certificate and install the login service in
  one go, then print the mail client settings.
- `--dry-run` for `install-service` and `trust` prints the files and commands instead of
  changing anything. CI runs both on Linux, macOS and Windows.
- Several accounts in one bridge: `serve`, `imap` and `smtp` take any number of usernames
  and, with none, serve every saved session. The bridge password picks the account, and
  each account keeps its own UID map (`uidmap-<user>.json`).
- `CONTRIBUTING.md`, `SECURITY.md`, issue and pull request templates.

### Fixed
- IMAP and SMTP (plain and TLS) now share one Proton session. Before, every SMTP login
  opened its own session and rotated the single-use refresh token, which later broke the
  IMAP connection's token refresh.
- IMAP connections share one UID map. Before, each connection saved its own copy of
  `uidmap.json` and could overwrite UIDs assigned by another, so clients re-downloaded or
  mixed up messages.
- A `\Seen` change made on one IMAP connection is now visible to the client's other
  connections right away, not after the 5-minute folder cache expires.
- `SELECT` reports `[UNSEEN n]` as the sequence number of the first unseen message (RFC
  3501), not the number of unseen messages.
- `INTERNALDATE` uses the IMAP date format (`05-Mar-2026 14:07:09 +0000`).
- `sessions.json` and `uidmap.json` are written atomically and, on Unix, with mode 0600.

### Security
- Updated dependencies with published advisories: rustls 0.23.49, rustls-webpki 0.103.17,
  webpki-roots 1.0.12, tokio 1.54.2, serde_json 1.0.157, url 2.5.9, cookie 0.18.4 and
  ctutils 0.4.9.
- `deny.toml` records three advisories that have no fix reachable through `pgp`, with the
  reason each one does not apply (RUSTSEC-2023-0071, RUSTSEC-2026-0387, RUSTSEC-2026-0620).

### Changed
- `trust-thunderbird` is now `trust` (the old name still works).
- `install-service` on Linux runs `systemctl --user daemon-reload` and
  `enable --now thunderbridge` itself.
- IMAP command lines are only logged with `THUNDERBRIDGE_DEBUG=1`.
- `install-service` takes optional usernames; without them the service serves every saved
  session. Serving a single account carries over the old `uidmap.json`, so the mail client
  keeps its cache.
- SMTP asks for AUTH before MAIL, a recipient before DATA, and rejects an empty `RCPT TO:<>`.
- Recipients that are only in the SMTP envelope (Bcc) are recorded as Bcc on the sent
  message.
- A plain text message is stored as plain text (it was turned into HTML).
- A FETCH of a message that cannot be downloaded answers `NO` instead of a placeholder
  body, so the client retries later rather than caching the placeholder.
- `imap` and `smtp` take the same listener flags as `serve` (`--imap-port`, `--smtp-port`,
  `--tls`, ...) instead of `--port`.
- README rewritten: quick start, comparison table, feature matrix, FAQ and roadmap.
  Detailed guides moved to `docs/`.
- `run.sh` messages translated to English.

## [0.1.0] - 2026-09-16

### Added
- SRP login with TOTP 2FA and guided human-verification (CAPTCHA) via a userscript.
- Encrypted on-disk session store (XChaCha20-Poly1305) and refresh-token renewal.
- IMAP4rev1 server: all folders with RFC 6154 roles, PGP-decrypted messages, persistent
  UIDs, `\Seen` sync.
- SMTP server: sends to Proton and external recipients with per-recipient packages.
- Optional self-signed TLS ports, `trust-thunderbird` and `export-cert`.
- systemd user service installer.

[Unreleased]: https://github.com/zer0bav/thunderbridge/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/zer0bav/thunderbridge/compare/bc11a70...v0.2.0
