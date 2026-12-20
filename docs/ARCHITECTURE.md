# thunderbridge architecture


## High-level data flow

```
  Mail client (Thunderbird)
        |  IMAP 1143 / SMTP 1025  (localhost, plain or TLS)
        v
  +-----------------------------+
  |         thunderbridge       |
  |                             |
  |  imap/          smtp.rs     |   protocol front-ends
  |     \             /         |
  |      backend/ (traits)      |   one shared backend per process
  |         |                   |
  |      session.rs             |   opens/refreshes a Proton session,
  |         |                   |   unlocks the PGP keyring
  |    proton/ (API client)     |
  |         |                   |
  |    store.rs (encrypted)     |   on-disk session, sealed with the
  +---------|-------------------+   bridge password
            |  HTTPS/TLS
            v
     mail.proton.me/api
```

## Module layout (`src/`)

| Module            | Responsibility |
|-------------------|----------------|
| `main.rs`         | CLI (clap): `auth`, `status`, `logout`, `imap`, `smtp`, `serve`, `demo`, `setup`, `install-service`, `trust`, `export-cert`. Creates one backend and runs every listener on it. |
| `platform/`       | Per-OS login service (systemd, launchd, Task Scheduler) and certificate trust (NSS, Keychain, Windows cert store). Each is built as a `Plan` of files and commands, which `--dry-run` prints. Every OS's builders compile and are tested on every OS. |
| `backend/`        | The `Backend`/`Account` traits the IMAP and SMTP servers use. `backend/proton.rs` wraps one shared Proton session per process; `backend/memory.rs` is the in-memory mailbox behind `demo` and the tests. |
| `session.rs`      | Opens a stored session: refresh access token, load key-salts, unlock the PGP keyring. Shared by the IMAP and SMTP servers. |
| `store.rs`        | On-disk session store. Session data is serialized to JSON and sealed with XChaCha20-Poly1305; the random key is handed to the user as the *bridge password* and never stored. |
| `imap/`           | Hand-written IMAP4rev1 server. `mod.rs` holds the `Hub` (the backend and one `Server` per account) and each account's state (shared folder listings kept current from the backend's event stream, `\Deleted` marks, the event poller, the cache of built messages) and the commands; `proto.rs` the lexer, sequence sets, dates and modified UTF-7; `fetch.rs` FETCH items and sections; `mime.rs` BODYSTRUCTURE and `BODY[n]` parts; `search.rs` SEARCH. |
| `smtp.rs`         | SMTP submission server (STARTTLS, SIZE, 8BITMIME). Accepts a message from the client, authenticates with the bridge password, and hands the raw MIME to the send pipeline. |
| `mime.rs`         | Builds the RFC 822 message a client fetches from Proton's parts (header, one body, attachments), and splits an outgoing message into body and attachments. |
| `uidmap.rs`       | Persistent Proton-message-ID to IMAP-UID mapping (per account and folder, `uidmap-<user>.json`), so clients do not re-download messages across reconnects. |
| `tls.rs`          | Self-signed certificate generation/loading, the `TlsAcceptor`, and the listener modes (plain, STARTTLS, implicit TLS). |
| `proton/`         | ProtonMail API client (see below). |

## The `proton/` API layer (`src/proton/`)

| Module          | Responsibility |
|-----------------|----------------|
| `client.rs`     | HTTP transport (reqwest + rustls). Adds the required app/version headers, decodes the API envelope, and turns a `9001` response into a typed human-verification error. |
| `auth.rs`       | SRP login flow via `proton-srp`: fetch `/auth/info`, produce the client proof, submit `/auth`, verify the server proof; plus 2FA (TOTP) and refresh-token renewal. |
| `humanverify.rs`| Resolves the `9001` CAPTCHA / email / SMS challenge. For CAPTCHA it opens the verification page and receives the solved token from a userscript over a local port. |
| `mail.rs`       | Account layer: current user, addresses, PGP key structures, key-salts. |
| `messages.rs`   | Message listing and single-message fetch; read/unread marking. |
| `events.rs`     | Label/unlabel, delete, import (APPEND) and the event stream. All of these endpoint paths are in its `path` module. |
| `attachments.rs`| Attachment download and upload (`/mail/v4/attachments`). |
| `crypto.rs`     | PGP with `rpgp`: unlocks the keyring (user key via bcrypt-derived passphrase, address keys via the encrypted token), decrypts incoming bodies and attachments, and builds encrypted+signed bodies and attachments for sending. |
| `send.rs`       | Outbound pipeline: parse the client MIME, create a Proton draft, upload its attachments, and build one send package per recipient (encrypted PKESKs for Proton recipients, cleartext session keys for external recipients) covering the body and every attachment. |

## Key technical points

- **Login and CAPTCHA.** Free-account third-party logins hit a `9001` CAPTCHA. The
  CAPTCHA only renders on Proton's own origin, so it cannot be embedded; the user solves
  it in the browser and the solved token is captured by a userscript and delivered to
  `auth` over `127.0.0.1:8722`. There is no automated solving. After the first login the
  session is renewed with the refresh token, so the CAPTCHA rarely reappears.

- **Key-salts scope.** The `/keys/salts` endpoint requires a short-lived post-login
  "password scope" that a refreshed token does not carry. thunderbridge captures the
  salts at login time and reuses that copy.

- **PGP key model.** The primary key is typically signing-only (EdDSA); the encryption
  subkey (ECDH) is used for encrypting session keys. Bodies are always signed with the
  sender's key, which Proton requires for external delivery.

- **Persistent UIDs.** IMAP requires stable UIDs. Proton message IDs are strings, so a
  per-folder map assigns increasing integer UIDs and persists them, keeping clients from
  re-downloading on every reconnect. A message that leaves a folder and comes back gets
  a new, higher UID, as IMAP requires.

- **Event stream.** After the first LOGIN one task polls Proton's event stream and applies
  each change to every cached folder listing, then wakes the connections. A connection
  tells its client at the next command or right away during IDLE (`EXISTS`, `EXPUNGE`,
  `FETCH FLAGS`). While polling works, listings never expire; if it fails, they fall back
  to reloading after `listing_ttl`.

- **Attachments.** Proton stores a message as a header block, one body and separately
  encrypted attachments. `mime::assemble` rebuilds the message a client expects (a
  `multipart/mixed` when there are attachments; PGP/MIME bodies are kept as they are),
  and the IMAP server caches the result, so BODYSTRUCTURE, sections and RFC822.SIZE
  describe the same bytes. Until a message has been built, RFC822.SIZE is an estimate.

- **Several accounts.** One `ProtonBackend` serves every saved session. A login tries the
  account its name matches first, then the others; the bridge password, which decrypts
  exactly one stored session, decides. Each account has its own IMAP state and UID map.

- **Folders and labels.** A Proton folder is exclusive (adding a folder label moves the
  message), a label is not. So MOVE into a folder only adds the destination, MOVE out of a
  label also removes the source label, and EXPUNGE removes a label, moves to Trash or
  deletes for good, depending on where the message is.


## Testing

`cargo test` runs unit tests for the parsers, dates, UID map and session store, plus IMAP
and SMTP sessions over real TCP sockets against `backend::memory::MemoryBackend`. The
helper client is in `src/testutil/`. Nothing in the test suite touches the network or your
config directory.
