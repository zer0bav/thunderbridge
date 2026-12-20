# thunderbridge architecture


## High-level data flow

```
  Mail client (Thunderbird)
        |  IMAP 1143 / SMTP 1025  (localhost, plain or TLS)
        v
  +-----------------------------+
  |         thunderbridge       |
  |                             |
  |  imap.rs        smtp.rs     |   protocol front-ends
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
| `main.rs`         | CLI (clap): `auth`, `status`, `logout`, `imap`, `smtp`, `serve`, `demo`, `install-service`, `trust-thunderbird`, `export-cert`. Creates one backend and runs every listener on it. |
| `backend/`        | The `Backend`/`Account` traits the IMAP and SMTP servers use. `backend/proton.rs` wraps one shared Proton session per process; `backend/memory.rs` is the in-memory mailbox behind `demo` and the tests. |
| `session.rs`      | Opens a stored session: refresh access token, load key-salts, unlock the PGP keyring. Shared by the IMAP and SMTP servers. |
| `store.rs`        | On-disk session store. Session data is serialized to JSON and sealed with XChaCha20-Poly1305; the random key is handed to the user as the *bridge password* and never stored. |
| `imap.rs`         | Hand-written IMAP4rev1 server. Lists all folders, fetches every message in a folder, serves ENVELOPE/BODY (PGP-decrypted), keeps persistent UIDs, and reflects `\Seen` back to Proton. |
| `smtp.rs`         | Minimal SMTP server. Accepts a message from the client, authenticates with the bridge password, and hands the raw MIME to the send pipeline. |
| `uidmap.rs`       | Persistent Proton-message-ID to IMAP-UID mapping (per folder), so clients do not re-download messages across reconnects. |
| `tls.rs`          | Self-signed certificate generation/loading and the `TlsAcceptor` used by the optional TLS listeners. |
| `proton/`         | ProtonMail API client (see below). |

## The `proton/` API layer (`src/proton/`)

| Module          | Responsibility |
|-----------------|----------------|
| `client.rs`     | HTTP transport (reqwest + rustls). Adds the required app/version headers, decodes the API envelope, and turns a `9001` response into a typed human-verification error. |
| `auth.rs`       | SRP login flow via `proton-srp`: fetch `/auth/info`, produce the client proof, submit `/auth`, verify the server proof; plus 2FA (TOTP) and refresh-token renewal. |
| `humanverify.rs`| Resolves the `9001` CAPTCHA / email / SMS challenge. For CAPTCHA it opens the verification page and receives the solved token from a userscript over a local port. |
| `mail.rs`       | Account layer: current user, addresses, PGP key structures, key-salts. |
| `messages.rs`   | Message listing and single-message fetch; read/unread marking. |
| `crypto.rs`     | PGP with `rpgp`: unlocks the keyring (user key via bcrypt-derived passphrase, address keys via the encrypted token), decrypts incoming bodies, and builds encrypted+signed bodies for sending. |
| `send.rs`       | Outbound pipeline: parse the client MIME, create a Proton draft, and build one send package per recipient (encrypted PKESK for Proton recipients, cleartext session key for external recipients). |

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
  re-downloading on every reconnect.


## Testing

`cargo test` runs unit tests for the parsers, dates, UID map and session store, plus IMAP
and SMTP sessions over real TCP sockets against `backend::memory::MemoryBackend`. The
helper client is in `src/testutil/`. Nothing in the test suite touches the network or your
config directory.
