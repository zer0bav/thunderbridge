# Setting up Thunderbird

When Thunderbird's account setup cannot autodetect the server, open **manual config** and
enter the values by hand — do not leave "Autodetect", the self-signed certificate trips it
up.

**Incoming (IMAP):**

| Field                 | Value                 |
|-----------------------|-----------------------|
| Protocol              | IMAP                  |
| Hostname              | `127.0.0.1`           |
| Port                  | `1993`                |
| Connection security   | SSL/TLS               |
| Authentication method | Normal password       |
| Username              | your Proton address   |

**Outgoing (SMTP):**

| Field                 | Value                 |
|-----------------------|-----------------------|
| Hostname              | `127.0.0.1`           |
| Port                  | `1465`                |
| Connection security   | SSL/TLS               |
| Authentication method | Normal password       |
| Username              | your Proton address   |

The password for both is the **bridge password**, not your Proton password.

## Trust the certificate first (important)

Thunderbird's account-setup wizard does **not** offer the usual "Confirm Security
Exception" dialog for a self-signed certificate — it just fails the connection test with
**"Can't find a server"** (and the running service logs a `BadCertificate` TLS alert). So
trust the certificate *before* adding the account:

```sh
# quit Thunderbird completely first, then:
thunderbridge trust             # add --dry-run to see what it would do
```

The certificate covers `localhost` and `127.0.0.1` and is stable across restarts, so you
only do this once (re-run it if you ever delete the cert or add a new profile).

- **Linux:** imports the certificate into every Thunderbird profile's NSS store
  (`cert9.db`) with CA + peer SSL trust. Requires the NSS `certutil` tool (Arch: `nss`,
  Debian/Ubuntu: `libnss3-tools`, Fedora: `nss-tools`).
- **macOS:** adds the certificate to your login keychain as trusted for SSL (macOS asks
  for your password), and sets `security.enterprise_roots.enabled` in each profile's
  `user.js` so Thunderbird reads the keychain.
- **Windows:** adds the certificate to your user's Trusted Root store (Windows asks you to
  confirm), and sets `security.enterprise_roots.enabled` in each profile's `user.js`.

Now start Thunderbird and run the connection test — it succeeds without a warning.

> Other clients (mutt, Evolution, ...): `thunderbridge export-cert` writes a PEM copy of
> the certificate to import as trusted in that client instead.

For the plain (non-TLS) ports use `1143` / `1025` with Connection security **None** — no
certificate trust needed, since loopback traffic never leaves the machine.

## Only the Inbox shows up?

Thunderbird subscribes to `INBOX` only by default, so All Mail, Sent, Drafts, Spam, Trash,
Starred, and Archive can be missing at first even though the bridge serves them. To show
them:

- Right-click the account → **Subscribe…**, tick the folders you want, **OK**; or
- **Account Settings → Server Settings → Advanced…** and untick **Show only subscribed
  folders** to show every folder without subscribing.

If the Subscribe list is empty, refresh the folder list first (right-click the account →
**Refresh folder list**, or reopen the Subscribe dialog). The bridge tags special folders
with RFC 6154 attributes (`\All` for All Mail, `\Sent`, `\Trash`, ...), so Thunderbird maps
them to the right roles once they are subscribed.
