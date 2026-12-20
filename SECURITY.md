# Security policy

thunderbridge handles mail credentials and decrypts PGP-encrypted mail, so security
reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](https://github.com/zer0bav/thunderbridge/security/advisories/new).

Include a description, steps to reproduce and the affected version or commit. You will get
an answer within 7 days. Once a fix is released, the advisory is published with credit to
you, unless you prefer to stay anonymous.

## Supported versions

Only the latest release and the `master` branch receive security fixes.

## Scope

In scope:

- Exposure of the Proton password, the bridge password, tokens or decrypted mail
- Weaknesses in the encrypted session store (`store.rs`)
- IMAP/SMTP servers reachable from outside the loopback interface, or bypasses of the
  bridge-password check
- PGP handling errors, such as sending mail unencrypted to a Proton recipient
- Problems with the local CAPTCHA token receiver (`127.0.0.1:8722`)

Out of scope:

- Vulnerabilities in Proton's own services (report those to Proton)
- Attacks that need an attacker who already runs code as your user
