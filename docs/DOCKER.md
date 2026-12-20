# Running thunderbridge in Docker

The image runs `thunderbridge serve --bind 0.0.0.0 --tls`. Inside the container it listens
on the TLS ports only, IMAP `1993` and SMTP `1465`. Sessions, UID maps and the TLS
certificate are kept in the `/data` volume.

Images are published to `ghcr.io/zer0bav/thunderbridge` for `linux/amd64` and
`linux/arm64` (tags `X.Y.Z`, `X.Y` and `latest`).

## 1. Log in (once per account)

```sh
docker run -it --rm -v thunderbridge:/data ghcr.io/zer0bav/thunderbridge auth <proton-username>
```

`auth` asks for your Proton password (and a 2FA code, if you use one), then prints the
**bridge password** for your mail client. If Proton asks for a CAPTCHA, the URL is
printed: open it in your browser, solve the CAPTCHA, and paste the token into the
terminal (see [CAPTCHA.md](CAPTCHA.md)). From inside a container the userscript cannot
deliver the token automatically, unless you run with `--network host` on Linux.

## 2. Run the bridge

```sh
docker compose up -d        # with the docker-compose.yml from the repository
```

or

```sh
docker run -d --name thunderbridge --restart unless-stopped \
  -v thunderbridge:/data \
  -p 127.0.0.1:1993:1993 -p 127.0.0.1:1465:1465 \
  ghcr.io/zer0bav/thunderbridge
```

Publish the ports on `127.0.0.1` as shown, unless other machines really need to reach the
bridge. Anyone who can reach the ports needs only the bridge password.

## 3. Trust the certificate

The bridge uses a self-signed certificate for `localhost` and `127.0.0.1`. With the
container running (named `thunderbridge`, as in both examples above), export it and import
it as trusted in your mail client:

```sh
docker exec thunderbridge /usr/local/bin/thunderbridge export-cert --out /data/tls-cert.pem
docker cp thunderbridge:/data/tls-cert.pem .
```

In Thunderbird: Settings → Privacy & Security → Certificates → Manage Certificates →
Authorities → Import, then tick "Trust this CA to identify websites". If the bridge is
also installed on the host, `thunderbridge trust` does the same once the certificate is in
`~/.config/thunderbridge`.

Then add the account with IMAP `127.0.0.1:1993` (SSL/TLS) and SMTP `127.0.0.1:1465`
(SSL/TLS), your Proton address as the username and the bridge password.

## Try it without an account

```sh
docker run --rm -p 127.0.0.1:1993:1993 -p 127.0.0.1:1465:1465 \
  ghcr.io/zer0bav/thunderbridge demo --bind 0.0.0.0 --tls
```
