//! SMTP submission server (127.0.0.1:1025). Receives a message from the mail client,
//! opens the session with the bridge password, and sends it through Proton.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::backend::{Account, Backend};
use crate::tls::{self, BoxStream};

/// The largest message accepted (Proton's limit for a message with its attachments).
const MAX_SIZE: usize = 25 * 1024 * 1024;
/// The longest command or text line read; longer input is an error (RFC 5321 allows 1000).
const MAX_LINE: usize = 64 * 1024;

/// Accepts SMTP connections on `listener`: implicit TLS, or plaintext that the client
/// may upgrade with STARTTLS.
pub async fn serve<B: Backend>(
    backend: Arc<B>,
    listener: TcpListener,
    mode: tls::Mode,
) -> anyhow::Result<()> {
    eprintln!(
        "SMTP{}: listening on {}",
        if matches!(mode, tls::Mode::Implicit(_)) {
            " (TLS)"
        } else {
            ""
        },
        listener.local_addr()?
    );
    loop {
        let (tcp, peer) = listener.accept().await?;
        let backend = backend.clone();
        let mode = mode.clone();
        tokio::spawn(async move {
            let res = match &mode {
                tls::Mode::Implicit(acc) => match acc.accept(tcp).await {
                    Ok(s) => handle(Box::new(s), &*backend, None).await,
                    Err(e) => {
                        eprintln!("SMTP [{peer}] TLS handshake: {e}");
                        return;
                    }
                },
                _ => handle(Box::new(tcp), &*backend, mode.starttls().cloned()).await,
            };
            if let Err(e) = res {
                eprintln!("SMTP [{peer}] ended: {e}");
            }
        });
    }
}

struct Conn {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: WriteHalf<BoxStream>,
}

impl Conn {
    fn new(stream: BoxStream) -> Self {
        let (r, w) = split(stream);
        Conn {
            reader: BufReader::new(r),
            writer: w,
        }
    }

    /// Switches the connection to TLS. Input the client sent before the handshake is
    /// dropped, so nothing injected in plaintext is read as if it came over TLS.
    async fn start_tls(self, acceptor: &TlsAcceptor) -> std::io::Result<Self> {
        let stream = self.reader.into_inner().unsplit(self.writer);
        let tls = acceptor.accept(stream).await?;
        Ok(Conn::new(Box::new(tls)))
    }

    async fn send(&mut self, s: &str) -> std::io::Result<()> {
        self.writer.write_all(s.as_bytes()).await?;
        self.writer.flush().await
    }

    /// Reads one line without its line ending, as bytes (DATA may be 8-bit).
    async fn line_bytes(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = Vec::new();
        loop {
            let b = match self.reader.read_u8().await {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            };
            if b == b'\n' {
                break;
            }
            if buf.len() >= MAX_LINE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            buf.push(b);
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        Ok(Some(buf))
    }

    async fn line(&mut self) -> std::io::Result<Option<String>> {
        Ok(self
            .line_bytes()
            .await?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }
}

async fn handle<B: Backend>(
    stream: BoxStream,
    backend: &B,
    mut starttls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    let mut c = Conn::new(stream);
    c.send("220 thunderbridge ESMTP ready\r\n").await?;

    let mut session: Option<Arc<B::Account>> = None;
    let mut mail_from = false;
    let mut rcpts: Vec<String> = Vec::new();

    while let Some(line) = c.line().await? {
        let up = line.trim_end().to_ascii_uppercase();
        let cmd = up.split_whitespace().next().unwrap_or("");
        match cmd {
            "EHLO" => {
                let mut caps = vec![
                    "thunderbridge".to_string(),
                    format!("SIZE {MAX_SIZE}"),
                    "8BITMIME".to_string(),
                    "ENHANCEDSTATUSCODES".to_string(),
                    "PIPELINING".to_string(),
                ];
                if starttls.is_some() {
                    caps.push("STARTTLS".to_string());
                }
                caps.push("AUTH PLAIN LOGIN".to_string());
                let n = caps.len();
                let mut out = String::new();
                for (i, cap) in caps.iter().enumerate() {
                    let sep = if i + 1 == n { ' ' } else { '-' };
                    out.push_str(&format!("250{sep}{cap}\r\n"));
                }
                c.send(&out).await?;
            }
            "HELO" => c.send("250 thunderbridge\r\n").await?,
            "STARTTLS" => match starttls.take() {
                Some(acceptor) => {
                    c.send("220 2.0.0 Ready to start TLS\r\n").await?;
                    c = c.start_tls(&acceptor).await?;
                    // RFC 3207: forget everything learned before the handshake.
                    session = None;
                    mail_from = false;
                    rcpts.clear();
                }
                None => c.send("454 4.7.0 TLS not available\r\n").await?,
            },
            "AUTH" => {
                if session.is_some() {
                    c.send("503 5.5.1 Already authenticated\r\n").await?;
                    continue;
                }
                match smtp_auth(&mut c, &line).await? {
                    Some((user, pass)) => match backend.login(&user, &pass).await {
                        Ok(s) => {
                            session = Some(s);
                            c.send("235 2.7.0 Authentication successful\r\n").await?;
                        }
                        Err(e) => {
                            eprintln!("SMTP auth error: {e}");
                            c.send("535 5.7.8 Authentication failed\r\n").await?;
                        }
                    },
                    None => c.send("535 5.7.8 Authentication failed\r\n").await?,
                }
            }
            "MAIL" => {
                if session.is_none() {
                    c.send("530 5.7.0 Authentication required\r\n").await?;
                    continue;
                }
                if declared_size(&up).is_some_and(|n| n > MAX_SIZE) {
                    c.send("552 5.3.4 Message size exceeds fixed limit\r\n")
                        .await?;
                    continue;
                }
                rcpts.clear();
                mail_from = true;
                c.send("250 2.1.0 OK\r\n").await?;
            }
            "RCPT" => {
                if !mail_from {
                    c.send("503 5.5.1 MAIL first\r\n").await?;
                    continue;
                }
                match extract_addr(&line) {
                    Some(addr) => {
                        rcpts.push(addr);
                        c.send("250 2.1.5 OK\r\n").await?;
                    }
                    None => c.send("501 5.1.3 Bad recipient address syntax\r\n").await?,
                }
            }
            "DATA" => {
                let Some(acc) = session.clone() else {
                    c.send("530 5.7.0 Authentication required\r\n").await?;
                    continue;
                };
                if rcpts.is_empty() {
                    c.send("554 5.5.1 No valid recipients\r\n").await?;
                    continue;
                }
                c.send("354 End data with <CR><LF>.<CR><LF>\r\n").await?;
                let data = read_data(&mut c).await?;
                mail_from = false;
                let rcpts = std::mem::take(&mut rcpts);
                let Some(data) = data else {
                    c.send("552 5.3.4 Message size exceeds fixed limit\r\n")
                        .await?;
                    continue;
                };
                match acc.send(&data, &rcpts).await {
                    Ok(()) => {
                        // So the client's APPEND of its copy to Sent is not stored twice.
                        if let Some(k) = crate::backend::sent_key(&data) {
                            acc.sent_log().record(k);
                        }
                        c.send("250 2.0.0 Message sent\r\n").await?
                    }
                    Err(e) => {
                        eprintln!("SMTP send error: {e}");
                        let msg = e.to_string().replace(['\r', '\n'], " ");
                        c.send(&format!("554 5.0.0 Send failed: {msg}\r\n")).await?;
                    }
                }
            }
            "RSET" => {
                rcpts.clear();
                mail_from = false;
                c.send("250 2.0.0 OK\r\n").await?;
            }
            "NOOP" => c.send("250 2.0.0 OK\r\n").await?,
            "QUIT" => {
                c.send("221 2.0.0 Bye\r\n").await?;
                break;
            }
            _ => c.send("502 5.5.2 Command not implemented\r\n").await?,
        }
    }
    Ok(())
}

/// The `SIZE=` parameter of a MAIL command (RFC 1870), if any.
fn declared_size(up: &str) -> Option<usize> {
    up.split_whitespace()
        .find_map(|p| p.strip_prefix("SIZE="))
        .and_then(|n| n.parse().ok())
}

/// Runs the AUTH LOGIN / PLAIN flow; returns `(username, bridge password)`.
async fn smtp_auth(c: &mut Conn, line: &str) -> anyhow::Result<Option<(String, String)>> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mech = parts
        .get(1)
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    if mech == "PLAIN" {
        // AUTH PLAIN [<b64>]
        let b64 = if let Some(arg) = parts.get(2) {
            (*arg).to_string()
        } else {
            c.send("334 \r\n").await?;
            c.line().await?.unwrap_or_default()
        };
        Ok(parse_auth_plain(&b64))
    } else if mech == "LOGIN" {
        c.send("334 VXNlcm5hbWU6\r\n").await?; // "Username:"
        let user_b64 = c.line().await?.unwrap_or_default();
        c.send("334 UGFzc3dvcmQ6\r\n").await?; // "Password:"
        let pass_b64 = c.line().await?.unwrap_or_default();
        Ok(Some((b64_text(&user_b64), b64_text(&pass_b64))))
    } else {
        Ok(None)
    }
}

/// Decodes an `AUTH PLAIN` response (`authzid \0 authcid \0 password`).
fn parse_auth_plain(b64: &str) -> Option<(String, String)> {
    let decoded = B64.decode(b64.trim()).ok()?;
    let mut it = decoded.split(|&b| b == 0);
    it.next(); // authzid
    let user = String::from_utf8_lossy(it.next()?).into_owned();
    let pass = String::from_utf8_lossy(it.next()?).into_owned();
    Some((user, pass))
}

fn b64_text(s: &str) -> String {
    String::from_utf8_lossy(&B64.decode(s.trim()).unwrap_or_default()).into_owned()
}

/// Reads the DATA body until the "." line, undoing dot-stuffing. The bytes are kept as
/// sent (8BITMIME). Returns `None` when the message is larger than `MAX_SIZE`; the rest
/// is still read so the connection stays in step.
async fn read_data(c: &mut Conn) -> anyhow::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut too_big = false;
    loop {
        let Some(line) = c.line_bytes().await? else {
            anyhow::bail!("connection closed during DATA");
        };
        if line == b"." {
            break;
        }
        if too_big {
            continue;
        }
        let l = line.strip_prefix(b".").unwrap_or(&line);
        out.extend_from_slice(l);
        out.extend_from_slice(b"\r\n");
        if out.len() > MAX_SIZE {
            too_big = true;
            out = Vec::new();
        }
    }
    Ok((!too_big).then_some(out))
}

/// "RCPT TO:<addr>" -> addr
fn extract_addr(line: &str) -> Option<String> {
    let start = line.find('<')?;
    let end = line[start..].find('>')? + start;
    let addr = line[start + 1..end].trim();
    (!addr.is_empty()).then(|| addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::memory::{DEMO_ADDRESS, DEMO_PASSWORD, MemoryBackend};
    use crate::backend::{Account, label};
    use crate::testutil::Client;

    #[test]
    fn auth_plain_and_addresses() {
        let b64 = B64.encode(b"\0demo@x\0s3cret");
        assert_eq!(
            parse_auth_plain(&b64),
            Some(("demo@x".to_string(), "s3cret".to_string()))
        );
        assert_eq!(parse_auth_plain("not base64!"), None);
        assert_eq!(parse_auth_plain(&B64.encode(b"only-one-part")), None);
        assert_eq!(
            extract_addr("RCPT TO:<a@b.example>").as_deref(),
            Some("a@b.example")
        );
        assert_eq!(extract_addr("RCPT TO:<>"), None);
    }

    #[tokio::test]
    async fn send_to_self_round_trip() {
        let backend = Arc::new(MemoryBackend::demo());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(backend.clone(), listener, tls::Mode::Plain));

        let mut c = Client::connect(addr).await;
        assert!(c.smtp_reply().await[0].starts_with("220"));
        assert!(c.smtp("EHLO test").await.last().unwrap().starts_with("250"));

        // DATA before AUTH is refused.
        c.smtp(&format!("MAIL FROM:<{DEMO_ADDRESS}>")).await;
        c.smtp(&format!("RCPT TO:<{DEMO_ADDRESS}>")).await;
        assert!(c.smtp("DATA").await[0].starts_with("530"));

        let wrong = B64.encode(format!("\0{DEMO_ADDRESS}\0nope"));
        assert!(c.smtp(&format!("AUTH PLAIN {wrong}")).await[0].starts_with("535"));
        let good = B64.encode(format!("\0{DEMO_ADDRESS}\0{DEMO_PASSWORD}"));
        assert!(c.smtp(&format!("AUTH PLAIN {good}")).await[0].starts_with("235"));

        c.smtp(&format!("MAIL FROM:<{DEMO_ADDRESS}>")).await;
        c.smtp(&format!("RCPT TO:<{DEMO_ADDRESS}>")).await;
        assert!(c.smtp("DATA").await[0].starts_with("354"));
        c.send(&format!("From: <{DEMO_ADDRESS}>")).await;
        c.send(&format!("To: <{DEMO_ADDRESS}>")).await;
        c.send("Subject: round trip").await;
        c.send("").await;
        c.send("..a line that starts with a dot").await;
        assert!(c.smtp(".").await[0].starts_with("250"));
        assert!(c.smtp("QUIT").await[0].starts_with("221"));

        let acc = backend.account();
        let (n, inbox) = acc.list_page(label::INBOX, 0, 50).await.unwrap();
        assert_eq!(n, 5);
        let newest = acc.message(&inbox[0].id).await.unwrap();
        assert_eq!(newest.subject, "round trip");
        assert_eq!(newest.body.trim_end(), ".a line that starts with a dot");
        let (sent, _) = acc.list_page(label::SENT, 0, 50).await.unwrap();
        assert_eq!(sent, 1);
    }

    async fn start() -> (Arc<MemoryBackend>, std::net::SocketAddr) {
        let backend = Arc::new(MemoryBackend::demo());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(backend.clone(), listener, tls::Mode::Plain));
        (backend, addr)
    }

    async fn authed(addr: std::net::SocketAddr) -> Client {
        let mut c = Client::connect(addr).await;
        c.smtp_reply().await;
        c.smtp("EHLO test").await;
        let good = B64.encode(format!("\0{DEMO_ADDRESS}\0{DEMO_PASSWORD}"));
        assert!(c.smtp(&format!("AUTH PLAIN {good}")).await[0].starts_with("235"));
        c
    }

    #[tokio::test]
    async fn starttls_then_auth() {
        let (acceptor, connector) = tls::test_pair();
        let backend = Arc::new(MemoryBackend::demo());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(backend, listener, tls::Mode::StartTls(acceptor)));

        let mut c = Client::connect(addr).await;
        c.smtp_reply().await;
        let caps = c.smtp("EHLO test").await;
        for cap in [
            "250-SIZE 26214400",
            "250-8BITMIME",
            "250-ENHANCEDSTATUSCODES",
            "250-STARTTLS",
        ] {
            assert!(caps.iter().any(|l| l == cap), "{cap} missing in {caps:?}");
        }
        assert!(c.smtp("STARTTLS").await[0].starts_with("220 2.0.0"));
        let mut c = c.start_tls(&connector).await;
        let caps = c.smtp("EHLO test").await;
        assert!(!caps.iter().any(|l| l.contains("STARTTLS")), "{caps:?}");
        assert!(c.smtp("STARTTLS").await[0].starts_with("454"));
        let good = B64.encode(format!("\0{DEMO_ADDRESS}\0{DEMO_PASSWORD}"));
        assert!(c.smtp(&format!("AUTH PLAIN {good}")).await[0].starts_with("235"));
    }

    #[tokio::test]
    async fn plain_port_without_certificate_offers_no_starttls() {
        let (_, addr) = start().await;
        let mut c = Client::connect(addr).await;
        c.smtp_reply().await;
        let caps = c.smtp("EHLO test").await;
        assert!(!caps.iter().any(|l| l.contains("STARTTLS")), "{caps:?}");
        assert!(c.smtp("STARTTLS").await[0].starts_with("454"));
    }

    #[tokio::test]
    async fn oversized_messages_are_refused() {
        let (backend, addr) = start().await;
        let mut c = authed(addr).await;
        let r = c
            .smtp(&format!("MAIL FROM:<{DEMO_ADDRESS}> SIZE={}", MAX_SIZE + 1))
            .await;
        assert!(r[0].starts_with("552 5.3.4"), "{r:?}");

        c.smtp(&format!("MAIL FROM:<{DEMO_ADDRESS}>")).await;
        c.smtp(&format!("RCPT TO:<{DEMO_ADDRESS}>")).await;
        assert!(c.smtp("DATA").await[0].starts_with("354"));
        c.send("Subject: big\r\n").await;
        let line = "x".repeat(1000);
        for _ in 0..(MAX_SIZE / 1000 + 10) {
            c.send(&line).await;
        }
        assert!(c.smtp(".").await[0].starts_with("552 5.3.4"));
        // The connection is still in step.
        assert!(c.smtp("NOOP").await[0].starts_with("250"));
        let (n, _) = backend
            .account()
            .list_page(label::SENT, 0, 50)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn eight_bit_body_and_attachment_survive() {
        let (backend, addr) = start().await;
        let mut c = authed(addr).await;
        assert!(
            c.smtp(&format!("MAIL FROM:<{DEMO_ADDRESS}> BODY=8BITMIME"))
                .await[0]
                .starts_with("250")
        );
        assert!(c.smtp("RCPT TO:<>").await[0].starts_with("501"));
        c.smtp(&format!("RCPT TO:<{DEMO_ADDRESS}>")).await;
        assert!(c.smtp("DATA").await[0].starts_with("354"));
        for l in [
            format!("From: <{DEMO_ADDRESS}>"),
            format!("To: <{DEMO_ADDRESS}>"),
            "Subject: Grüße".to_string(),
            "MIME-Version: 1.0".to_string(),
            "Content-Type: multipart/mixed; boundary=b".to_string(),
            String::new(),
            "--b".to_string(),
            "Content-Type: text/plain; charset=utf-8".to_string(),
            "Content-Transfer-Encoding: 8bit".to_string(),
            String::new(),
            "Çok güzel.".to_string(),
            "--b".to_string(),
            "Content-Type: text/csv; name=\"t.csv\"".to_string(),
            "Content-Disposition: attachment; filename=\"t.csv\"".to_string(),
            "Content-Transfer-Encoding: base64".to_string(),
            String::new(),
            B64.encode("a,b\n1,2\n"),
            "--b--".to_string(),
        ] {
            c.send(&l).await;
        }
        assert!(c.smtp(".").await[0].starts_with("250"));

        let acc = backend.account();
        let (_, sent) = acc.list_page(label::SENT, 0, 50).await.unwrap();
        let m = acc.message(&sent[0].id).await.unwrap();
        assert_eq!(m.subject, "Grüße");
        assert_eq!(m.body.trim_end(), "Çok güzel.");
        assert_eq!(m.num_attachments, 1);
        assert_eq!(m.attachments[0].name, "t.csv");
        assert_eq!(
            acc.attachment(&m.attachments[0]).await.unwrap(),
            b"a,b\n1,2\n"
        );
    }
}
