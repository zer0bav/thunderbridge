//! Minimal SMTP sending server (127.0.0.1:1025). Receives a message from Thunderbird,
//! opens the session with the bridge password, and sends it through Proton.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::backend::{Account, Backend};

/// Accepts SMTP connections on `listener` (implicit TLS when `tls` is set).
pub async fn serve<B: Backend>(
    backend: Arc<B>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    eprintln!(
        "SMTP{}: listening on {}",
        if tls.is_some() { " (TLS)" } else { "" },
        listener.local_addr()?
    );
    loop {
        let (tcp, peer) = listener.accept().await?;
        let backend = backend.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let res = match tls {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(s) => handle(s, &*backend).await,
                    Err(e) => {
                        eprintln!("SMTP [{peer}] TLS handshake: {e}");
                        return;
                    }
                },
                None => handle(tcp, &*backend).await,
            };
            if let Err(e) = res {
                eprintln!("SMTP [{peer}] ended: {e}");
            }
        });
    }
}

struct Conn<S: AsyncRead + AsyncWrite + Unpin> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}
impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn send(&mut self, s: &str) -> std::io::Result<()> {
        self.writer.write_all(s.as_bytes()).await?;
        self.writer.flush().await
    }
    async fn line(&mut self) -> std::io::Result<Option<String>> {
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
            if b != b'\r' {
                buf.push(b);
            }
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    stream: S,
    backend: &B,
) -> anyhow::Result<()> {
    let (r, w) = split(stream);
    let mut c = Conn {
        reader: BufReader::new(r),
        writer: w,
    };
    c.send("220 thunderbridge SMTP ready\r\n").await?;

    let mut session: Option<Arc<B::Account>> = None;
    let mut rcpts: Vec<String> = Vec::new();

    while let Some(line) = c.line().await? {
        let up = line.trim_end().to_ascii_uppercase();
        let cmd = up.split_whitespace().next().unwrap_or("");
        match cmd {
            "EHLO" | "HELO" => {
                c.send("250-thunderbridge\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n")
                    .await?;
            }
            "AUTH" => {
                let creds = smtp_auth(&mut c, &line).await?;
                match creds {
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
                rcpts.clear();
                c.send("250 2.1.0 OK\r\n").await?;
            }
            "RCPT" => {
                if let Some(addr) = extract_addr(&line) {
                    rcpts.push(addr);
                }
                c.send("250 2.1.5 OK\r\n").await?;
            }
            "DATA" => {
                if session.is_none() {
                    c.send("530 5.7.0 Authentication required\r\n").await?;
                    continue;
                }
                c.send("354 End data with <CR><LF>.<CR><LF>\r\n").await?;
                let data = read_data(&mut c).await?;
                let acc = session.as_ref().unwrap();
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
                        c.send(&format!("554 5.0.0 send failed: {e}\r\n")).await?;
                    }
                }
                rcpts.clear();
            }
            "RSET" => {
                rcpts.clear();
                c.send("250 2.0.0 OK\r\n").await?;
            }
            "NOOP" => {
                c.send("250 2.0.0 OK\r\n").await?;
            }
            "QUIT" => {
                c.send("221 2.0.0 Bye\r\n").await?;
                break;
            }
            _ => {
                c.send("502 5.5.2 Command not implemented\r\n").await?;
            }
        }
    }
    Ok(())
}

/// Runs the AUTH LOGIN / PLAIN flow; returns `(username, bridge password)`.
async fn smtp_auth<S: AsyncRead + AsyncWrite + Unpin + Send>(
    c: &mut Conn<S>,
    line: &str,
) -> anyhow::Result<Option<(String, String)>> {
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

/// Reads the DATA body until the "." line (dot-unstuffing).
async fn read_data<S: AsyncRead + AsyncWrite + Unpin + Send>(
    c: &mut Conn<S>,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(line) = c.line().await? {
        if line == "." {
            break;
        }
        let l = line.strip_prefix('.').unwrap_or(&line);
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    Ok(out)
}

/// "RCPT TO:<addr>" -> addr
fn extract_addr(line: &str) -> Option<String> {
    let start = line.find('<')?;
    let end = line.find('>')?;
    if end > start + 1 {
        Some(line[start + 1..end].to_string())
    } else {
        None
    }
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
        tokio::spawn(serve(backend.clone(), listener, None));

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
}
