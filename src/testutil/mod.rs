//! A tiny line-based client for driving the IMAP/SMTP servers in tests.

use std::net::SocketAddr;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::net::TcpStream;

use crate::tls::BoxStream;

pub struct Client {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: WriteHalf<BoxStream>,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self::over(Box::new(TcpStream::connect(addr).await.unwrap()))
    }

    fn over(stream: BoxStream) -> Self {
        let (r, w) = split(stream);
        Self {
            reader: BufReader::new(r),
            writer: w,
        }
    }

    /// Runs the TLS handshake on this connection (after STARTTLS was accepted).
    pub async fn start_tls(self, connector: &tokio_rustls::TlsConnector) -> Self {
        assert!(self.reader.buffer().is_empty(), "unread data before TLS");
        let stream = self.reader.into_inner().unsplit(self.writer);
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(name, stream).await.unwrap();
        Self::over(Box::new(tls))
    }

    /// Reads one line without the trailing CRLF.
    pub async fn line(&mut self) -> String {
        let mut s = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.reader.read_line(&mut s),
        )
        .await
        .expect("server did not answer within 5s")
        .unwrap();
        assert!(n > 0, "connection closed");
        s.trim_end_matches(['\r', '\n']).to_string()
    }

    pub async fn greeting(&mut self) -> String {
        self.line().await
    }

    pub async fn send(&mut self, s: &str) {
        self.writer.write_all(s.as_bytes()).await.unwrap();
        self.writer.write_all(b"\r\n").await.unwrap();
    }

    /// Sends bytes as they are (a literal), without a line ending.
    pub async fn writer_raw(&mut self, b: &[u8]) {
        self.writer.write_all(b).await.unwrap();
    }

    /// Sends an IMAP command and returns every line up to and including the tagged reply.
    pub async fn cmd(&mut self, line: &str) -> Vec<String> {
        let tag = line.split(' ').next().unwrap().to_string();
        self.send(line).await;
        let mut out = Vec::new();
        loop {
            let l = self.line().await;
            let done = l.starts_with(&format!("{tag} "));
            out.push(l);
            if done {
                return out;
            }
        }
    }

    /// Sends an SMTP command and returns every reply line up to the last (`NNN ` form).
    pub async fn smtp(&mut self, line: &str) -> Vec<String> {
        self.send(line).await;
        self.smtp_reply().await
    }

    pub async fn smtp_reply(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let l = self.line().await;
            let done = l.as_bytes().get(3) != Some(&b'-');
            out.push(l);
            if done {
                return out;
            }
        }
    }
}
