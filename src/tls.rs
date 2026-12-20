//! Self-signed TLS certificate generation/loading and the TlsAcceptor.
//! The certificate is saved in the config directory and stays stable across restarts
//! (trust the certificate once in Thunderbird → permanent).

use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn config_dir() -> Option<PathBuf> {
    let d = directories::ProjectDirs::from("", "", "thunderbridge")?
        .config_dir()
        .to_path_buf();
    std::fs::create_dir_all(&d).ok()?;
    Some(d)
}

fn load_or_generate() -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let d = config_dir().ok_or_else(|| anyhow::anyhow!("no config directory"))?;
    let cert_path = d.join("tls-cert.der");
    let key_path = d.join("tls-key.der");
    if let (Ok(c), Ok(k)) = (std::fs::read(&cert_path), std::fs::read(&key_path))
        && !c.is_empty()
        && !k.is_empty()
    {
        return Ok((c, k));
    }
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = ck.cert.der().to_vec();
    let key_der = ck.signing_key.serialize_der();
    std::fs::write(&cert_path, &cert_der).ok();
    std::fs::write(&key_path, &key_der).ok();
    Ok((cert_der, key_der))
}

/// Where the self-signed certificate (DER) is or will be, without creating anything.
pub fn cert_der_location() -> Option<PathBuf> {
    Some(
        directories::ProjectDirs::from("", "", "thunderbridge")?
            .config_dir()
            .join("tls-cert.der"),
    )
}

/// Path to the self-signed certificate (DER), generating it on first call.
pub fn cert_der_path() -> anyhow::Result<PathBuf> {
    let d = config_dir().ok_or_else(|| anyhow::anyhow!("no config directory"))?;
    load_or_generate()?; // ensure the cert/key exist on disk
    Ok(d.join("tls-cert.der"))
}

/// The self-signed certificate as PEM text, generating it on first call.
pub fn cert_pem() -> anyhow::Result<String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    let (cert_der, _key) = load_or_generate()?;
    let b64 = B64.encode(&cert_der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk)?);
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    Ok(out)
}

/// How a listener uses TLS.
#[derive(Clone)]
pub enum Mode {
    /// Plaintext only.
    Plain,
    /// Plaintext, upgraded by the client with STARTTLS.
    StartTls(TlsAcceptor),
    /// TLS from the first byte.
    Implicit(TlsAcceptor),
}

impl Mode {
    /// The acceptor a plaintext connection can upgrade with.
    pub fn starttls(&self) -> Option<&TlsAcceptor> {
        match self {
            Mode::StartTls(a) => Some(a),
            _ => None,
        }
    }
}

/// Any connection stream, plain or TLS. Boxing lets a connection switch to TLS midway
/// (STARTTLS) and keep the same handler.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

#[allow(deprecated)]
fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    // rustls deprecates the ring provider because it lacks post-quantum key
    // exchange. This listener serves local mail clients only, and ring keeps the
    // build free of a C/CMake toolchain (aws-lc-rs) on every platform.
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

pub fn acceptor() -> anyhow::Result<TlsAcceptor> {
    let (cert_der, key_der) = load_or_generate()?;
    acceptor_from(cert_der, key_der)
}

fn acceptor_from(cert_der: Vec<u8>, key_der: Vec<u8>) -> anyhow::Result<TlsAcceptor> {
    let provider = provider();
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// An acceptor with a throwaway certificate and a connector that trusts it (tests only:
/// nothing touches the config directory).
#[cfg(test)]
pub fn test_pair() -> (TlsAcceptor, tokio_rustls::TlsConnector) {
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let acceptor = acceptor_from(cert_der.clone(), ck.signing_key.serialize_der()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert_der)).unwrap();
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (acceptor, tokio_rustls::TlsConnector::from(Arc::new(config)))
}
