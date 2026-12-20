//! The ProtonMail backend: one shared, lazily opened [`Session`] per process.

use std::sync::Arc;

use super::{Account, Backend, Folder, Message, system_folders};
use crate::session::Session;

/// Opens the stored Proton session on the first successful login and shares it with
/// every later connection, so a single `Client` owns the single-use refresh-token chain.
pub struct ProtonBackend {
    username: String,
    session: tokio::sync::Mutex<Option<Arc<ProtonAccount>>>,
}

impl ProtonBackend {
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            session: tokio::sync::Mutex::new(None),
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }
}

impl Backend for ProtonBackend {
    type Account = ProtonAccount;

    /// The bridge password is checked on every call (a cheap decrypt of the stored
    /// session), so a wrong password is rejected even when a session is already open.
    /// Holding the lock across `Session::open` serializes concurrent first logins.
    async fn login(&self, _username: &str, password: &str) -> anyhow::Result<Arc<ProtonAccount>> {
        crate::store::load(&self.username, password)
            .map_err(|_| anyhow::anyhow!("invalid credentials"))?;
        let mut guard = self.session.lock().await;
        if let Some(acc) = guard.as_ref() {
            return Ok(acc.clone());
        }
        let session = Session::open(&self.username, password).await?;
        let acc = Arc::new(ProtonAccount { session });
        *guard = Some(acc.clone());
        Ok(acc)
    }
}

pub struct ProtonAccount {
    session: Session,
}

impl Account for ProtonAccount {
    async fn folders(&self) -> Vec<Folder> {
        let mut folders = system_folders();
        // Custom folders/labels (best-effort).
        if let Ok(labels) = self.session.client.list_labels().await {
            for l in labels {
                if folders.iter().any(|f| f.name.eq_ignore_ascii_case(&l.name)) {
                    continue;
                }
                folders.push(Folder {
                    name: l.name,
                    label: l.id,
                    attr: String::new(),
                });
            }
        }
        folders
    }

    async fn list_page(
        &self,
        label: &str,
        page: i32,
        page_size: i32,
    ) -> anyhow::Result<(i32, Vec<Message>)> {
        Ok(self
            .session
            .client
            .list_messages(label, page, page_size)
            .await?)
    }

    async fn message(&self, id: &str) -> anyhow::Result<Message> {
        let mut m = self.session.client.get_message(id).await?;
        if m.is_encrypted != 0 {
            m.body = self
                .session
                .keyring
                .decrypt_body(&m.body)
                .unwrap_or_else(|_| "(could not decrypt)".to_string());
            m.is_encrypted = 0;
        }
        Ok(m)
    }

    async fn set_read(&self, ids: &[String], read: bool) -> anyhow::Result<()> {
        if read {
            self.session.client.mark_read(ids).await?;
        } else {
            self.session.client.mark_unread(ids).await?;
        }
        Ok(())
    }

    async fn send(&self, raw: &[u8], rcpts: &[String]) -> anyhow::Result<()> {
        crate::proton::send::send_mail(&self.session, raw, rcpts).await
    }
}
