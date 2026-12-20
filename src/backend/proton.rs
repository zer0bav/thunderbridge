//! The ProtonMail backend: one shared, lazily opened [`Session`] per process.

use std::sync::Arc;

use super::{
    Account, Backend, Change, EventBatch, Folder, Message, SentLog, label, system_folders,
};
use crate::proton::events::action;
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
        let acc = Arc::new(ProtonAccount {
            session,
            sent: SentLog::default(),
        });
        *guard = Some(acc.clone());
        Ok(acc)
    }
}

pub struct ProtonAccount {
    session: Session,
    sent: SentLog,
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
                    // Type 3 is a folder; older accounts flag folders with Exclusive.
                    exclusive: l.label_type == 3 || l.exclusive != 0,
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

    async fn add_label(&self, ids: &[String], label: &str) -> anyhow::Result<()> {
        Ok(self.session.client.label_messages(ids, label).await?)
    }

    async fn remove_label(&self, ids: &[String], label: &str) -> anyhow::Result<()> {
        Ok(self.session.client.unlabel_messages(ids, label).await?)
    }

    async fn delete(&self, ids: &[String]) -> anyhow::Result<()> {
        Ok(self.session.client.delete_messages(ids).await?)
    }

    async fn import(&self, label: &str, raw: &[u8], unread: bool) -> anyhow::Result<String> {
        if label == label::DRAFTS {
            // Drafts are created through the draft API, which Proton's apps can edit.
            return crate::proton::send::save_draft(&self.session, raw).await;
        }
        let addr = self
            .session
            .addresses
            .first()
            .ok_or_else(|| anyhow::anyhow!("no address"))?;
        let keyring = &self.session.keyring;
        let encrypted =
            crate::proton::events::pgp_mime(
                raw,
                |inner| Ok(keyring.encrypt_bytes_to_self(inner)?),
            )?;
        // Message flags: 1 = received, 2 = sent.
        let flags = if label == label::SENT { 2 } else { 1 };
        Ok(self
            .session
            .client
            .import_message(&addr.id, label, unread, flags, encrypted)
            .await?)
    }

    async fn latest_event(&self) -> anyhow::Result<String> {
        Ok(self.session.client.latest_event_id().await?)
    }

    async fn events(&self, cursor: &str) -> anyhow::Result<EventBatch> {
        let mut batch = EventBatch {
            cursor: cursor.to_string(),
            ..Default::default()
        };
        // Drain everything that is waiting (`More`), within reason.
        for _ in 0..20 {
            let ev = self.session.client.events_since(&batch.cursor).await?;
            batch.cursor = ev.event_id;
            batch.refresh |= ev.refresh != 0;
            for m in ev.messages {
                if m.action == action::DELETE {
                    batch.changes.push(Change::Delete(m.id));
                    continue;
                }
                let meta = match m.full_metadata() {
                    Some(meta) => meta,
                    // A partial update: fetch the whole metadata.
                    None => match self.session.client.get_message(&m.id).await {
                        Ok(full) => full.metadata(),
                        // Proton answered that it has no such message: it was deleted
                        // since (a later event says so too).
                        Err(crate::proton::client::ApiError::Api { .. }) => {
                            batch.changes.push(Change::Delete(m.id));
                            continue;
                        }
                        // A network error fails the whole poll, so the cursor is not
                        // advanced and the same events are fetched again next time.
                        Err(e) => return Err(e.into()),
                    },
                };
                batch.changes.push(Change::Upsert(meta));
            }
            if ev.more == 0 {
                break;
            }
        }
        Ok(batch)
    }

    fn sent_log(&self) -> &SentLog {
        &self.sent
    }
}
