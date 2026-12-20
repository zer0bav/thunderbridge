//! The ProtonMail backend: one shared, lazily opened [`Session`] per stored account.

use std::collections::HashMap;
use std::sync::Arc;

use super::{
    Account, Attachment, Backend, Change, EventBatch, Folder, Message, SentLog, label,
    system_folders,
};
use crate::proton::events::action;
use crate::session::Session;

/// Serves one or more stored accounts. Each account's session is opened on its first
/// successful login and shared with every later connection, so a single `Client` owns
/// that account's single-use refresh-token chain.
pub struct ProtonBackend {
    usernames: Vec<String>,
    sessions: tokio::sync::Mutex<HashMap<String, Arc<ProtonAccount>>>,
}

impl ProtonBackend {
    pub fn new(usernames: Vec<String>) -> Self {
        Self {
            usernames,
            sessions: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn usernames(&self) -> &[String] {
        &self.usernames
    }
}

/// The served accounts in the order a login should try them: those the login name
/// matches first (`alice`, `alice@proton.me` and `Alice` all match `alice`), then the
/// rest, since the bridge password alone already identifies an account.
fn candidates<'a>(usernames: &'a [String], login: &str) -> Vec<&'a str> {
    let local = |u: &str| u.split('@').next().unwrap_or(u).to_lowercase();
    let wanted = local(login.trim());
    let (mut hit, rest): (Vec<&str>, Vec<&str>) = usernames
        .iter()
        .map(String::as_str)
        .partition(|u| local(u) == wanted);
    hit.extend(rest);
    hit
}

impl Backend for ProtonBackend {
    type Account = ProtonAccount;

    /// The bridge password is checked on every call (a cheap decrypt of the stored
    /// session), so a wrong password is rejected even when a session is already open.
    /// Holding the lock across `Session::open` serializes concurrent first logins.
    async fn login(&self, username: &str, password: &str) -> anyhow::Result<Arc<ProtonAccount>> {
        let user = candidates(&self.usernames, username)
            .into_iter()
            .find(|u| crate::store::load(u, password).is_ok())
            .ok_or_else(|| anyhow::anyhow!("invalid credentials"))?;
        let mut sessions = self.sessions.lock().await;
        if let Some(acc) = sessions.get(user) {
            return Ok(acc.clone());
        }
        let session = Session::open(user, password).await?;
        let acc = Arc::new(ProtonAccount {
            name: user.to_string(),
            session,
            sent: SentLog::default(),
        });
        sessions.insert(user.to_string(), acc.clone());
        Ok(acc)
    }
}

pub struct ProtonAccount {
    name: String,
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

    async fn attachment(&self, att: &Attachment) -> anyhow::Result<Vec<u8>> {
        let data = self.session.client.attachment_data(&att.id).await?;
        Ok(self
            .session
            .keyring
            .decrypt_attachment(&att.key_packets, &data)?)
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

    fn name(&self) -> &str {
        &self.name
    }

    fn sent_log(&self) -> &SentLog {
        &self.sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_name_picks_the_account_first() {
        let users = vec![
            "bob".to_string(),
            "alice".to_string(),
            "carol@pm.me".to_string(),
        ];
        assert_eq!(
            candidates(&users, "Alice@proton.me"),
            ["alice", "bob", "carol@pm.me"]
        );
        assert_eq!(candidates(&users, "carol"), ["carol@pm.me", "bob", "alice"]);
        // An unknown name still tries every account: the password decides.
        assert_eq!(candidates(&users, "x"), ["bob", "alice", "carol@pm.me"]);
    }
}
