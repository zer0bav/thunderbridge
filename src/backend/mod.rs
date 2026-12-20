//! The mail backend abstraction the IMAP and SMTP front-ends talk to.
//!
//! A [`Backend`] turns client credentials into an [`Account`]; an `Account` lists folders
//! and messages, fetches decrypted message bodies, changes flags and sends mail. The real
//! implementation is [`proton::ProtonBackend`]; [`memory::MemoryBackend`] is an in-memory
//! mailbox used by `thunderbridge demo` and by the tests.
//!
//! One backend instance is shared by every listener in the process, so the IMAP and SMTP
//! servers (plain and TLS) use one Proton session and one refresh-token chain.

pub mod memory;
pub mod proton;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use crate::proton::messages::{Attachment, Message, MessageAddress, label};

/// A folder as shown to IMAP clients.
#[derive(Clone, Debug)]
pub struct Folder {
    /// Mailbox name shown to the client (e.g. "INBOX", "Sent", "Work").
    pub name: String,
    /// Backend folder/label ID.
    pub label: String,
    /// RFC 6154 SPECIAL-USE attribute (e.g. "\\All"), empty for plain folders.
    pub attr: String,
    /// A folder (a message sits in exactly one) rather than a label (a message carries
    /// any number). Adding a folder label moves a message out of its current folder.
    pub exclusive: bool,
}

/// Proton system folders: display name, label ID, RFC 6154 SPECIAL-USE attribute.
/// The attribute lets clients recognize special folders (notably "\All" for All Mail)
/// instead of treating them as ordinary mailboxes.
pub const SYSTEM_FOLDERS: &[(&str, &str, &str)] = &[
    ("INBOX", label::INBOX, ""),
    ("Archive", label::ARCHIVE, "\\Archive"),
    ("Sent", label::SENT, "\\Sent"),
    ("Drafts", label::DRAFTS, "\\Drafts"),
    ("Spam", label::SPAM, "\\Junk"),
    ("Trash", label::TRASH, "\\Trash"),
    ("Starred", label::STARRED, "\\Flagged"),
    ("All Mail", label::ALL_MAIL, "\\All"),
];

/// The system folders as [`Folder`] values.
pub fn system_folders() -> Vec<Folder> {
    SYSTEM_FOLDERS
        .iter()
        .map(|(n, l, a)| Folder {
            name: n.to_string(),
            label: l.to_string(),
            attr: a.to_string(),
            exclusive: is_system_folder(l),
        })
        .collect()
}

/// Whether a system label ID is a folder. Starred and All Mail are not: Starred is a
/// label, All Mail is a view over every message.
pub fn is_system_folder(id: &str) -> bool {
    matches!(
        id,
        label::INBOX
            | label::ALL_DRAFTS
            | label::ALL_SENT
            | label::TRASH
            | label::SPAM
            | label::ARCHIVE
            | label::SENT
            | label::DRAFTS
    )
}

/// One change to the mailbox, from the backend's event stream.
// Changes are short-lived and mostly upserts, so boxing the message would only add
// allocations.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Change {
    /// A message was created or its metadata (flags, labels) changed. Carries the full
    /// metadata, without the body.
    Upsert(Message),
    /// A message was deleted for good.
    Delete(String),
}

/// What one poll of the event stream returned.
#[derive(Debug, Default)]
pub struct EventBatch {
    /// The cursor to poll from next time.
    pub cursor: String,
    pub changes: Vec<Change>,
    /// The backend lost track: every cached listing must be reloaded.
    pub refresh: bool,
}

/// Messages sent through SMTP in the last few minutes, so the copy a mail client then
/// APPENDs to Sent is not stored twice (the backend already keeps a Sent copy).
#[derive(Default)]
pub struct SentLog(Mutex<Vec<(String, Instant)>>);

impl SentLog {
    const WINDOW: Duration = Duration::from_secs(15 * 60);

    /// Records a sent message by its [`sent_key`].
    pub fn record(&self, key: String) {
        let mut v = self.0.lock().unwrap();
        v.retain(|(_, at)| at.elapsed() < Self::WINDOW);
        v.push((key, Instant::now()));
    }

    /// Whether a message with this key was sent recently. A match is consumed.
    pub fn take(&self, key: &str) -> bool {
        let mut v = self.0.lock().unwrap();
        v.retain(|(_, at)| at.elapsed() < Self::WINDOW);
        match v.iter().position(|(k, _)| k == key) {
            Some(i) => {
                v.remove(i);
                true
            }
            None => false,
        }
    }
}

/// Identifies a raw RFC 822 message across SMTP and APPEND: its Message-ID, or the
/// subject and recipients when it has none.
pub fn sent_key(raw: &[u8]) -> Option<String> {
    let m = mail_parser::MessageParser::default().parse_headers(raw)?;
    if let Some(id) = m.message_id() {
        return Some(format!("id:{id}"));
    }
    let to = m
        .to()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.address())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    Some(format!("st:{}|{to}", m.subject().unwrap_or("")))
}

/// Turns client credentials into an authenticated [`Account`].
pub trait Backend: Send + Sync + 'static {
    type Account: Account;

    /// Authenticates with the bridge password. The username picks the account when a
    /// backend serves several; the password decides. Implementations may return a cached
    /// account.
    fn login(
        &self,
        username: &str,
        password: &str,
    ) -> impl Future<Output = anyhow::Result<Arc<Self::Account>>> + Send;
}

/// An authenticated mailbox.
pub trait Account: Send + Sync + 'static {
    /// All folders: system folders first, then custom folders and labels.
    fn folders(&self) -> impl Future<Output = Vec<Folder>> + Send;

    /// One page of message metadata in a folder, newest first. Returns `(total, page)`.
    fn list_page(
        &self,
        label: &str,
        page: i32,
        page_size: i32,
    ) -> impl Future<Output = anyhow::Result<(i32, Vec<Message>)>> + Send;

    /// A full message with its body already decrypted (`is_encrypted` is 0 on return).
    fn message(&self, id: &str) -> impl Future<Output = anyhow::Result<Message>> + Send;

    /// An attachment's decrypted data.
    fn attachment(&self, att: &Attachment) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send;

    /// Marks messages read (`true`) or unread (`false`).
    fn set_read(
        &self,
        ids: &[String],
        read: bool,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// How long the IMAP server may serve a folder listing from its cache. Remote backends
    /// keep the default; an in-memory backend has nothing to save and returns zero.
    fn listing_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(300)
    }

    /// Sends a raw RFC 822 message to the SMTP envelope recipients.
    fn send(&self, raw: &[u8], rcpts: &[String])
    -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Adds a label to messages. Adding a folder label moves the messages into it.
    fn add_label(
        &self,
        ids: &[String],
        label: &str,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Removes a label from messages.
    fn remove_label(
        &self,
        ids: &[String],
        label: &str,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Deletes messages for good.
    fn delete(&self, ids: &[String]) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Stores a raw RFC 822 message in a folder and returns its ID.
    fn import(
        &self,
        label: &str,
        raw: &[u8],
        unread: bool,
    ) -> impl Future<Output = anyhow::Result<String>> + Send;

    /// The current position of the event stream, to start polling from.
    fn latest_event(&self) -> impl Future<Output = anyhow::Result<String>> + Send;

    /// The changes since `cursor`.
    fn events(&self, cursor: &str) -> impl Future<Output = anyhow::Result<EventBatch>> + Send;

    /// How often to poll the event stream.
    fn poll_interval(&self) -> Duration {
        Duration::from_secs(20)
    }

    /// Recently sent messages (see [`SentLog`]).
    fn sent_log(&self) -> &SentLog;

    /// The account's name, unique among the accounts a backend serves.
    fn name(&self) -> &str;
}
