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
use std::sync::Arc;

pub use crate::proton::messages::{Message, MessageAddress, label};

/// A folder as shown to IMAP clients.
#[derive(Clone, Debug)]
pub struct Folder {
    /// Mailbox name shown to the client (e.g. "INBOX", "Sent", "Work").
    pub name: String,
    /// Backend folder/label ID.
    pub label: String,
    /// RFC 6154 SPECIAL-USE attribute (e.g. "\\All"), empty for plain folders.
    pub attr: String,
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
        })
        .collect()
}

/// Turns client credentials into an authenticated [`Account`].
pub trait Backend: Send + Sync + 'static {
    type Account: Account;

    /// Authenticates with the bridge password (the username is informational: one bridge
    /// serves one account). Implementations may return a cached account.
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
}
