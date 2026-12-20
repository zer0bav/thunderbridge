//! An in-memory mailbox: powers `thunderbridge demo` (try a mail client against the bridge
//! without a Proton account) and the IMAP/SMTP tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    Account, Attachment, Backend, Change, EventBatch, Folder, Message, MessageAddress, SentLog,
    is_system_folder, label, system_folders,
};

/// The address the demo mailbox belongs to.
pub const DEMO_ADDRESS: &str = "demo@thunderbridge.local";
/// The bridge password the demo backend accepts.
pub const DEMO_PASSWORD: &str = "demo";

pub struct MemoryBackend {
    /// The first is the demo account; tests may add more.
    accounts: Vec<Arc<MemoryAccount>>,
    account: Arc<MemoryAccount>,
}

impl MemoryBackend {
    /// An empty mailbox that accepts `password`.
    pub fn empty(password: &str) -> Self {
        let account = MemoryAccount::new(DEMO_ADDRESS, password);
        Self {
            accounts: vec![account.clone()],
            account,
        }
    }

    /// Adds another empty account (tests of serving several accounts).
    #[cfg(test)]
    pub fn with_account(mut self, name: &str, password: &str) -> Self {
        self.accounts.push(MemoryAccount::new(name, password));
        self
    }

    /// The account with this name.
    #[cfg(test)]
    pub fn account_named(&self, name: &str) -> &Arc<MemoryAccount> {
        self.accounts.iter().find(|a| a.name == name).unwrap()
    }

    /// A mailbox pre-filled with a handful of sample messages.
    pub fn demo() -> Self {
        let b = Self::empty(DEMO_PASSWORD);
        let now = now();
        for (i, (from_name, from, subject, body, labels, unread)) in SAMPLES.iter().enumerate() {
            let time = now - (SAMPLES.len() - i) as i64 * 3 * 3600;
            b.account.insert(
                labels,
                Message {
                    subject: subject.to_string(),
                    unread: *unread as i32,
                    sender: Some(addr(from_name, from)),
                    to_list: vec![addr("Demo User", DEMO_ADDRESS)],
                    time,
                    body: body.to_string(),
                    mime_type: "text/plain".to_string(),
                    ..Default::default()
                },
            );
        }
        b
    }

    /// Direct access to the account (tests use it to inject new mail).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn account(&self) -> &Arc<MemoryAccount> {
        &self.account
    }
}

impl Backend for MemoryBackend {
    type Account = MemoryAccount;

    /// Like Proton's: the password picks the account.
    async fn login(&self, _username: &str, password: &str) -> anyhow::Result<Arc<MemoryAccount>> {
        self.accounts
            .iter()
            .find(|a| a.password == password)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("invalid credentials"))
    }
}

#[derive(Default)]
struct State {
    next_id: u64,
    /// Message ID → message (with its label IDs).
    messages: HashMap<String, Message>,
    /// Every change ever made; an event cursor is an index into it.
    events: Vec<Change>,
    /// Attachment ID → data. Stored apart from the message, as Proton does.
    attachments: HashMap<String, Vec<u8>>,
}

impl State {
    /// Applies `f` to each existing message in `ids` and logs the result as an event.
    fn modify(&mut self, ids: &[String], mut f: impl FnMut(&mut Message)) {
        for id in ids {
            if let Some(m) = self.messages.get_mut(id) {
                f(m);
                let meta = m.metadata();
                self.events.push(Change::Upsert(meta));
            }
        }
    }
}

pub struct MemoryAccount {
    name: String,
    password: String,
    state: Mutex<State>,
    sent: SentLog,
}

impl MemoryAccount {
    fn new(name: &str, password: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            password: password.to_string(),
            state: Mutex::new(State::default()),
            sent: SentLog::default(),
        })
    }

    /// Stores a message under the given labels (All Mail is added automatically) and
    /// returns its ID. Headers are synthesized when `msg.header` is empty.
    pub fn insert(&self, labels: &[&str], mut msg: Message) -> String {
        let mut st = self.state.lock().unwrap();
        st.next_id += 1;
        msg.id = format!("mem-{}", st.next_id);
        msg.label_ids = labels.iter().map(|l| l.to_string()).collect();
        if !msg.label_ids.iter().any(|l| l == label::ALL_MAIL) {
            msg.label_ids.push(label::ALL_MAIL.to_string());
        }
        if msg.time == 0 {
            msg.time = now();
        }
        if msg.header.is_empty() {
            msg.header = synth_header(&msg);
        }
        msg.num_attachments = msg.attachments.len() as i32;
        let att_bytes: usize = msg
            .attachments
            .iter()
            .filter_map(|a| st.attachments.get(&a.id))
            .map(Vec::len)
            .sum();
        msg.size = (msg.header.len() + msg.body.len() + 4 + att_bytes) as i64;
        let id = msg.id.clone();
        st.events.push(Change::Upsert(msg.metadata()));
        st.messages.insert(id.clone(), msg);
        id
    }

    /// Deletes a message without going through IMAP (tests use it to simulate a change
    /// made by another client).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn remove(&self, id: &str) {
        let mut st = self.state.lock().unwrap();
        if st.messages.remove(id).is_some() {
            st.events.push(Change::Delete(id.to_string()));
        }
    }

    /// The IDs of the messages carrying `label`, oldest first.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ids_in(&self, label: &str) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let mut v: Vec<&Message> = st
            .messages
            .values()
            .filter(|m| m.has_label(label))
            .collect();
        v.sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
        v.into_iter().map(|m| m.id.clone()).collect()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn get(&self, id: &str) -> Option<Message> {
        self.state.lock().unwrap().messages.get(id).cloned()
    }

    /// Splits a raw message the way Proton stores it: header block, one body (HTML
    /// preferred) and attachments, whose data is kept apart.
    fn parse_raw(&self, raw: &[u8]) -> anyhow::Result<Message> {
        let parsed = mail_parser::MessageParser::default()
            .parse(raw)
            .ok_or_else(|| anyhow::anyhow!("could not parse MIME"))?;
        let header = String::from_utf8_lossy(&raw[..find_header_end(raw)])
            .trim_end()
            .to_string();
        let (body, mime_type) = crate::mime::body_of(&parsed);
        let list = |a: Option<&mail_parser::Address>| -> Vec<MessageAddress> {
            a.map(|a| {
                a.iter()
                    .map(|x| addr(x.name().unwrap_or(""), x.address().unwrap_or("")))
                    .collect()
            })
            .unwrap_or_default()
        };
        let mut attachments = Vec::new();
        let mut st = self.state.lock().unwrap();
        for a in crate::mime::attachments_of(&parsed) {
            st.next_id += 1;
            let id = format!("att-{}", st.next_id);
            let headers = a
                .content_id
                .as_ref()
                .map(|cid| serde_json::json!({ "content-id": format!("<{cid}>") }));
            attachments.push(Attachment {
                id: id.clone(),
                name: a.name,
                size: a.data.len() as i64,
                mime_type: a.mime_type,
                disposition: Some(if a.inline { "inline" } else { "attachment" }.to_string()),
                headers,
                ..Default::default()
            });
            st.attachments.insert(id, a.data);
        }
        Ok(Message {
            subject: parsed.subject().unwrap_or("").to_string(),
            sender: list(parsed.from()).into_iter().next(),
            to_list: list(parsed.to()),
            cc_list: list(parsed.cc()),
            time: parsed.date().map(|d| d.to_timestamp()).unwrap_or(0),
            external_id: parsed.message_id().map(str::to_string),
            header,
            body,
            mime_type: mime_type.to_string(),
            attachments,
            ..Default::default()
        })
    }
}

impl Account for MemoryAccount {
    async fn folders(&self) -> Vec<Folder> {
        system_folders()
    }

    fn listing_ttl(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }

    async fn list_page(
        &self,
        label: &str,
        page: i32,
        page_size: i32,
    ) -> anyhow::Result<(i32, Vec<Message>)> {
        let st = self.state.lock().unwrap();
        let mut all: Vec<&Message> = st
            .messages
            .values()
            .filter(|m| m.label_ids.iter().any(|l| l == label))
            .collect();
        all.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
        let total = all.len() as i32;
        let start = (page.max(0) * page_size.max(1)) as usize;
        let page: Vec<Message> = all
            .into_iter()
            .skip(start)
            .take(page_size.max(1) as usize)
            .map(|m| {
                // Listings carry metadata only, like the Proton API.
                let mut m = m.clone();
                m.body.clear();
                m.header.clear();
                m
            })
            .collect();
        Ok((total, page))
    }

    async fn message(&self, id: &str) -> anyhow::Result<Message> {
        self.state
            .lock()
            .unwrap()
            .messages
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no such message: {id}"))
    }

    async fn attachment(&self, att: &Attachment) -> anyhow::Result<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .attachments
            .get(&att.id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no such attachment: {}", att.id))
    }

    async fn set_read(&self, ids: &[String], read: bool) -> anyhow::Result<()> {
        let unread = if read { 0 } else { 1 };
        self.state
            .lock()
            .unwrap()
            .modify(ids, |m| m.unread = unread);
        Ok(())
    }

    async fn add_label(&self, ids: &[String], label: &str) -> anyhow::Result<()> {
        let folder = is_system_folder(label);
        self.state.lock().unwrap().modify(ids, |m| {
            if folder {
                m.label_ids.retain(|l| !is_system_folder(l));
            }
            if !m.has_label(label) {
                m.label_ids.push(label.to_string());
            }
        });
        Ok(())
    }

    async fn remove_label(&self, ids: &[String], label: &str) -> anyhow::Result<()> {
        if label == label::ALL_MAIL {
            anyhow::bail!("messages cannot leave All Mail");
        }
        self.state
            .lock()
            .unwrap()
            .modify(ids, |m| m.label_ids.retain(|l| l != label));
        Ok(())
    }

    async fn delete(&self, ids: &[String]) -> anyhow::Result<()> {
        let mut st = self.state.lock().unwrap();
        for id in ids {
            if st.messages.remove(id).is_some() {
                st.events.push(Change::Delete(id.clone()));
            }
        }
        Ok(())
    }

    async fn import(&self, label: &str, raw: &[u8], unread: bool) -> anyhow::Result<String> {
        let mut msg = self.parse_raw(raw)?;
        msg.unread = unread as i32;
        Ok(self.insert(&[label], msg))
    }

    async fn latest_event(&self) -> anyhow::Result<String> {
        Ok(self.state.lock().unwrap().events.len().to_string())
    }

    async fn events(&self, cursor: &str) -> anyhow::Result<EventBatch> {
        let st = self.state.lock().unwrap();
        let from: usize = cursor.parse().unwrap_or(st.events.len());
        Ok(EventBatch {
            cursor: st.events.len().to_string(),
            changes: st.events.get(from..).unwrap_or_default().to_vec(),
            refresh: from > st.events.len(),
        })
    }

    fn poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(50)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn sent_log(&self) -> &SentLog {
        &self.sent
    }

    async fn send(&self, raw: &[u8], rcpts: &[String]) -> anyhow::Result<()> {
        let msg = Message {
            sender: Some(addr("Demo User", DEMO_ADDRESS)),
            to_list: rcpts.iter().map(|r| addr("", r)).collect(),
            ..self.parse_raw(raw)?
        };
        self.insert(&[label::SENT], msg.clone());
        // Mail to yourself shows up in the Inbox, which makes the demo round-trip visible.
        if rcpts.iter().any(|r| r.eq_ignore_ascii_case(DEMO_ADDRESS)) {
            self.insert(&[label::INBOX], Message { unread: 1, ..msg });
        }
        Ok(())
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn addr(name: &str, address: &str) -> MessageAddress {
    MessageAddress {
        name: name.to_string(),
        address: address.to_string(),
    }
}

/// Splits a raw RFC 822 message into a [`Message`] (header kept verbatim).
fn find_header_end(raw: &[u8]) -> usize {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len())
}

fn synth_header(m: &Message) -> String {
    let fmt = |a: &MessageAddress| {
        if a.name.is_empty() {
            a.address.clone()
        } else {
            format!("{} <{}>", a.name, a.address)
        }
    };
    let from = m.sender.as_ref().map(fmt).unwrap_or_default();
    let to = m.to_list.iter().map(fmt).collect::<Vec<_>>().join(", ");
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}@thunderbridge.local>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8",
        m.subject,
        crate::imap::rfc2822_date(m.time),
        m.id,
    )
}

/// (sender name, sender address, subject, body, labels, unread)
type Sample = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    bool,
);

const SAMPLES: &[Sample] = &[
    (
        "thunderbridge",
        "hello@thunderbridge.local",
        "Welcome to the thunderbridge demo",
        "This mailbox lives in memory. Nothing here touches a real account.\r\n\r\n\
         Try reading, marking messages read or unread, and sending yourself a message\r\n\
         at demo@thunderbridge.local: it shows up in the Inbox.\r\n",
        &[label::INBOX],
        true,
    ),
    (
        "Ada Byron",
        "ada@example.org",
        "Notes for Thursday's meetup",
        "Hi! I put the slides for the Rust meetup in the shared folder.\r\n\
         Can you check the async section before Thursday?\r\n\r\nAda\r\n",
        &[label::INBOX, label::STARRED],
        true,
    ),
    (
        "Build bot",
        "ci@example.org",
        "[thunderbridge] CI passed on main",
        "All checks passed: fmt, clippy, test (linux, macos, windows).\r\n",
        &[label::INBOX],
        false,
    ),
    (
        "Grace",
        "grace@example.net",
        "Re: weekend hike",
        "Saturday works for me. Meet at the trailhead at 9?\r\n",
        &[label::INBOX],
        false,
    ),
    (
        "Linus",
        "linus@example.com",
        "Old newsletter",
        "This one was archived a while ago.\r\n",
        &[label::ARCHIVE],
        false,
    ),
    (
        "Prize Department",
        "winner@spam.example",
        "You have WON!!!",
        "Obviously spam.\r\n",
        &[label::SPAM],
        true,
    ),
];
