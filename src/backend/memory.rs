//! An in-memory mailbox: powers `thunderbridge demo` (try a mail client against the bridge
//! without a Proton account) and the IMAP/SMTP tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Account, Backend, Folder, Message, MessageAddress, label, system_folders};

/// The address the demo mailbox belongs to.
pub const DEMO_ADDRESS: &str = "demo@thunderbridge.local";
/// The bridge password the demo backend accepts.
pub const DEMO_PASSWORD: &str = "demo";

pub struct MemoryBackend {
    account: Arc<MemoryAccount>,
}

impl MemoryBackend {
    /// An empty mailbox that accepts `password`.
    pub fn empty(password: &str) -> Self {
        Self {
            account: Arc::new(MemoryAccount {
                password: password.to_string(),
                state: Mutex::new(State::default()),
            }),
        }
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

    async fn login(&self, _username: &str, password: &str) -> anyhow::Result<Arc<MemoryAccount>> {
        if password != self.account.password {
            anyhow::bail!("invalid credentials");
        }
        Ok(self.account.clone())
    }
}

#[derive(Default)]
struct State {
    next_id: u64,
    /// Message ID → message (with its label IDs).
    messages: HashMap<String, Message>,
}

pub struct MemoryAccount {
    password: String,
    state: Mutex<State>,
}

impl MemoryAccount {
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
        msg.size = (msg.header.len() + msg.body.len() + 4) as i64;
        let id = msg.id.clone();
        st.messages.insert(id.clone(), msg);
        id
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

    async fn set_read(&self, ids: &[String], read: bool) -> anyhow::Result<()> {
        let mut st = self.state.lock().unwrap();
        for id in ids {
            if let Some(m) = st.messages.get_mut(id) {
                m.unread = if read { 0 } else { 1 };
            }
        }
        Ok(())
    }

    async fn send(&self, raw: &[u8], rcpts: &[String]) -> anyhow::Result<()> {
        let parsed = mail_parser::MessageParser::default()
            .parse(raw)
            .ok_or_else(|| anyhow::anyhow!("could not parse MIME"))?;
        let header_end = find_header_end(raw);
        let header = String::from_utf8_lossy(&raw[..header_end])
            .trim_end()
            .to_string();
        let body = String::from_utf8_lossy(&raw[header_end..])
            .trim_start_matches(['\r', '\n'])
            .to_string();
        let msg = Message {
            subject: parsed.subject().unwrap_or("").to_string(),
            sender: Some(addr("Demo User", DEMO_ADDRESS)),
            to_list: rcpts.iter().map(|r| addr("", r)).collect(),
            header,
            body,
            mime_type: "text/plain".to_string(),
            ..Default::default()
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
