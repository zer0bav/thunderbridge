//! IMAP4rev1 server.
//!
//! LOGIN authenticates against the shared [`Backend`] with the bridge password. Every
//! system and custom folder is listed. A folder's listing is loaded once and then kept
//! current from the backend's event stream, which also drives IDLE: new mail, flag
//! changes and deletions reach idle clients within one poll interval. UIDs are persistent
//! (uidmap.json).
//!
//! Supported beyond the basics: STORE of `\Seen`, `\Flagged` (the Starred label) and
//! `\Deleted`; EXPUNGE / UID EXPUNGE; COPY and MOVE (UIDPLUS responses); APPEND (with
//! LITERAL+); SEARCH; FETCH of header fields, MIME parts and partial ranges.

mod fetch;
mod mime;
mod proto;
mod search;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf,
    WriteHalf, split,
};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;

use crate::backend::{
    Account, Attachment, Backend, Change, Folder, Message, is_system_folder, label, sent_key,
};
use crate::tls;
use crate::uidmap::UidStore;
use fetch::Item;
pub(crate) use proto::rfc2822_date;
use proto::{
    SeqSet, Tok, format_set, internal_date, lex, literal_suffix, mutf7_decode, mutf7_encode, nstr,
    q,
};

const CAPABILITIES: &str =
    "IMAP4rev1 IDLE UIDPLUS MOVE UNSELECT LITERAL+ SPECIAL-USE LIST-EXTENDED";

/// The longest command line accepted (long UID sets from big folders fit easily).
const MAX_LINE: usize = 1 << 20;
/// The largest literal accepted after LOGIN (an APPENDed message) and before it.
const MAX_LITERAL: usize = 64 << 20;
const MAX_LITERAL_PREAUTH: usize = 64 << 10;
/// SEARCH BODY/TEXT/HEADER fetch at most this many messages (the newest).
const MAX_SEARCH_FETCH: usize = 300;

fn debug() -> bool {
    static D: OnceLock<bool> = OnceLock::new();
    *D.get_or_init(|| std::env::var_os("THUNDERBRIDGE_DEBUG").is_some_and(|v| v != "0"))
}

type Slot = Arc<tokio::sync::Mutex<Option<CachedFolder>>>;

/// Shared by every IMAP connection and listener (plain and TLS): the backend and one
/// [`Server`] per account, made on the account's first login.
pub struct Hub<B: Backend> {
    backend: Arc<B>,
    load_uids: Box<dyn Fn(&str) -> UidStore + Send + Sync>,
    servers: Mutex<HashMap<String, Arc<Server<B>>>>,
}

impl<B: Backend> Hub<B> {
    /// `load_uids` gives an account's persistent UID map, by account name.
    pub fn new(
        backend: Arc<B>,
        load_uids: impl Fn(&str) -> UidStore + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            load_uids: Box::new(load_uids),
            servers: Mutex::new(HashMap::new()),
        })
    }

    fn server_for(&self, account: &str) -> Arc<Server<B>> {
        self.servers
            .lock()
            .unwrap()
            .entry(account.to_string())
            .or_insert_with(|| Server::new((self.load_uids)(account)))
            .clone()
    }
}

/// One account's state, shared by its connections: the persistent UID map and the
/// per-folder listing cache that the event stream keeps current.
pub struct Server<B: Backend> {
    uids: Mutex<UidStore>,
    folder_locks: Mutex<HashMap<String, Slot>>,
    /// `\Deleted` marks, by (label, message ID). They live only here, until EXPUNGE.
    deleted: Mutex<HashSet<(String, String)>>,
    /// The account's folders, to tell folders from labels.
    folders: Mutex<Vec<Folder>>,
    /// Fired after any change to a cached listing.
    changed: broadcast::Sender<()>,
    generation: AtomicU64,
    /// The event stream is being polled successfully, so cached listings are current and
    /// never expire.
    live: AtomicBool,
    poller_started: tokio::sync::Mutex<bool>,
    /// Recently built messages, so a client's several FETCHes of one message (and the
    /// RFC822.SIZE it saw) do not download and decrypt it each time.
    bodies: Mutex<BodyCache>,
    /// Ties the state to one backend's account type.
    _backend: std::marker::PhantomData<fn() -> B>,
}

/// Built messages by ID, least recently used dropped first, up to [`BodyCache::CAP`] bytes.
#[derive(Default)]
struct BodyCache {
    map: HashMap<String, (Arc<Vec<u8>>, u64)>,
    bytes: usize,
    tick: u64,
}

impl BodyCache {
    const CAP: usize = 64 << 20;

    fn get(&mut self, id: &str) -> Option<Arc<Vec<u8>>> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(id).map(|e| {
            e.1 = tick;
            e.0.clone()
        })
    }

    fn len_of(&self, id: &str) -> Option<usize> {
        self.map.get(id).map(|e| e.0.len())
    }

    fn insert(&mut self, id: &str, raw: Arc<Vec<u8>>) {
        if raw.len() > Self::CAP / 4 {
            return;
        }
        self.tick += 1;
        self.bytes += raw.len();
        if let Some((old, _)) = self.map.insert(id.to_string(), (raw, self.tick)) {
            self.bytes -= old.len();
        }
        while self.bytes > Self::CAP {
            let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.1)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.remove(&oldest);
        }
    }

    fn remove(&mut self, id: &str) {
        if let Some((old, _)) = self.map.remove(id) {
            self.bytes -= old.len();
        }
    }
}

impl<B: Backend> Server<B> {
    fn new(uids: UidStore) -> Arc<Self> {
        Arc::new(Self {
            uids: Mutex::new(uids),
            folder_locks: Mutex::new(HashMap::new()),
            deleted: Mutex::new(HashSet::new()),
            folders: Mutex::new(Vec::new()),
            changed: broadcast::channel(16).0,
            generation: AtomicU64::new(0),
            live: AtomicBool::new(false),
            poller_started: tokio::sync::Mutex::new(false),
            bodies: Mutex::new(BodyCache::default()),
            _backend: std::marker::PhantomData,
        })
    }

    fn slot(&self, label: &str) -> Slot {
        self.folder_locks
            .lock()
            .unwrap()
            .entry(label.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    }

    fn slots(&self) -> Vec<(String, Slot)> {
        self.folder_locks
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    fn notify(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let _ = self.changed.send(());
    }

    /// RFC822.SIZE: exact once the message has been built, an upper bound before.
    fn size_of(&self, meta: &Message) -> usize {
        self.bodies
            .lock()
            .unwrap()
            .len_of(&meta.id)
            .unwrap_or_else(|| crate::mime::size_hint(meta))
    }

    fn is_live(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }

    /// Whether `label` is a folder (exclusive) rather than a label.
    fn is_folder(&self, label: &str) -> bool {
        is_system_folder(label)
            || self
                .folders
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.label == label && f.exclusive)
    }

    /// `meta` with `add` added and `remove` removed, following the backend's rule that a
    /// message is in one folder at a time.
    fn relabeled(&self, meta: &Message, add: Option<&str>, remove: Option<&str>) -> Message {
        let mut m = meta.clone();
        if let Some(a) = add {
            if self.is_folder(a) {
                m.label_ids.retain(|l| !self.is_folder(l));
            }
            if !m.has_label(a) {
                m.label_ids.push(a.to_string());
            }
        }
        if let Some(r) = remove {
            m.label_ids.retain(|l| l != r);
        }
        m
    }

    /// Applies changes to every cached listing: a message joins the listings of the labels
    /// it now carries (with a new UID) and leaves the others.
    async fn apply(&self, changes: &[Change]) {
        if changes.is_empty() {
            return;
        }
        {
            // Drafts can be edited in Proton's apps (same ID, new body).
            let mut bodies = self.bodies.lock().unwrap();
            for ch in changes {
                match ch {
                    Change::Delete(id) => bodies.remove(id),
                    Change::Upsert(m)
                        if m.has_label(label::DRAFTS) || m.has_label(label::ALL_DRAFTS) =>
                    {
                        bodies.remove(&m.id)
                    }
                    Change::Upsert(_) => {}
                }
            }
        }
        for (label, slot) in self.slots() {
            let mut guard = slot.lock().await;
            let Some(cf) = guard.as_mut() else {
                continue;
            };
            let msgs = Arc::make_mut(&mut cf.msgs);
            let mut uids = self.uids.lock().unwrap();
            let mut deleted = self.deleted.lock().unwrap();
            for ch in changes {
                let (id, meta) = match ch {
                    Change::Delete(id) => (id, None),
                    Change::Upsert(m) => (&m.id, Some(m)),
                };
                let pos = msgs.iter().position(|m| &m.meta.id == id);
                let belongs = meta.is_some_and(|m| label == label::ALL_MAIL || m.has_label(&label));
                match (pos, meta) {
                    (Some(i), Some(meta)) if belongs => msgs[i].meta = meta.clone(),
                    (Some(i), _) => {
                        msgs.remove(i);
                        uids.forget(&label, id);
                        deleted.remove(&(label.clone(), id.clone()));
                    }
                    (None, Some(meta)) if belongs => {
                        let max = msgs.last().map_or(0, |m| m.uid);
                        let mut uid = uids.uid_for(&label, id);
                        if uid <= max {
                            uids.forget(&label, id);
                            uid = uids.uid_for(&label, id);
                        }
                        msgs.push(Msg {
                            uid,
                            meta: meta.clone(),
                            deleted: false,
                        });
                    }
                    _ => {}
                }
            }
        }
        self.uids.lock().unwrap().save();
        self.notify();
    }

    /// Drops every cached listing (the backend asked for a full resync).
    async fn invalidate_all(&self) {
        for (_, slot) in self.slots() {
            *slot.lock().await = None;
        }
        self.notify();
    }

    /// Sets or clears `\Deleted` on messages in one folder.
    async fn set_deleted(&self, label: &str, ids: &[String], on: bool) {
        {
            let mut d = self.deleted.lock().unwrap();
            for id in ids {
                let key = (label.to_string(), id.clone());
                if on {
                    d.insert(key);
                } else {
                    d.remove(&key);
                }
            }
        }
        let slot = self.slot(label);
        let mut guard = slot.lock().await;
        if let Some(cf) = guard.as_mut() {
            for m in Arc::make_mut(&mut cf.msgs) {
                if ids.contains(&m.meta.id) {
                    m.deleted = on;
                }
            }
        }
        drop(guard);
        self.notify();
    }

    /// Starts polling the account's event stream (once per process). The starting cursor
    /// is fetched before returning, so nothing that happens after LOGIN is missed.
    async fn ensure_poller(self: &Arc<Self>, acc: Arc<B::Account>) {
        let mut started = self.poller_started.lock().await;
        if *started {
            return;
        }
        *started = true;
        let cursor = match acc.latest_event().await {
            Ok(c) => {
                self.live.store(true, Ordering::SeqCst);
                Some(c)
            }
            Err(e) => {
                eprintln!("IMAP: event stream unavailable ({e}); retrying in the background");
                None
            }
        };
        tokio::spawn(poll_events(Arc::downgrade(self), acc, cursor));
    }
}

/// Polls the event stream and applies it to the cached listings, until the server is gone.
async fn poll_events<B: Backend>(
    server: Weak<Server<B>>,
    acc: Arc<B::Account>,
    mut cursor: Option<String>,
) {
    loop {
        tokio::time::sleep(acc.poll_interval()).await;
        let Some(server) = server.upgrade() else {
            return;
        };
        let Some(cur) = cursor.clone() else {
            if let Ok(c) = acc.latest_event().await {
                // Listings loaded before now may have missed changes.
                server.invalidate_all().await;
                server.live.store(true, Ordering::SeqCst);
                cursor = Some(c);
            }
            continue;
        };
        match acc.events(&cur).await {
            Ok(batch) => {
                if batch.refresh {
                    eprintln!("IMAP: backend asked for a full resync");
                    server.invalidate_all().await;
                } else {
                    server.apply(&batch.changes).await;
                }
                cursor = Some(batch.cursor);
                if !server.live.swap(true, Ordering::SeqCst) {
                    eprintln!("IMAP: event stream back");
                }
            }
            Err(e) => {
                // Not advancing the cursor: the same events are fetched again next time.
                // Meanwhile cached listings expire as usual.
                if server.live.swap(false, Ordering::SeqCst) {
                    eprintln!("IMAP: event poll failed ({e}); falling back to periodic reloads");
                }
            }
        }
    }
}

/// A cached folder listing with the instant it was fetched (for TTL expiry).
struct CachedFolder {
    at: Instant,
    msgs: Arc<Vec<Msg>>,
}

/// Accepts IMAP connections on `listener`: implicit TLS, or plaintext that the client
/// may upgrade with STARTTLS.
pub async fn serve<B: Backend>(
    hub: Arc<Hub<B>>,
    listener: TcpListener,
    mode: tls::Mode,
) -> anyhow::Result<()> {
    eprintln!(
        "IMAP{}: listening on {}",
        if matches!(mode, tls::Mode::Implicit(_)) {
            " (TLS)"
        } else {
            ""
        },
        listener.local_addr()?
    );
    loop {
        let (tcp, peer) = listener.accept().await?;
        let mode = mode.clone();
        let hub = hub.clone();
        tokio::spawn(async move {
            let res = match &mode {
                tls::Mode::Implicit(acc) => match acc.accept(tcp).await {
                    Ok(s) => handle_conn(Box::new(s), hub, None).await,
                    Err(e) => {
                        eprintln!("IMAP [{peer}] TLS handshake: {e}");
                        return;
                    }
                },
                _ => handle_conn(Box::new(tcp), hub, mode.starttls().cloned()).await,
            };
            match res {
                Ok(()) => eprintln!("IMAP [{peer}] connection closed by client"),
                Err(e) => eprintln!("IMAP [{peer}] connection ended: {e}"),
            }
        });
    }
}

/// Loads a folder listing through the shared cache. Concurrent loads of one folder
/// serialize on a per-folder lock so only one actually pages the backend. While the event
/// stream is live a cached listing is always current; otherwise it is reloaded once it is
/// older than the account's `listing_ttl`.
async fn load_folder_cached<B: Backend>(
    server: &Server<B>,
    acc: &B::Account,
    label: &str,
) -> anyhow::Result<Arc<Vec<Msg>>> {
    let ttl = acc.listing_ttl();
    let slot = server.slot(label);
    let mut guard = slot.lock().await;
    if let Some(cf) = guard.as_ref()
        && (server.is_live() || cf.at.elapsed() < ttl)
    {
        return Ok(cf.msgs.clone());
    }
    let (mut loaded, complete) = load_folder(server, acc, label).await?;
    {
        let deleted = server.deleted.lock().unwrap();
        for m in &mut loaded {
            m.deleted = deleted.contains(&(label.to_string(), m.meta.id.clone()));
        }
    }
    let had_listing = guard.is_some();
    if complete && let Some(old) = guard.as_ref() {
        // Messages that left the folder since the last load get a new UID if they return.
        let now: HashSet<&str> = loaded.iter().map(|m| m.meta.id.as_str()).collect();
        let mut uids = server.uids.lock().unwrap();
        for m in old
            .msgs
            .iter()
            .filter(|m| !now.contains(m.meta.id.as_str()))
        {
            uids.forget(label, &m.meta.id);
        }
        uids.save();
    }
    let msgs = Arc::new(loaded);
    // Only cache a complete listing; a truncated one is served once but re-fetched next time.
    if complete {
        *guard = Some(CachedFolder {
            at: Instant::now(),
            msgs: msgs.clone(),
        });
    }
    drop(guard);
    if had_listing {
        server.notify();
    }
    Ok(msgs)
}

/// A message in a folder listing (persistent UID + metadata + `\Deleted` mark).
#[derive(Clone)]
struct Msg {
    uid: u32,
    meta: Message,
    deleted: bool,
}

/// The selected mailbox of one connection: its own snapshot of the listing, which only
/// changes when the client is told (EXISTS, EXPUNGE, FETCH FLAGS).
struct Selected {
    folder: Folder,
    read_only: bool,
    msgs: Vec<Msg>,
    /// The server generation this snapshot was last synced at.
    generation: u64,
}

struct Conn<S: AsyncRead + AsyncWrite + Unpin> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    /// A partly read line; kept here so `read_line` can be cancelled (IDLE) and resumed.
    pending: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn send(&mut self, s: &str) -> std::io::Result<()> {
        self.send_bytes(s.as_bytes()).await
    }
    async fn send_bytes(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(b).await?;
        self.writer.flush().await
    }
    /// Best-effort clean shutdown so the final TLS records + close_notify are sent
    /// (the client may already be gone, so errors are ignored).
    async fn shutdown(&mut self) {
        let _ = self.writer.shutdown().await;
    }

    /// Reads one line without its CRLF. Cancel-safe: a partial line is kept for the next call.
    async fn read_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if self.pending.last() == Some(&b'\n') {
                let mut line = std::mem::take(&mut self.pending);
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            let room = MAX_LINE.saturating_sub(self.pending.len());
            if room == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "command line too long",
                ));
            }
            let n = (&mut self.reader)
                .take(room as u64)
                .read_until(b'\n', &mut self.pending)
                .await?;
            if n == 0 && self.pending.len() < MAX_LINE {
                return Ok(None);
            }
        }
    }

    /// Reads a command line with its literals (`{n}` / `{n+}`), which are returned in order.
    async fn read_command(
        &mut self,
        authed: bool,
    ) -> std::io::Result<Option<(String, Vec<Vec<u8>>)>> {
        let Some(mut line) = self.read_line().await? else {
            return Ok(None);
        };
        let mut lits = Vec::new();
        // Only the text after the last literal can announce another one.
        let mut tail = line.clone();
        while let Some((n, non_sync)) = literal_suffix(&tail) {
            let cap = if authed {
                MAX_LITERAL
            } else {
                MAX_LITERAL_PREAUTH
            };
            if n > cap || lits.len() >= 16 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "literal too large",
                ));
            }
            if !non_sync {
                self.send("+ Ready for literal data\r\n").await?;
            }
            let mut buf = vec![0; n];
            self.reader.read_exact(&mut buf).await?;
            lits.push(buf);
            match self.read_line().await? {
                Some(rest) => {
                    line.push_str(&rest);
                    tail = rest;
                }
                None => return Ok(None),
            }
        }
        Ok(Some((line, lits)))
    }
}

/// Per-connection state.
struct Session<B: Backend> {
    acc: Option<Arc<B::Account>>,
    /// The logged-in account's state (set together with `acc`).
    server: Option<Arc<Server<B>>>,
    folders: Vec<Folder>,
    sel: Option<Selected>,
    /// Set on a plaintext connection that may still switch to TLS.
    starttls: Option<TlsAcceptor>,
}

impl<B: Backend> Session<B> {
    fn capabilities(&self) -> String {
        if self.starttls.is_some() {
            format!("{CAPABILITIES} STARTTLS")
        } else {
            CAPABILITIES.to_string()
        }
    }

    fn folder(&self, name: &str) -> Option<Folder> {
        let name = mutf7_decode(name);
        self.folders
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&name))
            .cloned()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(stream: S) -> Self {
        let (r, w) = split(stream);
        Conn {
            reader: BufReader::new(r),
            writer: w,
            pending: Vec::new(),
        }
    }
}

impl Conn<tls::BoxStream> {
    /// Switches the connection to TLS. Input the client sent before the handshake is
    /// dropped, so nothing injected in plaintext is read as if it came over TLS.
    async fn start_tls(self, acceptor: &TlsAcceptor) -> std::io::Result<Self> {
        let stream = self.reader.into_inner().unsplit(self.writer);
        let tls = acceptor.accept(stream).await?;
        Ok(Conn::new(Box::new(tls) as tls::BoxStream))
    }
}

async fn handle_conn<B: Backend>(
    stream: tls::BoxStream,
    hub: Arc<Hub<B>>,
    starttls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    let mut c = Conn::new(stream);
    let mut st = Session::<B> {
        acc: None,
        server: None,
        folders: Vec::new(),
        sel: None,
        starttls,
    };
    c.send(&format!(
        "* OK [CAPABILITY {}] thunderbridge ready\r\n",
        st.capabilities()
    ))
    .await?;

    while let Some((line, lits)) = c.read_command(st.acc.is_some()).await? {
        let (tag, rest) = line.split_once(' ').unwrap_or((&line, ""));
        if tag.is_empty() {
            continue;
        }
        let (cmd, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let cmd_up = cmd.to_ascii_uppercase();
        let (cmd_up, args, is_uid) = if cmd_up == "UID" {
            let (sub, rst) = args.split_once(' ').unwrap_or((args, ""));
            (sub.to_ascii_uppercase(), rst, true)
        } else {
            (cmd_up, args, false)
        };
        if debug() {
            if cmd_up == "LOGIN" {
                eprintln!("IMAP <- {tag} LOGIN <redacted>");
            } else {
                eprintln!("IMAP <- {line}");
            }
        }

        if cmd_up == "STARTTLS" {
            match st.starttls.take() {
                Some(acceptor) if st.acc.is_none() => {
                    c.send(&format!("{tag} OK Begin TLS negotiation now\r\n"))
                        .await?;
                    c = c.start_tls(&acceptor).await?;
                }
                other => {
                    st.starttls = other;
                    c.send(&format!("{tag} BAD STARTTLS not available\r\n"))
                        .await?;
                }
            }
            continue;
        }

        let reply = match run(&mut c, &hub, &mut st, &cmd_up, args, &lits, is_uid).await? {
            Some(r) => r,
            None => {
                c.send(&format!("{tag} OK LOGOUT completed\r\n")).await?;
                break;
            }
        };

        // Tell the client about changes made elsewhere. RFC 3501 §7.4.1: no EXPUNGE while
        // answering FETCH, STORE or SEARCH (their UID forms are fine).
        if let (Some(acc), Some(server), Some(sel)) =
            (st.acc.clone(), st.server.clone(), st.sel.as_mut())
            && !matches!(cmd_up.as_str(), "SELECT" | "EXAMINE")
        {
            let allow_expunge = is_uid || !matches!(cmd_up.as_str(), "FETCH" | "STORE" | "SEARCH");
            sync(&mut c, &server, &acc, sel, allow_expunge).await?;
        }
        c.send(&format!("{tag} {reply}\r\n")).await?;
    }
    c.shutdown().await;
    Ok(())
}

/// Runs one command and returns the text of its tagged reply (`OK ...`, `NO ...`,
/// `BAD ...`), or `None` for LOGOUT.
async fn run<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    hub: &Hub<B>,
    st: &mut Session<B>,
    cmd: &str,
    args: &str,
    lits: &[Vec<u8>],
    is_uid: bool,
) -> anyhow::Result<Option<String>> {
    let toks = lex(args);
    let arg = |i: usize| toks.get(i).and_then(|t| t.astring(lits));

    // Commands that work in any state.
    match cmd {
        "CAPABILITY" => {
            c.send(&format!("* CAPABILITY {}\r\n", st.capabilities()))
                .await?;
            return Ok(Some("OK CAPABILITY completed".into()));
        }
        "NOOP" | "CHECK" => return Ok(Some(format!("OK {cmd} completed"))),
        "LOGOUT" => {
            c.send("* BYE thunderbridge logging out\r\n").await?;
            return Ok(None);
        }
        "LOGIN" => {
            let (user, pass) = (arg(0).unwrap_or_default(), arg(1).unwrap_or_default());
            if st.acc.is_some() {
                return Ok(Some("BAD already logged in".into()));
            }
            return Ok(Some(match hub.backend.login(&user, &pass).await {
                Ok(acc) => {
                    let server = hub.server_for(acc.name());
                    st.folders = acc.folders().await;
                    *server.folders.lock().unwrap() = st.folders.clone();
                    server.ensure_poller(acc.clone()).await;
                    st.acc = Some(acc);
                    st.server = Some(server);
                    "OK LOGIN completed".into()
                }
                Err(e) => {
                    eprintln!("IMAP login error: {e}");
                    format!("NO [AUTHENTICATIONFAILED] {e}")
                }
            }));
        }
        "AUTHENTICATE" => return Ok(Some("NO [CANNOT] use LOGIN".into())),
        _ => {}
    }
    let (Some(acc), Some(server)) = (st.acc.clone(), st.server.clone()) else {
        return Ok(Some(if is_known(cmd) {
            "NO not authenticated".into()
        } else {
            "BAD unknown command".into()
        }));
    };
    let server = &server;

    // Commands that need an authenticated session.
    match cmd {
        "LIST" | "LSUB" => return list(c, st, cmd, &toks, lits).await,
        "SUBSCRIBE" | "UNSUBSCRIBE" => return Ok(Some(format!("OK {cmd} completed"))),
        "CREATE" | "DELETE" | "RENAME" => {
            return Ok(Some(format!(
                "NO [CANNOT] {cmd} is not supported: manage folders in Proton"
            )));
        }
        "SELECT" | "EXAMINE" => {
            let Some(folder) = arg(0).and_then(|n| st.folder(&n)) else {
                st.sel = None;
                return Ok(Some("NO [NONEXISTENT] no such mailbox".into()));
            };
            st.sel = None;
            let generation = server.generation.load(Ordering::SeqCst);
            return Ok(Some(
                match load_folder_cached(server, &acc, &folder.label).await {
                    Ok(msgs) => {
                        let read_only = cmd == "EXAMINE";
                        let sel = Selected {
                            folder,
                            read_only,
                            msgs: (*msgs).clone(),
                            generation,
                        };
                        select_responses(c, server, &sel).await?;
                        st.sel = Some(sel);
                        let access = if read_only { "READ-ONLY" } else { "READ-WRITE" };
                        format!("OK [{access}] {cmd} completed")
                    }
                    Err(e) => {
                        eprintln!("IMAP -> {} SELECT FAILED: {e}", folder.name);
                        format!("NO {e}")
                    }
                },
            ));
        }
        "STATUS" => {
            let Some(name) = arg(0) else {
                return Ok(Some("BAD missing mailbox".into()));
            };
            let Some(folder) = st.folder(&name) else {
                return Ok(Some("NO [NONEXISTENT] no such mailbox".into()));
            };
            let (n, unseen) = match load_folder_cached(server, &acc, &folder.label).await {
                Ok(msgs) => (
                    msgs.len(),
                    msgs.iter().filter(|m| m.meta.unread != 0).count(),
                ),
                Err(_) => (0, 0),
            };
            let (uidvalidity, uidnext) = uid_status(server, &folder.label);
            c.send(&format!(
                "* STATUS {} (MESSAGES {n} UIDNEXT {uidnext} UIDVALIDITY {uidvalidity} UNSEEN {unseen} RECENT 0)\r\n",
                q(&name)
            ))
            .await?;
            return Ok(Some("OK STATUS completed".into()));
        }
        "APPEND" => return append(server, st, &acc, &toks, lits).await.map(Some),
        "IDLE" => {
            let mut rx = server.changed.subscribe();
            if let Some(sel) = st.sel.as_mut() {
                sync(c, server, &acc, sel, true).await?;
            }
            c.send("+ idling\r\n").await?;
            loop {
                enum Ev {
                    Line(std::io::Result<Option<String>>),
                    Changed,
                }
                let ev = tokio::select! {
                    l = c.read_line() => Ev::Line(l),
                    _ = rx.recv() => Ev::Changed,
                };
                match ev {
                    Ev::Line(l) => match l? {
                        Some(l) if l.trim().eq_ignore_ascii_case("DONE") => break,
                        Some(_) => {}
                        None => anyhow::bail!("connection closed during IDLE"),
                    },
                    Ev::Changed => {
                        if let Some(sel) = st.sel.as_mut() {
                            sync(c, server, &acc, sel, true).await?;
                        }
                    }
                }
            }
            return Ok(Some("OK IDLE terminated".into()));
        }
        _ => {}
    }

    // Commands that need a selected mailbox.
    if !is_known(cmd) {
        return Ok(Some("BAD unknown command".into()));
    }
    if st.sel.is_none() {
        return Ok(Some("BAD no mailbox selected".into()));
    }
    // COPY/MOVE look up the destination before borrowing the selection.
    let dest = if matches!(cmd, "COPY" | "MOVE") {
        arg(1).and_then(|n| st.folder(&n))
    } else {
        None
    };
    let sel = st.sel.as_mut().expect("checked above");
    match cmd {
        "FETCH" => {
            let (set, items) = args.trim().split_once(' ').unwrap_or((args.trim(), ""));
            let Some(set) = SeqSet::parse(set) else {
                return Ok(Some("BAD invalid sequence set".into()));
            };
            let items = match fetch::parse_items(items) {
                Ok(i) => i,
                Err(e) => return Ok(Some(format!("BAD {e}"))),
            };
            Ok(Some(
                handle_fetch(c, server, &acc, sel, &set, items, is_uid).await?,
            ))
        }
        "STORE" => {
            if sel.read_only {
                return Ok(Some("NO [READ-ONLY] mailbox is read-only".into()));
            }
            handle_store(c, server, &acc, sel, &toks, lits, is_uid)
                .await
                .map(Some)
        }
        "SEARCH" => handle_search(c, server, acc.as_ref(), sel, &toks, lits, is_uid)
            .await
            .map(Some),
        "COPY" | "MOVE" => {
            if cmd == "MOVE" && sel.read_only {
                return Ok(Some("NO [READ-ONLY] mailbox is read-only".into()));
            }
            let (Some(set), Some(_)) = (arg(0), arg(1)) else {
                return Ok(Some("BAD expected sequence set and mailbox".into()));
            };
            let Some(set) = SeqSet::parse(&set) else {
                return Ok(Some("BAD invalid sequence set".into()));
            };
            let Some(dest) = dest else {
                return Ok(Some("NO [TRYCREATE] no such mailbox".into()));
            };
            copy_move(c, server, &acc, sel, &set, &dest, cmd == "MOVE", is_uid)
                .await
                .map(Some)
        }
        "EXPUNGE" => {
            if sel.read_only {
                return Ok(Some("NO [READ-ONLY] mailbox is read-only".into()));
            }
            let only = if is_uid {
                match arg(0).as_deref().and_then(SeqSet::parse) {
                    Some(s) => Some(s),
                    None => return Ok(Some("BAD invalid UID set".into())),
                }
            } else {
                None
            };
            Ok(Some(
                match expunge(server, &acc, sel, only.as_ref()).await {
                    Ok(()) => "OK EXPUNGE completed".into(),
                    Err(e) => format!("NO {e}"),
                },
            ))
        }
        "CLOSE" | "UNSELECT" => {
            if cmd == "CLOSE"
                && !sel.read_only
                && let Err(e) = expunge(server, &acc, sel, None).await
            {
                eprintln!("IMAP CLOSE: expunge failed: {e}");
            }
            st.sel = None;
            Ok(Some(format!("OK {cmd} completed")))
        }
        _ => Ok(Some("BAD unknown command".into())),
    }
}

fn is_known(cmd: &str) -> bool {
    matches!(
        cmd,
        "LIST"
            | "LSUB"
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "CREATE"
            | "DELETE"
            | "RENAME"
            | "SELECT"
            | "EXAMINE"
            | "STATUS"
            | "APPEND"
            | "IDLE"
            | "FETCH"
            | "STORE"
            | "SEARCH"
            | "COPY"
            | "MOVE"
            | "EXPUNGE"
            | "CLOSE"
            | "UNSELECT"
    )
}

async fn select_responses<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    sel: &Selected,
) -> std::io::Result<()> {
    let n = sel.msgs.len();
    let (uidvalidity, uidnext) = uid_status(server, &sel.folder.label);
    c.send(&format!("* {n} EXISTS\r\n* 0 RECENT\r\n")).await?;
    c.send("* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
        .await?;
    let permanent = if sel.read_only {
        "()"
    } else {
        "(\\Seen \\Flagged \\Deleted)"
    };
    c.send(&format!("* OK [PERMANENTFLAGS {permanent}] flags\r\n"))
        .await?;
    c.send(&format!(
        "* OK [UIDVALIDITY {uidvalidity}] uids\r\n* OK [UIDNEXT {uidnext}] next\r\n"
    ))
    .await?;
    // RFC 3501: the sequence number of the first unseen message.
    if let Some(i) = sel.msgs.iter().position(|m| m.meta.unread != 0) {
        c.send(&format!("* OK [UNSEEN {}] first unseen\r\n", i + 1))
            .await?;
    }
    if debug() {
        eprintln!("IMAP -> {} SELECT OK: {n} EXISTS", sel.folder.name);
    }
    Ok(())
}

async fn list<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    st: &Session<B>,
    cmd: &str,
    toks: &[Tok],
    lits: &[Vec<u8>],
) -> anyhow::Result<Option<String>> {
    // Skip LIST-EXTENDED selection options: LIST (SPECIAL-USE) "" "*".
    let mut i = 0;
    if toks.first() == Some(&Tok::Open) {
        while i < toks.len() && toks[i] != Tok::Close {
            i += 1;
        }
        i += 1;
    }
    let pattern = toks
        .get(i + 1)
        .and_then(|t| t.astring(lits))
        .unwrap_or_default();
    if pattern.is_empty() {
        c.send(&format!("* {cmd} (\\Noselect) \"/\" \"\"\r\n"))
            .await?;
        return Ok(Some(format!("OK {cmd} completed")));
    }
    for f in &st.folders {
        let name = mutf7_encode(&f.name);
        if !wildcard(&pattern, &name) {
            continue;
        }
        let attrs = if f.attr.is_empty() {
            "\\HasNoChildren".to_string()
        } else {
            format!("\\HasNoChildren {}", f.attr)
        };
        c.send(&format!("* {cmd} ({attrs}) \"/\" {}\r\n", q(&name)))
            .await?;
    }
    Ok(Some(format!("OK {cmd} completed")))
}

/// LIST pattern matching: `*` matches anything, `%` anything but the delimiter `/`.
/// INBOX is matched case-insensitively.
fn wildcard(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('%') => (0..=n.len())
                .take_while(|&i| i == 0 || n[i - 1] != '/')
                .any(|i| go(&p[1..], &n[i..])),
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    let (p, n) = if name.eq_ignore_ascii_case("INBOX") {
        (pattern.to_ascii_uppercase(), name.to_ascii_uppercase())
    } else {
        (pattern.to_string(), name.to_string())
    };
    go(
        &p.chars().collect::<Vec<_>>(),
        &n.chars().collect::<Vec<_>>(),
    )
}

/// Brings a connection's snapshot up to date with the shared listing and tells the client:
/// `* n EXPUNGE` for messages that are gone (when allowed), `* n FETCH (FLAGS ...)` for
/// changed flags and `* n EXISTS` for new messages.
async fn sync<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    acc: &B::Account,
    sel: &mut Selected,
    allow_expunge: bool,
) -> std::io::Result<()> {
    let generation = server.generation.load(Ordering::SeqCst);
    if generation == sel.generation && server.is_live() {
        return Ok(());
    }
    let fresh = match load_folder_cached(server, acc, &sel.folder.label).await {
        Ok(f) => f,
        Err(e) => {
            eprintln!("IMAP: refreshing {} failed: {e}", sel.folder.name);
            return Ok(());
        }
    };
    sel.generation = generation;
    let by_uid: HashMap<u32, &Msg> = fresh.iter().map(|m| (m.uid, m)).collect();
    let current = |m: &Msg| {
        by_uid
            .get(&m.uid)
            .filter(|f| f.meta.id == m.meta.id)
            .copied()
    };

    for i in (0..sel.msgs.len()).rev() {
        if current(&sel.msgs[i]).is_none() {
            if allow_expunge {
                c.send(&format!("* {} EXPUNGE\r\n", i + 1)).await?;
                sel.msgs.remove(i);
            } else {
                // Held back until a command that may report it: sync again then.
                sel.generation = generation.wrapping_sub(1);
            }
        }
    }
    for i in 0..sel.msgs.len() {
        let Some(f) = current(&sel.msgs[i]) else {
            continue;
        };
        let before = flags_str(&sel.msgs[i]);
        sel.msgs[i].meta = f.meta.clone();
        sel.msgs[i].deleted = f.deleted;
        let after = flags_str(&sel.msgs[i]);
        if before != after {
            c.send(&format!(
                "* {} FETCH (UID {} FLAGS ({after}))\r\n",
                i + 1,
                sel.msgs[i].uid
            ))
            .await?;
        }
    }
    let max = sel.msgs.last().map_or(0, |m| m.uid);
    let before = sel.msgs.len();
    sel.msgs
        .extend(fresh.iter().filter(|m| m.uid > max).cloned());
    if sel.msgs.len() != before {
        c.send(&format!("* {} EXISTS\r\n", sel.msgs.len())).await?;
    }
    Ok(())
}

/// Returns a folder's `(UIDVALIDITY, UIDNEXT)`.
fn uid_status<B: Backend>(server: &Server<B>, label: &str) -> (u32, u32) {
    let mut uids = server.uids.lock().unwrap();
    (uids.uidvalidity(label), uids.uidnext(label))
}

/// Fetches ALL of a folder's messages by paging, assigns persistent UIDs, sorts by UID.
/// Returns `(messages, complete)`. `complete` is false when a mid-folder API hiccup cut the
/// paging short; the caller then serves the partial listing but must NOT cache it, so the
/// next SELECT/STATUS retries instead of pinning a truncated folder.
async fn load_folder<B: Backend>(
    server: &Server<B>,
    acc: &B::Account,
    label: &str,
) -> anyhow::Result<(Vec<Msg>, bool)> {
    // Safety backstop only. Loading the whole folder keeps the IMAP UID set stable (a
    // sliding "newest N" window would silently drop low-UID messages with no EXPUNGE, which
    // desyncs the client). A first cold load of a few thousand messages stays under
    // Thunderbird's connection timeout, and the shared cache makes every later SELECT cheap.
    const MAX_MESSAGES: usize = 50_000;
    let mut metas: Vec<Message> = Vec::new();
    let mut page = 0;
    let mut complete = true;
    loop {
        let (total, msgs) = match acc.list_page(label, page, 150).await {
            Ok(v) => v,
            // Tolerate a mid-folder API hiccup: return what we already have instead of
            // failing the whole SELECT, which would leave the folder empty in the client.
            Err(e) if !metas.is_empty() => {
                eprintln!("  IMAP: {label} list stopped at page {page}: {e}");
                complete = false;
                break;
            }
            Err(e) => return Err(e),
        };
        let got = msgs.len();
        metas.extend(msgs);
        if got == 0 || metas.len() >= total as usize || metas.len() >= MAX_MESSAGES {
            break;
        }
        page += 1;
        if page % 5 == 0 {
            eprintln!("  IMAP: {label} fetched {} messages...", metas.len());
        }
    }
    metas.truncate(MAX_MESSAGES);
    // Ascending time (oldest first) -> persistent UID; then order by UID. The UID map is
    // shared by every connection, so two connections never hand out the same UID.
    metas.sort_by_key(|m| m.time);
    let mut uids = server.uids.lock().unwrap();
    let mut out: Vec<Msg> = metas
        .into_iter()
        .map(|m| Msg {
            uid: uids.uid_for(label, &m.id),
            meta: m,
            deleted: false,
        })
        .collect();
    uids.save();
    drop(uids);
    out.sort_by_key(|m| m.uid);
    Ok((out, complete))
}

/// Resolves a sequence set (or UID set when `is_uid`) to 0-based mailbox indices, in
/// mailbox order and without duplicates.
fn select_targets(set: &SeqSet, is_uid: bool, mailbox: &[Msg]) -> Vec<usize> {
    let star = if is_uid {
        mailbox.last().map(|m| m.uid).unwrap_or(0)
    } else {
        mailbox.len() as u32
    };
    mailbox
        .iter()
        .enumerate()
        .filter(|(i, m)| set.contains(if is_uid { m.uid } else { (*i + 1) as u32 }, star))
        .map(|(i, _)| i)
        .collect()
}

async fn handle_fetch<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    acc: &B::Account,
    sel: &mut Selected,
    set: &SeqSet,
    mut items: Vec<Item>,
    is_uid: bool,
) -> anyhow::Result<String> {
    if is_uid && !items.contains(&Item::Uid) {
        items.insert(0, Item::Uid);
    }
    let targets = select_targets(set, is_uid, &sel.msgs);

    // A non-PEEK body fetch marks the message read.
    let mut seen_now: HashSet<usize> = HashSet::new();
    if !sel.read_only
        && items.iter().any(|i| {
            matches!(
                i,
                Item::Body {
                    sets_seen: true,
                    ..
                }
            )
        })
    {
        let unread: Vec<usize> = targets
            .iter()
            .copied()
            .filter(|&i| sel.msgs[i].meta.unread != 0)
            .collect();
        let ids: Vec<String> = unread
            .iter()
            .map(|&i| sel.msgs[i].meta.id.clone())
            .collect();
        if !ids.is_empty() && acc.set_read(&ids, true).await.is_ok() {
            let mut changes = Vec::new();
            for &i in &unread {
                sel.msgs[i].meta.unread = 0;
                changes.push(Change::Upsert(sel.msgs[i].meta.clone()));
                seen_now.insert(i);
            }
            server.apply(&changes).await;
        }
    }

    let needs_raw = items
        .iter()
        .any(|i| i.needs_message() || *i == Item::BodyStructure);
    let mut unavailable = 0;
    for &i in &targets {
        let m = &sel.msgs[i];
        let raw = if needs_raw {
            match build_rfc822(server, acc, &m.meta).await {
                Some(r) => Some(r),
                None => {
                    unavailable += 1;
                    continue;
                }
            }
        } else {
            None
        };
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut has_flags = false;
        for item in &items {
            match item {
                Item::Uid => parts.push(format!("UID {}", m.uid).into_bytes()),
                Item::Flags => {
                    has_flags = true;
                    parts.push(format!("FLAGS ({})", flags_str(m)).into_bytes());
                }
                Item::InternalDate => parts
                    .push(format!("INTERNALDATE \"{}\"", internal_date(m.meta.time)).into_bytes()),
                Item::Size => {
                    let size = match &raw {
                        Some(r) => r.len(),
                        None => server.size_of(&m.meta),
                    };
                    parts.push(format!("RFC822.SIZE {size}").into_bytes());
                }
                Item::Envelope => {
                    parts.push(format!("ENVELOPE {}", envelope(&m.meta)).into_bytes())
                }
                Item::BodyStructure => {
                    let bs = raw
                        .as_ref()
                        .and_then(|r| mime::body_structure(r))
                        .unwrap_or_else(|| {
                            "(\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" 0 0)"
                                .into()
                        });
                    parts.push(format!("BODYSTRUCTURE {bs}").into_bytes());
                }
                Item::Body {
                    section,
                    partial,
                    label,
                    ..
                } => {
                    let data = fetch::extract(
                        raw.as_ref().map_or(&[][..], |r| r.as_slice()),
                        section,
                        *partial,
                    );
                    let mut p = format!("{label} {{{}}}\r\n", data.len()).into_bytes();
                    p.extend_from_slice(&data);
                    parts.push(p);
                }
            }
        }
        if seen_now.contains(&i) && !has_flags {
            parts.push(format!("FLAGS ({})", flags_str(m)).into_bytes());
        }
        let mut out = format!("* {} FETCH (", i + 1).into_bytes();
        out.extend_from_slice(&parts.join(&b' '));
        out.extend_from_slice(b")\r\n");
        c.send_bytes(&out).await?;
    }
    if debug() {
        eprintln!("IMAP -> FETCH: {} messages", targets.len());
    }
    Ok(if unavailable > 0 {
        format!("NO [UNAVAILABLE] {unavailable} message(s) could not be fetched, try again")
    } else {
        "OK FETCH completed".into()
    })
}

async fn handle_store<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    acc: &B::Account,
    sel: &mut Selected,
    toks: &[Tok],
    lits: &[Vec<u8>],
    is_uid: bool,
) -> anyhow::Result<String> {
    // STORE <set> <+FLAGS|-FLAGS|FLAGS>[.SILENT] (<flags>)
    let set = toks.first().and_then(|t| t.astring(lits));
    let op = toks.get(1).and_then(Tok::atom_upper);
    let (Some(set), Some(op)) = (set.as_deref().and_then(SeqSet::parse), op) else {
        return Ok("BAD expected sequence set and flags".into());
    };
    let silent = op.ends_with(".SILENT");
    let mode = match op.trim_end_matches(".SILENT") {
        "+FLAGS" => Some(true),
        "-FLAGS" => Some(false),
        "FLAGS" => None,
        _ => return Ok("BAD expected FLAGS, +FLAGS or -FLAGS".into()),
    };
    let flags: Vec<String> = toks[2..]
        .iter()
        .filter_map(|t| t.astring(lits))
        .map(|f| f.to_ascii_uppercase())
        .collect();
    let has = |f: &str| flags.iter().any(|x| x == f);
    let want = |current: bool, f: &str| match mode {
        Some(add) if has(f) => add,
        Some(_) => current,
        None => has(f),
    };

    let targets = select_targets(&set, is_uid, &sel.msgs);
    let (mut read, mut unread, mut star, mut unstar, mut del, mut undel) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    for &i in &targets {
        let m = &sel.msgs[i];
        let id = m.meta.id.clone();
        let seen = m.meta.unread == 0;
        let flagged = m.meta.has_label(label::STARRED);
        match (seen, want(seen, "\\SEEN")) {
            (false, true) => read.push(i),
            (true, false) => unread.push(i),
            _ => {}
        }
        match (flagged, want(flagged, "\\FLAGGED")) {
            (false, true) => star.push(i),
            (true, false) => unstar.push(i),
            _ => {}
        }
        match (m.deleted, want(m.deleted, "\\DELETED")) {
            (false, true) => del.push(id),
            (true, false) => undel.push(id),
            _ => {}
        }
    }
    let ids =
        |v: &[usize]| -> Vec<String> { v.iter().map(|&i| sel.msgs[i].meta.id.clone()).collect() };

    let result: anyhow::Result<()> = async {
        if !read.is_empty() {
            acc.set_read(&ids(&read), true).await?;
        }
        if !unread.is_empty() {
            acc.set_read(&ids(&unread), false).await?;
        }
        if !star.is_empty() {
            acc.add_label(&ids(&star), label::STARRED).await?;
        }
        if !unstar.is_empty() {
            acc.remove_label(&ids(&unstar), label::STARRED).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        return Ok(format!("NO {e}"));
    }

    // Update this connection's view, then the shared listings.
    let mut changed: Vec<usize> = Vec::new();
    for &i in &read {
        sel.msgs[i].meta.unread = 0;
        changed.push(i);
    }
    for &i in &unread {
        sel.msgs[i].meta.unread = 1;
        changed.push(i);
    }
    for &i in &star {
        sel.msgs[i].meta = server.relabeled(&sel.msgs[i].meta, Some(label::STARRED), None);
        changed.push(i);
    }
    for &i in &unstar {
        sel.msgs[i].meta = server.relabeled(&sel.msgs[i].meta, None, Some(label::STARRED));
        changed.push(i);
    }
    for &i in &targets {
        if del.contains(&sel.msgs[i].meta.id) {
            sel.msgs[i].deleted = true;
        } else if undel.contains(&sel.msgs[i].meta.id) {
            sel.msgs[i].deleted = false;
        }
    }
    changed.sort_unstable();
    changed.dedup();
    let changes: Vec<Change> = changed
        .iter()
        .map(|&i| Change::Upsert(sel.msgs[i].meta.clone()))
        .collect();
    server.apply(&changes).await;
    let label = sel.folder.label.clone();
    if !del.is_empty() {
        server.set_deleted(&label, &del, true).await;
    }
    if !undel.is_empty() {
        server.set_deleted(&label, &undel, false).await;
    }

    if !silent {
        for &i in &targets {
            let m = &sel.msgs[i];
            let uid = if is_uid {
                format!("UID {} ", m.uid)
            } else {
                String::new()
            };
            c.send(&format!(
                "* {} FETCH ({uid}FLAGS ({}))\r\n",
                i + 1,
                flags_str(m)
            ))
            .await?;
        }
    }
    Ok("OK STORE completed".into())
}

async fn handle_search<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    acc: &B::Account,
    sel: &Selected,
    toks: &[Tok],
    lits: &[Vec<u8>],
    is_uid: bool,
) -> anyhow::Result<String> {
    let key = match search::parse(toks, lits) {
        Ok(k) => k,
        Err(e) => return Ok(format!("BAD {e}")),
    };
    // Criteria on headers or text need the messages: fetch the newest few hundred.
    let mut raws: HashMap<usize, Arc<Vec<u8>>> = HashMap::new();
    if key.needs_raw() {
        for i in (0..sel.msgs.len()).rev().take(MAX_SEARCH_FETCH) {
            if let Some(r) = build_rfc822(server, acc, &sel.msgs[i].meta).await {
                raws.insert(i, r);
            }
        }
    }
    let lim = search::Limits {
        max_seq: sel.msgs.len() as u32,
        max_uid: sel.msgs.last().map_or(0, |m| m.uid),
    };
    let hits: Vec<String> = sel
        .msgs
        .iter()
        .enumerate()
        .filter(|(i, m)| {
            key.matches(
                &search::Item {
                    seq: *i as u32 + 1,
                    uid: m.uid,
                    meta: &m.meta,
                    deleted: m.deleted,
                    raw: raws.get(i).map(|r| r.as_slice()),
                },
                &lim,
            )
        })
        .map(|(i, m)| if is_uid { m.uid } else { i as u32 + 1 }.to_string())
        .collect();
    let mut line = String::from("* SEARCH");
    for h in &hits {
        line.push(' ');
        line.push_str(h);
    }
    c.send(&format!("{line}\r\n")).await?;
    Ok("OK SEARCH completed".into())
}

#[allow(clippy::too_many_arguments)]
async fn copy_move<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    acc: &B::Account,
    sel: &mut Selected,
    set: &SeqSet,
    dest: &Folder,
    is_move: bool,
    is_uid: bool,
) -> anyhow::Result<String> {
    let cmd = if is_move { "MOVE" } else { "COPY" };
    if dest.label == label::ALL_MAIL {
        return Ok(format!("NO [CANNOT] cannot {cmd} into All Mail"));
    }
    let targets = select_targets(set, is_uid, &sel.msgs);
    if targets.is_empty() || dest.label == sel.folder.label {
        return Ok(format!("OK {cmd} completed"));
    }
    let src = sel.folder.label.clone();
    let ids: Vec<String> = targets
        .iter()
        .map(|&i| sel.msgs[i].meta.id.clone())
        .collect();
    // Adding a folder label moves a message out of its folder by itself. A MOVE out of a
    // label removes that label. A MOVE from a folder into a label keeps the message where
    // it is (it cannot be in no folder), so it acts as a COPY.
    let remove_src = is_move && src != label::ALL_MAIL && !server.is_folder(&src);
    let result: anyhow::Result<()> = async {
        acc.add_label(&ids, &dest.label).await?;
        if remove_src {
            acc.remove_label(&ids, &src).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        return Ok(format!("NO {e}"));
    }
    let changes: Vec<Change> = targets
        .iter()
        .map(|&i| {
            Change::Upsert(server.relabeled(
                &sel.msgs[i].meta,
                Some(&dest.label),
                remove_src.then_some(src.as_str()),
            ))
        })
        .collect();
    server.apply(&changes).await;

    let src_uids: Vec<u32> = targets.iter().map(|&i| sel.msgs[i].uid).collect();
    let (uidvalidity, dst_uids) = {
        let mut uids = server.uids.lock().unwrap();
        let dst: Vec<u32> = ids.iter().map(|id| uids.uid_for(&dest.label, id)).collect();
        uids.save();
        (uids.uidvalidity(&dest.label), dst)
    };
    let code = format!(
        "COPYUID {uidvalidity} {} {}",
        format_set(&src_uids),
        format_set(&dst_uids)
    );
    if is_move {
        c.send(&format!("* OK [{code}] moved\r\n")).await?;
        sync(c, server, acc, sel, true).await?;
        Ok("OK MOVE completed".into())
    } else {
        Ok(format!("OK [{code}] COPY completed"))
    }
}

/// Removes the `\Deleted` messages of the selected folder (only those in `only`, for UID
/// EXPUNGE). In Trash, Spam and Drafts they are deleted for good; in All Mail they go to
/// Trash (or are deleted if already there); in a label they lose the label; in any other
/// folder they go to Trash. The client is told by the next [`sync`].
async fn expunge<B: Backend>(
    server: &Server<B>,
    acc: &B::Account,
    sel: &Selected,
    only: Option<&SeqSet>,
) -> anyhow::Result<()> {
    let max_uid = sel.msgs.last().map_or(0, |m| m.uid);
    let targets: Vec<&Message> = sel
        .msgs
        .iter()
        .filter(|m| m.deleted && only.is_none_or(|s| s.contains(m.uid, max_uid)))
        .map(|m| &m.meta)
        .collect();
    if targets.is_empty() {
        return Ok(());
    }
    let l = sel.folder.label.as_str();
    let ids = |v: &[&Message]| -> Vec<String> { v.iter().map(|m| m.id.clone()).collect() };
    let mut changes = Vec::new();
    let (gone, keep): (Vec<&Message>, Vec<&Message>) = match l {
        label::TRASH | label::SPAM | label::DRAFTS | label::ALL_DRAFTS => (targets, vec![]),
        label::ALL_MAIL => targets
            .into_iter()
            .partition(|m| m.has_label(label::TRASH) || m.has_label(label::SPAM)),
        _ => (vec![], targets),
    };
    if !gone.is_empty() {
        acc.delete(&ids(&gone)).await?;
        changes.extend(gone.iter().map(|m| Change::Delete(m.id.clone())));
    }
    if !keep.is_empty() {
        if l != label::ALL_MAIL && !server.is_folder(l) {
            acc.remove_label(&ids(&keep), l).await?;
            changes.extend(
                keep.iter()
                    .map(|m| Change::Upsert(server.relabeled(m, None, Some(l)))),
            );
        } else {
            acc.add_label(&ids(&keep), label::TRASH).await?;
            changes.extend(
                keep.iter()
                    .map(|m| Change::Upsert(server.relabeled(m, Some(label::TRASH), None))),
            );
        }
    }
    let all: Vec<String> = gone.iter().chain(&keep).map(|m| m.id.clone()).collect();
    server.apply(&changes).await;
    server.set_deleted(l, &all, false).await;
    Ok(())
}

async fn append<B: Backend>(
    server: &Server<B>,
    st: &Session<B>,
    acc: &B::Account,
    toks: &[Tok],
    lits: &[Vec<u8>],
) -> anyhow::Result<String> {
    // APPEND <mailbox> [(<flags>)] [<date>] <literal>
    let Some(name) = toks.first().and_then(|t| t.astring(lits)) else {
        return Ok("BAD missing mailbox".into());
    };
    let mut i = 1;
    let mut seen = false;
    if toks.get(i) == Some(&Tok::Open) {
        i += 1;
        while let Some(t) = toks.get(i) {
            i += 1;
            if *t == Tok::Close {
                break;
            }
            seen |= t.atom_upper().as_deref() == Some("\\SEEN");
        }
    }
    if matches!(toks.get(i), Some(Tok::Quoted(_))) {
        i += 1;
    }
    let Some(Tok::Literal(li)) = toks.get(i) else {
        return Ok("BAD expected a message literal".into());
    };
    let raw = &lits[*li];
    let Some(folder) = st.folder(&name) else {
        return Ok("NO [TRYCREATE] no such mailbox".into());
    };
    if folder.label == label::ALL_MAIL || folder.label == label::STARRED {
        return Ok(format!("NO [CANNOT] cannot APPEND to {}", folder.name));
    }
    // A client's copy of a message it just sent through our SMTP: the backend already
    // stored one in Sent.
    if folder.label == label::SENT && sent_key(raw).is_some_and(|k| acc.sent_log().take(&k)) {
        return Ok("OK APPEND completed (already in Sent)".into());
    }
    let id = match acc.import(&folder.label, raw, !seen).await {
        Ok(id) => id,
        Err(e) => {
            eprintln!("IMAP APPEND to {} failed: {e}", folder.name);
            return Ok(format!("NO APPEND failed: {e}"));
        }
    };
    if let Ok(full) = acc.message(&id).await {
        server.apply(&[Change::Upsert(full.metadata())]).await;
    }
    let mut uids = server.uids.lock().unwrap();
    let uid = uids.uid_for(&folder.label, &id);
    uids.save();
    Ok(format!(
        "OK [APPENDUID {} {uid}] APPEND completed",
        uids.uidvalidity(&folder.label)
    ))
}

fn flags_str(m: &Msg) -> String {
    let meta = &m.meta;
    let mut f: Vec<&str> = Vec::new();
    if meta.unread == 0 {
        f.push("\\Seen");
    }
    if meta.is_replied != 0 || meta.is_replied_all != 0 {
        f.push("\\Answered");
    }
    if meta.has_label(label::STARRED) {
        f.push("\\Flagged");
    }
    if m.deleted {
        f.push("\\Deleted");
    }
    if meta.has_label(label::DRAFTS) || meta.has_label(label::ALL_DRAFTS) {
        f.push("\\Draft");
    }
    f.join(" ")
}

/// Fetches a full (decrypted) message, retrying a few times so a transient API hiccup
/// (rate limit, network) doesn't fail the FETCH.
async fn fetch_full<A: Account>(session: &A, id: &str) -> Option<Message> {
    for attempt in 0..3u32 {
        match session.message(id).await {
            Ok(m) => return Some(m),
            Err(e) => {
                eprintln!("IMAP get_message {id} attempt {} failed: {e}", attempt + 1);
                tokio::time::sleep(Duration::from_millis(400 * (attempt as u64 + 1))).await;
            }
        }
    }
    None
}

/// Downloads an attachment, retrying like [`fetch_full`].
async fn fetch_attachment<A: Account>(acc: &A, att: &Attachment) -> Option<Vec<u8>> {
    for attempt in 0..3u32 {
        match acc.attachment(att).await {
            Ok(d) => return Some(d),
            Err(e) => {
                eprintln!(
                    "IMAP attachment {} attempt {} failed: {e}",
                    att.id,
                    attempt + 1
                );
                tokio::time::sleep(Duration::from_millis(400 * (attempt as u64 + 1))).await;
            }
        }
    }
    None
}

/// The message as RFC 822, from the body cache or built from the decrypted body and
/// attachments. `None` when it could not be fetched; the FETCH then fails so the client
/// asks again later instead of caching a placeholder.
async fn build_rfc822<B: Backend>(
    server: &Server<B>,
    acc: &B::Account,
    meta: &Message,
) -> Option<Arc<Vec<u8>>> {
    if let Some(r) = server.bodies.lock().unwrap().get(&meta.id) {
        return Some(r);
    }
    let full = fetch_full(acc, &meta.id).await?;
    let mut atts = Vec::new();
    // A PGP/MIME body already carries its attachments.
    if !full.mime_type.starts_with("multipart/") {
        for a in &full.attachments {
            atts.push((a.clone(), fetch_attachment(acc, a).await?));
        }
    }
    let raw = Arc::new(crate::mime::assemble(&full, &atts));
    server.bodies.lock().unwrap().insert(&meta.id, raw.clone());
    Some(raw)
}

fn envelope(m: &Message) -> String {
    let date = q(&rfc2822_date(m.time));
    let subject = q(&m.subject);
    let from = addr_list(m.sender.as_slice());
    let sender = from.clone();
    let reply_to = if m.reply_tos.is_empty() {
        from.clone()
    } else {
        addr_list(&m.reply_tos)
    };
    let to = addr_list(&m.to_list);
    let cc = addr_list(&m.cc_list);
    let bcc = addr_list(&m.bcc_list);
    let message_id = match &m.external_id {
        Some(id) if !id.is_empty() => q(&format!("<{}>", id.trim_matches(['<', '>']))),
        _ => "NIL".to_string(),
    };
    format!("({date} {subject} {from} {sender} {reply_to} {to} {cc} {bcc} NIL {message_id})")
}

fn addr_list(list: &[crate::backend::MessageAddress]) -> String {
    if list.is_empty() {
        return "NIL".to_string();
    }
    let items: Vec<String> = list
        .iter()
        .map(|a| {
            let (mbox, host) = a.address.split_once('@').unwrap_or((&a.address, ""));
            format!("({} NIL {} {})", nstr(&a.name), q(mbox), q(host))
        })
        .collect();
    format!("({})", items.join(""))
}

#[cfg(test)]
pub(crate) use mime::body_structure as body_structure_of;

#[cfg(test)]
mod tests;
