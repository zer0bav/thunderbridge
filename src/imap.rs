//! IMAP4rev1 server (reading + flag sync).
//!
//! LOGIN authenticates against the shared [`Backend`] with the bridge password. All system
//! and custom folders are listed; SELECT loads all of a folder's messages; UIDs are
//! persistent (uidmap.json). FETCH serves metadata/ENVELOPE/body (decrypted by the
//! backend); STORE \Seen reflects read/unread back to the backend.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::backend::{Account, Backend, Folder, Message};
use crate::uidmap::UidStore;

/// State shared by every IMAP connection and listener (plain and TLS): the backend, the
/// one persistent UID map, and a short-lived per-folder listing cache (so a client's many
/// overlapping SELECTs of a big folder don't each re-page the whole folder).
pub struct Server<B: Backend> {
    backend: Arc<B>,
    uids: Mutex<UidStore>,
    folder_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<CachedFolder>>>>>,
}

impl<B: Backend> Server<B> {
    pub fn new(backend: Arc<B>, uids: UidStore) -> Arc<Self> {
        Arc::new(Self {
            backend,
            uids: Mutex::new(uids),
            folder_locks: Mutex::new(HashMap::new()),
        })
    }
}

impl<B: Backend> Server<B> {
    /// Applies `f` to every message in every cached folder listing. A listing that is
    /// being (re)loaded right now is skipped: it is about to be replaced anyway.
    fn update_cached(&self, mut f: impl FnMut(&mut Msg)) {
        let locks: Vec<_> = self
            .folder_locks
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for lock in locks {
            if let Ok(mut slot) = lock.try_lock()
                && let Some(cf) = slot.as_mut()
            {
                Arc::make_mut(&mut cf.msgs).iter_mut().for_each(&mut f);
            }
        }
    }
}

/// A cached folder listing with the instant it was fetched (for TTL expiry).
struct CachedFolder {
    at: Instant,
    msgs: Arc<Vec<Msg>>,
}

/// Accepts IMAP connections on `listener` (implicit TLS when `tls` is set).
pub async fn serve<B: Backend>(
    server: Arc<Server<B>>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    eprintln!(
        "IMAP{}: listening on {}",
        if tls.is_some() { " (TLS)" } else { "" },
        listener.local_addr()?
    );
    loop {
        let (tcp, peer) = listener.accept().await?;
        let tls = tls.clone();
        let server = server.clone();
        tokio::spawn(async move {
            let res = match tls {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(s) => handle_conn(s, server).await,
                    Err(e) => {
                        eprintln!("IMAP [{peer}] TLS handshake: {e}");
                        return;
                    }
                },
                None => handle_conn(tcp, server).await,
            };
            match res {
                Ok(()) => eprintln!("IMAP [{peer}] connection closed by client"),
                Err(e) => eprintln!("IMAP [{peer}] connection ended: {e}"),
            }
        });
    }
}

/// Loads a folder listing through the shared cache. Concurrent SELECTs of the same folder
/// serialize on a per-folder lock so only one actually re-pages the backend; a fetch newer
/// than the account's `listing_ttl` is served straight from memory, which is what stops a client's overlapping
/// re-SELECTs of a large folder from each triggering a fresh multi-second full load.
async fn load_folder_cached<B: Backend>(
    server: &Server<B>,
    acc: &B::Account,
    label: &str,
) -> anyhow::Result<Arc<Vec<Msg>>> {
    let ttl = acc.listing_ttl();
    let lock = {
        let mut locks = server.folder_locks.lock().unwrap();
        locks
            .entry(label.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    };
    let mut slot = lock.lock().await;
    if let Some(cf) = slot.as_ref()
        && cf.at.elapsed() < ttl
    {
        return Ok(cf.msgs.clone());
    }
    let (loaded, complete) = load_folder(server, acc, label).await?;
    let msgs = Arc::new(loaded);
    // Only cache a complete listing; a truncated one is served once but re-fetched next time.
    if complete {
        *slot = Some(CachedFolder {
            at: Instant::now(),
            msgs: msgs.clone(),
        });
    }
    Ok(msgs)
}

/// A message in the selected folder (persistent UID + metadata).
#[derive(Clone)]
struct Msg {
    uid: u32,
    meta: Message,
}

struct Conn<S: AsyncRead + AsyncWrite + Unpin> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn send(&mut self, s: &str) -> std::io::Result<()> {
        self.writer.write_all(s.as_bytes()).await?;
        self.writer.flush().await
    }
    /// Best-effort clean shutdown so the final TLS records + close_notify are sent
    /// (the client may already be gone, so errors are ignored).
    async fn shutdown(&mut self) {
        let _ = self.writer.shutdown().await;
    }
    async fn read_line(&mut self) -> std::io::Result<Option<String>> {
        let mut buf = Vec::new();
        loop {
            let b = match self.reader.read_u8().await {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            };
            if b == b'\n' {
                break;
            }
            if b != b'\r' {
                buf.push(b);
            }
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    stream: S,
    server: Arc<Server<B>>,
) -> anyhow::Result<()> {
    let (r, w) = split(stream);
    let mut c = Conn {
        reader: BufReader::new(r),
        writer: w,
    };
    c.send("* OK thunderbridge IMAP4rev1 ready\r\n").await?;

    let mut session: Option<Arc<B::Account>> = None;
    let mut folders: Vec<Folder> = Vec::new();
    let mut mailbox: Vec<Msg> = Vec::new();
    let mut selected_label: Option<String> = None;

    while let Some(line) = c.read_line().await? {
        let (tag, rest) = split_tag(&line);
        if tag.is_empty() {
            continue;
        }
        let (cmd, args) = split_cmd(rest);
        let cmd_up = cmd.to_ascii_uppercase();
        // "UID FETCH/STORE/SEARCH" sub-command split
        let (eff_cmd, eff_args, is_uid) = if cmd_up == "UID" {
            let (sub, rst) = split_cmd(args);
            (sub.to_ascii_uppercase(), rst, true)
        } else {
            (cmd_up.clone(), args, false)
        };

        // TEMP diagnostics: trace the raw command exchange (password redacted).
        if eff_cmd == "LOGIN" {
            eprintln!("IMAP <- {tag} LOGIN <redacted>");
        } else {
            eprintln!("IMAP <- {line}");
        }

        match eff_cmd.as_str() {
            "CAPABILITY" => {
                c.send(
                    "* CAPABILITY IMAP4rev1 IDLE UIDPLUS LITERAL+ SPECIAL-USE LIST-EXTENDED\r\n",
                )
                .await?;
                c.send(&format!("{tag} OK CAPABILITY completed\r\n"))
                    .await?;
            }
            "LOGIN" => {
                let (user, pass) = {
                    let toks = tokenize(eff_args);
                    (
                        toks.first().cloned().unwrap_or_default(),
                        toks.get(1).cloned().unwrap_or_default(),
                    )
                };
                match server.backend.login(&user, &pass).await {
                    Ok(s) => {
                        folders = s.folders().await;
                        session = Some(s);
                        c.send(&format!("{tag} OK LOGIN completed\r\n")).await?;
                    }
                    Err(e) => {
                        eprintln!("IMAP login error: {e}");
                        c.send(&format!("{tag} NO [AUTHENTICATIONFAILED] {e}\r\n"))
                            .await?;
                    }
                }
            }
            "LOGOUT" => {
                c.send("* BYE thunderbridge logging out\r\n").await?;
                c.send(&format!("{tag} OK LOGOUT completed\r\n")).await?;
                break;
            }
            "NOOP" | "CHECK" => {
                c.send(&format!("{tag} OK {eff_cmd} completed\r\n")).await?;
            }
            "LIST" | "LSUB" => {
                for f in &folders {
                    let attrs = if f.attr.is_empty() {
                        "\\HasNoChildren".to_string()
                    } else {
                        format!("\\HasNoChildren {}", f.attr)
                    };
                    c.send(&format!("* {eff_cmd} ({attrs}) \"/\" \"{}\"\r\n", f.name))
                        .await?;
                }
                c.send(&format!("{tag} OK {eff_cmd} completed\r\n")).await?;
            }
            "SELECT" | "EXAMINE" => {
                if session.is_none() {
                    c.send(&format!("{tag} NO not authenticated\r\n")).await?;
                    continue;
                }
                let name = unquote(eff_args.trim());
                let Some(folder) = folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&name))
                    .cloned()
                else {
                    c.send(&format!("{tag} NO no such mailbox\r\n")).await?;
                    continue;
                };
                let s = session.as_ref().unwrap().clone();
                match load_folder_cached(&server, &s, &folder.label).await {
                    Ok(msgs) => {
                        mailbox = (*msgs).clone();
                        selected_label = Some(folder.label.clone());
                        let n = mailbox.len();
                        let (uidvalidity, uidnext) = uid_status(&server, &folder.label);
                        let unseen = mailbox.iter().filter(|m| m.meta.unread != 0).count();
                        let first_unseen = mailbox.iter().position(|m| m.meta.unread != 0);
                        c.send(&format!("* {n} EXISTS\r\n")).await?;
                        c.send("* 0 RECENT\r\n").await?;
                        c.send("* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
                            .await?;
                        c.send("* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Deleted)] limited\r\n")
                            .await?;
                        c.send(&format!("* OK [UIDVALIDITY {uidvalidity}] uids\r\n"))
                            .await?;
                        c.send(&format!("* OK [UIDNEXT {uidnext}] next\r\n"))
                            .await?;
                        // RFC 3501: the sequence number of the first unseen message.
                        if let Some(i) = first_unseen {
                            c.send(&format!("* OK [UNSEEN {}] first unseen\r\n", i + 1))
                                .await?;
                        }
                        let access = if eff_cmd == "EXAMINE" {
                            "READ-ONLY"
                        } else {
                            "READ-WRITE"
                        };
                        c.send(&format!("{tag} OK [{access}] {eff_cmd} completed\r\n"))
                            .await?;
                        eprintln!(
                            "IMAP -> {} SELECT OK: {n} EXISTS (unseen {unseen}, uidnext {uidnext})",
                            folder.name
                        );
                    }
                    Err(e) => {
                        c.send(&format!("{tag} NO {e}\r\n")).await?;
                        eprintln!("IMAP -> {} SELECT FAILED: {e}", folder.name);
                    }
                }
            }
            "STATUS" => {
                // STATUS "<mbox>" (items)
                let name = unquote(eff_args.split('(').next().unwrap_or("INBOX").trim());
                let Some(folder) = folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&name))
                    .cloned()
                else {
                    c.send(&format!("{tag} NO no such mailbox\r\n")).await?;
                    continue;
                };
                let label = folder.label.clone();
                // Real counts: the currently selected folder is served from memory; any other
                // folder is loaded through the shared cache (cheap after a warm load) so
                // Thunderbird sees non-zero MESSAGES/UNSEEN for folders it never keeps selected,
                // notably All Mail. `uidnext`/`uidvalidity` are read after the load so a
                // first-time STATUS reports current UIDs.
                let (n, unseen) = if Some(&label) == selected_label.as_ref() {
                    let unseen = mailbox.iter().filter(|m| m.meta.unread != 0).count();
                    (mailbox.len(), unseen)
                } else if let Some(s) = session.as_ref() {
                    match load_folder_cached(&server, s, &label).await {
                        Ok(msgs) => {
                            let unseen = msgs.iter().filter(|m| m.meta.unread != 0).count();
                            (msgs.len(), unseen)
                        }
                        Err(_) => (0, 0),
                    }
                } else {
                    (0, 0)
                };
                let (uidvalidity, uidnext) = uid_status(&server, &label);
                c.send(&format!(
                    "* STATUS \"{name}\" (MESSAGES {n} UIDNEXT {uidnext} UIDVALIDITY {uidvalidity} UNSEEN {unseen} RECENT 0)\r\n"
                ))
                .await?;
                c.send(&format!("{tag} OK STATUS completed\r\n")).await?;
            }
            "FETCH" => {
                if session.is_none() {
                    c.send(&format!("{tag} NO not authenticated\r\n")).await?;
                    continue;
                }
                let n = handle_fetch(
                    &mut c,
                    session.as_ref().unwrap().as_ref(),
                    &mailbox,
                    eff_args,
                    is_uid,
                )
                .await?;
                c.send(&format!("{tag} OK FETCH completed\r\n")).await?;
                eprintln!("IMAP -> FETCH OK: {n} messages returned");
            }
            "STORE" => {
                if let (Some(s), Some(_)) = (session.as_ref(), selected_label.as_ref()) {
                    handle_store(&mut c, &server, s.as_ref(), &mut mailbox, eff_args, is_uid)
                        .await?;
                }
                c.send(&format!("{tag} OK STORE completed\r\n")).await?;
            }
            "SEARCH" => {
                // Simple: ALL -> all seq/uid
                let ids: Vec<String> = if is_uid {
                    mailbox.iter().map(|m| m.uid.to_string()).collect()
                } else {
                    (1..=mailbox.len()).map(|i| i.to_string()).collect()
                };
                c.send(&format!("* SEARCH {}\r\n", ids.join(" "))).await?;
                c.send(&format!("{tag} OK SEARCH completed\r\n")).await?;
            }
            "CLOSE" => {
                mailbox.clear();
                selected_label = None;
                c.send(&format!("{tag} OK CLOSE completed\r\n")).await?;
            }
            "IDLE" => {
                c.send("+ idling\r\n").await?;
                loop {
                    match c.read_line().await? {
                        Some(l) if l.trim().eq_ignore_ascii_case("DONE") => break,
                        Some(_) => {}
                        None => return Ok(()),
                    }
                }
                c.send(&format!("{tag} OK IDLE terminated\r\n")).await?;
            }
            _ => {
                c.send(&format!("{tag} BAD unknown command\r\n")).await?;
            }
        }
    }
    c.shutdown().await;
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
/// next SELECT/STATUS retries instead of pinning a truncated folder for the cache TTL.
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
            // Mark the load incomplete so it is not cached.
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
    // Keep only the newest MAX_MESSAGES (metas are newest-first before the time sort).
    metas.truncate(MAX_MESSAGES);
    // Ascending time (oldest first) -> persistent UID; then order by UID. The UID map is
    // shared by every connection, so two connections never hand out the same UID.
    metas.sort_by_key(|m| m.time);
    let mut uids = server.uids.lock().unwrap();
    let mut out: Vec<Msg> = metas
        .into_iter()
        .map(|m| {
            let uid = uids.uid_for(label, &m.id);
            Msg { uid, meta: m }
        })
        .collect();
    uids.save();
    drop(uids);
    out.sort_by_key(|m| m.uid);
    Ok((out, complete))
}

/// Resolves a sequence set (or UID set when `is_uid`) to 0-based mailbox indices, in
/// mailbox order and without duplicates.
fn select_targets(set: &str, is_uid: bool, mailbox: &[Msg]) -> Vec<usize> {
    let max_seq = mailbox.len() as u32;
    let max_uid = mailbox.last().map(|m| m.uid).unwrap_or(0);
    let star = if is_uid { max_uid } else { max_seq };
    let num = |s: &str| -> Option<u32> { if s == "*" { Some(star) } else { s.parse().ok() } };
    let ranges: Vec<(u32, u32)> = set
        .split(',')
        .filter_map(|part| match part.split_once(':') {
            Some((a, b)) => {
                let (a, b) = (num(a)?, num(b)?);
                Some((a.min(b), a.max(b)))
            }
            None => num(part).map(|v| (v, v)),
        })
        .collect();
    mailbox
        .iter()
        .enumerate()
        .filter(|(i, m)| {
            let key = if is_uid { m.uid } else { (*i + 1) as u32 };
            ranges.iter().any(|&(lo, hi)| key >= lo && key <= hi)
        })
        .map(|(i, _)| i)
        .collect()
}

async fn handle_fetch<S: AsyncRead + AsyncWrite + Unpin + Send, A: Account>(
    c: &mut Conn<S>,
    session: &A,
    mailbox: &[Msg],
    args: &str,
    is_uid: bool,
) -> anyhow::Result<usize> {
    let (set, items) = split_once_ws(args);
    let items_up = items.to_ascii_uppercase();

    let targets = select_targets(set, is_uid, mailbox);
    let count = targets.len();
    for i in targets {
        let (seq, m) = (i + 1, &mailbox[i]);
        let msg = &m.meta;
        let mut parts: Vec<String> = Vec::new();

        if is_uid || items_up.contains("UID") {
            parts.push(format!("UID {}", m.uid));
        }
        if items_up.contains("FLAGS") {
            parts.push(format!("FLAGS ({})", flags_str(msg)));
        }
        if items_up.contains("RFC822.SIZE") {
            parts.push(format!("RFC822.SIZE {}", msg.size.max(0)));
        }
        if items_up.contains("INTERNALDATE") {
            parts.push(format!("INTERNALDATE \"{}\"", internal_date(msg.time)));
        }
        if items_up.contains("ENVELOPE") {
            parts.push(format!("ENVELOPE {}", envelope(msg)));
        }
        if items_up.contains("BODYSTRUCTURE") {
            parts.push("BODYSTRUCTURE (\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" 0 0)".to_string());
        }

        let wants_body = (items_up.contains("RFC822")
            && !items_up.contains("RFC822.SIZE")
            && !items_up.contains("RFC822.HEADER"))
            || items_up.contains("BODY[]")
            || items_up.contains("BODY.PEEK[]");
        let wants_header = items_up.contains("BODY[HEADER")
            || items_up.contains("BODY.PEEK[HEADER")
            || items_up.contains("RFC822.HEADER");

        if wants_body {
            let raw = build_rfc822(session, msg).await;
            let section = if items_up.contains("RFC822") && !items_up.contains("BODY") {
                "RFC822"
            } else {
                "BODY[]"
            };
            parts.push(format!("{section} {{{}}}\r\n{raw}", raw.len()));
        } else if wants_header {
            let hdr = header_block(session, msg).await;
            let section = if items_up.contains("RFC822.HEADER") {
                "RFC822.HEADER"
            } else {
                "BODY[HEADER]"
            };
            parts.push(format!("{section} {{{}}}\r\n{hdr}", hdr.len()));
        }

        c.send(&format!("* {seq} FETCH ({})\r\n", parts.join(" ")))
            .await?;
    }
    Ok(count)
}

async fn handle_store<S: AsyncRead + AsyncWrite + Unpin + Send, B: Backend>(
    c: &mut Conn<S>,
    server: &Server<B>,
    session: &B::Account,
    mailbox: &mut [Msg],
    args: &str,
    is_uid: bool,
) -> anyhow::Result<()> {
    // STORE <set> <+FLAGS/-FLAGS/FLAGS[.SILENT]> (<flags>)
    let (set, rest) = split_once_ws(args);
    let rest_up = rest.to_ascii_uppercase();
    let add = rest_up.starts_with("+FLAGS");
    let remove = rest_up.starts_with("-FLAGS");
    let touches_seen = rest_up.contains("\\SEEN");
    let silent = rest_up.contains(".SILENT");

    let targets = select_targets(set, is_uid, mailbox);

    if touches_seen && (add || remove) {
        let ids: Vec<String> = targets
            .iter()
            .map(|&i| mailbox[i].meta.id.clone())
            .collect();
        let res = session.set_read(&ids, add).await;
        if res.is_ok() {
            let unread = if add { 0 } else { 1 };
            for &i in &targets {
                mailbox[i].meta.unread = unread;
            }
            // Other connections (and other folders holding the same message, like All
            // Mail) read from the shared cache, so update it too.
            server.update_cached(|m| {
                if ids.contains(&m.meta.id) {
                    m.meta.unread = unread;
                }
            });
        }
    }

    if !silent {
        for &i in &targets {
            let m = &mailbox[i];
            let seq = i + 1;
            c.send(&format!(
                "* {seq} FETCH (UID {} FLAGS ({}))\r\n",
                m.uid,
                flags_str(&m.meta)
            ))
            .await?;
        }
    }
    Ok(())
}

fn flags_str(msg: &Message) -> String {
    if msg.unread == 0 {
        "\\Seen".to_string()
    } else {
        String::new()
    }
}

/// Fetches a full (decrypted) message, retrying a few times so a transient API hiccup
/// (rate limit, network) doesn't produce an empty body the client would cache.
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

/// The message as RFC 822: the original header block + the decrypted body.
async fn build_rfc822<A: Account>(session: &A, meta: &Message) -> String {
    let full = match fetch_full(session, &meta.id).await {
        Some(m) => m,
        None => return synth_headers(meta) + "\r\n\r\n(message unavailable)",
    };
    if !full.header.trim().is_empty() {
        format!("{}\r\n\r\n{}", full.header.trim_end(), full.body)
    } else {
        format!("{}\r\n\r\n{}", synth_headers(&full), full.body)
    }
}

async fn header_block<A: Account>(session: &A, meta: &Message) -> String {
    match fetch_full(session, &meta.id).await {
        Some(m) if !m.header.trim().is_empty() => format!("{}\r\n\r\n", m.header.trim_end()),
        Some(m) => format!("{}\r\n\r\n", synth_headers(&m)),
        None => format!("{}\r\n\r\n", synth_headers(meta)),
    }
}

fn synth_headers(m: &Message) -> String {
    let from = m
        .sender
        .as_ref()
        .map(|s| fmt_addr(&s.name, &s.address))
        .unwrap_or_default();
    let to = m
        .to_list
        .iter()
        .map(|a| fmt_addr(&a.name, &a.address))
        .collect::<Vec<_>>()
        .join(", ");
    let ct = if m.mime_type.is_empty() {
        "text/html; charset=utf-8"
    } else {
        &m.mime_type
    };
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {}\r\nDate: {}\r\nContent-Type: {ct}\r\nMIME-Version: 1.0",
        m.subject,
        rfc2822_date(m.time),
    )
}

fn fmt_addr(name: &str, addr: &str) -> String {
    if name.is_empty() {
        addr.to_string()
    } else {
        format!("{name} <{addr}>")
    }
}

fn envelope(m: &Message) -> String {
    let date = q(&rfc2822_date(m.time));
    let subject = q(&m.subject);
    let sender_slice = m.sender.as_slice();
    let from = addr_list(sender_slice);
    let sender = from.clone();
    let reply_to = from.clone();
    let to = addr_list(&m.to_list);
    let cc = addr_list(&m.cc_list);
    let bcc = addr_list(&m.bcc_list);
    format!("({date} {subject} {from} {sender} {reply_to} {to} {cc} {bcc} NIL NIL)")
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

// ---- parsing / formatting ----

fn split_tag(line: &str) -> (&str, &str) {
    line.split_once(' ').unwrap_or((line, ""))
}
fn split_cmd(rest: &str) -> (&str, &str) {
    rest.split_once(' ').unwrap_or((rest, ""))
}
fn split_once_ws(s: &str) -> (&str, &str) {
    let s = s.trim();
    s.split_once(' ')
        .map(|(a, b)| (a.trim(), b.trim()))
        .unwrap_or((s, ""))
}

fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in s.chars() {
        match ch {
            '"' => in_q = !in_q,
            c if c.is_whitespace() && !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
fn nstr(s: &str) -> String {
    if s.is_empty() {
        "NIL".to_string()
    } else {
        q(s)
    }
}

/// IMAP INTERNALDATE (RFC 3501 `date-time`), e.g. `05-Mar-2026 14:07:09 +0000`.
fn internal_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days);
    let mon = MONTHS[(mo - 1) as usize];
    format!("{d:02}-{mon}-{y} {h:02}:{m:02}:{s:02} +0000")
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// RFC 2822 date, e.g. `Thu, 05 Mar 2026 14:07:09 +0000`.
pub(crate) fn rfc2822_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days);
    let wd = ((days % 7 + 4) % 7 + 7) % 7;
    let wdn = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][wd as usize];
    let mon = MONTHS[(mo - 1) as usize];
    format!("{wdn}, {d:02} {mon} {y} {h:02}:{m:02}:{s:02} +0000")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::memory::{DEMO_PASSWORD, MemoryBackend};
    use crate::testutil::Client;

    fn mailbox(uids: &[u32]) -> Vec<Msg> {
        uids.iter()
            .map(|&uid| Msg {
                uid,
                meta: Message::default(),
            })
            .collect()
    }

    #[test]
    fn sequence_sets() {
        let mb = mailbox(&[10, 20, 30, 40]);
        assert_eq!(select_targets("1", false, &mb), vec![0]);
        assert_eq!(select_targets("2:3", false, &mb), vec![1, 2]);
        assert_eq!(select_targets("3:2", false, &mb), vec![1, 2]);
        assert_eq!(select_targets("1:*", false, &mb), vec![0, 1, 2, 3]);
        assert_eq!(select_targets("*", false, &mb), vec![3]);
        assert_eq!(select_targets("1,4", false, &mb), vec![0, 3]);
        assert_eq!(
            select_targets("1,1:2", false, &mb),
            vec![0, 1],
            "no duplicates"
        );
        assert!(select_targets("9", false, &mb).is_empty());
        assert!(select_targets("junk", false, &mb).is_empty());
    }

    #[test]
    fn uid_sets() {
        let mb = mailbox(&[10, 20, 30, 40]);
        assert_eq!(select_targets("20", true, &mb), vec![1]);
        assert_eq!(select_targets("15:35", true, &mb), vec![1, 2]);
        assert_eq!(select_targets("25:*", true, &mb), vec![2, 3]);
        assert_eq!(select_targets("*", true, &mb), vec![3]);
        assert!(select_targets("1:*", true, &[]).is_empty());
    }

    #[test]
    fn dates() {
        // 2024-02-29 13:05:09 UTC (leap day)
        let t = 1_709_211_909;
        assert_eq!(rfc2822_date(t), "Thu, 29 Feb 2024 13:05:09 +0000");
        assert_eq!(internal_date(t), "29-Feb-2024 13:05:09 +0000");
        assert_eq!(rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn tokenizing_and_quoting() {
        assert_eq!(tokenize(r#"user "pass word""#), vec!["user", "pass word"]);
        assert_eq!(tokenize("  a   b "), vec!["a", "b"]);
        assert_eq!(q(r#"say "hi" \o/"#), r#""say \"hi\" \\o/""#);
        assert_eq!(nstr(""), "NIL");
        assert_eq!(unquote(r#""All Mail""#), "All Mail");
    }

    #[test]
    fn envelope_shape() {
        let m = Message {
            subject: "Hi".into(),
            sender: Some(crate::backend::MessageAddress {
                name: "Ada".into(),
                address: "ada@example.org".into(),
            }),
            ..Default::default()
        };
        let env = envelope(&m);
        assert!(
            env.contains(r#""Hi" (("Ada" NIL "ada" "example.org"))"#),
            "{env}"
        );
        assert!(env.ends_with("NIL NIL NIL NIL NIL)"), "{env}");
    }

    async fn start() -> (Arc<MemoryBackend>, std::net::SocketAddr) {
        let backend = Arc::new(MemoryBackend::demo());
        let server = Server::new(backend.clone(), UidStore::in_memory());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(server, listener, None));
        (backend, addr)
    }

    #[tokio::test]
    async fn login_is_required_and_checked() {
        let (_b, addr) = start().await;
        let mut c = Client::connect(addr).await;
        assert!(c.greeting().await.starts_with("* OK"));
        let r = c.cmd("a1 SELECT INBOX").await;
        assert!(r.last().unwrap().starts_with("a1 NO"), "{r:?}");
        let r = c.cmd("a2 LOGIN demo wrong").await;
        assert!(r.last().unwrap().starts_with("a2 NO"), "{r:?}");
        let r = c.cmd(&format!("a3 LOGIN demo {DEMO_PASSWORD}")).await;
        assert!(r.last().unwrap().starts_with("a3 OK"), "{r:?}");
    }

    #[tokio::test]
    async fn list_select_fetch_store() {
        let (_b, addr) = start().await;
        let mut c = Client::connect(addr).await;
        c.greeting().await;
        c.cmd(&format!("a1 LOGIN demo {DEMO_PASSWORD}")).await;

        let r = c.cmd(r#"a2 LIST "" "*""#).await;
        assert!(
            r.iter().any(|l| l.contains(r#"\All) "/" "All Mail""#)),
            "{r:?}"
        );
        assert!(r.iter().any(|l| l.ends_with(r#""INBOX""#)), "{r:?}");

        // The demo Inbox holds 4 messages, 2 of them unread.
        let r = c.cmd("a3 SELECT INBOX").await;
        assert!(r.contains(&"* 4 EXISTS".to_string()), "{r:?}");
        assert!(
            r.iter().any(|l| l.starts_with("* OK [UIDVALIDITY ")),
            "{r:?}"
        );
        assert!(r.last().unwrap().starts_with("a3 OK [READ-WRITE]"), "{r:?}");

        let r = c
            .cmd("a4 UID FETCH 1:* (UID FLAGS INTERNALDATE ENVELOPE)")
            .await;
        let fetches: Vec<_> = r.iter().filter(|l| l.contains(" FETCH (")).collect();
        assert_eq!(fetches.len(), 4, "{r:?}");
        assert_eq!(
            fetches
                .iter()
                .filter(|l| l.contains("FLAGS (\\Seen)"))
                .count(),
            2
        );
        assert!(fetches[0].contains("INTERNALDATE \""), "{r:?}");

        // Full body as a literal.
        let r = c.cmd("a5 FETCH 1 (BODY.PEEK[])").await;
        let joined = r.join("\n");
        assert!(joined.contains("BODY[] {"), "{joined}");
        assert!(
            joined.contains("Subject: Welcome to the thunderbridge demo"),
            "{joined}"
        );

        // Mark the first message read, then check it via STATUS from another connection.
        let r = c.cmd("a6 STORE 1 +FLAGS (\\Seen)").await;
        assert!(r[0].contains("FLAGS (\\Seen)"), "{r:?}");
        let mut c2 = Client::connect(addr).await;
        c2.greeting().await;
        c2.cmd(&format!("b1 LOGIN demo {DEMO_PASSWORD}")).await;
        let r = c2.cmd("b2 SELECT INBOX").await;
        // Seq 1 is now read, so the first unseen message is seq 2.
        assert!(
            r.contains(&"* OK [UNSEEN 2] first unseen".to_string()),
            "{r:?}"
        );
        let r = c2.cmd("b3 FETCH 1 (FLAGS)").await;
        assert!(r[0].contains("FLAGS (\\Seen)"), "{r:?}");
    }

    #[tokio::test]
    async fn uids_are_shared_between_connections() {
        let (_b, addr) = start().await;
        let mut uids = Vec::new();
        for folder in ["INBOX", "\"All Mail\""] {
            let mut c = Client::connect(addr).await;
            c.greeting().await;
            c.cmd(&format!("a1 LOGIN demo {DEMO_PASSWORD}")).await;
            c.cmd(&format!("a2 SELECT {folder}")).await;
            let r = c.cmd("a3 UID FETCH 1:* (UID)").await;
            uids.push(r.len() - 1);
        }
        // Inbox (4) and All Mail (6) are independent UID spaces in one shared map.
        assert_eq!(uids, vec![4, 6]);
    }

    #[tokio::test]
    async fn unknown_command_is_bad() {
        let (_b, addr) = start().await;
        let mut c = Client::connect(addr).await;
        c.greeting().await;
        let r = c.cmd("z9 FROBNICATE").await;
        assert!(r.last().unwrap().starts_with("z9 BAD"), "{r:?}");
        let r = c.cmd("z10 LOGOUT").await;
        assert!(r[0].starts_with("* BYE"), "{r:?}");
    }
}
