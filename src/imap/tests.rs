use super::*;
use crate::backend::memory::{DEMO_ADDRESS, DEMO_PASSWORD, MemoryBackend};
use crate::testutil::Client;

fn mailbox(uids: &[u32]) -> Vec<Msg> {
    uids.iter()
        .map(|&uid| Msg {
            uid,
            meta: Message::default(),
            deleted: false,
        })
        .collect()
}

fn targets(set: &str, is_uid: bool, mb: &[Msg]) -> Vec<usize> {
    match SeqSet::parse(set) {
        Some(s) => select_targets(&s, is_uid, mb),
        None => vec![],
    }
}

#[test]
fn sequence_sets() {
    let mb = mailbox(&[10, 20, 30, 40]);
    assert_eq!(targets("1", false, &mb), vec![0]);
    assert_eq!(targets("2:3", false, &mb), vec![1, 2]);
    assert_eq!(targets("3:2", false, &mb), vec![1, 2]);
    assert_eq!(targets("1:*", false, &mb), vec![0, 1, 2, 3]);
    assert_eq!(targets("*", false, &mb), vec![3]);
    assert_eq!(targets("1,4", false, &mb), vec![0, 3]);
    assert_eq!(targets("1,1:2", false, &mb), vec![0, 1], "no duplicates");
    assert!(targets("9", false, &mb).is_empty());
    assert!(targets("junk", false, &mb).is_empty());
}

#[test]
fn uid_sets() {
    let mb = mailbox(&[10, 20, 30, 40]);
    assert_eq!(targets("20", true, &mb), vec![1]);
    assert_eq!(targets("15:35", true, &mb), vec![1, 2]);
    assert_eq!(targets("25:*", true, &mb), vec![2, 3]);
    assert_eq!(targets("*", true, &mb), vec![3]);
    assert!(targets("1:*", true, &[]).is_empty());
}

#[test]
fn list_patterns() {
    assert!(wildcard("*", "All Mail"));
    assert!(wildcard("%", "Folders"));
    assert!(!wildcard("%", "Folders/Work"));
    assert!(wildcard("Folders/%", "Folders/Work"));
    assert!(wildcard("inbox", "INBOX"));
    assert!(!wildcard("Sent", "Spam"));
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
    let server = Hub::new(backend.clone(), |_| UidStore::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(server, listener, crate::tls::Mode::Plain));
    (backend, addr)
}

async fn login(addr: std::net::SocketAddr) -> Client {
    let mut c = Client::connect(addr).await;
    c.greeting().await;
    let r = c.cmd(&format!("l1 LOGIN demo {DEMO_PASSWORD}")).await;
    assert!(r.last().unwrap().starts_with("l1 OK"), "{r:?}");
    c
}

fn ok(r: &[String]) -> &str {
    let last = r.last().unwrap();
    assert!(
        last.split(' ').nth(1) == Some("OK"),
        "expected OK, got {r:?}"
    );
    last
}

/// Reads lines until one satisfies `pred` (the server pushes it within a few polls).
async fn wait_for(c: &mut Client, pred: impl Fn(&str) -> bool) -> String {
    loop {
        let l = c.line().await;
        if pred(&l) {
            return l;
        }
    }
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
async fn login_with_literals() {
    let (_b, addr) = start().await;
    let mut c = Client::connect(addr).await;
    c.greeting().await;
    c.send("a1 LOGIN {4}").await;
    assert!(c.line().await.starts_with("+ "));
    c.send(&format!("demo {{{}+}}", DEMO_PASSWORD.len())).await;
    c.send(DEMO_PASSWORD).await;
    assert!(c.line().await.starts_with("a1 OK"));
}

#[tokio::test]
async fn list_select_fetch_store() {
    let (_b, addr) = start().await;
    let mut c = login(addr).await;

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
    // The second message is starred.
    assert!(fetches[1].contains("\\Flagged"), "{r:?}");

    // Full body as a literal.
    let r = c.cmd("a5 FETCH 1 (BODY.PEEK[])").await;
    let joined = r.join("\n");
    assert!(joined.contains("BODY[] {"), "{joined}");
    assert!(
        joined.contains("Subject: Welcome to the thunderbridge demo"),
        "{joined}"
    );

    // Mark the first message read, then check it from another connection.
    let r = c.cmd("a6 STORE 1 +FLAGS (\\Seen)").await;
    assert!(r[0].contains("FLAGS (\\Seen)"), "{r:?}");
    let mut c2 = login(addr).await;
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
async fn header_fields_and_partial_fetch() {
    let (_b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    let r = c
        .cmd("a2 FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODYSTRUCTURE)")
        .await;
    let joined = r.join("\n");
    assert!(
        joined.contains("BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{joined}"
    );
    assert!(joined.contains("Subject: Welcome"), "{joined}");
    assert!(!joined.contains("From:"), "{joined}");
    assert!(
        joined.contains("BODYSTRUCTURE (\"text\" \"plain\""),
        "{joined}"
    );

    let r = c.cmd("a3 FETCH 1 (BODY.PEEK[TEXT]<0.4>)").await;
    assert!(r[0].ends_with("BODY[TEXT]<0> {4}"), "{r:?}");
    assert_eq!(r[1], "This)");
    ok(&r);

    // A non-PEEK fetch marks the message read and says so.
    let r = c.cmd("a4 FETCH 1 (BODY[TEXT]<0.4>)").await;
    assert!(r[1].contains("FLAGS (\\Seen)"), "{r:?}");
}

#[tokio::test]
async fn flagged_shows_up_in_starred() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    // Message 3 (CI passed) is not starred yet.
    let r = c.cmd("a2 STORE 3 +FLAGS.SILENT (\\Flagged)").await;
    assert_eq!(r.len(), 1, "silent: {r:?}");
    let id = &b.account().ids_in(label::INBOX)[2];
    assert!(b.account().get(id).unwrap().has_label(label::STARRED));

    let r = c.cmd("a3 STATUS Starred (MESSAGES)").await;
    assert!(r[0].contains("MESSAGES 2"), "{r:?}");

    let r = c.cmd("a4 STORE 3 -FLAGS (\\Flagged)").await;
    assert!(!r[0].contains("\\Flagged"), "{r:?}");
    assert!(!b.account().get(id).unwrap().has_label(label::STARRED));

    // Replace: only \Seen stays.
    let r = c.cmd("a5 STORE 2 FLAGS (\\Seen)").await;
    assert!(r[0].ends_with("FLAGS (\\Seen))"), "{r:?}");
}

#[tokio::test]
async fn examine_is_read_only() {
    let (_b, addr) = start().await;
    let mut c = login(addr).await;
    let r = c.cmd("a1 EXAMINE INBOX").await;
    assert!(r.last().unwrap().contains("[READ-ONLY]"), "{r:?}");
    let r = c.cmd("a2 STORE 1 +FLAGS (\\Seen)").await;
    assert!(r.last().unwrap().starts_with("a2 NO"), "{r:?}");
}

#[tokio::test]
async fn delete_goes_to_trash_and_expunge_in_trash_deletes() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    let id = b.account().ids_in(label::INBOX)[3].clone();
    let r = c.cmd("a2 STORE 4 +FLAGS (\\Deleted)").await;
    assert!(r[0].contains("\\Deleted"), "{r:?}");
    let r = c.cmd("a3 EXPUNGE").await;
    assert_eq!(r[0], "* 4 EXPUNGE", "{r:?}");
    ok(&r);
    assert!(b.account().get(&id).unwrap().has_label(label::TRASH));
    assert!(!b.account().get(&id).unwrap().has_label(label::INBOX));

    let r = c.cmd("a4 SELECT Trash").await;
    assert!(r.contains(&"* 1 EXISTS".to_string()), "{r:?}");
    c.cmd("a5 STORE 1 +FLAGS (\\Deleted)").await;
    let r = c.cmd("a6 UID EXPUNGE 1:*").await;
    assert_eq!(r[0], "* 1 EXPUNGE", "{r:?}");
    assert!(b.account().get(&id).is_none(), "deleted for good");
}

#[tokio::test]
async fn move_reports_copyuid_and_expunges() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    let id = b.account().ids_in(label::INBOX)[0].clone();
    let r = c.cmd("a2 UID MOVE 1 Archive").await;
    assert!(r[0].starts_with("* OK [COPYUID "), "{r:?}");
    assert!(r.contains(&"* 1 EXPUNGE".to_string()), "{r:?}");
    ok(&r);
    let m = b.account().get(&id).unwrap();
    assert!(m.has_label(label::ARCHIVE) && !m.has_label(label::INBOX));

    let r = c.cmd("a3 SELECT Archive").await;
    assert!(r.contains(&"* 2 EXISTS".to_string()), "{r:?}");

    // COPY into a label keeps the message where it is.
    let r = c.cmd("a4 COPY 1 Starred").await;
    assert!(r.last().unwrap().contains("[COPYUID "), "{r:?}");
    let r = c.cmd("a5 COPY 1 Nowhere").await;
    assert!(r.last().unwrap().contains("[TRYCREATE]"), "{r:?}");
}

#[tokio::test]
async fn search() {
    let (_b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    let r = c.cmd("a2 SEARCH UNSEEN").await;
    assert_eq!(r[0], "* SEARCH 1 2", "{r:?}");
    let r = c.cmd(r#"a3 SEARCH FROM "ada" UNSEEN"#).await;
    assert_eq!(r[0], "* SEARCH 2", "{r:?}");
    let r = c.cmd("a4 UID SEARCH FLAGGED").await;
    assert_eq!(r[0], "* SEARCH 2", "{r:?}");
    let r = c.cmd("a5 SEARCH BODY trailhead").await;
    assert_eq!(r[0], "* SEARCH 4", "{r:?}");
    let r = c.cmd("a6 SEARCH OR SUBJECT hike SUBJECT meetup").await;
    assert_eq!(r[0], "* SEARCH 2 4", "{r:?}");
}

#[tokio::test]
async fn append_to_drafts_and_sent_dedupe() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    let msg = "From: demo@thunderbridge.local\r\nTo: ada@example.org\r\nSubject: Draft one\r\n\
               Message-ID: <d1@thunderbridge.local>\r\n\r\nHello\r\n";
    c.send(&format!(
        "a1 APPEND Drafts (\\Seen \\Draft) {{{}}}",
        msg.len()
    ))
    .await;
    assert!(c.line().await.starts_with("+ "));
    c.writer_raw(msg.as_bytes()).await;
    c.send("").await;
    let l = c.line().await;
    assert!(l.starts_with("a1 OK [APPENDUID "), "{l}");
    assert_eq!(b.account().ids_in(label::DRAFTS).len(), 1);

    // A message sent through SMTP and then appended to Sent is not stored twice.
    let sent = "From: demo@thunderbridge.local\r\nTo: demo@thunderbridge.local\r\n\
                Subject: Sent once\r\nMessage-ID: <s1@thunderbridge.local>\r\n\r\nHi\r\n";
    b.account()
        .sent_log()
        .record(sent_key(sent.as_bytes()).unwrap());
    let before = b.account().ids_in(label::SENT).len();
    c.send(&format!("a2 APPEND Sent {{{}+}}", sent.len())).await;
    c.writer_raw(sent.as_bytes()).await;
    c.send("").await;
    let l = c.line().await;
    assert!(l.starts_with("a2 OK"), "{l}");
    assert_eq!(b.account().ids_in(label::SENT).len(), before);
}

#[tokio::test]
async fn idle_reports_new_and_removed_mail() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    c.send("a2 IDLE").await;
    assert!(c.line().await.starts_with("+ "));

    let id = b.account().insert(
        &[label::INBOX],
        Message {
            subject: "Fresh".into(),
            unread: 1,
            ..Default::default()
        },
    );
    assert_eq!(
        wait_for(&mut c, |l| l.ends_with("EXISTS")).await,
        "* 5 EXISTS"
    );

    b.account().remove(&id);
    assert_eq!(
        wait_for(&mut c, |l| l.ends_with("EXPUNGE")).await,
        "* 5 EXPUNGE"
    );

    c.send("DONE").await;
    assert!(c.line().await.starts_with("a2 OK"));
}

#[tokio::test]
async fn noop_shows_changes_from_another_connection() {
    let (_b, addr) = start().await;
    let mut c1 = login(addr).await;
    let mut c2 = login(addr).await;
    c1.cmd("a1 SELECT INBOX").await;
    c2.cmd("b1 SELECT INBOX").await;
    c2.cmd("b2 STORE 1 +FLAGS (\\Seen)").await;
    let r = c1.cmd("a2 NOOP").await;
    assert!(
        r.iter()
            .any(|l| l.starts_with("* 1 FETCH") && l.contains("\\Seen")),
        "{r:?}"
    );
}

#[tokio::test]
async fn uids_are_shared_between_connections() {
    let (_b, addr) = start().await;
    let mut uids = Vec::new();
    for folder in ["INBOX", "\"All Mail\""] {
        let mut c = login(addr).await;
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

#[tokio::test]
async fn expunge_held_back_during_fetch_is_sent_by_noop() {
    let (b, addr) = start().await;
    let mut c = login(addr).await;
    c.cmd("a1 SELECT INBOX").await;
    let id = b.account().ids_in(label::INBOX)[0].clone();
    b.account().remove(&id);
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Plain FETCH must not report the expunge (RFC 3501 7.4.1).
    let r = c.cmd("a2 FETCH 1 (FLAGS)").await;
    assert!(!r.iter().any(|l| l.ends_with("EXPUNGE")), "{r:?}");
    let r = c.cmd("a3 NOOP").await;
    assert_eq!(r[0], "* 1 EXPUNGE", "{r:?}");
}

#[tokio::test]
async fn attachments_are_served() {
    let (b, addr) = start().await;
    let raw = "From: demo@thunderbridge.local\r\nTo: demo@thunderbridge.local\r\n\
               Subject: With a file\r\nMIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n\
               --zz\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee the PDF.\r\n\
               --zz\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\n\
               Content-Disposition: attachment; filename=\"r.pdf\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--zz--\r\n";
    b.account()
        .send(raw.as_bytes(), &[DEMO_ADDRESS.to_string()])
        .await
        .unwrap();
    let mut c = login(addr).await;
    let r = c.cmd("a1 SELECT INBOX").await;
    assert!(r.contains(&"* 5 EXISTS".to_string()), "{r:?}");

    let r = c.cmd("a2 FETCH 5 (BODYSTRUCTURE RFC822.SIZE)").await;
    assert!(
        r[0].contains(r#"("application" "pdf" ("name" "r.pdf") NIL NIL "base64" "#),
        "{r:?}"
    );
    assert!(r[0].contains(r#" "mixed" ("boundary" "#), "{r:?}");
    let size: usize = r[0]
        .split("RFC822.SIZE ")
        .nth(1)
        .and_then(|s| s.trim_end_matches(')').split(' ').next())
        .and_then(|s| s.parse().ok())
        .unwrap();

    // Part 2 is the PDF, still base64 as on the wire.
    let r = c.cmd("a3 FETCH 5 (BODY.PEEK[2])").await;
    assert!(r[0].ends_with("BODY[2] {14}"), "{r:?}");
    assert_eq!(r[1], "JVBERi0xLjQK");

    // The whole message has exactly the size reported once it was built.
    let r = c.cmd("a4 FETCH 5 (BODY.PEEK[])").await;
    assert!(r[0].ends_with(&format!("BODY[] {{{size}}}")), "{r:?}");
    let r = c.cmd("a5 FETCH 5 (RFC822.SIZE)").await;
    assert!(r[0].contains(&format!("RFC822.SIZE {size}")), "{r:?}");
}

#[tokio::test]
async fn starttls_upgrades_the_connection() {
    let (acceptor, connector) = crate::tls::test_pair();
    let server = Hub::new(Arc::new(MemoryBackend::demo()), |_| UidStore::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(
        server,
        listener,
        crate::tls::Mode::StartTls(acceptor),
    ));

    let mut c = Client::connect(addr).await;
    assert!(c.greeting().await.contains(" STARTTLS]"));
    let r = c.cmd("a1 STARTTLS").await;
    assert_eq!(r, vec!["a1 OK Begin TLS negotiation now"]);
    let mut c = c.start_tls(&connector).await;
    // Over TLS the offer is gone, and the session works as usual.
    let r = c.cmd("a2 CAPABILITY").await;
    assert!(!r[0].contains("STARTTLS"), "{r:?}");
    assert!(c.cmd("a3 STARTTLS").await[0].starts_with("a3 BAD"));
    let r = c
        .cmd(&format!("a4 LOGIN {DEMO_ADDRESS} {DEMO_PASSWORD}"))
        .await;
    assert!(r.last().unwrap().starts_with("a4 OK"), "{r:?}");
}

#[tokio::test]
async fn accounts_are_kept_apart() {
    let backend = Arc::new(MemoryBackend::demo().with_account("alice", "alice-pw"));
    let alice = backend.account_named("alice").clone();
    alice.insert(
        &[crate::backend::label::INBOX],
        Message {
            subject: "only for alice".into(),
            ..Default::default()
        },
    );
    let hub = Hub::new(backend.clone(), |_| UidStore::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(hub, listener, crate::tls::Mode::Plain));

    let mut demo = login(addr).await;
    let mut a = Client::connect(addr).await;
    a.greeting().await;
    ok(&a.cmd("l1 LOGIN alice alice-pw").await);
    assert!(a.cmd("l2 LOGIN alice alice-pw").await[0].starts_with("l2 BAD"));

    let r = a.cmd("a1 SELECT INBOX").await;
    assert!(r.contains(&"* 1 EXISTS".to_string()), "{r:?}");
    let r = a
        .cmd("a2 FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    assert!(r.iter().any(|l| l == "Subject: only for alice"), "{r:?}");

    let r = demo.cmd("d1 SELECT INBOX").await;
    assert!(r.contains(&"* 4 EXISTS".to_string()), "{r:?}");

    // New mail for one account reaches only that account's connections.
    alice.insert(
        &[crate::backend::label::INBOX],
        Message {
            subject: "second".into(),
            ..Default::default()
        },
    );
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(a.cmd("a3 NOOP").await.contains(&"* 2 EXISTS".to_string()));
    let r = demo.cmd("d2 NOOP").await;
    assert_eq!(r, vec!["d2 OK NOOP completed"]);
}
