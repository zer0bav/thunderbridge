//! SEARCH criteria (RFC 3501 §6.4.4): parsing into a tree and evaluating it against
//! message metadata, and the full message where a criterion needs it.

use super::proto::{SeqSet, Tok, parse_date, split_message};
use crate::backend::{Message, MessageAddress, label};

#[derive(Debug)]
pub enum Key {
    All,
    And(Vec<Key>),
    Or(Box<Key>, Box<Key>),
    Not(Box<Key>),
    Seq(SeqSet),
    Uid(SeqSet),
    Seen,
    Flagged,
    Deleted,
    Draft,
    Answered,
    Recent,
    /// A keyword: thunderbridge stores none, so it never matches.
    Keyword,
    From(String),
    To(String),
    Cc(String),
    Bcc(String),
    Subject(String),
    Header(String, String),
    Body(String),
    Text(String),
    /// Days since the epoch: on or after, before, on.
    Since(i64),
    Before(i64),
    On(i64),
    Larger(i64),
    Smaller(i64),
}

/// One message as SEARCH sees it.
pub struct Item<'a> {
    pub seq: u32,
    pub uid: u32,
    pub meta: &'a Message,
    pub deleted: bool,
    /// The full RFC 822 message, when the criteria need it and it could be fetched.
    pub raw: Option<&'a [u8]>,
}

pub struct Limits {
    pub max_seq: u32,
    pub max_uid: u32,
}

/// Parses search criteria. A leading `CHARSET x` is accepted and ignored (the server
/// compares Unicode text).
pub fn parse(toks: &[Tok], lits: &[Vec<u8>]) -> Result<Key, String> {
    let mut p = Parser { toks, lits, i: 0 };
    if p.peek_atom().as_deref() == Some("CHARSET") {
        p.i += 2;
    }
    let mut keys = Vec::new();
    while p.i < toks.len() {
        keys.push(p.key()?);
    }
    Ok(match keys.len() {
        0 => Key::All,
        1 => keys.pop().unwrap(),
        _ => Key::And(keys),
    })
}

struct Parser<'a> {
    toks: &'a [Tok],
    lits: &'a [Vec<u8>],
    i: usize,
}

impl Parser<'_> {
    fn peek_atom(&self) -> Option<String> {
        self.toks.get(self.i).and_then(Tok::atom_upper)
    }

    fn string(&mut self) -> Result<String, String> {
        let t = self.toks.get(self.i).ok_or("missing argument")?;
        self.i += 1;
        t.astring(self.lits)
            .ok_or_else(|| "expected a string".to_string())
    }

    fn number(&mut self) -> Result<i64, String> {
        self.string()?
            .parse()
            .map_err(|_| "expected a number".into())
    }

    fn date(&mut self) -> Result<i64, String> {
        let s = self.string()?;
        parse_date(&s).ok_or_else(|| format!("bad date {s}"))
    }

    fn key(&mut self) -> Result<Key, String> {
        let t = self.toks.get(self.i).ok_or("missing search key")?.clone();
        self.i += 1;
        if t == Tok::Open {
            let mut keys = Vec::new();
            while self.toks.get(self.i) != Some(&Tok::Close) {
                if self.i >= self.toks.len() {
                    return Err("unbalanced parenthesis".into());
                }
                keys.push(self.key()?);
            }
            self.i += 1;
            return Ok(Key::And(keys));
        }
        let word = t.astring(self.lits).ok_or("unexpected token")?;
        let up = word.to_ascii_uppercase();
        let not = |k: Key| Key::Not(Box::new(k));
        Ok(match up.as_str() {
            "ALL" => Key::All,
            "SEEN" => Key::Seen,
            "UNSEEN" => not(Key::Seen),
            "FLAGGED" => Key::Flagged,
            "UNFLAGGED" => not(Key::Flagged),
            "DELETED" => Key::Deleted,
            "UNDELETED" => not(Key::Deleted),
            "DRAFT" => Key::Draft,
            "UNDRAFT" => not(Key::Draft),
            "ANSWERED" => Key::Answered,
            "UNANSWERED" => not(Key::Answered),
            "RECENT" => Key::Recent,
            "NEW" => Key::And(vec![Key::Recent, not(Key::Seen)]),
            "OLD" => not(Key::Recent),
            "KEYWORD" => {
                self.string()?;
                Key::Keyword
            }
            "UNKEYWORD" => {
                self.string()?;
                not(Key::Keyword)
            }
            "FROM" => Key::From(self.string()?.to_lowercase()),
            "TO" => Key::To(self.string()?.to_lowercase()),
            "CC" => Key::Cc(self.string()?.to_lowercase()),
            "BCC" => Key::Bcc(self.string()?.to_lowercase()),
            "SUBJECT" => Key::Subject(self.string()?.to_lowercase()),
            "BODY" => Key::Body(self.string()?.to_lowercase()),
            "TEXT" => Key::Text(self.string()?.to_lowercase()),
            "HEADER" => {
                let name = self.string()?;
                Key::Header(name, self.string()?.to_lowercase())
            }
            "SINCE" | "SENTSINCE" => Key::Since(self.date()?),
            "BEFORE" | "SENTBEFORE" => Key::Before(self.date()?),
            "ON" | "SENTON" => Key::On(self.date()?),
            "LARGER" => Key::Larger(self.number()?),
            "SMALLER" => Key::Smaller(self.number()?),
            "UID" => {
                let s = self.string()?;
                Key::Uid(SeqSet::parse(&s).ok_or("bad UID set")?)
            }
            "NOT" => not(self.key()?),
            "OR" => {
                let a = self.key()?;
                Key::Or(Box::new(a), Box::new(self.key()?))
            }
            _ => match SeqSet::parse(&word) {
                Some(set) => Key::Seq(set),
                None => return Err(format!("unknown search key {word}")),
            },
        })
    }
}

impl Key {
    /// Whether evaluating needs the full message (headers or body).
    pub fn needs_raw(&self) -> bool {
        match self {
            Key::Header(..) | Key::Body(_) | Key::Text(_) => true,
            Key::And(v) => v.iter().any(Key::needs_raw),
            Key::Or(a, b) => a.needs_raw() || b.needs_raw(),
            Key::Not(k) => k.needs_raw(),
            _ => false,
        }
    }

    pub fn matches(&self, m: &Item, lim: &Limits) -> bool {
        let meta = m.meta;
        let day = meta.time.div_euclid(86400);
        let raw_has = |needle: &str, part: fn(&[u8]) -> &[u8]| -> bool {
            m.raw.map(|r| contains_ci(part(r), needle)).unwrap_or(false)
        };
        match self {
            Key::All => true,
            Key::And(v) => v.iter().all(|k| k.matches(m, lim)),
            Key::Or(a, b) => a.matches(m, lim) || b.matches(m, lim),
            Key::Not(k) => !k.matches(m, lim),
            Key::Seq(s) => s.contains(m.seq, lim.max_seq),
            Key::Uid(s) => s.contains(m.uid, lim.max_uid),
            Key::Seen => meta.unread == 0,
            Key::Flagged => meta.has_label(label::STARRED),
            Key::Deleted => m.deleted,
            Key::Draft => meta.has_label(label::DRAFTS) || meta.has_label(label::ALL_DRAFTS),
            Key::Answered => meta.is_replied != 0 || meta.is_replied_all != 0,
            Key::Recent | Key::Keyword => false,
            Key::From(s) => addrs_match(meta.sender.as_slice(), s),
            Key::To(s) => addrs_match(&meta.to_list, s),
            Key::Cc(s) => addrs_match(&meta.cc_list, s),
            Key::Bcc(s) => addrs_match(&meta.bcc_list, s),
            Key::Subject(s) => meta.subject.to_lowercase().contains(s.as_str()),
            Key::Body(s) => raw_has(s, |r| split_message(r).1),
            Key::Text(s) => raw_has(s, |r| r),
            Key::Header(name, s) => m.raw.is_some_and(|r| {
                let names = [name.clone()];
                let fields = super::proto::filter_header(split_message(r).0, &names, false);
                fields.len() > 2 && (s.is_empty() || contains_ci(&fields, s))
            }),
            Key::Since(d) => day >= *d,
            Key::Before(d) => day < *d,
            Key::On(d) => day == *d,
            Key::Larger(n) => meta.size > *n,
            Key::Smaller(n) => meta.size < *n,
        }
    }
}

fn addrs_match(list: &[MessageAddress], needle: &str) -> bool {
    list.iter().any(|a| {
        a.address.to_lowercase().contains(needle) || a.name.to_lowercase().contains(needle)
    })
}

fn contains_ci(hay: &[u8], needle_lower: &str) -> bool {
    String::from_utf8_lossy(hay)
        .to_lowercase()
        .contains(needle_lower)
}

#[cfg(test)]
mod tests {
    use super::super::proto::lex;
    use super::*;

    fn msg() -> Message {
        Message {
            subject: "Notes for Thursday".into(),
            unread: 1,
            sender: Some(MessageAddress {
                name: "Ada Byron".into(),
                address: "ada@example.org".into(),
            }),
            time: 1_709_211_909, // 29-Feb-2024
            size: 2000,
            label_ids: vec![label::INBOX.into(), label::STARRED.into()],
            ..Default::default()
        }
    }

    fn eval(criteria: &str, raw: Option<&[u8]>) -> bool {
        let m = msg();
        let item = Item {
            seq: 2,
            uid: 20,
            meta: &m,
            deleted: false,
            raw,
        };
        let key = parse(&lex(criteria), &[]).unwrap();
        key.matches(
            &item,
            &Limits {
                max_seq: 3,
                max_uid: 30,
            },
        )
    }

    #[test]
    fn metadata_criteria() {
        assert!(eval("ALL", None));
        assert!(eval("UNSEEN FLAGGED", None));
        assert!(!eval("SEEN", None));
        assert!(eval(r#"FROM "ada""#, None));
        assert!(eval("FROM BYRON", None));
        assert!(!eval("TO ada", None));
        assert!(eval("SUBJECT thursday", None));
        assert!(eval("CHARSET UTF-8 SUBJECT notes", None));
        assert!(eval("SINCE 29-Feb-2024 BEFORE 1-Mar-2024", None));
        assert!(eval("ON 29-Feb-2024", None));
        assert!(!eval("SINCE 1-Mar-2024", None));
        assert!(eval("LARGER 1000 SMALLER 3000", None));
        assert!(eval("UNDELETED", None));
    }

    #[test]
    fn sets_and_logic() {
        assert!(eval("2", None));
        assert!(eval("2:*", None));
        assert!(!eval("1", None));
        assert!(eval("UID 20", None));
        assert!(!eval("UID 25:*", None));
        assert!(eval("OR SEEN FLAGGED", None));
        assert!(eval("NOT SEEN", None));
        assert!(eval("(UNSEEN) OR (SEEN) (UID 20)", None));
        assert!(!eval("(SEEN) OR (UNSEEN) (UID 20)", None));
        assert!(!eval("NOT (FLAGGED UNSEEN)", None));
        assert!(parse(&lex("FROBNICATE"), &[]).is_err());
        assert!(parse(&lex("(SEEN"), &[]).is_err());
    }

    #[test]
    fn body_criteria_need_the_message() {
        let raw = b"Subject: Notes\r\nX-Tag: Rust\r\n\r\nThe async section.\r\n";
        assert!(parse(&lex("BODY async"), &[]).unwrap().needs_raw());
        assert!(!parse(&lex("FROM a"), &[]).unwrap().needs_raw());
        assert!(eval("BODY ASYNC", Some(raw)));
        assert!(!eval("BODY notes", Some(raw)));
        assert!(eval("TEXT notes", Some(raw)));
        assert!(eval("HEADER X-Tag rust", Some(raw)));
        assert!(eval(r#"HEADER X-Tag """#, Some(raw)));
        assert!(!eval("HEADER X-Other a", Some(raw)));
        assert!(!eval("BODY async", None), "no message, no match");
    }
}
