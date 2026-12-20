//! MIME structure of a message for IMAP: `BODYSTRUCTURE` and `BODY[n]` part bodies.

use mail_parser::{Address, Message, MessageParser, MessagePart, MimeHeaders, PartType};

use super::proto::{nstr, q};

/// A part's raw MIME header and raw (still transfer-encoded) body.
pub struct Part {
    pub header: Vec<u8>,
    pub body: Vec<u8>,
}

/// The part at `path` (1-based, as in `BODY[2.1]`).
pub fn part(raw: &[u8], path: &[u32]) -> Option<Part> {
    let msg = MessageParser::default().parse(raw)?;
    let mut node = Node {
        msg: &msg,
        part: msg.root_part(),
        is_root: true,
        raw: msg.raw_message(),
        limit: msg.raw_message().len() as u32,
    };
    for &n in path {
        node = node.step(n)?;
    }
    let raw = node.raw;
    let p = node.part;
    let slice = |a: u32, b: u32| raw.get(a as usize..b as usize).unwrap_or_default().to_vec();
    Some(Part {
        header: slice(p.offset_header, p.offset_body),
        body: slice(p.offset_body, end_of(p, node.limit)),
    })
}

/// Where a part's body ends. The parser leaves the end of an attached message's top part
/// unset, so it is bounded by the part that holds the message.
fn end_of(p: &MessagePart, limit: u32) -> u32 {
    if p.offset_end > p.offset_body {
        p.offset_end.min(limit)
    } else {
        limit
    }
}

struct Node<'a, 'x> {
    msg: &'a Message<'x>,
    part: &'a MessagePart<'x>,
    /// The top part of a message: for a single-part message, part 1 is the body itself.
    is_root: bool,
    /// The bytes the part's offsets count from.
    raw: &'a [u8],
    /// The end of the enclosing part.
    limit: u32,
}

/// The bytes an attached message's offsets count from: the outer message's, unless the
/// attachment was transfer-encoded, in which case the parser decoded it into its own buffer.
fn base<'a>(outer: &'a [u8], nested: &'a [u8]) -> &'a [u8] {
    if outer.as_ptr_range().contains(&nested.as_ptr()) {
        outer
    } else {
        nested
    }
}

impl<'a, 'x> Node<'a, 'x> {
    fn step(self, n: u32) -> Option<Node<'a, 'x>> {
        let idx = (n as usize).checked_sub(1)?;
        match &self.part.body {
            PartType::Multipart(children) => Some(Node {
                msg: self.msg,
                part: self.msg.part(*children.get(idx)?)?,
                is_root: false,
                raw: self.raw,
                limit: end_of(self.part, self.limit),
            }),
            PartType::Message(nested) if !self.is_root => {
                let raw = base(self.raw, nested.raw_message());
                let limit = if std::ptr::eq(raw, self.raw) {
                    end_of(self.part, self.limit)
                } else {
                    raw.len() as u32
                };
                Node {
                    msg: nested,
                    part: nested.root_part(),
                    is_root: true,
                    raw,
                    limit,
                }
                .step(n)
            }
            _ if self.is_root && n == 1 => Some(Node {
                is_root: false,
                ..self
            }),
            _ => None,
        }
    }
}

/// The `BODYSTRUCTURE` of a message (with extension data, which clients use to tell
/// attachments from inline parts).
pub fn body_structure(raw: &[u8]) -> Option<String> {
    let msg = MessageParser::default().parse(raw)?;
    let top = msg.raw_message();
    Some(structure(top, &msg, msg.root_part(), top.len() as u32))
}

/// `top` is the raw message all offsets count from (also inside attached messages).
fn structure(top: &[u8], msg: &Message, part: &MessagePart, limit: u32) -> String {
    let ct = part.content_type();
    let params = |skip: &[&str]| -> String {
        let attrs: Vec<String> = ct
            .and_then(|c| c.attributes())
            .unwrap_or_default()
            .iter()
            .filter(|a| !skip.iter().any(|s| a.name.eq_ignore_ascii_case(s)))
            .map(|a| format!("{} {}", q(&a.name.to_ascii_lowercase()), q(&a.value)))
            .collect();
        if attrs.is_empty() {
            "NIL".to_string()
        } else {
            format!("({})", attrs.join(" "))
        }
    };
    let ext = || -> String {
        let disp = match part.content_disposition() {
            Some(d) => {
                let attrs: Vec<String> = d
                    .attributes()
                    .unwrap_or_default()
                    .iter()
                    .map(|a| format!("{} {}", q(&a.name.to_ascii_lowercase()), q(&a.value)))
                    .collect();
                let attrs = if attrs.is_empty() {
                    "NIL".to_string()
                } else {
                    format!("({})", attrs.join(" "))
                };
                format!("({} {attrs})", q(&d.ctype().to_ascii_lowercase()))
            }
            None => "NIL".to_string(),
        };
        format!("{disp} NIL")
    };

    if let PartType::Multipart(children) = &part.body {
        let kids: String = children
            .iter()
            .filter_map(|&id| msg.part(id))
            .map(|p| structure(top, msg, p, end_of(part, limit)))
            .collect();
        let sub = ct
            .and_then(|c| c.subtype())
            .unwrap_or("mixed")
            .to_ascii_lowercase();
        return format!("({kids} {} {} {})", q(&sub), params(&[]), ext());
    }

    let (typ, sub) = match ct {
        Some(c) => (
            c.ctype().to_ascii_lowercase(),
            c.subtype().unwrap_or("octet-stream").to_ascii_lowercase(),
        ),
        None => ("text".to_string(), "plain".to_string()),
    };
    let mut p = params(&[]);
    if p == "NIL" && typ == "text" {
        p = "(\"charset\" \"us-ascii\")".to_string();
    }
    let body = top
        .get(part.offset_body as usize..end_of(part, limit) as usize)
        .unwrap_or_default();
    let size = body.len();
    let lines = body.iter().filter(|&&b| b == b'\n').count();
    let enc = part
        .content_transfer_encoding()
        .unwrap_or("7bit")
        .to_ascii_lowercase();
    let mut s = format!(
        "({} {} {p} {} {} {} {size}",
        q(&typ),
        q(&sub),
        // The header's value, brackets included: clients match it against `cid:` links.
        nstr(
            &part
                .content_id()
                .map(|c| format!("<{}>", c.trim_matches(['<', '>'])))
                .unwrap_or_default()
        ),
        nstr(part.content_description().unwrap_or("")),
        q(&enc),
    );
    match &part.body {
        PartType::Message(nested) => {
            s.push_str(&format!(" {} {} {lines}", envelope(nested), {
                let raw = base(top, nested.raw_message());
                let limit = if std::ptr::eq(raw, top) {
                    end_of(part, limit)
                } else {
                    raw.len() as u32
                };
                structure(raw, nested, nested.root_part(), limit)
            }));
        }
        _ if typ == "text" => s.push_str(&format!(" {lines}")),
        _ => {}
    }
    // body-ext-1part: md5, disposition, language.
    s.push_str(&format!(" NIL {})", ext()));
    s
}

/// The `ENVELOPE` of a parsed message (used for attached messages).
pub fn envelope(m: &Message) -> String {
    let addrs = |a: Option<&Address>| -> String {
        let Some(a) = a else {
            return "NIL".to_string();
        };
        let items: Vec<String> = a
            .iter()
            .map(|x| {
                let addr = x.address().unwrap_or("");
                let (mbox, host) = addr.split_once('@').unwrap_or((addr, ""));
                format!(
                    "({} NIL {} {})",
                    nstr(x.name().unwrap_or("")),
                    q(mbox),
                    q(host)
                )
            })
            .collect();
        if items.is_empty() {
            "NIL".to_string()
        } else {
            format!("({})", items.join(""))
        }
    };
    let from = addrs(m.from());
    let sender = if m.sender().is_some() {
        addrs(m.sender())
    } else {
        from.clone()
    };
    let reply_to = if m.reply_to().is_some() {
        addrs(m.reply_to())
    } else {
        from.clone()
    };
    let in_reply_to = m
        .in_reply_to()
        .as_text()
        .map(|s| q(&format!("<{s}>")))
        .unwrap_or_else(|| "NIL".to_string());
    format!(
        "({} {} {from} {sender} {reply_to} {} {} {} {in_reply_to} {})",
        m.date()
            .map(|d| q(&d.to_rfc822()))
            .unwrap_or_else(|| "NIL".into()),
        nstr(m.subject().unwrap_or("")),
        addrs(m.to()),
        addrs(m.cc()),
        addrs(m.bcc()),
        m.message_id()
            .map(|s| q(&format!("<{s}>")))
            .unwrap_or_else(|| "NIL".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIXED: &[u8] = b"From: Ada <ada@example.org>\r\n\
Subject: report\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\
\r\n\
--b1\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
See attached.\r\n\
--b1\r\n\
Content-Type: application/pdf; name=\"r.pdf\"\r\n\
Content-Disposition: attachment; filename=\"r.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--b1\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
From: x@y.z\r\n\
Subject: inner\r\n\
\r\n\
inner body\r\n\
--b1--\r\n";

    #[test]
    fn single_part_structure_and_part_one() {
        let raw = b"Subject: hi\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n";
        let bs = body_structure(raw).unwrap();
        assert_eq!(
            bs,
            r#"("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 7 1 NIL NIL NIL)"#
        );
        assert_eq!(part(raw, &[1]).unwrap().body, b"hello\r\n");
        assert!(part(raw, &[2]).is_none());
    }

    #[test]
    fn multipart_structure() {
        let bs = body_structure(MIXED).unwrap();
        assert!(
            bs.starts_with(r#"(("text" "plain" ("charset" "utf-8") NIL NIL "7bit" "#),
            "{bs}"
        );
        assert!(
            bs.contains(r#"("application" "pdf" ("name" "r.pdf") NIL NIL "base64" "#),
            "{bs}"
        );
        assert!(
            bs.contains(r#"("attachment" ("filename" "r.pdf"))"#),
            "{bs}"
        );
        assert!(bs.contains(r#""message" "rfc822""#), "{bs}");
        assert!(bs.contains(r#""inner""#), "{bs}");
        assert!(bs.contains(r#" "mixed" ("boundary" "b1")"#), "{bs}");
    }

    #[test]
    fn parts_by_path() {
        assert_eq!(part(MIXED, &[1]).unwrap().body, b"See attached.");
        let pdf = part(MIXED, &[2]).unwrap();
        assert_eq!(pdf.body, b"JVBERi0xLjQK");
        assert!(String::from_utf8_lossy(&pdf.header).contains("application/pdf"));
        let inner = part(MIXED, &[3, 1]).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&inner.body).trim_end(),
            "inner body"
        );
        assert!(part(MIXED, &[4]).is_none());
    }

    #[test]
    fn base64_attached_message() {
        let raw = b"Subject: fwd\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\
--b\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n\
U3ViamVjdDogaW5uZXINCg0KaW5uZXIgYm9keQ0K\r\n--b--\r\n";
        let inner = part(raw, &[2, 1]).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&inner.body).trim_end(),
            "inner body"
        );
        let bs = body_structure(raw).unwrap();
        assert!(bs.contains(r#""inner""#), "{bs}");
    }
}
