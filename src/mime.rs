//! Building and taking apart MIME messages.
//!
//! Proton stores a message as its original header block, one decrypted body (HTML or plain
//! text) and separately encrypted attachments. [`assemble`] turns that back into the
//! RFC 822 message a mail client expects. [`attachments_of`] and [`body_of`] go the other
//! way, for outgoing mail.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mail_parser::{MessagePart, MimeHeaders, PartType};

use crate::backend::{Attachment, Message, MessageAddress};

/// Rebuilds a message from its header, decrypted body and attachment data.
///
/// The content headers of the stored header block describe the original message (for
/// example `multipart/mixed` with a boundary that no longer exists), so they are replaced
/// by ones that match what is served.
pub fn assemble(m: &Message, atts: &[(Attachment, Vec<u8>)]) -> Vec<u8> {
    let header = if m.header.trim().is_empty() {
        synth_header(m)
    } else {
        crlf(m.header.trim_end())
    };
    let mut out = String::new();
    for f in crate::proton::events::header_fields(&header) {
        let name = f
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !name.starts_with("content-") && name != "mime-version" {
            out.push_str(&f);
        }
    }
    out.push_str("MIME-Version: 1.0\r\n");

    // PGP/MIME: the decrypted body is already a whole MIME entity with its own headers.
    if m.mime_type.starts_with("multipart/") {
        let mut v = out.into_bytes();
        v.extend_from_slice(crlf(&m.body).as_bytes());
        return v;
    }

    let mime = if m.mime_type.is_empty() {
        "text/html"
    } else {
        m.mime_type.as_str()
    };
    let body = crlf(&m.body);
    let enc = if body.is_ascii() { "7bit" } else { "8bit" };
    let body_headers =
        format!("Content-Type: {mime}; charset=utf-8\r\nContent-Transfer-Encoding: {enc}\r\n");

    if atts.is_empty() {
        out.push_str(&body_headers);
        out.push_str("\r\n");
        out.push_str(&body);
        return out.into_bytes();
    }

    // A boundary derived from the message ID, so rebuilding gives the same bytes.
    let boundary = format!("tb-{:016x}", fnv1a(m.id.as_bytes()));
    let _ = write!(
        out,
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{body_headers}\r\n{body}"
    );
    for (a, data) in atts {
        let mime = if a.mime_type.is_empty() {
            "application/octet-stream"
        } else {
            a.mime_type.as_str()
        };
        let name = param(&a.name);
        let disp = if a.is_inline() {
            "inline"
        } else {
            "attachment"
        };
        let _ = write!(
            out,
            "\r\n--{boundary}\r\nContent-Type: {mime}; name={name}\r\n\
             Content-Transfer-Encoding: base64\r\nContent-Disposition: {disp}; filename={name}\r\n"
        );
        if let Some(cid) = a.content_id() {
            let _ = write!(out, "Content-ID: <{cid}>\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&base64_lines(data));
    }
    let _ = write!(out, "\r\n--{boundary}--\r\n");
    out.into_bytes()
}

/// An upper bound for the size of [`assemble`]'s output, from listing metadata only.
///
/// Proton's `Size` counts the encrypted body and attachments but not the header block.
/// Clients use RFC822.SIZE to fetch large messages in chunks, and a size that is too small
/// can cut a message short, so this errs on the large side once attachments (served in
/// base64, a third larger) are involved.
pub fn size_hint(m: &Message) -> usize {
    let size = m.size.max(0) as usize;
    if m.num_attachments > 0 {
        size + size / 3 + 16 * 1024
    } else {
        size
    }
}

/// An attachment of an outgoing message.
pub struct OutAttachment {
    pub name: String,
    pub mime_type: String,
    pub inline: bool,
    pub content_id: Option<String>,
    pub data: Vec<u8>,
}

/// The message body to store: the HTML part if there is one, plain text otherwise.
/// (mail-parser's `body_html` would turn a plain text body into HTML.)
pub fn body_of(parsed: &mail_parser::Message) -> (String, &'static str) {
    let html = parsed
        .html_body
        .iter()
        .filter_map(|&i| parsed.part(i))
        .find_map(|p| match &p.body {
            PartType::Html(h) => Some(h.to_string()),
            _ => None,
        });
    match (html, parsed.body_text(0)) {
        (Some(h), _) => (h, "text/html"),
        (None, Some(t)) => (t.into_owned(), "text/plain"),
        (None, None) => (String::new(), "text/plain"),
    }
}

/// The attachments of a parsed message (inline images included), decoded.
pub fn attachments_of(parsed: &mail_parser::Message) -> Vec<OutAttachment> {
    parsed
        .attachments()
        .enumerate()
        .map(|(i, p)| {
            let mime_type = p
                .content_type()
                .map(|c| match c.subtype() {
                    Some(s) => format!("{}/{s}", c.ctype()),
                    None => c.ctype().to_string(),
                })
                .unwrap_or_else(|| "application/octet-stream".to_string())
                .to_ascii_lowercase();
            let name = p
                .attachment_name()
                .map(str::to_string)
                .unwrap_or_else(|| default_name(&mime_type, i));
            OutAttachment {
                name,
                inline: p
                    .content_disposition()
                    .is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline")),
                content_id: p
                    .content_id()
                    .map(|c| c.trim_matches(['<', '>']).to_string()),
                data: part_bytes(parsed, p),
                mime_type,
            }
        })
        .collect()
}

fn default_name(mime_type: &str, i: usize) -> String {
    let ext = match mime_type {
        "message/rfc822" => "eml",
        "text/plain" => "txt",
        "text/html" => "html",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "application/pdf" => "pdf",
        _ => "bin",
    };
    format!("attachment-{}.{ext}", i + 1)
}

/// A part's decoded content. An attached message is returned as its raw bytes.
fn part_bytes(msg: &mail_parser::Message, p: &MessagePart) -> Vec<u8> {
    match &p.body {
        PartType::Message(nested) => {
            let outer = msg.raw_message();
            let inner = nested.raw_message();
            // An attached message that was not transfer-encoded shares the outer buffer;
            // its bytes are this part's body.
            if outer.as_ptr_range().contains(&inner.as_ptr()) {
                outer
                    .get(p.offset_body as usize..p.offset_end as usize)
                    .unwrap_or_default()
                    .to_vec()
            } else {
                inner.to_vec()
            }
        }
        _ => p.contents().to_vec(),
    }
}

/// Header block for a message that has none stored (or a test message).
pub fn synth_header(m: &Message) -> String {
    let fmt = |a: &MessageAddress| {
        if a.name.is_empty() {
            a.address.clone()
        } else {
            format!("{} <{}>", a.name, a.address)
        }
    };
    let from = m.sender.as_ref().map(fmt).unwrap_or_default();
    let to = m.to_list.iter().map(fmt).collect::<Vec<_>>().join(", ");
    let mut h = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {}\r\nDate: {}",
        m.subject,
        crate::imap::rfc2822_date(m.time),
    );
    if let Some(id) = m.external_id.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(h, "\r\nMessage-ID: <{}>", id.trim_matches(['<', '>']));
    }
    h
}

/// Lone LF line endings become CRLF.
fn crlf(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 40);
    let mut prev = '\0';
    for c in s.chars() {
        if c == '\n' && prev != '\r' {
            out.push('\r');
        }
        out.push(c);
        prev = c;
    }
    out
}

fn base64_lines(data: &[u8]) -> String {
    let enc = B64.encode(data);
    let mut out = String::with_capacity(enc.len() + enc.len() / 38);
    for chunk in enc.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// A quoted MIME parameter value. Non-ASCII names are RFC 2047-encoded, which every
/// common client reads in `name` and `filename`.
fn param(v: &str) -> String {
    let v: String = v.chars().filter(|c| !c.is_control()).collect();
    if v.is_ascii() {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        format!("\"=?UTF-8?B?{}?=\"", B64.encode(v.as_bytes()))
    }
}

fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &x| {
        (h ^ x as u64).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(header: &str, body: &str, mime: &str) -> Message {
        Message {
            id: "m1".into(),
            header: header.into(),
            body: body.into(),
            mime_type: mime.into(),
            ..Default::default()
        }
    }

    #[test]
    fn content_headers_are_replaced() {
        let m = msg(
            "From: a@b.c\nSubject: hi\nContent-Type: multipart/mixed; boundary=\"old\"\nMIME-Version: 1.0",
            "<p>hé</p>\n",
            "text/html",
        );
        let raw = String::from_utf8(assemble(&m, &[])).unwrap();
        assert!(
            raw.starts_with("From: a@b.c\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"),
            "{raw}"
        );
        assert!(!raw.contains("old"), "{raw}");
        assert!(raw.contains("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>hé</p>\r\n"), "{raw}");
    }

    #[test]
    fn attachments_round_trip() {
        let m = msg(
            "From: a@b.c\r\nSubject: files",
            "see attached",
            "text/plain",
        );
        let pdf = Attachment {
            id: "a1".into(),
            name: "report ü.pdf".into(),
            mime_type: "application/pdf".into(),
            ..Default::default()
        };
        let img: Attachment = serde_json::from_str(
            r#"{"ID":"a2","Name":"logo.png","MIMEType":"image/png","Disposition":"inline","Headers":{"content-id":"<logo@x>"}}"#,
        )
        .unwrap();
        let atts = [(pdf, b"%PDF-1.4".to_vec()), (img, vec![0x89, b'P'])];
        let raw = assemble(&m, &atts);
        assert_eq!(raw, assemble(&m, &atts), "rebuilding gives the same bytes");

        let parsed = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.body_text(0).unwrap(), "see attached");
        let atts = attachments_of(&parsed);
        assert_eq!(atts.len(), 2, "{}", String::from_utf8_lossy(&raw));
        assert_eq!(atts[0].name, "report ü.pdf");
        assert_eq!(atts[0].data, b"%PDF-1.4");
        assert!(!atts[0].inline);
        assert_eq!(atts[1].content_id.as_deref(), Some("logo@x"));
        assert!(atts[1].inline);
        assert_eq!(atts[1].data, vec![0x89, b'P']);
        let bs = crate::imap::body_structure_of(&raw).unwrap();
        assert!(bs.contains(r#""application" "pdf""#), "{bs}");
        assert!(bs.contains(r#" "<logo@x>" "#), "{bs}");
        assert!(
            bs.ends_with(&format!(
                " \"mixed\" (\"boundary\" \"tb-{:016x}\") NIL NIL)",
                fnv1a(b"m1")
            )),
            "{bs}"
        );
    }

    #[test]
    fn pgp_mime_body_is_kept() {
        let m = msg(
            "Subject: s\r\nContent-Type: multipart/encrypted",
            "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nhi\r\n--x--\r\n",
            "multipart/mixed",
        );
        let raw = String::from_utf8(assemble(&m, &[])).unwrap();
        assert_eq!(
            raw,
            "Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nhi\r\n--x--\r\n"
        );
    }

    #[test]
    fn attached_message_bytes() {
        let raw = b"Subject: fwd\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nbelow\r\n\
--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\ninner body\r\n--b--\r\n";
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        let atts = attachments_of(&parsed);
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].mime_type, "message/rfc822");
        assert_eq!(atts[0].name, "attachment-1.eml");
        assert_eq!(atts[0].data, b"Subject: inner\r\n\r\ninner body");
    }

    #[test]
    fn plain_text_stays_plain() {
        let raw = b"Subject: s\r\nContent-Type: text/plain\r\n\r\nline one\r\n";
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        assert_eq!(body_of(&parsed), ("line one\r\n".to_string(), "text/plain"));
        let raw = b"Subject: s\r\nContent-Type: text/html\r\n\r\n<b>x</b>";
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        assert_eq!(body_of(&parsed), ("<b>x</b>".to_string(), "text/html"));
    }

    #[test]
    fn size_hint_covers_base64() {
        let mut m = msg("", "", "text/plain");
        m.size = 3000;
        assert_eq!(size_hint(&m), 3000);
        m.num_attachments = 1;
        assert!(size_hint(&m) >= 4000);
    }
}
