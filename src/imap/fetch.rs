//! FETCH data items (RFC 3501 §6.4.5): parsing the item list and cutting the requested
//! section out of a message.

use super::proto::{Tok, filter_header, lex, split_message};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Section {
    /// The whole message (`BODY[]`).
    Full,
    Header,
    HeaderFields {
        names: Vec<String>,
        not: bool,
    },
    Text,
    /// A MIME part by its path (`1`, `2.1`).
    Part(Vec<u32>),
    /// A part's MIME header (`1.MIME`).
    PartMime(Vec<u32>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Uid,
    Flags,
    InternalDate,
    Size,
    Envelope,
    BodyStructure,
    /// `BODY[...]`, `BODY.PEEK[...]`, `RFC822`, `RFC822.HEADER`, `RFC822.TEXT`.
    Body {
        section: Section,
        /// `<origin.count>`.
        partial: Option<(usize, Option<usize>)>,
        /// Sets `\Seen` (everything but BODY.PEEK and RFC822.HEADER).
        sets_seen: bool,
        /// The name the response uses, e.g. `BODY[HEADER.FIELDS (FROM)]` or `RFC822`.
        label: String,
    },
}

impl Item {
    pub fn needs_message(&self) -> bool {
        matches!(self, Item::Body { .. })
    }
}

/// Parses a FETCH item list: a single item, a parenthesized list, or a macro.
pub fn parse_items(s: &str) -> Result<Vec<Item>, String> {
    let toks = lex(s);
    let atoms: Vec<String> = toks
        .iter()
        .filter_map(|t| match t {
            Tok::Atom(a) => Some(a.clone()),
            Tok::Open | Tok::Close => None,
            _ => Some(String::new()),
        })
        .collect();
    let mut items = Vec::new();
    for a in atoms {
        let up = a.to_ascii_uppercase();
        match up.as_str() {
            "ALL" => items.extend([Item::Flags, Item::InternalDate, Item::Size, Item::Envelope]),
            "FAST" => items.extend([Item::Flags, Item::InternalDate, Item::Size]),
            "FULL" => items.extend([
                Item::Flags,
                Item::InternalDate,
                Item::Size,
                Item::Envelope,
                Item::BodyStructure,
            ]),
            "UID" => items.push(Item::Uid),
            "FLAGS" => items.push(Item::Flags),
            "INTERNALDATE" => items.push(Item::InternalDate),
            "RFC822.SIZE" => items.push(Item::Size),
            "ENVELOPE" => items.push(Item::Envelope),
            "BODYSTRUCTURE" | "BODY" => items.push(Item::BodyStructure),
            "RFC822" => items.push(body(Section::Full, None, true, "RFC822")),
            "RFC822.HEADER" => items.push(body(Section::Header, None, false, "RFC822.HEADER")),
            "RFC822.TEXT" => items.push(body(Section::Text, None, true, "RFC822.TEXT")),
            _ => items.push(parse_body(&a)?),
        }
    }
    if items.is_empty() {
        return Err("empty FETCH item list".into());
    }
    Ok(items)
}

fn body(
    section: Section,
    partial: Option<(usize, Option<usize>)>,
    sets_seen: bool,
    label: &str,
) -> Item {
    Item::Body {
        section,
        partial,
        sets_seen,
        label: label.to_string(),
    }
}

/// Parses `BODY[section]<partial>` and `BODY.PEEK[...]`.
fn parse_body(a: &str) -> Result<Item, String> {
    let up = a.to_ascii_uppercase();
    let (peek, rest) = if let Some(r) = up.strip_prefix("BODY.PEEK[") {
        (true, r)
    } else if let Some(r) = up.strip_prefix("BODY[") {
        (false, r)
    } else {
        return Err(format!("unknown FETCH item {a}"));
    };
    let close = rest.find(']').ok_or("missing ]")?;
    let spec = &rest[..close];
    let tail = &rest[close + 1..];

    let partial = if tail.is_empty() {
        None
    } else {
        let inner = tail
            .strip_prefix('<')
            .and_then(|t| t.strip_suffix('>'))
            .ok_or("bad partial")?;
        let (o, n) = match inner.split_once('.') {
            Some((o, n)) => (o, Some(n.parse::<usize>().map_err(|_| "bad partial")?)),
            None => (inner, None),
        };
        Some((o.parse::<usize>().map_err(|_| "bad partial")?, n))
    };

    // The section text keeps the client's spelling of field names in the response.
    let orig_spec = &a[a.find('[').unwrap() + 1..][..close];
    let section = parse_section(spec, orig_spec)?;
    let mut label = format!("BODY[{spec}]");
    if let Some((o, _)) = partial {
        label.push_str(&format!("<{o}>"));
    }
    Ok(body(section, partial, !peek, &label))
}

fn parse_section(spec: &str, orig: &str) -> Result<Section, String> {
    if spec.is_empty() {
        return Ok(Section::Full);
    }
    let mut path = Vec::new();
    let mut rest = spec;
    while let Some((num, after)) = split_num(rest) {
        path.push(num);
        rest = after;
    }
    let names = |list: &str| -> Vec<String> {
        lex(list)
            .iter()
            .filter_map(|t| t.astring(&[]))
            .filter(|s| !s.is_empty())
            .collect()
    };
    let orig_rest = &orig[orig.len() - rest.len()..];
    match rest {
        "" if !path.is_empty() => Ok(Section::Part(path)),
        "MIME" if !path.is_empty() => Ok(Section::PartMime(path)),
        "HEADER" if path.is_empty() => Ok(Section::Header),
        "TEXT" if path.is_empty() => Ok(Section::Text),
        r if path.is_empty() && r.starts_with("HEADER.FIELDS.NOT") => Ok(Section::HeaderFields {
            names: names(&orig_rest["HEADER.FIELDS.NOT".len()..]),
            not: true,
        }),
        r if path.is_empty() && r.starts_with("HEADER.FIELDS") => Ok(Section::HeaderFields {
            names: names(&orig_rest["HEADER.FIELDS".len()..]),
            not: false,
        }),
        _ => Err(format!("unsupported section {spec}")),
    }
}

/// Splits a leading part number (`2.` or a final `2`) off a section spec.
fn split_num(s: &str) -> Option<(u32, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let n = s[..end].parse().ok()?;
    let rest = &s[end..];
    match rest.strip_prefix('.') {
        Some(r) => Some((n, r)),
        None if rest.is_empty() => Some((n, rest)),
        None => None,
    }
}

/// The bytes of `section` in `raw`, cut to `partial`.
pub fn extract(raw: &[u8], section: &Section, partial: Option<(usize, Option<usize>)>) -> Vec<u8> {
    let (header, body) = split_message(raw);
    let data: Vec<u8> = match section {
        Section::Full => raw.to_vec(),
        Section::Header => header.to_vec(),
        Section::HeaderFields { names, not } => filter_header(header, names, *not),
        Section::Text => body.to_vec(),
        Section::Part(path) => super::mime::part(raw, path)
            .map(|p| p.body)
            .unwrap_or_default(),
        Section::PartMime(path) => super::mime::part(raw, path)
            .map(|p| p.header)
            .unwrap_or_default(),
    };
    match partial {
        None => data,
        Some((o, n)) => {
            let start = o.min(data.len());
            let end = n.map(|n| (start + n).min(data.len())).unwrap_or(data.len());
            data[start..end].to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_and_macros() {
        assert_eq!(parse_items("FLAGS").unwrap(), vec![Item::Flags]);
        assert_eq!(
            parse_items("(UID FLAGS)").unwrap(),
            vec![Item::Uid, Item::Flags]
        );
        assert_eq!(parse_items("FAST").unwrap().len(), 3);
        assert!(parse_items("(FROB)").is_err());
    }

    #[test]
    fn body_sections() {
        let items =
            parse_items("(UID BODY.PEEK[HEADER.FIELDS (From Subject)] BODY[]<0.100>)").unwrap();
        assert_eq!(
            items[1],
            Item::Body {
                section: Section::HeaderFields {
                    names: vec!["From".into(), "Subject".into()],
                    not: false
                },
                partial: None,
                sets_seen: false,
                label: "BODY[HEADER.FIELDS (FROM SUBJECT)]".into(),
            }
        );
        assert_eq!(
            items[2],
            Item::Body {
                section: Section::Full,
                partial: Some((0, Some(100))),
                sets_seen: true,
                label: "BODY[]<0>".into(),
            }
        );
        let items = parse_items("(BODY.PEEK[1] BODY[2.MIME] BODY[TEXT] RFC822.HEADER)").unwrap();
        assert!(matches!(&items[0], Item::Body { section: Section::Part(p), .. } if p == &vec![1]));
        assert!(
            matches!(&items[1], Item::Body { section: Section::PartMime(p), .. } if p == &vec![2])
        );
        assert!(matches!(
            &items[2],
            Item::Body {
                section: Section::Text,
                sets_seen: true,
                ..
            }
        ));
        assert!(matches!(
            &items[3],
            Item::Body {
                section: Section::Header,
                sets_seen: false,
                ..
            }
        ));
        assert!(parse_items("BODY[HEADER.FIELDS.NOT (X-A)]").is_ok());
        assert!(parse_items("BODY[1.FOO]").is_err());
    }

    #[test]
    fn extracting() {
        let raw = b"From: a\r\nSubject: s\r\n\r\nhello world";
        assert_eq!(extract(raw, &Section::Text, None), b"hello world");
        assert_eq!(extract(raw, &Section::Full, Some((0, Some(4)))), b"From");
        assert_eq!(extract(raw, &Section::Text, Some((6, None))), b"world");
        assert_eq!(extract(raw, &Section::Text, Some((99, Some(3)))), b"");
        let f = Section::HeaderFields {
            names: vec!["subject".into()],
            not: false,
        };
        assert_eq!(extract(raw, &f, None), b"Subject: s\r\n\r\n");
        assert_eq!(extract(raw, &Section::Part(vec![1]), None), b"hello world");
    }
}
