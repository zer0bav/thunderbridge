//! IMAP syntax helpers: command tokens, sequence sets, quoting, mailbox-name encoding
//! and dates.

/// One token of a command's arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    Atom(String),
    Quoted(String),
    /// The n-th literal of the command (see [`literal_suffix`]).
    Literal(usize),
    Open,
    Close,
}

impl Tok {
    /// The token as an IMAP `astring` (atom, quoted string or literal).
    pub fn astring(&self, lits: &[Vec<u8>]) -> Option<String> {
        match self {
            Tok::Atom(s) | Tok::Quoted(s) => Some(s.clone()),
            Tok::Literal(i) => lits
                .get(*i)
                .map(|b| String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }

    pub fn atom_upper(&self) -> Option<String> {
        match self {
            Tok::Atom(s) => Some(s.to_ascii_uppercase()),
            _ => None,
        }
    }
}

/// Splits command arguments into tokens. `{n}` / `{n+}` markers become [`Tok::Literal`],
/// numbered in order of appearance.
pub fn lex(s: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut lit = 0;
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' => {
                chars.next();
            }
            '(' => {
                chars.next();
                out.push(Tok::Open);
            }
            ')' => {
                chars.next();
                out.push(Tok::Close);
            }
            '"' => {
                chars.next();
                let mut v = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                v.push(n);
                            }
                        }
                        '"' => break,
                        c => v.push(c),
                    }
                }
                out.push(Tok::Quoted(v));
            }
            '{' => {
                let mut v = String::new();
                for c in chars.by_ref() {
                    v.push(c);
                    if c == '}' {
                        break;
                    }
                }
                if literal_suffix(&v).is_some() {
                    out.push(Tok::Literal(lit));
                    lit += 1;
                } else {
                    out.push(Tok::Atom(v));
                }
            }
            _ => {
                let mut v = String::new();
                while let Some(&c) = chars.peek() {
                    if c == ' ' || c == '(' || c == ')' || c == '"' {
                        break;
                    }
                    // Brackets are part of an atom like BODY[HEADER.FIELDS (A B)].
                    if c == '[' {
                        for c in chars.by_ref() {
                            v.push(c);
                            if c == ']' {
                                break;
                            }
                        }
                        continue;
                    }
                    v.push(c);
                    chars.next();
                }
                out.push(Tok::Atom(v));
            }
        }
    }
    out
}

/// If a line ends with a literal marker `{n}` or `{n+}`, returns `(n, non_synchronizing)`.
pub fn literal_suffix(line: &str) -> Option<(usize, bool)> {
    let inner = line.strip_suffix('}')?;
    let start = inner.rfind('{')?;
    // A `{` inside a quoted string is not a literal.
    let mut quoted = false;
    let mut escaped = false;
    for c in inner[..start].chars() {
        match c {
            '\\' if quoted && !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => quoted = !quoted,
            _ => {}
        }
        escaped = false;
    }
    if quoted {
        return None;
    }
    let spec = &inner[start + 1..];
    let (num, plus) = match spec.strip_suffix('+') {
        Some(n) => (n, true),
        None => (spec, false),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((num.parse().ok()?, plus))
}

/// A parsed sequence set (`1:3,7,9:*`). `*` resolves against the largest number in use.
#[derive(Clone, Debug)]
pub struct SeqSet(Vec<(Option<u32>, Option<u32>)>);

impl SeqSet {
    pub fn parse(s: &str) -> Option<SeqSet> {
        let num = |p: &str| -> Option<Option<u32>> {
            if p == "*" {
                Some(None)
            } else {
                p.parse::<u32>().ok().filter(|&n| n > 0).map(Some)
            }
        };
        let mut v = Vec::new();
        for part in s.split(',') {
            match part.split_once(':') {
                Some((a, b)) => v.push((num(a)?, num(b)?)),
                None => {
                    let n = num(part)?;
                    v.push((n, n));
                }
            }
        }
        (!v.is_empty()).then_some(SeqSet(v))
    }

    pub fn contains(&self, n: u32, star: u32) -> bool {
        self.0.iter().any(|&(a, b)| {
            let (a, b) = (a.unwrap_or(star), b.unwrap_or(star));
            n >= a.min(b) && n <= a.max(b)
        })
    }
}

/// Formats numbers as a compact sequence set (`1:3,7`), in the given order.
pub fn format_set(nums: &[u32]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        let mut j = i;
        while j + 1 < nums.len() && nums[j + 1] == nums[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            nums[i].to_string()
        } else {
            format!("{}:{}", nums[i], nums[j])
        });
        i = j + 1;
    }
    out.join(",")
}

pub fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn nstr(s: &str) -> String {
    if s.is_empty() {
        "NIL".to_string()
    } else {
        q(s)
    }
}

/// Encodes a mailbox name in IMAP's modified UTF-7 (RFC 3501 §5.1.3).
pub fn mutf7_encode(s: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD;
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&b64.encode(bytes).replace('/', ","));
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            out.push(c);
            if c == '&' {
                out.push('-');
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Decodes a modified UTF-7 mailbox name; malformed input is returned as is.
pub fn mutf7_decode(s: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD;
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(end) = after.find('-') else {
            return s.to_string();
        };
        let enc = &after[..end];
        if enc.is_empty() {
            out.push('&');
        } else {
            let Ok(bytes) = b64.decode(enc.replace(',', "/")) else {
                return s.to_string();
            };
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            out.push_str(&String::from_utf16_lossy(&units));
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// IMAP INTERNALDATE (RFC 3501 `date-time`), e.g. `05-Mar-2026 14:07:09 +0000`.
pub fn internal_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days);
    let mon = MONTHS[(mo - 1) as usize];
    format!("{d:02}-{mon}-{y} {h:02}:{m:02}:{s:02} +0000")
}

pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// RFC 2822 date, e.g. `Thu, 05 Mar 2026 14:07:09 +0000`.
pub fn rfc2822_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days);
    let wd = ((days % 7 + 4) % 7 + 7) % 7;
    let wdn = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][wd as usize];
    let mon = MONTHS[(mo - 1) as usize];
    format!("{wdn}, {d:02} {mon} {y} {h:02}:{m:02}:{s:02} +0000")
}

/// An IMAP search date (`1-Feb-1994`) as days since the Unix epoch.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let d: i64 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let y: i64 = it.next()?.parse().ok()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as i64 + 1;
    if !(1..=31).contains(&d) || it.next().is_some() {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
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

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Splits a message into its header block (with the blank line) and its body.
pub fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len());
    raw.split_at(end)
}

/// The header fields of `header` whose names are (or with `not`, are not) in `names`,
/// followed by the blank line.
pub fn filter_header(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let text = String::from_utf8_lossy(header);
    let mut out = String::new();
    for field in crate::proton::events::header_fields(&text) {
        let name = field.split(':').next().unwrap_or("").trim();
        let listed = names.iter().any(|n| n.eq_ignore_ascii_case(name));
        if listed != not {
            out.push_str(&field);
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexing() {
        assert_eq!(
            lex(r#"user "pass \"word\"" (\Seen) {12+}"#),
            vec![
                Tok::Atom("user".into()),
                Tok::Quoted("pass \"word\"".into()),
                Tok::Open,
                Tok::Atom("\\Seen".into()),
                Tok::Close,
                Tok::Literal(0),
            ]
        );
        assert_eq!(
            lex("BODY.PEEK[HEADER.FIELDS (From To)] UID"),
            vec![
                Tok::Atom("BODY.PEEK[HEADER.FIELDS (From To)]".into()),
                Tok::Atom("UID".into())
            ]
        );
    }

    #[test]
    fn literal_markers() {
        assert_eq!(literal_suffix("a LOGIN {5}"), Some((5, false)));
        assert_eq!(literal_suffix("a APPEND x {120+}"), Some((120, true)));
        assert_eq!(literal_suffix("a NOOP"), None);
        assert_eq!(literal_suffix("a {x}"), None);
        assert_eq!(literal_suffix(r#"a SELECT "x {5}"#), None);
        assert_eq!(literal_suffix(r#"a SELECT "q\"" {5}"#), Some((5, false)));
    }

    #[test]
    fn sequence_sets() {
        let s = SeqSet::parse("1:3,7,9:*").unwrap();
        assert!(s.contains(2, 20) && s.contains(7, 20) && s.contains(15, 20));
        assert!(!s.contains(5, 20));
        assert!(SeqSet::parse("*").unwrap().contains(4, 4));
        assert!(SeqSet::parse("0").is_none());
        assert!(SeqSet::parse("junk").is_none());
        assert_eq!(format_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
    }

    #[test]
    fn modified_utf7() {
        for name in ["INBOX", "İş/Önemli", "Tom & Jerry", "日本語", "a😀b"] {
            assert_eq!(mutf7_decode(&mutf7_encode(name)), name);
        }
        assert_eq!(mutf7_encode("Tom & Jerry"), "Tom &- Jerry");
        assert_eq!(mutf7_encode("日本語"), "&ZeVnLIqe-");
        assert_eq!(mutf7_decode("&ZeVnLIqe-"), "日本語");
    }

    #[test]
    fn dates() {
        // 2024-02-29 13:05:09 UTC (leap day)
        let t = 1_709_211_909;
        assert_eq!(rfc2822_date(t), "Thu, 29 Feb 2024 13:05:09 +0000");
        assert_eq!(internal_date(t), "29-Feb-2024 13:05:09 +0000");
        assert_eq!(rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(parse_date("29-Feb-2024"), Some(t / 86400));
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert!(parse_date("31-Foo-2024").is_none());
    }

    #[test]
    fn quoting() {
        assert_eq!(q(r#"say "hi" \o/"#), r#""say \"hi\" \\o/""#);
        assert_eq!(nstr(""), "NIL");
    }

    #[test]
    fn header_filtering() {
        let h = b"From: a\r\nSubject: x\r\n y\r\nTo: b\r\n\r\n";
        let names = vec!["subject".to_string(), "TO".to_string()];
        assert_eq!(
            filter_header(h, &names, false),
            b"Subject: x\r\n y\r\nTo: b\r\n\r\n"
        );
        assert_eq!(filter_header(h, &names, true), b"From: a\r\n\r\n");
    }
}
