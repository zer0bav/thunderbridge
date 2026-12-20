//! Proton write endpoints used by IMAP (labels, deletion, import) and the event stream.
//!
//! The paths are collected in [`path`] so a change on Proton's side is a one-line fix.

use serde::{Deserialize, Serialize};

use super::client::{ApiError, Client};
use super::messages::Message;

/// API paths, relative to `API_BASE`.
pub mod path {
    pub const LABEL: &str = "/mail/v4/messages/label";
    pub const UNLABEL: &str = "/mail/v4/messages/unlabel";
    pub const DELETE: &str = "/mail/v4/messages/delete";
    pub const IMPORT: &str = "/mail/v4/messages/import";
    pub const EVENTS: &str = "/core/v4/events";
    /// `GET {ATTACHMENTS}/{id}` downloads the data packet; `POST` uploads one.
    pub const ATTACHMENTS: &str = "/mail/v4/attachments";
}

/// Proton accepts at most this many message IDs per bulk call.
const CHUNK: usize = 150;

/// `Action` of a message event.
pub mod action {
    pub const DELETE: i32 = 0;
}

#[derive(Debug, Deserialize)]
pub struct MessageEvent {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Action")]
    pub action: i32,
    /// Raw, because older API versions send only the changed fields of an update.
    #[serde(rename = "Message", default)]
    pub message: Option<serde_json::Value>,
}

impl MessageEvent {
    /// The event's metadata if it is complete (it has the message's ID, time and label
    /// list); `None` for a partial update.
    pub fn full_metadata(&self) -> Option<Message> {
        let v = self.message.as_ref()?;
        if v.get("Time").is_none() || v.get("LabelIDs").is_none() {
            return None;
        }
        serde_json::from_value::<Message>(v.clone())
            .ok()
            .filter(|m| !m.id.is_empty())
    }
}

#[derive(Debug, Deserialize)]
pub struct Event {
    #[serde(rename = "EventID")]
    pub event_id: String,
    /// Non-zero: more events are waiting, poll again right away.
    #[serde(rename = "More", default)]
    pub more: i32,
    /// Non-zero: the client must resynchronize from scratch.
    #[serde(rename = "Refresh", default)]
    pub refresh: i32,
    #[serde(rename = "Messages", default)]
    pub messages: Vec<MessageEvent>,
}

#[derive(Serialize)]
struct LabelReq<'a> {
    #[serde(rename = "LabelID")]
    label_id: &'a str,
    #[serde(rename = "IDs")]
    ids: &'a [String],
}

#[derive(Serialize)]
struct IdsReq<'a> {
    #[serde(rename = "IDs")]
    ids: &'a [String],
}

impl Client {
    pub async fn label_messages(&self, ids: &[String], label: &str) -> Result<(), ApiError> {
        for chunk in ids.chunks(CHUNK) {
            let req = LabelReq {
                label_id: label,
                ids: chunk,
            };
            let _: serde_json::Value = self.put_json(path::LABEL, &req).await?;
        }
        Ok(())
    }

    pub async fn unlabel_messages(&self, ids: &[String], label: &str) -> Result<(), ApiError> {
        for chunk in ids.chunks(CHUNK) {
            let req = LabelReq {
                label_id: label,
                ids: chunk,
            };
            let _: serde_json::Value = self.put_json(path::UNLABEL, &req).await?;
        }
        Ok(())
    }

    pub async fn delete_messages(&self, ids: &[String]) -> Result<(), ApiError> {
        for chunk in ids.chunks(CHUNK) {
            let _: serde_json::Value = self.put_json(path::DELETE, &IdsReq { ids: chunk }).await?;
        }
        Ok(())
    }

    /// The ID of the newest event, to start polling from.
    pub async fn latest_event_id(&self) -> Result<String, ApiError> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "EventID")]
            event_id: String,
        }
        let r: R = self.get_json(&format!("{}/latest", path::EVENTS)).await?;
        Ok(r.event_id)
    }

    /// The events after `id`.
    pub async fn events_since(&self, id: &str) -> Result<Event, ApiError> {
        self.get_json(&format!("{}/{id}", path::EVENTS)).await
    }

    /// Imports one message, already encrypted to the address key, and returns its ID.
    pub async fn import_message(
        &self,
        address_id: &str,
        label: &str,
        unread: bool,
        flags: i64,
        encrypted: Vec<u8>,
    ) -> Result<String, ApiError> {
        use reqwest::multipart::{Form, Part};
        let metadata = serde_json::json!({
            "0": {
                "AddressID": address_id,
                "LabelIDs": [label],
                "Unread": unread as i32,
                "Flags": flags,
            }
        })
        .to_string();
        let form = || {
            Form::new()
                .part(
                    "Metadata",
                    Part::text(metadata.clone())
                        .mime_str("application/json")
                        .expect("static mime type"),
                )
                .part(
                    "0",
                    Part::bytes(encrypted.clone())
                        .file_name("0.eml")
                        .mime_str("message/rfc822")
                        .expect("static mime type"),
                )
        };
        let v: serde_json::Value = self.post_multipart(path::IMPORT, form).await?;
        let resp = &v["Responses"][0]["Response"];
        match resp["MessageID"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => Err(ApiError::Api {
                code: resp["Code"].as_i64().unwrap_or(0),
                message: resp["Error"]
                    .as_str()
                    .unwrap_or("import failed")
                    .to_string(),
            }),
        }
    }
}

/// Wraps a plaintext RFC 822 message as PGP/MIME (RFC 3156), encrypted with `encrypt`.
/// The top-level headers stay in the clear, as in any PGP/MIME message; the MIME entity
/// (content headers and body) is encrypted.
pub fn pgp_mime(
    raw: &[u8],
    encrypt: impl FnOnce(&[u8]) -> anyhow::Result<String>,
) -> anyhow::Result<Vec<u8>> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p + 2, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p + 1, p + 2))
        })
        .unwrap_or((raw.len(), raw.len()));
    let header = String::from_utf8_lossy(&raw[..split.0]);
    let body = &raw[split.1..];

    let mut outer = String::new();
    let mut entity = String::new();
    for field in header_fields(&header) {
        let name = field
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if name.starts_with("content-") {
            entity.push_str(&field);
        } else if name != "mime-version" {
            outer.push_str(&field);
        }
    }
    if entity.is_empty() {
        entity.push_str("Content-Type: text/plain; charset=us-ascii\r\n");
    }
    let mut inner = entity.into_bytes();
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(body);
    let armored = encrypt(&inner)?;

    let boundary = format!("tb-{:016x}", rand::random::<u64>());
    let mut out = outer;
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str(&format!(
        "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n"
    ));
    out.push_str(&format!(
        "--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n"
    ));
    out.push_str(&format!(
        "--{boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{armored}\r\n--{boundary}--\r\n"
    ));
    Ok(out.into_bytes())
}

/// Splits a header block into fields, each with its continuation lines and a final CRLF.
pub fn header_fields(header: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in header.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t'])
            && let Some(last) = out.last_mut()
        {
            last.push_str(line);
            last.push_str("\r\n");
            continue;
        }
        out.push(format!("{line}\r\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_continuation_lines() {
        let f = header_fields("Subject: a\r\n b\r\nFrom: x\r\n");
        assert_eq!(f, vec!["Subject: a\r\n b\r\n", "From: x\r\n"]);
    }

    #[test]
    fn pgp_mime_keeps_outer_headers_and_encrypts_the_entity() {
        let raw = b"From: a@b\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n";
        let mut seen = Vec::new();
        let out = pgp_mime(raw, |inner| {
            seen = inner.to_vec();
            Ok("-----BEGIN PGP MESSAGE-----".to_string())
        })
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.starts_with("From: a@b\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"),
            "{out}"
        );
        assert!(out.contains("multipart/encrypted"), "{out}");
        assert_eq!(seen, b"Content-Type: text/plain\r\n\r\nbody\r\n");
    }
}
