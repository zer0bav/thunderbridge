//! Outgoing mail: parse the MIME, create a Proton draft, upload its attachments, encrypt
//! the body with a session key, produce a PKESK (internal) or cleartext (external) key
//! packet per recipient for the body and each attachment, and send via
//! `POST /messages/{id}`.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use super::attachments::NewAttachment;
use super::client::{ApiError, Client};
use super::crypto::pkesk_for_recipient;
use crate::session::Session;

#[derive(Serialize)]
struct AddrRef {
    #[serde(rename = "Address")]
    address: String,
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Serialize)]
struct DraftMessage {
    #[serde(rename = "Subject")]
    subject: String,
    #[serde(rename = "Sender")]
    sender: AddrRef,
    #[serde(rename = "ToList")]
    to_list: Vec<AddrRef>,
    #[serde(rename = "CCList")]
    cc_list: Vec<AddrRef>,
    #[serde(rename = "BCCList")]
    bcc_list: Vec<AddrRef>,
    #[serde(rename = "Body")]
    body: String,
    #[serde(rename = "MIMEType")]
    mime_type: String,
    #[serde(rename = "AddressID")]
    address_id: String,
    #[serde(rename = "Unread")]
    unread: i32,
}

#[derive(Serialize)]
struct CreateDraftReq {
    #[serde(rename = "Message")]
    message: DraftMessage,
}

#[derive(Deserialize)]
struct DraftResp {
    #[serde(rename = "Message")]
    message: MsgId,
}
#[derive(Deserialize)]
struct MsgId {
    #[serde(rename = "ID")]
    id: String,
}

#[derive(Deserialize)]
struct PubKeysResp {
    #[serde(rename = "RecipientType", default)]
    recipient_type: i32,
    #[serde(rename = "Keys", default)]
    keys: Vec<PubKey>,
}
#[derive(Deserialize)]
struct PubKey {
    #[serde(rename = "PublicKey", default)]
    public_key: String,
}

#[derive(Serialize)]
struct AddressPkg {
    #[serde(rename = "Type")]
    typ: i32,
    #[serde(rename = "BodyKeyPacket", skip_serializing_if = "Option::is_none")]
    body_key_packet: Option<String>,
    #[serde(rename = "Signature")]
    signature: i32,
    /// Attachment ID → the attachment's session key as a PKESK to this recipient.
    #[serde(
        rename = "AttachmentKeyPackets",
        skip_serializing_if = "HashMap::is_empty"
    )]
    attachment_key_packets: HashMap<String, String>,
}
#[derive(Serialize)]
struct PackedKey {
    #[serde(rename = "Algorithm")]
    algorithm: String,
    #[serde(rename = "Key")]
    key: String,
}
#[derive(Serialize)]
struct PackageSet {
    #[serde(rename = "Type")]
    typ: i32,
    #[serde(rename = "Addresses")]
    addresses: HashMap<String, AddressPkg>,
    #[serde(rename = "MIMEType")]
    mime_type: String,
    #[serde(rename = "Body")]
    body: String,
    #[serde(rename = "BodyKey", skip_serializing_if = "Option::is_none")]
    body_key: Option<PackedKey>,
    /// For cleartext recipients: attachment ID → session key in the clear.
    #[serde(rename = "AttachmentKeys", skip_serializing_if = "HashMap::is_empty")]
    attachment_keys: HashMap<String, PackedKey>,
}
#[derive(Serialize)]
struct SendReq {
    #[serde(rename = "Packages")]
    packages: Vec<PackageSet>,
}

impl Client {
    async fn get_public_keys(&self, email: &str) -> Result<PubKeysResp, ApiError> {
        let enc: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
        self.get_json(&format!("/keys?Email={enc}")).await
    }
    async fn create_draft(&self, req: &CreateDraftReq) -> Result<String, ApiError> {
        let r: DraftResp = self.post_json("/messages", req, None).await?;
        Ok(r.message.id)
    }
    async fn send_message(&self, id: &str, req: &SendReq) -> Result<(), ApiError> {
        let _: serde_json::Value = self
            .post_json(&format!("/messages/{id}"), req, None)
            .await?;
        Ok(())
    }
}

/// Sends the raw RFC822 outgoing message through Proton. `envelope_rcpts` = the
/// recipients from the SMTP RCPT TO envelope (delivery goes to these).
pub async fn send_mail(
    session: &Session,
    raw: &[u8],
    envelope_rcpts: &[String],
) -> anyhow::Result<()> {
    let parsed = mail_parser::MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow::anyhow!("could not parse MIME"))?;

    let subject = parsed.subject().unwrap_or("").to_string();
    let attachments = crate::mime::attachments_of(&parsed);
    // Internal: the HTML part if there is one. External (ClearScheme) REQUIRES text/plain
    // on Proton (mail-parser derives one from HTML-only messages).
    let (body, mime_type) = crate::mime::body_of(&parsed);
    let mime_type = mime_type.to_string();
    let external_body = parsed
        .body_text(0)
        .map(|t| t.into_owned())
        .unwrap_or_else(|| body.clone());

    // Sender address (the first address).
    let addr = session
        .addresses
        .first()
        .ok_or_else(|| anyhow::anyhow!("no sender address"))?;

    let to_list = header_addrs(parsed.to());
    let cc_list = header_addrs(parsed.cc());
    // Envelope recipients missing from To and Cc are Bcc recipients (clients drop the Bcc
    // header before sending).
    let bcc_list: Vec<AddrRef> = envelope_rcpts
        .iter()
        .filter(|r| {
            !to_list
                .iter()
                .chain(&cc_list)
                .any(|a| a.address.eq_ignore_ascii_case(r))
        })
        .map(|r| AddrRef {
            address: r.clone(),
            name: String::new(),
        })
        .collect();

    // 1) Draft (body encrypted to self).
    let enc_body = session.keyring.encrypt_to_self(&body)?;
    let draft = CreateDraftReq {
        message: DraftMessage {
            subject: subject.clone(),
            sender: AddrRef {
                address: addr.email.clone(),
                name: addr.display_name.clone(),
            },
            to_list,
            cc_list,
            bcc_list,
            body: enc_body,
            mime_type: mime_type.clone(),
            address_id: addr.id.clone(),
            unread: 0,
        },
    };
    let draft_id = session.client.create_draft(&draft).await?;
    // Attachment ID → session key.
    let att_keys = upload_attachments(session, &draft_id, &attachments).await?;

    // 2) Split recipients into internal (Proton, has a PGP key) / external (cleartext).
    let mut internal: Vec<(String, String)> = Vec::new(); // (email, armored pubkey)
    let mut external: Vec<String> = Vec::new();
    for rcpt in envelope_rcpts {
        match session.client.get_public_keys(rcpt).await {
            Ok(p) if p.recipient_type == 1 => {
                match p.keys.into_iter().find(|k| !k.public_key.is_empty()) {
                    Some(k) => internal.push((rcpt.clone(), k.public_key)),
                    None => external.push(rcpt.clone()),
                }
            }
            _ => external.push(rcpt.clone()),
        }
    }

    // 3) Packages: internal = encrypted+signed SEIPD + PKESK; external = signed cleartext.
    let mut packages: Vec<PackageSet> = Vec::new();

    if !internal.is_empty() {
        let (body_b64, sk) = session.keyring.seal_body(&body)?;
        let mut addrs: HashMap<String, AddressPkg> = HashMap::new();
        for (email, pubkey) in &internal {
            let pkesk = pkesk_for_recipient(&sk, pubkey)?;
            let mut attachment_key_packets = HashMap::new();
            for (id, ask) in &att_keys {
                attachment_key_packets.insert(id.clone(), pkesk_for_recipient(ask, pubkey)?);
            }
            addrs.insert(
                email.clone(),
                AddressPkg {
                    typ: 1,
                    body_key_packet: Some(pkesk),
                    signature: 1,
                    attachment_key_packets,
                },
            );
        }
        packages.push(PackageSet {
            typ: 1,
            addresses: addrs,
            mime_type: mime_type.clone(),
            body: body_b64,
            body_key: None,
            attachment_keys: HashMap::new(),
        });
    }

    if !external.is_empty() {
        // ClearScheme: signed+encrypted body (text/plain) + session key IN THE CLEAR (BodyKey).
        let (body_b64, sk) = session.keyring.seal_body(&external_body)?;
        let mut addrs: HashMap<String, AddressPkg> = HashMap::new();
        for email in &external {
            addrs.insert(
                email.clone(),
                AddressPkg {
                    typ: 4,
                    body_key_packet: None,
                    signature: 1,
                    attachment_key_packets: HashMap::new(),
                },
            );
        }
        packages.push(PackageSet {
            typ: 4,
            addresses: addrs,
            mime_type: "text/plain".to_string(),
            body: body_b64,
            body_key: Some(PackedKey {
                algorithm: "aes256".to_string(),
                key: B64.encode(&sk),
            }),
            attachment_keys: att_keys
                .iter()
                .map(|(id, ask)| {
                    (
                        id.clone(),
                        PackedKey {
                            algorithm: "aes256".to_string(),
                            key: B64.encode(ask),
                        },
                    )
                })
                .collect(),
        });
    }

    session
        .client
        .send_message(&draft_id, &SendReq { packages })
        .await?;
    Ok(())
}

/// Saves a raw RFC 822 message as a Proton draft (what a mail client APPENDs to Drafts)
/// and returns the draft's message ID.
pub async fn save_draft(session: &Session, raw: &[u8]) -> anyhow::Result<String> {
    let parsed = mail_parser::MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow::anyhow!("could not parse MIME"))?;
    let (body, mime_type) = crate::mime::body_of(&parsed);
    let addr = session
        .addresses
        .first()
        .ok_or_else(|| anyhow::anyhow!("no sender address"))?;
    let draft = CreateDraftReq {
        message: DraftMessage {
            subject: parsed.subject().unwrap_or("").to_string(),
            sender: AddrRef {
                address: addr.email.clone(),
                name: addr.display_name.clone(),
            },
            to_list: header_addrs(parsed.to()),
            cc_list: header_addrs(parsed.cc()),
            bcc_list: header_addrs(parsed.bcc()),
            body: session.keyring.encrypt_to_self(&body)?,
            mime_type: mime_type.to_string(),
            address_id: addr.id.clone(),
            unread: 0,
        },
    };
    let id = session.client.create_draft(&draft).await?;
    upload_attachments(session, &id, &crate::mime::attachments_of(&parsed)).await?;
    Ok(id)
}

/// Encrypts and uploads attachments to a draft. Returns each attachment's ID with its
/// session key, which the send packages hand to the recipients.
async fn upload_attachments(
    session: &Session,
    draft_id: &str,
    atts: &[crate::mime::OutAttachment],
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::with_capacity(atts.len());
    for a in atts {
        let sealed = session.keyring.seal_attachment(&a.name, &a.data)?;
        let meta = NewAttachment {
            message_id: draft_id,
            filename: &a.name,
            mime_type: &a.mime_type,
            disposition: if a.inline { "inline" } else { "attachment" },
            content_id: a.content_id.as_deref(),
        };
        let id = session.client.upload_attachment(&meta, &sealed).await?;
        out.push((id, sealed.session_key));
    }
    Ok(out)
}

fn header_addrs(addr: Option<&mail_parser::Address>) -> Vec<AddrRef> {
    let Some(a) = addr else {
        return Vec::new();
    };
    a.iter()
        .filter_map(|x| {
            x.address().map(|em| AddrRef {
                address: em.to_string(),
                name: x.name().unwrap_or("").to_string(),
            })
        })
        .collect()
}
