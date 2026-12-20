//! Attachment download and upload.

use reqwest::multipart::{Form, Part};
use serde::Deserialize;

use super::client::{ApiError, Client};
use super::crypto::SealedAttachment;
use super::events::path;

/// What an uploaded attachment needs besides its encrypted data.
pub struct NewAttachment<'a> {
    pub message_id: &'a str,
    pub filename: &'a str,
    pub mime_type: &'a str,
    /// `attachment` or `inline`.
    pub disposition: &'a str,
    pub content_id: Option<&'a str>,
}

impl Client {
    /// Downloads an attachment's data packet (still encrypted).
    pub async fn attachment_data(&self, id: &str) -> Result<Vec<u8>, ApiError> {
        self.get_bytes(&format!("{}/{id}", path::ATTACHMENTS)).await
    }

    /// Uploads an encrypted attachment to a draft and returns the attachment's ID.
    pub async fn upload_attachment(
        &self,
        att: &NewAttachment<'_>,
        sealed: &SealedAttachment,
    ) -> Result<String, ApiError> {
        #[derive(Deserialize)]
        struct R {
            #[serde(rename = "Attachment")]
            attachment: Id,
        }
        #[derive(Deserialize)]
        struct Id {
            #[serde(rename = "ID")]
            id: String,
        }
        let blob = |name: &str, data: &[u8]| {
            Part::bytes(data.to_vec())
                .file_name(name.to_string())
                .mime_str("application/octet-stream")
                .expect("static mime type")
        };
        let form = || {
            let mut f = Form::new()
                .text("Filename", att.filename.to_string())
                .text("MessageID", att.message_id.to_string())
                .text("MIMEType", att.mime_type.to_string())
                .text("Disposition", att.disposition.to_string())
                .part("KeyPackets", blob("blob", &sealed.key_packets))
                .part("DataPacket", blob("blob", &sealed.data_packet))
                .part("Signature", blob("blob", &sealed.signature));
            if let Some(cid) = att.content_id {
                f = f.text("ContentID", cid.to_string());
            }
            f
        };
        let r: R = self.post_multipart(path::ATTACHMENTS, form).await?;
        Ok(r.attachment.id)
    }
}
