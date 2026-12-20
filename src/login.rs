//! QR-code login flow helpers.
//!
//! The Zalo web client authenticates a new session by requesting a QR code,
//! which the user scans in the mobile app; the client then polls for the
//! resulting session cookies and the `zpw_enk` decrypt key plus the websocket
//! endpoint list. See `SPEC.md` for the endpoint and field names.

use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::error::Result;

/// Known auth/login endpoints (paths), joined to the auth domain at runtime.
pub mod endpoints {
    pub const REQ_QR: &str = "/api/login/reqqr";
    pub const GET_LOGIN_INFO: &str = "/api/login/getLoginInfo";
    pub const GET_SERVER_INFO: &str = "/api/login/getServerInfo";
    pub const LOGOUT: &str = "/api/login/logOut";
}

/// A QR challenge returned by the server.
#[derive(Debug, Clone, Deserialize)]
pub struct QrChallenge {
    /// The QR code image URL or data payload the user scans.
    #[serde(default)]
    pub image: String,
    /// The opaque code the client polls on.
    #[serde(default, alias = "qr_code", alias = "code")]
    pub token: String,
}

/// The session material produced by a successful login.
#[derive(Debug, Clone)]
pub struct Session {
    /// Cookie string for `chat.zalo.me`, sent on REST and websocket requests.
    pub cookie: String,
    /// The `zpw_enk` key used to decrypt message payloads.
    pub decrypt_key: String,
    /// Ordered list of websocket endpoint URLs (`zpw_ws`).
    pub ws_endpoints: Vec<String>,
    /// The resolved user id.
    pub uid: String,
}

/// Request body for `reqqr`.
#[derive(Debug, Clone, Serialize)]
pub struct ReqQrBody {
    pub language: String,
    pub client_time: u64,
    pub imei: String,
    pub computer_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logged_uids: Option<String>,
}

/// Request a QR challenge from the auth domain.
///
/// `auth_domain` is the full origin, e.g. `https://...zalo.me`.
pub async fn request_qr(
    client: &Client,
    auth_domain: &str,
    computer_name: &str,
) -> Result<QrChallenge> {
    let body = ReqQrBody {
        language: "en".into(),
        client_time: now_s(),
        imei: client.device().imei.clone(),
        computer_name: computer_name.into(),
        logged_uids: None,
    };
    let url = format!("{}{}", auth_domain.trim_end_matches('/'), endpoints::REQ_QR);
    let value = client.get_encrypted(&url, &serde_json::to_value(&body)?).await?;
    Ok(serde_json::from_value(value)?)
}

/// Render a scanned QR token as a terminal QR code for the user.
pub fn render_qr_terminal(data: &str) -> Result<String> {
    use qrcode::render::unicode;
    use qrcode::QrCode;
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| crate::error::Error::Other(format!("qr: {e}")))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build())
}

fn now_s() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reqqr_body_serializes_expected_fields() {
        let body = ReqQrBody {
            language: "en".into(),
            client_time: 1000,
            imei: "imei".into(),
            computer_name: "pc".into(),
            logged_uids: None,
        };
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v["language"], "en");
        assert_eq!(v["imei"], "imei");
        assert_eq!(v["computer_name"], "pc");
        assert!(v.get("logged_uids").is_none());
    }

    #[test]
    fn qr_challenge_accepts_code_aliases() {
        let c: QrChallenge =
            serde_json::from_str(r#"{"image":"http://x/y.png","code":"ABC123"}"#).unwrap();
        assert_eq!(c.token, "ABC123");
        assert_eq!(c.image, "http://x/y.png");
    }

    #[test]
    fn terminal_qr_renders_non_empty() {
        let out = render_qr_terminal("https://example.com").unwrap();
        assert!(out.lines().count() > 3);
    }
}
