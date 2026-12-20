//! HTTP client: builds encrypted Zalo API requests and decrypts responses.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::crypto::{self, ParamCipher};
use crate::error::{Error, Result};

/// Identity of the client build being emulated. These values seed the request
/// cipher and are echoed in every request. Supply the ones matching the web
/// client you are targeting; this library ships none of them.
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    /// `apiType` field (e.g. the web client uses a small integer).
    pub api_type: u32,
    /// `client_version` / `apiVersion` field.
    pub api_version: u32,
    /// Stable device identifier echoed into `zcid`.
    pub imei: String,
    /// First-launch timestamp (ms) echoed into `zcid`.
    pub first_launch_time: u64,
    /// The client-embedded ParamCipher AES key (32 bytes). Not distributed here.
    pub param_cipher_key: Vec<u8>,
    /// User-Agent sent with every request.
    pub user_agent: String,
}

/// The flat set of query parameters sent with an encrypted request, including
/// the sealed body, handshake, and signature.
#[derive(Debug, Clone)]
pub struct EncryptedRequest {
    pub params: BTreeMap<String, String>,
    /// The per-request cipher, retained so the caller can decrypt the response.
    pub cipher: ParamCipher,
}

impl DeviceConfig {
    /// Build the encrypted outgoing parameters for a request body.
    ///
    /// `zcid_ext` should be [`crypto::random_zcid_ext`] in production; pass a
    /// fixed value in tests for determinism.
    pub fn build_request(&self, body: &serde_json::Value, zcid_ext: &str) -> Result<EncryptedRequest> {
        let cipher = ParamCipher::derive(
            &self.param_cipher_key,
            self.api_type,
            &self.imei,
            self.first_launch_time,
            zcid_ext,
        )?;

        let body_bytes = serde_json::to_vec(body)?;
        let encrypted_body = cipher.encrypt_body(&body_bytes)?;

        let mut params = BTreeMap::new();
        params.insert("params".to_string(), encrypted_body);
        params.insert("zcid".to_string(), cipher.zcid.clone());
        params.insert("zcid_ext".to_string(), cipher.zcid_ext.clone());
        params.insert("enc_ver".to_string(), cipher.enc_ver.to_string());
        params.insert("type".to_string(), self.api_type.to_string());
        params.insert("client_version".to_string(), self.api_version.to_string());

        // signkey is computed over the other params and then appended.
        let signkey = crypto::sign_key(self.api_type, &params);
        params.insert("signkey".to_string(), signkey);

        Ok(EncryptedRequest { params, cipher })
    }
}

/// Standard Zalo API response envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct ApiResponse {
    #[serde(default)]
    pub error_code: i64,
    #[serde(default)]
    pub error_message: String,
    /// The `data` field: a base64 AES-CBC blob when encrypted, else a value.
    #[serde(default)]
    pub data: serde_json::Value,
}

/// An authenticated client bound to a cookie jar and device config.
pub struct Client {
    http: reqwest::Client,
    device: DeviceConfig,
}

impl Client {
    pub fn new(device: DeviceConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(device.user_agent.clone())
            .cookie_store(true)
            .build()?;
        Ok(Self { http, device })
    }

    pub fn device(&self) -> &DeviceConfig {
        &self.device
    }

    /// Perform an encrypted GET request and return the decrypted JSON body.
    ///
    /// `base_url` is the full endpoint (e.g. `https://...zalo.me/api/...`).
    pub async fn get_encrypted(
        &self,
        base_url: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let req = self.device.build_request(body, &crypto::random_zcid_ext())?;
        let query: Vec<(&str, &str)> = req
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let resp: ApiResponse = self
            .http
            .get(base_url)
            .query(&query)
            .send()
            .await?
            .json()
            .await?;

        if resp.error_code != 0 {
            return Err(Error::Api {
                code: resp.error_code,
                message: resp.error_message,
            });
        }

        // Encrypted responses carry `data` as a base64 string.
        match resp.data {
            serde_json::Value::String(b64) => {
                let raw = req.cipher.decrypt_body(&b64)?;
                Ok(serde_json::from_slice(&raw)?)
            }
            other => Ok(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev() -> DeviceConfig {
        DeviceConfig {
            api_type: 30,
            api_version: 699,
            imei: "test-imei".into(),
            first_launch_time: 1_700_000_000_000,
            param_cipher_key: b"0123456789abcdef0123456789abcdef".to_vec(),
            user_agent: "zchat-test/0.1".into(),
        }
    }

    #[test]
    fn build_request_has_all_required_params() {
        let req = dev()
            .build_request(&serde_json::json!({"imei":"test-imei"}), "nonce1")
            .unwrap();
        for key in ["params", "zcid", "zcid_ext", "enc_ver", "type", "client_version", "signkey"] {
            assert!(req.params.contains_key(key), "missing {key}");
        }
        assert_eq!(req.params["enc_ver"], "v2");
        assert_eq!(req.params["type"], "30");
        assert_eq!(req.params["client_version"], "699");
        assert_eq!(req.params["signkey"].len(), 32);
    }

    #[test]
    fn request_body_decrypts_with_returned_cipher() {
        let body = serde_json::json!({"hello":"world","k":42});
        let req = dev().build_request(&body, "nonce1").unwrap();
        let raw = req.cipher.decrypt_body(&req.params["params"]).unwrap();
        let roundtrip: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(roundtrip, body);
    }

    #[test]
    fn signkey_excludes_itself_and_is_stable() {
        let req1 = dev().build_request(&serde_json::json!({"a":1}), "nonce1").unwrap();
        let req2 = dev().build_request(&serde_json::json!({"a":1}), "nonce1").unwrap();
        // Same inputs -> identical request (deterministic given zcid_ext).
        assert_eq!(req1.params, req2.params);
    }
}
