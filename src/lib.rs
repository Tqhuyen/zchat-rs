//! # zchat
//!
//! A clean-room Rust client for the Zalo personal-account web protocol.
//!
//! **Unofficial and not affiliated with VNG Corporation or Zalo.** This crate
//! was written from an original protocol specification (see `SPEC.md`),
//! produced by analysing the publicly shipped web client's observable behaviour
//! and corroborated against existing open-source prior art. It contains no code
//! copied from the Zalo client and does not redistribute any client-embedded
//! keys or assets.
//!
//! Using an unofficial client may violate Zalo's Terms of Service and can get
//! your account restricted or banned. Use at your own risk.
//!
//! ## Layout
//!
//! * [`crypto`] — the request/response parameter cipher (AES-256-CBC + MD5
//!   signature) and per-request key derivation.
//! * [`client`] — builds encrypted REST requests and decrypts responses.
//! * [`login`] — QR-code login flow helpers.
//! * [`listener`] — the real-time websocket framing and push-event decoder
//!   (AES-256-GCM + zlib).
//!
//! ## Example: build an encrypted request
//!
//! ```
//! use zchat::client::DeviceConfig;
//!
//! let device = DeviceConfig {
//!     api_type: 30,
//!     api_version: 699,
//!     imei: "device-id".into(),
//!     first_launch_time: 1_700_000_000_000,
//!     // Supply the client-embedded key for the build you emulate; none ships here.
//!     param_cipher_key: b"0123456789abcdef0123456789abcdef".to_vec(),
//!     user_agent: "zchat/0.1".into(),
//! };
//!
//! let req = device
//!     .build_request(&serde_json::json!({ "imei": "device-id" }), "nonce")
//!     .unwrap();
//! assert_eq!(req.params["enc_ver"], "v2");
//! // The response can be decrypted with req.cipher.decrypt_body(..).
//! ```

pub mod client;
pub mod crypto;
pub mod error;
pub mod listener;
pub mod login;

pub use client::{Client, DeviceConfig, EncryptedRequest};
pub use error::{Error, Result};
pub use listener::{Frame, Header, Listener};
pub use login::Session;
