//! Real-time listener: websocket framing and server-push event decoding.
//!
//! See `SPEC.md` for the wire format. Each binary frame is a 4-byte header
//! `[version:u8, cmd:u16 little-endian, sub_cmd:u8]` followed by a UTF-8 JSON
//! body. The body envelope is `{ "data": <string>, "encrypt": 0|1|2|3 }`; its
//! payload is decoded by [`decode_event_data`].

use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{AesGcm, Nonce};
use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use cipher::consts::U16;
use flate2::read::ZlibDecoder;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::io::Read;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::error::{Error, Result};

/// AES-256-GCM with a 16-byte nonce, matching the WebCrypto configuration the
/// web client uses for push events.
type Aes256Gcm16 = AesGcm<Aes256, U16>;

/// The decoded header of a websocket frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub cmd: u16,
    pub sub_cmd: u8,
}

/// Parse the 4-byte frame header: `version:u8`, `cmd:u16 LE`, `sub_cmd:u8`.
pub fn parse_header(frame: &[u8]) -> Result<Header> {
    if frame.len() < 4 {
        return Err(Error::Frame(format!(
            "frame too short for header: {} bytes",
            frame.len()
        )));
    }
    Ok(Header {
        version: frame[0],
        cmd: u16::from_le_bytes([frame[1], frame[2]]),
        sub_cmd: frame[3],
    })
}

/// The JSON envelope carried in a frame body.
#[derive(Debug, Clone, Deserialize)]
pub struct Envelope {
    pub data: serde_json::Value,
    #[serde(default)]
    pub encrypt: i64,
}

/// Decode the payload of an event envelope into raw JSON bytes.
///
/// * `encrypt == 0`: `data` is already a JSON string.
/// * `encrypt == 1`: `data` is base64 of zlib-compressed JSON.
/// * `encrypt == 2`: `data` is URL-encoded base64 of an AES-256-GCM blob, then
///   zlib-inflated. The blob is `iv(16) || aad(16) || ciphertext || tag(16)`.
/// * `encrypt == 3`: same as 2 but the plaintext is not compressed.
///
/// `cipher_key` is the base64 per-connection key delivered in the `version=1,
/// cmd=1, sub_cmd=1` handshake frame; required for `encrypt` 2 and 3.
pub fn decode_event_data(env: &Envelope, cipher_key: Option<&str>) -> Result<Vec<u8>> {
    let raw = env
        .data
        .as_str()
        .ok_or_else(|| Error::Frame("envelope data is not a string".into()))?;

    match env.encrypt {
        0 => Ok(raw.as_bytes().to_vec()),
        1 => {
            let compressed = B64
                .decode(raw)
                .map_err(|e| Error::Frame(format!("base64: {e}")))?;
            zlib_inflate(&compressed)
        }
        2 | 3 => {
            let url_decoded = url_decode(raw);
            let buf = B64
                .decode(url_decoded.as_bytes())
                .map_err(|e| Error::Frame(format!("base64: {e}")))?;
            if buf.len() < 48 {
                return Err(Error::Frame(format!(
                    "gcm blob too short: {} bytes",
                    buf.len()
                )));
            }
            let key_b64 = cipher_key.ok_or(Error::MissingCipherKey)?;
            let key = B64
                .decode(key_b64)
                .map_err(|e| Error::Frame(format!("cipher key base64: {e}")))?;

            let iv = &buf[0..16];
            let aad = &buf[16..32];
            let ct_and_tag = &buf[32..];

            let cipher = Aes256Gcm16::new_from_slice(&key)
                .map_err(|e| Error::Crypto(format!("gcm key: {e}")))?;
            let plain = cipher
                .decrypt(
                    Nonce::<U16>::from_slice(iv),
                    Payload {
                        msg: ct_and_tag,
                        aad,
                    },
                )
                .map_err(|_| Error::Crypto("gcm authentication failed".into()))?;

            if env.encrypt == 3 {
                Ok(plain)
            } else {
                zlib_inflate(&plain)
            }
        }
        other => Err(Error::Frame(format!("unknown encrypt type {other}"))),
    }
}

fn zlib_inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| Error::Frame(format!("zlib inflate: {e}")))?;
    Ok(out)
}

/// Minimal `decodeURIComponent` for the base64 alphabet plus `%XX` escapes.
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A decoded push frame handed to consumers of [`Listener`].
#[derive(Debug, Clone)]
pub struct Frame {
    pub header: Header,
    /// The decoded JSON body of the event, if the frame carried a payload.
    pub body: serde_json::Value,
}

/// A websocket listener that maintains the connection, performs the cipher-key
/// handshake, drives heartbeats, and forwards decoded frames.
pub struct Listener {
    ws_url: String,
    cookie: String,
    user_agent: String,
    ping_interval: std::time::Duration,
}

impl Listener {
    pub fn new(ws_url: impl Into<String>, cookie: impl Into<String>, user_agent: impl Into<String>) -> Self {
        Self {
            ws_url: ws_url.into(),
            cookie: cookie.into(),
            user_agent: user_agent.into(),
            ping_interval: std::time::Duration::from_secs(60),
        }
    }

    pub fn ping_interval(mut self, d: std::time::Duration) -> Self {
        self.ping_interval = d;
        self
    }

    /// Connect and stream decoded [`Frame`]s on the returned channel until the
    /// socket closes or errors.
    pub async fn connect(self) -> Result<mpsc::Receiver<Result<Frame>>> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let mut request = self.ws_url.as_str().into_client_request()?;
        {
            let h = request.headers_mut();
            h.insert("origin", "https://chat.zalo.me".parse().unwrap());
            h.insert("cookie", self.cookie.parse().map_err(|_| Error::Other("bad cookie header".into()))?);
            h.insert(
                "user-agent",
                self.user_agent.parse().map_err(|_| Error::Other("bad user-agent header".into()))?,
            );
        }

        let (ws_stream, _) = tokio_tungstenite::connect_async(request).await?;
        let (mut write, mut read) = ws_stream.split();

        let (tx, rx) = mpsc::channel::<Result<Frame>>(256);
        let ping_interval = self.ping_interval;

        tokio::spawn(async move {
            let cipher_key: Arc<tokio::sync::Mutex<Option<String>>> = Arc::new(tokio::sync::Mutex::new(None));
            let mut ping_timer = tokio::time::interval(ping_interval);
            ping_timer.tick().await; // consume the immediate first tick

            loop {
                tokio::select! {
                    _ = ping_timer.tick() => {
                        if cipher_key.lock().await.is_some() {
                            let payload = serde_json::json!({ "eventId": now_ms() });
                            if let Ok(frame) = encode_frame(Header { version: 1, cmd: 2, sub_cmd: 1 }, &payload) {
                                if write.send(WsMessage::Binary(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    msg = read.next() => {
                        let Some(msg) = msg else { break };
                        let msg = match msg {
                            Ok(m) => m,
                            Err(e) => { let _ = tx.send(Err(Error::WebSocket(e))).await; break; }
                        };
                        let WsMessage::Binary(bytes) = msg else { continue };

                        let header = match parse_header(&bytes) {
                            Ok(h) => h,
                            Err(e) => { let _ = tx.send(Err(e)).await; continue; }
                        };
                        let body_bytes = &bytes[4..];
                        if body_bytes.is_empty() {
                            continue;
                        }
                        let env: Envelope = match serde_json::from_slice(body_bytes) {
                            Ok(v) => v,
                            Err(e) => { let _ = tx.send(Err(Error::Json(e))).await; continue; }
                        };

                        // Handshake frame: capture the per-connection cipher key.
                        if header.version == 1 && header.cmd == 1 && header.sub_cmd == 1 {
                            if let Some(key) = env.data.get("key").and_then(|k| k.as_str()) {
                                *cipher_key.lock().await = Some(key.to_string());
                            }
                            let _ = tx.send(Ok(Frame { header, body: env.data.clone() })).await;
                            continue;
                        }

                        let key_guard = cipher_key.lock().await;
                        let decoded = decode_event_data(&env, key_guard.as_deref());
                        drop(key_guard);
                        match decoded {
                            Ok(raw) => match serde_json::from_slice::<serde_json::Value>(&raw) {
                                Ok(body) => { let _ = tx.send(Ok(Frame { header, body })).await; }
                                Err(e) => { let _ = tx.send(Err(Error::Json(e))).await; }
                            },
                            Err(e) => { let _ = tx.send(Err(e)).await; }
                        }
                    }
                }
            }
        });

        Ok(rx)
    }
}

/// Encode a header + JSON body into a single binary frame.
pub fn encode_frame(header: Header, body: &serde_json::Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.push(header.version);
    out.extend_from_slice(&header.cmd.to_le_bytes());
    out.push(header.sub_cmd);
    out.extend_from_slice(&serde_json::to_vec(body)?);
    Ok(out)
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn header_little_endian_u16_cmd() {
        // version=1, cmd=0x0201=513 (LE bytes 0x01,0x02), sub_cmd=0
        let h = parse_header(&[1, 0x01, 0x02, 0]).unwrap();
        assert_eq!(h.version, 1);
        assert_eq!(h.cmd, 513);
        assert_eq!(h.sub_cmd, 0);
    }

    #[test]
    fn header_rejects_short_frame() {
        assert!(parse_header(&[1, 2]).is_err());
    }

    #[test]
    fn encode_then_parse_roundtrips_header() {
        let hdr = Header { version: 1, cmd: 551, sub_cmd: 0 };
        let frame = encode_frame(hdr, &serde_json::json!({"x":1})).unwrap();
        assert_eq!(parse_header(&frame).unwrap(), hdr);
        assert_eq!(&frame[4..], br#"{"x":1}"#);
    }

    #[test]
    fn decode_plain_event() {
        let env = Envelope { data: serde_json::json!(r#"{"a":1}"#), encrypt: 0 };
        let out = decode_event_data(&env, None).unwrap();
        assert_eq!(out, br#"{"a":1}"#);
    }

    #[test]
    fn decode_zlib_event() {
        let json = br#"{"msgs":[{"content":"hi"}]}"#;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json).unwrap();
        let compressed = enc.finish().unwrap();
        let env = Envelope { data: serde_json::json!(B64.encode(compressed)), encrypt: 1 };
        let out = decode_event_data(&env, None).unwrap();
        assert_eq!(out, json);
    }

    #[test]
    fn decode_gcm_uncompressed_event() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let aad = [3u8; 16];
        let json = br#"{"event":"ping"}"#;

        let cipher = Aes256Gcm16::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(Nonce::<U16>::from_slice(&iv), Payload { msg: json, aad: &aad })
            .unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&aad);
        blob.extend_from_slice(&ct);

        let env = Envelope { data: serde_json::json!(B64.encode(&blob)), encrypt: 3 };
        let out = decode_event_data(&env, Some(&B64.encode(key))).unwrap();
        assert_eq!(out, json);
    }

    #[test]
    fn decode_gcm_compressed_event() {
        let key = [1u8; 32];
        let iv = [2u8; 16];
        let aad = [4u8; 16];
        let json = br#"{"event":"message","big":"xxxxxxxxxxxxxxxxxxxx"}"#;

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json).unwrap();
        let compressed = enc.finish().unwrap();

        let cipher = Aes256Gcm16::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(Nonce::<U16>::from_slice(&iv), Payload { msg: &compressed, aad: &aad })
            .unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&aad);
        blob.extend_from_slice(&ct);

        let env = Envelope { data: serde_json::json!(B64.encode(&blob)), encrypt: 2 };
        let out = decode_event_data(&env, Some(&B64.encode(key))).unwrap();
        assert_eq!(out, json);
    }

    #[test]
    fn gcm_requires_cipher_key() {
        let env = Envelope { data: serde_json::json!(B64.encode([0u8; 64])), encrypt: 2 };
        assert!(matches!(decode_event_data(&env, None), Err(Error::MissingCipherKey)));
    }

    #[test]
    fn url_decode_handles_escapes() {
        assert_eq!(url_decode("a%2Bb%3D%3D"), "a+b==");
        assert_eq!(url_decode("plain"), "plain");
    }
}
