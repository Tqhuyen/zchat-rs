//! Clean-room implementation of the Zalo web request/response cipher.
//!
//! The scheme is documented, in this project's own words, in `SPEC.md`. In
//! short: each request carries an AES-256-CBC encrypted `params` blob plus a
//! short handshake (`zcid`, `zcid_ext`, `enc_ver`) that lets the server
//! re-derive the per-request key, and a `signkey` MD5 checksum over the sorted
//! parameter values.

use std::collections::BTreeMap;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use md5::{Digest, Md5};

use crate::error::{Error, Result};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Fixed 16-byte zero IV used by the web client for the parameter cipher.
const ZERO_IV: [u8; 16] = [0u8; 16];

/// AES-256-CBC encrypt with a zero IV and PKCS#7 padding, returning base64.
///
/// `key` must be 32 bytes (the client uses 32 ASCII characters as the key).
pub fn aes256_cbc_encrypt_b64(key: &[u8], plaintext: &[u8]) -> Result<String> {
    let key = fixed_key(key)?;
    let ct = Aes256CbcEnc::new(&key.into(), &ZERO_IV.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    Ok(B64.encode(ct))
}

/// AES-256-CBC encrypt with a zero IV and PKCS#7 padding, returning uppercase hex.
pub fn aes256_cbc_encrypt_hex_upper(key: &[u8], plaintext: &[u8]) -> Result<String> {
    let key = fixed_key(key)?;
    let ct = Aes256CbcEnc::new(&key.into(), &ZERO_IV.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    Ok(hex_upper(&ct))
}

/// AES-256-CBC decrypt a base64 payload produced with a zero IV / PKCS#7.
pub fn aes256_cbc_decrypt_b64(key: &[u8], b64_ciphertext: &str) -> Result<Vec<u8>> {
    let key = fixed_key(key)?;
    let ct = B64
        .decode(b64_ciphertext.trim())
        .map_err(|e| Error::Crypto(format!("base64 decode: {e}")))?;
    Aes256CbcDec::new(&key.into(), &ZERO_IV.into())
        .decrypt_padded_vec_mut::<Pkcs7>(&ct)
        .map_err(|e| Error::Crypto(format!("cbc decrypt: {e}")))
}

/// The per-request handshake and key derived for one encrypted request.
#[derive(Debug, Clone)]
pub struct ParamCipher {
    /// AES-256-CBC(hex-upper) of `"{type},{imei},{first_launch_time}"` under the
    /// client-embedded param-cipher key. Sent verbatim to the server.
    pub zcid: String,
    /// A random hex nonce. Sent verbatim to the server.
    pub zcid_ext: String,
    /// Encryption protocol version tag. Always `"v2"` for this scheme.
    pub enc_ver: &'static str,
    /// The 32-byte key used to encrypt the request body and decrypt the
    /// response body. Never leaves the client.
    pub encrypt_key: [u8; 32],
}

impl ParamCipher {
    /// Derive a [`ParamCipher`] for one request.
    ///
    /// * `param_cipher_key` is the client-embedded AES key used to seal `zcid`.
    ///   This library does not ship it; supply the value for the client build
    ///   you are emulating.
    /// * `api_type` / `imei` / `first_launch_time` are the device-identity
    ///   fields echoed into `zcid`.
    /// * `zcid_ext` is the random nonce; use [`random_zcid_ext`] in production
    ///   and pass a fixed value in tests.
    pub fn derive(
        param_cipher_key: &[u8],
        api_type: u32,
        imei: &str,
        first_launch_time: u64,
        zcid_ext: &str,
    ) -> Result<Self> {
        let zcid_plain = format!("{api_type},{imei},{first_launch_time}");
        let zcid = aes256_cbc_encrypt_hex_upper(param_cipher_key, zcid_plain.as_bytes())?;
        let encrypt_key = derive_encrypt_key(&zcid, zcid_ext)?;
        Ok(Self {
            zcid,
            zcid_ext: zcid_ext.to_string(),
            enc_ver: "v2",
            encrypt_key,
        })
    }

    /// Encrypt a JSON request body to the base64 blob carried in `params.params`.
    pub fn encrypt_body(&self, json: &[u8]) -> Result<String> {
        aes256_cbc_encrypt_b64(&self.encrypt_key, json)
    }

    /// Decrypt a base64 response `data.data` field back to raw JSON bytes.
    pub fn decrypt_body(&self, b64: &str) -> Result<Vec<u8>> {
        aes256_cbc_decrypt_b64(&self.encrypt_key, b64)
    }
}

/// Derive the 32-byte request key from `zcid` and `zcid_ext`.
///
/// `key = even(MD5_UPPER(zcid_ext))[..8] + even(zcid)[..12] + rev(odd(zcid))[..12]`
/// where `even`/`odd` select characters at even/odd string indices.
fn derive_encrypt_key(zcid: &str, zcid_ext: &str) -> Result<[u8; 32]> {
    let md5_upper = hex_upper(&Md5::digest(zcid_ext.as_bytes()));
    let (even_md5, _) = split_even_odd(&md5_upper);
    let (even_zcid, odd_zcid) = split_even_odd(zcid);

    let mut out = String::with_capacity(32);
    out.extend(even_md5.iter().take(8));
    out.extend(even_zcid.iter().take(12));
    out.extend(odd_zcid.iter().rev().take(12));

    let bytes = out.into_bytes();
    bytes
        .try_into()
        .map_err(|_| Error::Crypto("derived key is not 32 bytes".into()))
}

/// Split a string into (chars at even indices, chars at odd indices).
fn split_even_odd(s: &str) -> (Vec<char>, Vec<char>) {
    let mut even = Vec::new();
    let mut odd = Vec::new();
    for (i, c) in s.chars().enumerate() {
        if i % 2 == 0 {
            even.push(c);
        } else {
            odd.push(c);
        }
    }
    (even, odd)
}

/// Compute `signkey = MD5("zsecure" + api_type + concat(params[k] for sorted k))`.
///
/// Values are concatenated in ascending key order. `params` holds the final
/// outgoing string parameters (including the encrypted body and handshake).
pub fn sign_key(api_type: u32, params: &BTreeMap<String, String>) -> String {
    let mut acc = format!("zsecure{api_type}");
    for v in params.values() {
        acc.push_str(v);
    }
    hex_lower(&Md5::digest(acc.as_bytes()))
}

/// Generate a random hex `zcid_ext` nonce of 6..=12 characters.
pub fn random_zcid_ext() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(6..=12);
    let mut s = String::with_capacity(len);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for _ in 0..len {
        s.push(HEX[rng.gen_range(0..16)] as char);
    }
    s
}

fn fixed_key(key: &[u8]) -> Result<[u8; 32]> {
    key.try_into()
        .map_err(|_| Error::Crypto(format!("key must be 32 bytes, got {}", key.len())))
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbc_roundtrip_b64() {
        let key = b"0123456789abcdef0123456789abcdef";
        let msg = br#"{"hello":"world","n":1}"#;
        let ct = aes256_cbc_encrypt_b64(key, msg).unwrap();
        let pt = aes256_cbc_decrypt_b64(key, &ct).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn cbc_hex_upper_is_uppercase_hex() {
        let key = b"0123456789abcdef0123456789abcdef";
        let hex = aes256_cbc_encrypt_hex_upper(key, b"abc").unwrap();
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        assert_eq!(hex.len() % 32, 0); // whole 16-byte blocks -> 32 hex chars each
    }

    #[test]
    fn rejects_wrong_key_length() {
        assert!(aes256_cbc_encrypt_b64(b"short", b"x").is_err());
    }

    #[test]
    fn split_even_odd_indices() {
        let (e, o) = split_even_odd("ABCDEF");
        assert_eq!(e, vec!['A', 'C', 'E']);
        assert_eq!(o, vec!['B', 'D', 'F']);
    }

    #[test]
    fn encrypt_key_is_32_ascii_bytes_and_deterministic() {
        let k1 = derive_encrypt_key("DEADBEEFCAFE0123456789ABCDEF0011", "a1b2c3").unwrap();
        let k2 = derive_encrypt_key("DEADBEEFCAFE0123456789ABCDEF0011", "a1b2c3").unwrap();
        assert_eq!(k1, k2);
        assert!(k1.iter().all(|b| b.is_ascii()));
    }

    #[test]
    fn param_cipher_roundtrips_body_under_derived_key() {
        let pc =
            ParamCipher::derive(b"0123456789abcdef0123456789abcdef", 30, "imei-xyz", 1_700_000, "nonce9")
                .unwrap();
        assert_eq!(pc.enc_ver, "v2");
        let body = br#"{"phone_num":"84900000000"}"#;
        let sealed = pc.encrypt_body(body).unwrap();
        let opened = pc.decrypt_body(&sealed).unwrap();
        assert_eq!(opened, body);
    }

    #[test]
    fn sign_key_sorts_values_and_is_md5_hex() {
        let mut p = BTreeMap::new();
        p.insert("b".to_string(), "2".to_string());
        p.insert("a".to_string(), "1".to_string());
        // Ascending key order -> "zsecure30" + "1" + "2"
        let expected = hex_lower(&Md5::digest(b"zsecure3012"));
        assert_eq!(sign_key(30, &p), expected);
        assert_eq!(sign_key(30, &p).len(), 32);
    }

    #[test]
    fn random_zcid_ext_is_bounded_hex() {
        for _ in 0..100 {
            let s = random_zcid_ext();
            assert!((6..=12).contains(&s.len()));
            assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
