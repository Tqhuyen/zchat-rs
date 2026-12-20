# zchat

A clean-room Rust client library for the **Zalo personal-account web protocol**:
QR login, encrypted REST requests, and a real-time WebSocket listener.

> [!WARNING]
> **Unofficial. Not affiliated with, endorsed by, or connected to VNG
> Corporation or Zalo.** Using an unofficial client may violate Zalo's Terms of
> Service and can get your account restricted or **banned**. Use at your own
> risk, with an account you are willing to lose.

## What this is

This crate implements an original protocol specification
([`SPEC.md`](./SPEC.md)) written from the **observable behaviour** of the
publicly shipped Zalo web client and corroborated against existing open-source
prior art. It contains **no code** copied from the Zalo client, and ships **no
client-embedded secrets** (such as the fixed parameter-cipher key) — you must
supply those for the client build you emulate.

## Modules

| Module | Responsibility |
| ------ | -------------- |
| `crypto` | Request/response cipher: AES-256-CBC body sealing, per-request key derivation, `signkey` MD5 signature. |
| `client` | Builds encrypted REST requests, decrypts responses (`DeviceConfig`, `Client`). |
| `login` | QR-code login flow helpers + terminal QR rendering. |
| `listener` | WebSocket framing (`[version:u8, cmd:u16-LE, sub_cmd:u8]`) and push-event decoding (AES-256-GCM + zlib). |

## Status

The cryptography, request building, frame parsing, and event decoding are
implemented and unit-tested offline. The live REST and WebSocket calls are
implemented but require a valid session and the correct client configuration to
exercise against the real service.

## Example

```rust
use zchat::client::DeviceConfig;

let device = DeviceConfig {
    api_type: 30,
    api_version: 699,
    imei: "your-device-id".into(),
    first_launch_time: 1_700_000_000_000,
    param_cipher_key: load_param_cipher_key(), // you supply this
    user_agent: "zchat/0.1".into(),
};

let req = device.build_request(&serde_json::json!({ "imei": "your-device-id" }), &zchat::crypto::random_zcid_ext())?;
// send req.params as the query string, then req.cipher.decrypt_body(&response_data)
```

## License

MIT. See [`LICENSE`](./LICENSE). This license covers only the original code in
this repository.
