# Zalo web protocol — clean-room specification

This document describes, in this project's own words, the request/response and
real-time protocol used by the Zalo personal-account web/desktop client. It was
written from analysis of the publicly shipped client's **observable behaviour**
(endpoint names, parameter shapes, cipher parameters) and corroborated against
existing open-source prior art. It contains **no source code** from the client.

It intentionally omits any client-embedded secret (such as the fixed
`ParamCipher` key). Those are configuration values the operator must supply for
the client build they emulate; this project does not distribute them.

## 1. Transport

* **REST**: HTTPS GET requests to per-service domains. Each service maps a
  numeric command id to a path, e.g. `/api/login/reqqr`, `/api/message/sms`,
  `/api/login/getLoginInfo`.
* **Real-time**: a binary WebSocket to one of the `zpw_ws` endpoints returned at
  login, origin `https://chat.zalo.me`, authenticated by the session cookie.

## 2. Request parameter cipher (`enc_ver = "v2"`)

Every encrypted REST request carries a sealed body plus a handshake that lets
the server re-derive the symmetric key, and a signature.

### 2.1 Handshake fields

Given the device identity `(api_type, imei, first_launch_time)`:

1. `zcid` = `AES-256-CBC(key = param_cipher_key, iv = 0, PKCS#7)` of the ASCII
   string `"{api_type},{imei},{first_launch_time}"`, encoded as **uppercase
   hex**. `param_cipher_key` is the fixed 32-byte key embedded in the client.
2. `zcid_ext` = a random lowercase-hex nonce, 6–12 characters.
3. `enc_ver` = the literal `"v2"`.

### 2.2 Per-request key derivation

Let `even(s)` / `odd(s)` be the characters of `s` at even / odd indices.

```
k = even( MD5(zcid_ext) as UPPERCASE hex )[0..8]
  + even( zcid )[0..12]
  + reverse( odd( zcid ) )[0..12]
```

`k` is 32 ASCII characters; its bytes are the AES-256 request key.

### 2.3 Body sealing

* `params.params` = base64 of `AES-256-CBC(key = k, iv = 0, PKCS#7)` over the
  UTF-8 JSON request body.

### 2.4 Outgoing parameter set

```
params          = <sealed body, section 2.3>
zcid, zcid_ext, enc_ver
type            = api_type
client_version  = api_version
signkey         = <section 2.5>
```

### 2.5 Signature

```
signkey = MD5( "zsecure" + api_type + concat( params[k] for k in sorted(keys) ) )
```

as lowercase hex, where the concatenation is over all the above parameters
**except** `signkey` itself, in ascending key order.

## 3. Response decryption

Responses use the standard envelope:

```json
{ "error_code": <int>, "error_message": <string>, "data": <value> }
```

`error_code == 0` means success. When encrypted, `data` is a base64 string of
`AES-256-CBC(key = k, iv = 0, PKCS#7)`; decrypt it with the same `k` to recover
the JSON payload.

## 4. Login (QR)

1. `GET /api/login/reqqr` with `{ language, client_time, imei, computer_name,
   logged_uids }` → a QR image/token the user scans in the mobile app.
2. The client polls until the scan is confirmed, then `GET
   /api/login/getLoginInfo` returns the session configuration, including:
   * `zpw_enk` — the key used to decrypt message payloads (the "decrypt key").
   * `zpw_ws` — the ordered list of WebSocket endpoint URLs.
   * the user id and service-domain map.
3. The HTTP session cookie established during this flow authenticates both REST
   and WebSocket traffic.

## 5. Real-time WebSocket

### 5.1 Framing

Each binary frame is a 4-byte header followed by a UTF-8 JSON body:

```
byte 0      version  (u8)
bytes 1..3  cmd      (u16, little-endian)
byte 3      sub_cmd  (u8)
bytes 4..   JSON body
```

### 5.2 Handshake and heartbeat

* The first frame with `version=1, cmd=1, sub_cmd=1` carries
  `{ "key": <base64> }`: the **per-connection cipher key** for push events.
* After receiving it, the client sends a heartbeat frame
  `version=1, cmd=2, sub_cmd=1` with body `{ "eventId": <now_ms> }` at a fixed
  interval.

### 5.3 Event payloads

Event frame bodies are envelopes `{ "data": <string>, "encrypt": 0|1|2|3 }`:

| encrypt | decoding |
| ------- | -------- |
| 0 | `data` is already JSON text |
| 1 | base64 → zlib inflate → JSON |
| 2 | URL-decode → base64 → AES-256-GCM → zlib inflate → JSON |
| 3 | URL-decode → base64 → AES-256-GCM → JSON (no inflate) |

For `encrypt` 2 and 3 the decoded blob is laid out as:

```
bytes  0..16   IV / nonce (16 bytes)
bytes 16..32   additional authenticated data (AAD, 16 bytes)
bytes 32..     ciphertext || GCM tag (16-byte tag)
```

The GCM key is the base64 per-connection cipher key from section 5.2.

Message-bearing events arrive with `version=1, cmd ∈ {501, 551}, sub_cmd=0`; the
decoded body contains a `msgs` array of message objects.
