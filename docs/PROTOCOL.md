# AirClip Wire Protocol v2

Status: **Normative.** Code must conform to this document. Wire-format changes require bumping `PROTOCOL_VERSION` and a compatibility note here.

## 1. Overview

AirClip devices communicate over TCP on the local network. One long-lived, mutually-authenticated, AEAD-encrypted session carries all traffic. Discovery is via mDNS/DNS-SD. Trust is established once via QR pairing (out-of-band public key exchange + short-authentication-string verification) and persisted.

Design priorities, in order: (1) no plaintext content on the wire, (2) no secrets in the QR/pairing payload, (3) sub-second small-payload latency, (4) forward secrecy per session, (5) implementable in an iOS extension's memory budget.

```
Pair (once):  QR(pk_pc, host, port, token) → TCP → PAIR_* frames → SAS confirm → stored pairing
Session (each connection): HELLO/HELLO_ACK (ephemeral X25519) → derive keys → encrypted frames
Traffic:      CLIP_PUSH / CLIP_BEGIN+CLIP_CHUNK (phone→pc, or pc→phone on a held connection),
              STAGE_LIST/STAGE_GET (phone pulls pc clips), HOLD (phone opens a push channel),
              CLIP_REQ (phone asks for one clip), PING/PONG
```

## 2. Constants

```
PROTOCOL_VERSION      = 2
DEFAULT_PORT          = 49517            # fixed default; actual port advertised via mDNS
MDNS_SERVICE          = "_airclip._tcp.local."
MAX_FRAME_LEN         = 1_048_576        # 1 MiB hard cap, Phase 1
MAX_TEXT_CLIP         = 262_144          # 256 KiB per SPEC R5
MAX_IMAGE_CLIP        = 16_777_216       # 16 MiB; images are chunked (§8.3), never one frame
CLIP_CHUNK_LEN        = 262_144          # largest CLIP_CHUNK data field
STAGE_DEPTH           = 5                # staged clips retained on PC
SESSION_IDLE_TIMEOUT  = 60 s             # either side may close after idle; reconnect is cheap
PING_INTERVAL         = 20 s             # only while a session is intentionally held open
```

## 3. Identities and key material

Each device has a long-term identity: an X25519 static keypair `(sk_id, pk_id)` generated at first launch.

- iOS: stored in Keychain, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, non-synchronizable (never iCloud).
- Windows: 32-byte seed sealed with DPAPI (`CryptProtectData`, per-user scope) at `%LOCALAPPDATA%\AirClip\identity.bin`.

`device_id = BLAKE3(pk_id)[0..16]` (16 bytes, hex-encoded where displayed). Human-readable device names ("Bernhard's iPhone", "SAMMAMISH-PC") travel in pairing frames and are display-only — never used for auth.

A **pairing record** stores: peer `device_id`, peer `pk_id`, peer display name, created-at, last-seen, and (phone side only) `last_addrs`: up to 4 `ip:port` literals that last completed a handshake, most recent first. Windows: DPAPI-sealed JSON next to identity. iOS: Keychain generic password item per pairing. `last_addrs` is local state, not wire format; records written before it existed load with an empty list.

## 4. Discovery (mDNS/DNS-SD)

The Windows agent registers:

```
Service:  <device_id_hex>._airclip._tcp.local.
Port:     actual bound port (tries DEFAULT_PORT, else ephemeral)
TXT:      v=2  id=<device_id_hex>  nm=<display name, UTF-8 ≤ 32 bytes>
```

The iPhone browses for `_airclip._tcp` **only when it needs a connection** (app foreground, intent execution, keyboard fetch) — no continuous browsing. Resolution → connect to the first address that completes TCP within 800 ms (Happy-Eyeballs-lite across IPv4/IPv6/interfaces).

The iPhone matches discovered `id` TXT against its pairing records. Unknown IDs are ignored (no UI) except during pairing mode. mDNS data is unauthenticated and treated as a *hint only* — real authentication happens in the handshake (§6). A spoofed mDNS record can cause a connection attempt but cannot pass the handshake without `sk_id`.

Fallback (P1, R10): the record's `last_addrs` (§3) are dialed in the same parallel race as mDNS hints, stored addresses first. Each process (app, intent, keyboard extension) starts with no mDNS results, so on a cold launch the stored addresses are usually what connects. The phone seeds `last_addrs` with the address pairing completed over and moves an address to the front whenever a handshake completes there. Like mDNS, a stored address is a hint only: the handshake authenticates.

## 5. Framing

All traffic after TCP connect uses one frame format. Integers are little-endian.

```
┌────────────┬───────────┬──────────────┬───────────────────────────┐
│ magic (4)  │ type (1)  │ length (4)   │ payload (length bytes)    │
│ "ACP1"     │ u8        │ u32 ≤ 1 MiB  │ type-specific             │
└────────────┴───────────┴──────────────┴───────────────────────────┘
```

Frames with bad magic, unknown type (outside reserved ranges), or length > `MAX_FRAME_LEN` → immediate connection close. Payloads of encrypted frame types (≥ 0x20) are `nonce_ctr (8) ‖ AEAD ciphertext` — see §6.3. Payloads of handshake/pairing types (< 0x20) are plaintext **but contain no secrets**.

Every CBOR payload (the plaintext of handshake/pairing frames, the decrypted plaintext of encrypted ones) is exactly one map with integer keys: duplicate keys or bytes after the map are malformed and close the connection.

### Frame types

```
0x01 HELLO         plaintext   session handshake init
0x02 HELLO_ACK     plaintext   session handshake response
0x10 PAIR_REQ      plaintext   pairing: phone → pc
0x11 PAIR_ACK      plaintext   pairing: pc → phone
0x12 PAIR_CONFIRM  plaintext   pairing: phone → pc after SAS confirm
0x20 CLIP_PUSH     encrypted   clipboard content, either direction
0x21 CLIP_ACK      encrypted   receipt for a CLIP_PUSH
0x22 STAGE_LIST_REQ encrypted  phone asks pc for staged clip metadata
0x23 STAGE_LIST    encrypted   pc responds with metadata array
0x24 STAGE_GET     encrypted   phone requests one staged clip body
0x25 STAGE_ITEM    encrypted   pc sends the clip body
0x26 HOLD          encrypted   phone: keep this connection open as the pc's push channel (§8.4)
0x27 CLIP_REQ      encrypted   phone: send me one clip now (§8.5)
0x30 PING          encrypted   keepalive
0x31 PONG          encrypted   keepalive reply
0x3F ERROR         encrypted   error code + message, then close
0x40 CLIP_BEGIN    encrypted   start of a chunked clip (images), either direction (§8.3)
0x41 CLIP_CHUNK    encrypted   one piece of a chunked clip
0x42–0x4F          reserved    files (Phase 3)
```

Inner payloads (after decryption where applicable) are **CBOR maps** with integer keys (compact, schema documented per-type below). `serde` + `ciborium` in the Rust core.

## 6. Session handshake and encryption

### 6.1 Handshake (Noise-style, static+ephemeral)

The initiator is always the iPhone (Windows never dials the phone — iOS can't listen in background anyway). PC-initiated sends travel over a connection the phone opened and handed over with HOLD (§8.4). Both sides already hold each other's static `pk_id` from pairing.

```
HELLO (phone→pc), CBOR:
  1: protocol_version (u8) = 2
  2: initiator_device_id (bytes16)
  3: eph_pk_i (bytes32)            # fresh X25519 ephemeral per session
  4: ts (u64, unix ms)             # replay window check, ±120 s
  5: mac (bytes32)                 # BLAKE3-keyed(k=ss_static, msg=fields 1..4 serialized)
       where ss_static = X25519(sk_id_phone, pk_id_pc)
```

"Fields 1..4 serialized" means: the CBOR map containing exactly keys 1–4, emitted in
ascending key order, encoded as it would be on the wire. The verifier rebuilds this map
from the parsed values rather than hashing the received bytes, so a re-ordered or
padded HELLO cannot alter what the MAC covers. (Pinned during T-02/T-04; the original
wording left the encoding ambiguous and the two sides would not have interoperated.)

The MAC proves the initiator holds the paired identity key without signatures. PC verifies `device_id` is paired, verifies MAC and timestamp window, else closes silently (no oracle).

```
HELLO_ACK (pc→phone), CBOR:
  1: eph_pk_r (bytes32)
  2: mac (bytes32)                 # BLAKE3-keyed(k=k_confirm, msg=eph_pk_r ‖ eph_pk_i)
```

The phone derives the session keys (§6.2) before checking this MAC, and closes silently on
mismatch. `k_confirm` depends on `ss_ie`, which only a holder of `sk_id_pc` can compute
on the PC side, so a valid HELLO_ACK proves the responder is the paired PC *even if the
phone's own identity key has leaked*. v1 keyed this MAC with `ss_static`, which the phone
can compute alone: anyone holding `sk_id_phone` could pose as the PC to that phone
(key-compromise impersonation).

### 6.2 Key derivation

```
ss_ee     = X25519(eph_sk_local, eph_pk_remote)
ss_si     = X25519(sk_id_phone, eph_pk_r)      # pc side: X25519(eph_sk_r, pk_id_phone)
ss_ie     = X25519(eph_sk_i, pk_id_pc)         # pc side: X25519(sk_id_pc, eph_pk_i)
ikm       = ss_ee ‖ ss_si ‖ ss_ie ‖ ss_static
salt      = "airclip-v2" ‖ device_id_phone ‖ device_id_pc
k_p2c     = HKDF-SHA256(ikm, salt, info="p2c", 32)   # phone→pc key
k_c2p     = HKDF-SHA256(ikm, salt, info="c2p", 32)   # pc→phone key
k_confirm = HKDF-SHA256(ikm, salt, info="ack", 32)   # HELLO_ACK MAC key only
```

The four DH terms are those of Noise KK: `ss_si` authenticates the phone to the PC
(implicitly: a PC talking to a HELLO it cannot answer derives keys nobody else holds),
`ss_ie` authenticates the PC to the phone, and `ss_ee` gives forward secrecy.
`k_confirm` is used for nothing but the HELLO_ACK MAC.

Ephemerals are zeroized after derivation (`zeroize` crate). Compromise of a device later does not decrypt past sessions (forward secrecy via `ss_ee`).

### 6.3 AEAD framing

Cipher: ChaCha20-Poly1305 (IETF, 12-byte nonce). Each direction has an independent u64 counter starting at 0. Nonce = `4 zero bytes ‖ counter_le_u64`. The 8-byte `nonce_ctr` prefix travels in the frame; receivers **require strictly increasing counters** (anti-replay, no window — TCP is ordered). AAD = frame `type` byte ‖ `PROTOCOL_VERSION`. Counter overflow (never in practice) → close and re-handshake.

## 7. Pairing

Pairing bootstraps trust. It must survive a hostile LAN (coffee shop): a passive attacker learns only public keys; an active MITM is caught by the SAS check.

### 7.1 QR payload (displayed by Windows tray)

```
airclip://pair?v=2
  &id=<device_id_pc hex>
  &pk=<pk_id_pc base64url>
  &nm=<display name, urlencoded>
  &hosts=<comma list of ip:port, e.g. 192.168.4.20:49517,[fe80::..]:49517>
  &tok=<pair_token base64url, 16 random bytes>
```

`tok` scopes this QR to one pairing window (10 min TTL, single use) — it prevents drive-by `PAIR_REQ` from a device that never saw the QR. It is *not* an authentication secret for the channel; MITM resistance comes from SAS.

### 7.2 Flow

```
1. Phone scans QR → connects to first reachable host.
2. PAIR_REQ (phone→pc), CBOR:
     1: pair_token (bytes16)
     2: device_id_phone (bytes16)
     3: pk_id_phone (bytes32)
     4: display_name (tstr)
     5: eph_pk_i (bytes32)
3. PC validates token (unexpired, unused). PAIR_ACK (pc→phone):
     1: eph_pk_r (bytes32)
4. Both compute sas_input = X25519(eph) ‖ pk_id_phone ‖ pk_id_pc ‖ pair_token
   sas = BLAKE3(sas_input)[0..4] read big-endian → mapped to 4 emoji from a fixed 64-emoji table
   (indices: 6 bits per emoji, high bits first; 4 × 6 = 24 bits, so the low byte is unused).
5. Both screens show the 4 emoji. User confirms match on the phone.
6. PAIR_CONFIRM (phone→pc): 1: mac = BLAKE3-keyed(k=X25519(sk_id_phone, pk_id_pc), msg=sas_input)
7. PC verifies mac (proves the phone owns pk_id_phone AND both saw the same SAS basis).
   Both persist pairing records. Tray + phone show success.
```

An MITM substituting ephemerals or identity keys produces mismatched emoji with probability
1 − 2⁻²⁴ per attempt; token TTL and single-use prevent retry farming.

The SAS carries **24 bits**, not 32: four emoji at 6 bits each consume only the top 24 bits
of the digest. That is deliberate and in line with comparable schemes — ZRTP's spoken SAS
and Bluetooth numeric comparison are both ≈20 bits — because the attacker must be an active
MITM *during* the pairing window and gets exactly one attempt: the token is single-use with
a 10-minute TTL, so a failed guess cannot be retried. Widening the SAS means either six
emoji (36 bits) or a 256-emoji table (32 bits); both were rejected for Phase 1, the latter
because 256 cross-platform-unambiguous emoji do not exist and near-duplicate glyphs would
degrade the human comparison this defence actually rests on.

### 7.3 Unpairing

Either side deletes its record locally (Settings/tray menu). No wire message needed — subsequent HELLOs fail MAC and are dropped. Phase 2 nicety: an encrypted `UNPAIR` notice for tidy UI on the peer.

## 8. Clipboard transfer

### 8.1 CLIP_PUSH (encrypted CBOR)

```
1: clip_id (bytes8)        # random; used in CLIP_ACK
2: content_type (u8)       # 1 = text/plain;charset=utf-8, 2 = url (CLIP_PUSH only)
                           # 3 = image/png, 4 = image/jpeg (CLIP_BEGIN only, §8.3); 5–9 reserved
3: body (bstr ≤ 256 KiB)
4: created_at (u64 ms)     # source-device copy time, display only
5: source_name (tstr)      # display only
```

Receiver behavior (PC): set clipboard via `SetClipboardData(CF_UNICODETEXT)` (convert UTF-8→UTF-16, also set `CFSTR_INLINE` URL format when type=2), fire toast "📋 from iPhone — <first 40 chars>". Reply `CLIP_ACK {1: clip_id, 2: status u8 (0=ok)}`. Phone treats missing ACK within 2 s as failure → R9 error surface.

Receiver behavior (iPhone, in-app receive path, §8.4): write to `UIPasteboard.general` **only from foreground app context**, show confirmation. (Keyboard path never touches the pasteboard — it inserts text directly; see IOS-PLATFORM-NOTES §5.)

Either receiver refuses a body that does not match its type: text/URL must be valid UTF-8, PNG must start with the 8-byte PNG signature, JPEG with `FF D8 FF`. Refusal closes the connection.

### 8.2 Staged pull (PC → iPhone)

PC maintains a ring of the last `STAGE_DEPTH` local copies (text/url only, each ≤ 256 KiB, in-memory only, cleared on Pause/Quit and optionally on lock — Phase 2 setting).

```
STAGE_LIST_REQ: {}
STAGE_LIST:     1: [ {1: stage_id bytes8, 2: content_type u8, 3: preview tstr ≤ 120 chars,
                      4: size u32, 5: copied_at u64} … ]   # newest first
STAGE_GET:      1: stage_id
STAGE_ITEM:     1: stage_id, 2: content_type, 3: body
```

Previews are pre-truncated on the PC so the keyboard extension can render the list without fetching bodies — one round trip to show the row, a second only when the user taps an item. Total keyboard budget: connect+handshake+LIST ≤ 700 ms on warm Wi-Fi.

Only text and URLs are staged. The keyboard inserts text and cannot insert an image, so images reach the phone by push (§8.4) instead.

### 8.3 Chunked clips (images)

Images (types 3–4) never travel in CLIP_PUSH. They are sent as one CLIP_BEGIN followed by CLIP_CHUNKs, so no frame comes near `MAX_FRAME_LEN` and a sender in a memory-capped iOS extension seals one chunk at a time.

```
CLIP_BEGIN: 1: clip_id (bytes8), 2: content_type (u8, 3 or 4), 3: total_len (u32, 1..=MAX_IMAGE_CLIP),
            4: created_at (u64 ms), 5: source_name (tstr)
CLIP_CHUNK: 1: clip_id (bytes8), 2: offset (u32), 3: data (bstr, 1..=CLIP_CHUNK_LEN)
```

Rules, each violation closing the connection:

- One chunked clip in flight per connection; CLIP_BEGIN while one is open is an error.
- Chunks carry the BEGIN's `clip_id` and arrive in order with no gaps: `offset` must equal the bytes received so far, and the sum must not pass `total_len`. AEAD counters (§6.3) stop reordering and replay but only require *increasing* counters; the offset check also catches a frame removed from the stream.
- `total_len` over `MAX_IMAGE_CLIP` → ERROR 4. Paused PC → ERROR 5 at CLIP_BEGIN.
- When the last byte arrives the receiver checks the body against its type (§8.1) and answers with the ordinary `CLIP_ACK {1: clip_id, 2: 0}`.

The sender treats a stalled write (no progress for its op timeout) as failure, not the transfer's total time: a 10 MB photo on slow Wi-Fi is healthy at a few MB/s.

### 8.4 PC-initiated send (held connection)

The PC never dials the phone (ADR-3), and an iOS app cannot accept connections in the background. So the PC can send only while the **iOS app is in the foreground**, over a connection the phone opened for that purpose:

1. While the app is active, the phone dials, completes the handshake and sends `HOLD {}`.
2. That connection is now the PC's push channel. The PC may send CLIP_PUSH or CLIP_BEGIN+CLIP_CHUNK on it; the phone answers each with CLIP_ACK.
3. The phone sends nothing else on it except PING (every `PING_INTERVAL`) and CLIP_ACK, and treats two missed PONGs as a dead PC: it closes and dials again.
4. When the app leaves the foreground the phone closes the connection; the PC drops it as a push target.

Enforcement: the PC must not push on a connection without HOLD, and a phone receiving a clip on a connection it did not hold closes it, since on such a connection it is mid-request and not listening for clips. HOLD sent by the PC, or sent twice, closes the connection. Beams, stage pulls and keyboard fetches keep using their own short connections, so a push never interleaves with a request/response exchange.

PC behaviour when the user sends with no held connection: keep the latest such clip (one, in memory) for `OUTBOX_TTL` = 10 min and push it as soon as a phone sends HOLD; a newer send replaces it, and Pause or Quit clears it. A paused PC does not push.

### 8.5 Clip request (phone asks, PC answers once)

For the "Get from PC" and "Sync clipboard" intents, which run without the app's UI and cannot wait for a held connection.

1. The phone sends `CLIP_REQ {}` on a fresh connection, after the handshake.
2. The PC answers with exactly one of:
   - its outbox clip (§8.4), if one is waiting and not expired, which it then clears;
   - otherwise what is on its clipboard now: text wins over an image when both are there, as for a user send;
   - otherwise `ERROR 7` (nothing to send). Like every ERROR, this ends the connection.
3. A clip answer is a `CLIP_PUSH` or `CLIP_BEGIN` plus chunks, acknowledged with `CLIP_ACK` as usual.

Enforcement:
- A paused PC answers `ERROR 5`.
- The answer may go out on a connection that is not held, but only that one clip. A further push without HOLD closes the phone's side as in §8.4.
- `CLIP_REQ` sent to the phone, or a second `CLIP_REQ` before the first is answered, closes the connection.
- The phone may refuse a `CLIP_BEGIN` larger than it can buffer by closing the connection. Extensions do this well below `MAX_IMAGE_CLIP`.

Trust: this lets a paired phone read the PC's clipboard on demand, which STAGE_GET already allows for text. Pause blocks it.

## 9. Errors

`ERROR` frame: `{1: code u16, 2: msg tstr}` then close. Codes: 1 unsupported version · 2 not paired · 3 bad token · 4 frame too large · 5 rate limited or paused · 6 internal · 7 nothing to send (answer to CLIP_REQ, §8.5). Rate limit: ≥ 20 unauthenticated connection attempts/min from one address → drop for 5 min (mitigates LAN spam).

## 10. Security model summary

| Threat | Mitigation |
|---|---|
| Passive LAN sniffing | AEAD on all content frames; handshake carries no secrets |
| Active MITM at pairing | SAS emoji comparison (24-bit: 1 in 16.7 M per attempt), token TTL/single-use, rate limiting |
| Active MITM post-pairing | Static-key MAC in HELLO; HELLO_ACK keyed by `k_confirm` (needs `sk_id_pc`); attacker lacks `sk_id` |
| Phone identity key leaked | Attacker can pose as the phone to the PC, but not as the PC to the phone (v2 `ss_ie`/`k_confirm`; v1 allowed both) |
| Replay of frames | Strictly-increasing per-direction nonce counters; HELLO ts window |
| Evil twin mDNS record | mDNS is a hint only; handshake authenticates |
| Device theft | Keys sealed in Keychain/DPAPI; unpair from the other device stops nothing remotely (documented limitation — content requires *live* proximity anyway) |
| Malicious clipboard content | Receivers treat body as inert data; PC never auto-executes; URL type does not auto-open |

Explicit non-goals of the model: resisting a compromised paired device; hiding metadata (frame sizes/timing) from the LAN; off-LAN operation.

## 11. Version history

| Version | Change | Compatibility |
|---|---|---|
| 1 | Initial protocol. | — |
| 2 | Key schedule adds `ss_ie`; salt prefix `airclip-v2`; HELLO_ACK MAC keyed by `k_confirm` instead of `ss_static` (§6.1, §6.2). Adds HOLD (0x26) and PC-initiated sends on a held connection (§8.4); adds CLIP_REQ (0x27) and ERROR 7 (§8.5); adds PNG/JPEG content types and chunked transfer, CLIP_BEGIN (0x40) / CLIP_CHUNK (0x41) (§8.3). Existing frames, CBOR keys and pairing messages unchanged. | Not wire-compatible with v1. QR, TXT and HELLO carry `v=2`; a v1 peer is rejected (HELLO gets ERROR 1). Existing pairing records stay valid: identity keys are unchanged, so no re-pairing is needed once both sides run v2. |
