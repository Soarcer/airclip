//! Session handshake and encrypted traffic, PROTOCOL.md §6 and §8.
//!
//! Sans-io (ARCHITECTURE §3): `on_frame` returns actions, the caller owns the socket and
//! supplies the clock. The phone always initiates (ADR-3); the PC only ever answers.

use crate::cbor::{MapBuilder, MapReader};
use crate::crypto::{self, AeadChannel, EphemeralKeypair, IdentityKeypair, PublicKeyBytes};
use crate::error::{Error, Result, WireErrorCode};
use crate::frame::{Frame, FrameType};
use crate::stage::{StageMeta, StagedClip};
use crate::{ContentType, DeviceId, Role, CLIP_CHUNK_LEN, MAX_TEXT_CLIP, PROTOCOL_VERSION};

/// HELLO timestamp acceptance window, PROTOCOL §6.1 (±120 s).
pub const HELLO_TS_WINDOW_MS: u64 = 120_000;
/// PROTOCOL §2.
pub const SESSION_IDLE_TIMEOUT_MS: u64 = 60_000;
pub const PING_INTERVAL_MS: u64 = 20_000;

// CBOR keys per PROTOCOL §6.1, §8.1, §8.2, §9. Append-only (ADR-5).
mod key {
    // HELLO
    pub const VERSION: u64 = 1;
    pub const INITIATOR_ID: u64 = 2;
    pub const EPH_PK_I: u64 = 3;
    pub const TS: u64 = 4;
    pub const HELLO_MAC: u64 = 5;
    // HELLO_ACK
    pub const EPH_PK_R: u64 = 1;
    pub const ACK_MAC: u64 = 2;
    // CLIP_PUSH
    pub const CLIP_ID: u64 = 1;
    pub const CONTENT_TYPE: u64 = 2;
    pub const BODY: u64 = 3;
    pub const CREATED_AT: u64 = 4;
    pub const SOURCE_NAME: u64 = 5;
    // CLIP_BEGIN (1, 2, 4, 5 as CLIP_PUSH) and CLIP_CHUNK
    pub const TOTAL_LEN: u64 = 3;
    pub const CHUNK_CLIP_ID: u64 = 1;
    pub const CHUNK_OFFSET: u64 = 2;
    pub const CHUNK_DATA: u64 = 3;
    // CLIP_ACK
    pub const ACK_CLIP_ID: u64 = 1;
    pub const ACK_STATUS: u64 = 2;
    // STAGE_*
    pub const STAGE_ITEMS: u64 = 1;
    pub const STAGE_ID: u64 = 1;
    pub const STAGE_META_ID: u64 = 1;
    pub const STAGE_META_TYPE: u64 = 2;
    pub const STAGE_META_PREVIEW: u64 = 3;
    pub const STAGE_META_SIZE: u64 = 4;
    pub const STAGE_META_COPIED_AT: u64 = 5;
    pub const ITEM_ID: u64 = 1;
    pub const ITEM_TYPE: u64 = 2;
    pub const ITEM_BODY: u64 = 3;
    // ERROR
    pub const ERR_CODE: u64 = 1;
    pub const ERR_MSG: u64 = 2;
}

/// A paired peer's identity, as needed to authenticate a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerKey {
    pub device_id: DeviceId,
    pub public_key: PublicKeyBytes,
}

/// Things the application above the session cares about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Handshake finished; the channel is encrypted from here on.
    Established { peer: DeviceId },
    /// A clip arrived from the peer (PC: write to clipboard; phone: show it).
    ClipArrived {
        clip_id: [u8; 8],
        content_type: ContentType,
        body: Vec<u8>,
        source_name: String,
        created_at_ms: u64,
    },
    /// Our CLIP_PUSH was acknowledged.
    ClipAcked { clip_id: [u8; 8], status: u8 },
    /// PC role: the phone asked for the staged list. Reply via [`Session::send_stage_list`].
    StageListRequested,
    /// PC role: the phone asked for one body. Reply via [`Session::send_stage_item`].
    StageItemRequested { stage_id: [u8; 8] },
    /// PC role: the phone sent HOLD (PROTOCOL §8.4). This connection now accepts
    /// PC-initiated pushes; nothing else from the phone is expected on it but PING.
    HoldRequested,
    /// PC role: the phone asked for one clip (PROTOCOL §8.5). Answer with exactly one
    /// [`Session::push_clip`] / [`Session::begin_clip`], or [`Session::reply_nothing`].
    ClipRequested,
    /// Phone role: the staged list arrived.
    StageList(Vec<StageMeta>),
    /// Phone role: a staged body arrived.
    StageItem {
        stage_id: [u8; 8],
        content_type: ContentType,
        body: Vec<u8>,
    },
    /// Peer sent an ERROR frame; the connection is finished.
    PeerError { code: u16, msg: String },
}

/// Instructions for the transport driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAction {
    Send(Frame),
    Emit(SessionEvent),
    /// Close the connection. Any `Send` before this must still be flushed.
    Close(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Phone: HELLO sent, waiting for HELLO_ACK.
    AwaitingHelloAck,
    /// PC: waiting for HELLO.
    AwaitingHello,
    Established,
    Closed,
}

/// One connection's protocol state.
pub struct Session {
    role: Role,
    identity: IdentityKeypair,
    state: State,
    /// PC role: peers we will accept a handshake from.
    known_peers: Vec<PeerKey>,
    peer: Option<PeerKey>,
    eph: Option<EphemeralKeypair>,
    /// Phone role: our own HELLO ephemeral public key, needed to verify the ACK MAC.
    eph_pk_i: Option<PublicKeyBytes>,
    channel: Option<AeadChannel>,
    last_activity_ms: u64,
    /// Set by the PC agent's Pause menu item (T-12): reject inbound clips with ERROR 5.
    paused: bool,
    /// HOLD was sent (phone) or received (PC): the only state in which the PC may push.
    held: bool,
    /// CLIP_REQ sent (phone) or received (PC) and not yet answered: the PC owes exactly
    /// one clip, which may go out on an unheld connection.
    asked: bool,
    /// A chunked clip being received (PROTOCOL §8.3). One at a time per connection.
    incoming: Option<IncomingClip>,
    /// Receiver-side cap on a chunked clip, at most MAX_IMAGE_CLIP. Lowered by callers
    /// in memory-capped iOS extensions so a 16 MiB image is refused before allocation.
    max_incoming: usize,
}

/// Close reason when a CLIP_BEGIN exceeds [`Session::limit_incoming`].
pub const REFUSED_OVER_LIMIT: &str = "clip larger than this receiver accepts";

struct IncomingClip {
    clip_id: [u8; 8],
    content_type: ContentType,
    total: usize,
    body: Vec<u8>,
    created_at_ms: u64,
    source_name: String,
}

/// Sender-side progress of a chunked clip; see [`Session::begin_clip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingClip {
    pub clip_id: [u8; 8],
    total: usize,
    sent: usize,
}

impl OutgoingClip {
    pub fn is_complete(&self) -> bool {
        self.sent == self.total
    }
}

impl Session {
    /// Phone role: build the HELLO frame that opens a session (PROTOCOL §6.1).
    pub fn start_phone(
        identity: IdentityKeypair,
        peer: PeerKey,
        now_ms: u64,
    ) -> Result<(Self, Frame)> {
        Self::start_phone_with_ephemeral(identity, peer, now_ms, EphemeralKeypair::generate()?)
    }

    /// Deterministic variant for tests and `--simulate-peer`.
    pub fn start_phone_with_ephemeral(
        identity: IdentityKeypair,
        peer: PeerKey,
        now_ms: u64,
        eph: EphemeralKeypair,
    ) -> Result<(Self, Frame)> {
        let ss_static = identity.dh(&peer.public_key);
        let eph_pk_i = eph.public_bytes();

        // MAC covers the canonical encoding of fields 1..4 — see `hello_mac_basis`.
        let basis = hello_mac_basis(&identity.device_id(), &eph_pk_i, now_ms)?;
        let mac = crypto::keyed_mac(&ss_static, &basis);

        let payload = MapBuilder::new()
            .u64(key::VERSION, PROTOCOL_VERSION as u64)
            .bytes(key::INITIATOR_ID, &identity.device_id().0)
            .bytes(key::EPH_PK_I, &eph_pk_i)
            .u64(key::TS, now_ms)
            .bytes(key::HELLO_MAC, &mac)
            .to_vec()?;

        let me = Self {
            role: Role::Phone,
            identity,
            state: State::AwaitingHelloAck,
            known_peers: vec![peer],
            peer: Some(peer),
            eph: Some(eph),
            eph_pk_i: Some(eph_pk_i),
            channel: None,
            last_activity_ms: now_ms,
            paused: false,
            held: false,
            asked: false,
            incoming: None,
            max_incoming: crate::MAX_IMAGE_CLIP,
        };
        Ok((me, Frame::new(FrameType::Hello, payload)))
    }

    /// PC role: wait for a HELLO from any of `known_peers`.
    pub fn new_pc(identity: IdentityKeypair, known_peers: Vec<PeerKey>, now_ms: u64) -> Self {
        Self {
            role: Role::Pc,
            identity,
            state: State::AwaitingHello,
            known_peers,
            peer: None,
            eph: None,
            eph_pk_i: None,
            channel: None,
            last_activity_ms: now_ms,
            paused: false,
            held: false,
            asked: false,
            incoming: None,
            max_incoming: crate::MAX_IMAGE_CLIP,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn peer(&self) -> Option<DeviceId> {
        self.peer.map(|p| p.device_id)
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Refuse chunked clips larger than `max` bytes (closing with [`REFUSED_OVER_LIMIT`]).
    pub fn limit_incoming(&mut self, max: usize) {
        self.max_incoming = max.min(crate::MAX_IMAGE_CLIP);
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// PROTOCOL §2: either side may close after `SESSION_IDLE_TIMEOUT`.
    pub fn is_idle(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_activity_ms) >= SESSION_IDLE_TIMEOUT_MS
    }

    // -----------------------------------------------------------------
    // Inbound
    // -----------------------------------------------------------------

    pub fn on_frame(&mut self, frame: &Frame, now_ms: u64) -> Vec<SessionAction> {
        if self.state == State::Closed {
            return vec![SessionAction::Close("frame after close")];
        }
        self.last_activity_ms = now_ms;

        match (self.state, frame.ty) {
            (State::AwaitingHello, FrameType::Hello) => self.on_hello(frame, now_ms),
            (State::AwaitingHelloAck, FrameType::HelloAck) => self.on_hello_ack(frame),
            (State::Established, _) if frame.ty.is_encrypted() => self.on_encrypted(frame, now_ms),
            _ => self.fail("unexpected frame for session state"),
        }
    }

    fn fail(&mut self, why: &'static str) -> Vec<SessionAction> {
        self.state = State::Closed;
        vec![SessionAction::Close(why)]
    }

    /// Emit an ERROR frame then close (PROTOCOL §9).
    fn wire_error(&mut self, code: WireErrorCode, msg: &'static str) -> Vec<SessionAction> {
        let payload = MapBuilder::new()
            .u64(key::ERR_CODE, code as u64)
            .text(key::ERR_MSG, msg)
            .to_vec()
            .unwrap_or_default();

        // ERROR is an encrypted frame type; before the handshake completes there is no
        // channel, and PROTOCOL §6.1 requires silent closure anyway ("no oracle").
        let mut out = Vec::new();
        if let Some(ch) = self.channel.as_mut() {
            if let Ok(sealed) = ch.seal(FrameType::Error, &payload) {
                out.push(SessionAction::Send(Frame::new(FrameType::Error, sealed)));
            }
        }
        self.state = State::Closed;
        out.push(SessionAction::Close(msg));
        out
    }

    fn on_hello(&mut self, frame: &Frame, now_ms: u64) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(&frame.payload) else {
            return self.fail("malformed HELLO");
        };
        let (Ok(version), Ok(id), Ok(eph_pk_i), Ok(ts), Ok(mac)) = (
            r.u64(key::VERSION),
            r.byte_array::<16>(key::INITIATOR_ID),
            r.byte_array::<32>(key::EPH_PK_I),
            r.u64(key::TS),
            r.byte_array::<32>(key::HELLO_MAC),
        ) else {
            return self.fail("malformed HELLO fields");
        };

        if version != PROTOCOL_VERSION as u64 {
            return self.wire_error(WireErrorCode::UnsupportedVersion, "unsupported version");
        }

        // Replay window, PROTOCOL §6.1. Absolute difference: a clock ahead of ours is
        // just as suspicious as one behind.
        let skew = ts.abs_diff(now_ms);
        if skew > HELLO_TS_WINDOW_MS {
            return self.fail("HELLO timestamp outside replay window");
        }

        let initiator = DeviceId(id);
        let Some(peer) = self
            .known_peers
            .iter()
            .find(|p| p.device_id == initiator)
            .copied()
        else {
            // PROTOCOL §6.1: close silently, do not reveal whether the id is known.
            return self.fail("HELLO from unpaired device");
        };

        let ss_static = self.identity.dh(&peer.public_key);
        let Ok(basis) = hello_mac_basis(&initiator, &eph_pk_i, ts) else {
            return self.fail("failed to rebuild HELLO mac basis");
        };
        if !crypto::verify_mac(&ss_static, &basis, &mac) {
            return self.fail("HELLO mac mismatch");
        }

        let Ok(eph) = EphemeralKeypair::generate() else {
            return self.fail("ephemeral keygen failed");
        };
        let eph_pk_r = eph.public_bytes();

        // PROTOCOL §6.2, PC side: ss_si and ss_ie mirror the phone's DHs.
        let ss_ee = eph.dh(&eph_pk_i);
        let ss_si = eph.dh(&peer.public_key);
        let ss_ie = self.identity.dh(&eph_pk_i);
        let keys = match crypto::derive_session_keys(
            &ss_ee,
            &ss_si,
            &ss_ie,
            &ss_static,
            &initiator,
            &self.identity.device_id(),
        ) {
            Ok(k) => k,
            Err(_) => return self.fail("key derivation failed"),
        };

        // PROTOCOL §6.1: keyed by k_confirm, not ss_static, so a stolen phone key
        // cannot forge it (key-compromise impersonation of the PC).
        let ack_mac = crypto::keyed_mac(&keys.confirm, &ack_basis(&eph_pk_r, &eph_pk_i));

        let Ok(payload) = MapBuilder::new()
            .bytes(key::EPH_PK_R, &eph_pk_r)
            .bytes(key::ACK_MAC, &ack_mac)
            .to_vec()
        else {
            return self.fail("failed to encode HELLO_ACK");
        };

        // PC transmits on c2p and receives on p2c.
        self.channel = Some(AeadChannel::new(keys.c2p, keys.p2c));
        self.peer = Some(peer);
        self.eph = Some(eph);
        self.state = State::Established;

        vec![
            SessionAction::Send(Frame::new(FrameType::HelloAck, payload)),
            SessionAction::Emit(SessionEvent::Established { peer: initiator }),
        ]
    }

    fn on_hello_ack(&mut self, frame: &Frame) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(&frame.payload) else {
            return self.fail("malformed HELLO_ACK");
        };
        let (Ok(eph_pk_r), Ok(mac)) = (
            r.byte_array::<32>(key::EPH_PK_R),
            r.byte_array::<32>(key::ACK_MAC),
        ) else {
            return self.fail("malformed HELLO_ACK fields");
        };
        let (Some(peer), Some(eph), Some(eph_pk_i)) = (self.peer, self.eph.as_ref(), self.eph_pk_i)
        else {
            return self.fail("HELLO_ACK without pending handshake");
        };

        // PROTOCOL §6.2, phone side.
        let ss_static = self.identity.dh(&peer.public_key);
        let ss_ee = eph.dh(&eph_pk_r);
        let ss_si = self.identity.dh(&eph_pk_r);
        let ss_ie = eph.dh(&peer.public_key);
        let keys = match crypto::derive_session_keys(
            &ss_ee,
            &ss_si,
            &ss_ie,
            &ss_static,
            &self.identity.device_id(),
            &peer.device_id,
        ) {
            Ok(k) => k,
            Err(_) => return self.fail("key derivation failed"),
        };

        if !crypto::verify_mac(&keys.confirm, &ack_basis(&eph_pk_r, &eph_pk_i), &mac) {
            // k_confirm depends on ss_ie = DH(eph_i, id_pc): only the holder of sk_id_pc
            // can produce this, even if our own identity key has leaked (PROTOCOL §10).
            return self.fail("HELLO_ACK mac mismatch");
        }

        // Phone transmits on p2c and receives on c2p.
        self.channel = Some(AeadChannel::new(keys.p2c, keys.c2p));
        self.state = State::Established;
        vec![SessionAction::Emit(SessionEvent::Established {
            peer: peer.device_id,
        })]
    }

    fn on_encrypted(&mut self, frame: &Frame, now_ms: u64) -> Vec<SessionAction> {
        let Some(ch) = self.channel.as_mut() else {
            return self.fail("encrypted frame before handshake");
        };
        let plain = match ch.open(frame.ty, &frame.payload) {
            Ok(p) => p,
            // Covers replay (counter reuse), tampering, and wrong-type reuse.
            Err(_) => return self.fail("AEAD open failed"),
        };

        match frame.ty {
            FrameType::ClipPush => self.on_clip_push(&plain, now_ms),
            FrameType::ClipAck => self.on_clip_ack(&plain),
            FrameType::StageListReq => vec![SessionAction::Emit(SessionEvent::StageListRequested)],
            FrameType::StageList => self.on_stage_list(&plain),
            FrameType::StageGet => self.on_stage_get(&plain),
            FrameType::StageItem => self.on_stage_item(&plain),
            FrameType::Hold => self.on_hold(),
            FrameType::ClipReq => self.on_clip_req(),
            FrameType::ClipBegin => self.on_clip_begin(&plain),
            FrameType::ClipChunk => self.on_clip_chunk(&plain),
            FrameType::Ping => match self.seal_frame(FrameType::Pong, &[]) {
                Ok(f) => vec![SessionAction::Send(f)],
                Err(_) => self.fail("failed to seal PONG"),
            },
            FrameType::Pong => Vec::new(),
            FrameType::Error => self.on_error(&plain),
            _ => self.fail("unhandled encrypted frame type"),
        }
    }

    fn on_clip_push(&mut self, plain: &[u8], _now_ms: u64) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed CLIP_PUSH");
        };
        let (Ok(clip_id), Ok(ct), Ok(body)) = (
            r.byte_array::<8>(key::CLIP_ID),
            r.u64(key::CONTENT_TYPE),
            r.bytes(key::BODY).map(|b| b.to_vec()),
        ) else {
            return self.fail("malformed CLIP_PUSH fields");
        };
        let created_at_ms = r.u64(key::CREATED_AT).unwrap_or(0);
        let source_name = r.text(key::SOURCE_NAME).unwrap_or("").to_owned();

        if let Some(refused) = self.refuse_inbound_clip() {
            return refused;
        }
        if body.len() > MAX_TEXT_CLIP {
            return self.wire_error(WireErrorCode::FrameTooLarge, "clip exceeds MAX_TEXT_CLIP");
        }
        let Some(content_type) = parse_content_type(ct) else {
            return self.fail("unknown content type");
        };
        if content_type.is_image() {
            return self.fail("images must use CLIP_BEGIN");
        }
        self.deliver_clip(clip_id, content_type, body, source_name, created_at_ms)
    }

    /// Checks shared by CLIP_PUSH and CLIP_BEGIN. `None` means accept.
    fn refuse_inbound_clip(&mut self) -> Option<Vec<SessionAction>> {
        if self.paused {
            return Some(self.wire_error(WireErrorCode::RateLimited, "beaming paused"));
        }
        // PROTOCOL §8.4: the PC pushes only on a connection the phone opened with HOLD.
        // Anywhere else the phone is mid-request and is not listening for clips.
        if self.role == Role::Phone && !self.held && !self.asked {
            return Some(self.fail("clip pushed on a connection that was not held"));
        }
        None
    }

    fn deliver_clip(
        &mut self,
        clip_id: [u8; 8],
        content_type: ContentType,
        body: Vec<u8>,
        source_name: String,
        created_at_ms: u64,
    ) -> Vec<SessionAction> {
        if !content_type.matches_body(&body) {
            return self.fail("clip body does not match its content type");
        }
        if self.role == Role::Phone {
            // A held connection keeps accepting; a request is answered once.
            self.asked = false;
        }
        let ack = MapBuilder::new()
            .bytes(key::ACK_CLIP_ID, &clip_id)
            .u64(key::ACK_STATUS, 0)
            .to_vec();
        let Ok(ack) = ack else {
            return self.fail("failed to encode CLIP_ACK");
        };
        let ack_frame = match self.seal_frame(FrameType::ClipAck, &ack) {
            Ok(f) => f,
            Err(_) => return self.fail("failed to seal CLIP_ACK"),
        };

        vec![
            SessionAction::Emit(SessionEvent::ClipArrived {
                clip_id,
                content_type,
                body,
                source_name,
                created_at_ms,
            }),
            SessionAction::Send(ack_frame),
        ]
    }

    fn on_clip_begin(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed CLIP_BEGIN");
        };
        let (Ok(clip_id), Ok(ct), Ok(total)) = (
            r.byte_array::<8>(key::CLIP_ID),
            r.u64(key::CONTENT_TYPE),
            r.u64(key::TOTAL_LEN),
        ) else {
            return self.fail("malformed CLIP_BEGIN fields");
        };
        let created_at_ms = r.u64(key::CREATED_AT).unwrap_or(0);
        let source_name = r.text(key::SOURCE_NAME).unwrap_or("").to_owned();

        if let Some(refused) = self.refuse_inbound_clip() {
            return refused;
        }
        if self.incoming.is_some() {
            return self.fail("CLIP_BEGIN while another clip is in flight");
        }
        let Some(content_type) = parse_content_type(ct) else {
            return self.fail("unknown content type");
        };
        if !content_type.is_image() {
            return self.fail("text clips must use CLIP_PUSH");
        }
        let Ok(total) = usize::try_from(total) else {
            return self.wire_error(WireErrorCode::FrameTooLarge, "clip exceeds MAX_IMAGE_CLIP");
        };
        if total == 0 {
            return self.fail("empty chunked clip");
        }
        if total > content_type.max_len() {
            return self.wire_error(WireErrorCode::FrameTooLarge, "clip exceeds MAX_IMAGE_CLIP");
        }
        if total > self.max_incoming {
            return self.fail(REFUSED_OVER_LIMIT);
        }
        self.incoming = Some(IncomingClip {
            clip_id,
            content_type,
            total,
            // The peer is authenticated and total is capped, so reserving up front is
            // safe and avoids repeated reallocation of a multi-megabyte buffer.
            body: Vec::with_capacity(total),
            created_at_ms,
            source_name,
        });
        Vec::new()
    }

    fn on_clip_chunk(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed CLIP_CHUNK");
        };
        let (Ok(clip_id), Ok(offset), Ok(data)) = (
            r.byte_array::<8>(key::CHUNK_CLIP_ID),
            r.u64(key::CHUNK_OFFSET),
            r.bytes(key::CHUNK_DATA),
        ) else {
            return self.fail("malformed CLIP_CHUNK fields");
        };
        let Some(inc) = self.incoming.as_mut() else {
            return self.fail("CLIP_CHUNK without CLIP_BEGIN");
        };
        // Offsets must be exactly contiguous. AEAD counters already stop reordering and
        // replay; this also catches a frame dropped from the stream.
        if inc.clip_id != clip_id
            || offset != inc.body.len() as u64
            || data.is_empty()
            || data.len() > CLIP_CHUNK_LEN
            || inc.body.len() + data.len() > inc.total
        {
            self.incoming = None;
            return self.fail("CLIP_CHUNK out of sequence");
        }
        inc.body.extend_from_slice(data);
        if inc.body.len() < inc.total {
            return Vec::new();
        }
        let done = self.incoming.take().expect("checked above");
        self.deliver_clip(
            done.clip_id,
            done.content_type,
            done.body,
            done.source_name,
            done.created_at_ms,
        )
    }

    fn on_hold(&mut self) -> Vec<SessionAction> {
        if self.role != Role::Pc {
            return self.fail("HOLD sent to the phone");
        }
        if self.held {
            return self.fail("duplicate HOLD");
        }
        self.held = true;
        vec![SessionAction::Emit(SessionEvent::HoldRequested)]
    }

    fn on_clip_req(&mut self) -> Vec<SessionAction> {
        if self.role != Role::Pc {
            return self.fail("CLIP_REQ sent to the phone");
        }
        if self.asked {
            return self.fail("CLIP_REQ while one is outstanding");
        }
        if self.paused {
            return self.wire_error(WireErrorCode::RateLimited, "beaming paused");
        }
        self.asked = true;
        vec![SessionAction::Emit(SessionEvent::ClipRequested)]
    }

    fn on_clip_ack(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed CLIP_ACK");
        };
        let Ok(clip_id) = r.byte_array::<8>(key::ACK_CLIP_ID) else {
            return self.fail("malformed CLIP_ACK id");
        };
        let status = r.u64(key::ACK_STATUS).unwrap_or(0) as u8;
        vec![SessionAction::Emit(SessionEvent::ClipAcked {
            clip_id,
            status,
        })]
    }

    fn on_stage_get(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed STAGE_GET");
        };
        let Ok(stage_id) = r.byte_array::<8>(key::STAGE_ID) else {
            return self.fail("malformed STAGE_GET id");
        };
        vec![SessionAction::Emit(SessionEvent::StageItemRequested {
            stage_id,
        })]
    }

    fn on_stage_list(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed STAGE_LIST");
        };
        let Ok(items) = r.array(key::STAGE_ITEMS) else {
            return self.fail("malformed STAGE_LIST array");
        };

        let mut out = Vec::with_capacity(items.len());
        for v in items {
            let Ok(m) = MapReader::from_value(v.clone()) else {
                return self.fail("malformed STAGE_LIST entry");
            };
            let (Ok(stage_id), Ok(ct), Ok(preview), Ok(size), Ok(copied_at_ms)) = (
                m.byte_array::<8>(key::STAGE_META_ID),
                m.u64(key::STAGE_META_TYPE),
                m.text(key::STAGE_META_PREVIEW).map(|s| s.to_owned()),
                m.u64(key::STAGE_META_SIZE),
                m.u64(key::STAGE_META_COPIED_AT),
            ) else {
                return self.fail("malformed STAGE_LIST entry fields");
            };
            let Ok(content_type) = u8::try_from(ct)
                .map_err(|_| ())
                .and_then(|v| ContentType::try_from(v).map_err(|_| ()))
            else {
                return self.fail("unknown content type in STAGE_LIST");
            };
            out.push(StageMeta {
                stage_id,
                content_type,
                preview,
                size: size as u32,
                copied_at_ms,
            });
        }
        vec![SessionAction::Emit(SessionEvent::StageList(out))]
    }

    fn on_stage_item(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let Ok(r) = MapReader::from_slice(plain) else {
            return self.fail("malformed STAGE_ITEM");
        };
        let (Ok(stage_id), Ok(ct), Ok(body)) = (
            r.byte_array::<8>(key::ITEM_ID),
            r.u64(key::ITEM_TYPE),
            r.bytes(key::ITEM_BODY).map(|b| b.to_vec()),
        ) else {
            return self.fail("malformed STAGE_ITEM fields");
        };
        let Ok(content_type) = u8::try_from(ct)
            .map_err(|_| ())
            .and_then(|v| ContentType::try_from(v).map_err(|_| ()))
        else {
            return self.fail("unknown content type in STAGE_ITEM");
        };
        vec![SessionAction::Emit(SessionEvent::StageItem {
            stage_id,
            content_type,
            body,
        })]
    }

    fn on_error(&mut self, plain: &[u8]) -> Vec<SessionAction> {
        let (code, msg) = MapReader::from_slice(plain)
            .map(|r| {
                (
                    r.u64(key::ERR_CODE).unwrap_or(0) as u16,
                    r.text(key::ERR_MSG).unwrap_or("").to_owned(),
                )
            })
            .unwrap_or((0, String::new()));
        self.state = State::Closed;
        vec![
            SessionAction::Emit(SessionEvent::PeerError { code, msg }),
            SessionAction::Close("peer sent ERROR"),
        ]
    }

    // -----------------------------------------------------------------
    // Outbound
    // -----------------------------------------------------------------

    fn seal_frame(&mut self, ty: FrameType, plain: &[u8]) -> Result<Frame> {
        let ch = self.channel.as_mut().ok_or(Error::Crypto)?;
        Ok(Frame::new(ty, ch.seal(ty, plain)?))
    }

    /// Build a CLIP_PUSH. Returns the frame plus the generated clip id so the caller
    /// can match the eventual CLIP_ACK (PROTOCOL §8.1).
    pub fn push_clip(
        &mut self,
        content_type: ContentType,
        body: &[u8],
        source_name: &str,
        now_ms: u64,
    ) -> Result<(Frame, [u8; 8])> {
        let clip_id = random_clip_id()?;
        let frame = self.push_clip_with_id(clip_id, content_type, body, source_name, now_ms)?;
        Ok((frame, clip_id))
    }

    /// Deterministic variant for tests and `--simulate-peer`.
    pub fn push_clip_with_id(
        &mut self,
        clip_id: [u8; 8],
        content_type: ContentType,
        body: &[u8],
        source_name: &str,
        now_ms: u64,
    ) -> Result<Frame> {
        if content_type.is_image() {
            return Err(Error::InvalidClip("images must use begin_clip"));
        }
        if body.len() > MAX_TEXT_CLIP {
            return Err(Error::FrameTooLarge(body.len() as u32));
        }
        self.check_may_push()?;
        let payload = MapBuilder::new()
            .bytes(key::CLIP_ID, &clip_id)
            .u64(key::CONTENT_TYPE, content_type as u64)
            .bytes(key::BODY, body)
            .u64(key::CREATED_AT, now_ms)
            .text(key::SOURCE_NAME, source_name)
            .to_vec()?;
        let frame = self.seal_frame(FrameType::ClipPush, &payload)?;
        self.settle_request();
        Ok(frame)
    }

    /// PROTOCOL §8.4/§8.5: the PC pushes only on a held connection, or once in answer
    /// to CLIP_REQ.
    fn check_may_push(&self) -> Result<()> {
        if self.role == Role::Pc && !self.held && !self.asked {
            return Err(Error::InvalidClip(
                "PC push on a connection that is not held",
            ));
        }
        Ok(())
    }

    /// The answer to CLIP_REQ has gone out; the PC owes nothing more.
    fn settle_request(&mut self) {
        if self.role == Role::Pc {
            self.asked = false;
        }
    }

    /// Phone role: ask the PC for one clip (PROTOCOL §8.5). The answer is a CLIP_PUSH,
    /// a CLIP_BEGIN plus chunks, or ERROR 7 when the PC has nothing.
    pub fn request_clip(&mut self) -> Result<Frame> {
        if self.role != Role::Phone {
            return Err(Error::InvalidClip("only the phone sends CLIP_REQ"));
        }
        if self.asked {
            return Err(Error::InvalidClip("a CLIP_REQ is already outstanding"));
        }
        let payload = MapBuilder::new().to_vec()?;
        let frame = self.seal_frame(FrameType::ClipReq, &payload)?;
        self.asked = true;
        Ok(frame)
    }

    /// PC role: answer CLIP_REQ with "nothing to send" (ERROR 7). Terminal, like every
    /// ERROR; the caller sends the frame and closes.
    pub fn reply_nothing(&mut self) -> Result<Frame> {
        if self.role != Role::Pc || !self.asked {
            return Err(Error::InvalidClip("no CLIP_REQ to answer"));
        }
        let payload = MapBuilder::new()
            .u64(key::ERR_CODE, WireErrorCode::NothingToSend as u64)
            .text(key::ERR_MSG, "nothing to send")
            .to_vec()?;
        let frame = self.seal_frame(FrameType::Error, &payload)?;
        self.asked = false;
        self.state = State::Closed;
        Ok(frame)
    }

    /// Start a chunked image clip (PROTOCOL §8.3). Follow with [`Self::next_chunk`]
    /// until it returns `None`; the receiver answers with CLIP_ACK once all bytes land.
    ///
    /// The body is passed to each `next_chunk` call rather than held here so a sender
    /// in a memory-capped iOS extension never needs a second copy of it.
    pub fn begin_clip(
        &mut self,
        content_type: ContentType,
        body: &[u8],
        source_name: &str,
        now_ms: u64,
    ) -> Result<(Frame, OutgoingClip)> {
        self.begin_clip_with_id(random_clip_id()?, content_type, body, source_name, now_ms)
    }

    /// Deterministic variant for tests.
    pub fn begin_clip_with_id(
        &mut self,
        clip_id: [u8; 8],
        content_type: ContentType,
        body: &[u8],
        source_name: &str,
        now_ms: u64,
    ) -> Result<(Frame, OutgoingClip)> {
        if !content_type.is_image() {
            return Err(Error::InvalidClip("text clips must use push_clip"));
        }
        if body.is_empty() {
            return Err(Error::InvalidClip("empty image"));
        }
        if body.len() > content_type.max_len() {
            return Err(Error::FrameTooLarge(body.len() as u32));
        }
        if !content_type.matches_body(body) {
            return Err(Error::InvalidClip(
                "image bytes do not match the content type",
            ));
        }
        self.check_may_push()?;
        let payload = MapBuilder::new()
            .bytes(key::CLIP_ID, &clip_id)
            .u64(key::CONTENT_TYPE, content_type as u64)
            .u64(key::TOTAL_LEN, body.len() as u64)
            .u64(key::CREATED_AT, now_ms)
            .text(key::SOURCE_NAME, source_name)
            .to_vec()?;
        let frame = self.seal_frame(FrameType::ClipBegin, &payload)?;
        // The chunks that follow belong to this answer; check_may_push is not
        // consulted again for them.
        self.settle_request();
        Ok((
            frame,
            OutgoingClip {
                clip_id,
                total: body.len(),
                sent: 0,
            },
        ))
    }

    /// The next CLIP_CHUNK of `out`, or `None` once every byte has been sent.
    pub fn next_chunk(&mut self, out: &mut OutgoingClip, body: &[u8]) -> Result<Option<Frame>> {
        if body.len() != out.total {
            return Err(Error::InvalidClip("body changed during a chunked send"));
        }
        if out.is_complete() {
            return Ok(None);
        }
        let end = (out.sent + CLIP_CHUNK_LEN).min(out.total);
        let payload = MapBuilder::new()
            .bytes(key::CHUNK_CLIP_ID, &out.clip_id)
            .u64(key::CHUNK_OFFSET, out.sent as u64)
            .bytes(key::CHUNK_DATA, &body[out.sent..end])
            .to_vec()?;
        let frame = self.seal_frame(FrameType::ClipChunk, &payload)?;
        out.sent = end;
        Ok(Some(frame))
    }

    /// Phone role: turn this connection into the PC's push channel (PROTOCOL §8.4).
    pub fn request_hold(&mut self) -> Result<Frame> {
        if self.role != Role::Phone {
            return Err(Error::InvalidClip("only the phone sends HOLD"));
        }
        let payload = MapBuilder::new().to_vec()?;
        let frame = self.seal_frame(FrameType::Hold, &payload)?;
        self.held = true;
        Ok(frame)
    }

    pub fn is_held(&self) -> bool {
        self.held
    }

    pub fn request_stage_list(&mut self) -> Result<Frame> {
        let payload = MapBuilder::new().to_vec()?;
        self.seal_frame(FrameType::StageListReq, &payload)
    }

    pub fn request_stage_item(&mut self, stage_id: &[u8; 8]) -> Result<Frame> {
        let payload = MapBuilder::new().bytes(key::STAGE_ID, stage_id).to_vec()?;
        self.seal_frame(FrameType::StageGet, &payload)
    }

    /// PC role: answer a [`SessionEvent::StageListRequested`].
    pub fn send_stage_list(&mut self, items: &[StageMeta]) -> Result<Frame> {
        let entries = items
            .iter()
            .map(|m| {
                MapBuilder::new()
                    .bytes(key::STAGE_META_ID, &m.stage_id)
                    .u64(key::STAGE_META_TYPE, m.content_type as u64)
                    .text(key::STAGE_META_PREVIEW, &m.preview)
                    .u64(key::STAGE_META_SIZE, m.size as u64)
                    .u64(key::STAGE_META_COPIED_AT, m.copied_at_ms)
                    .build()
            })
            .collect();
        let payload = MapBuilder::new()
            .array(key::STAGE_ITEMS, entries)
            .to_vec()?;
        self.seal_frame(FrameType::StageList, &payload)
    }

    /// PC role: answer a [`SessionEvent::StageItemRequested`].
    pub fn send_stage_item(&mut self, clip: &StagedClip) -> Result<Frame> {
        let payload = MapBuilder::new()
            .bytes(key::ITEM_ID, &clip.stage_id)
            .u64(key::ITEM_TYPE, clip.content_type as u64)
            .bytes(key::ITEM_BODY, &clip.body)
            .to_vec()?;
        self.seal_frame(FrameType::StageItem, &payload)
    }

    pub fn ping(&mut self) -> Result<Frame> {
        self.seal_frame(FrameType::Ping, &[])
    }
}

/// Canonical bytes the HELLO MAC covers.
///
fn random_clip_id() -> Result<[u8; 8]> {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).map_err(|_| Error::Crypto)?;
    Ok(id)
}

fn parse_content_type(raw: u64) -> Option<ContentType> {
    u8::try_from(raw)
        .ok()
        .and_then(|v| ContentType::try_from(v).ok())
}

/// HELLO_ACK MAC input: `eph_pk_r ‖ eph_pk_i` (PROTOCOL §6.1).
fn ack_basis(eph_pk_r: &PublicKeyBytes, eph_pk_i: &PublicKeyBytes) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(eph_pk_r);
    out[32..].copy_from_slice(eph_pk_i);
    out
}

/// PROTOCOL §6.1 says "fields 1..4 serialized" without pinning an encoding. We define it
/// as the CBOR map containing exactly keys 1–4 in ascending order — deterministic, and
/// re-derivable by the verifier from the parsed values. Documented in PROTOCOL.md §6.1.
fn hello_mac_basis(initiator: &DeviceId, eph_pk_i: &PublicKeyBytes, ts: u64) -> Result<Vec<u8>> {
    MapBuilder::new()
        .u64(key::VERSION, PROTOCOL_VERSION as u64)
        .bytes(key::INITIATOR_ID, &initiator.0)
        .bytes(key::EPH_PK_I, eph_pk_i)
        .u64(key::TS, ts)
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::StageRing;

    const NOW: u64 = 1_700_000_000_000;

    fn identities() -> (IdentityKeypair, IdentityKeypair) {
        (
            IdentityKeypair::from_seed([0xF0; 32]),
            IdentityKeypair::from_seed([0xC1; 32]),
        )
    }

    fn peer_of(k: &IdentityKeypair) -> PeerKey {
        PeerKey {
            device_id: k.device_id(),
            public_key: k.public_bytes(),
        }
    }

    /// Drive both sides through the handshake. Returns established sessions.
    fn handshake() -> (Session, Session) {
        let (ph_id, pc_id) = identities();
        let (mut phone, hello) = Session::start_phone(ph_id.clone(), peer_of(&pc_id), NOW).unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);

        let acts = pc.on_frame(&hello, NOW);
        let ack = match acts.as_slice() {
            [SessionAction::Send(f), SessionAction::Emit(SessionEvent::Established { .. })] => {
                f.clone()
            }
            other => panic!("unexpected PC actions: {other:?}"),
        };
        let acts = phone.on_frame(&ack, NOW);
        assert!(matches!(
            acts.as_slice(),
            [SessionAction::Emit(SessionEvent::Established { .. })]
        ));
        assert!(phone.is_established() && pc.is_established());
        (phone, pc)
    }

    #[test]
    fn handshake_establishes_both_sides() {
        let (ph_id, pc_id) = identities();
        let (phone, pc) = handshake();
        assert_eq!(phone.peer(), Some(pc_id.device_id()));
        assert_eq!(pc.peer(), Some(ph_id.device_id()));
        assert_eq!(phone.role(), Role::Phone);
        assert_eq!(pc.role(), Role::Pc);
    }

    #[test]
    fn hello_with_stale_timestamp_is_rejected() {
        let (ph_id, pc_id) = identities();
        let (_, hello) = Session::start_phone(ph_id.clone(), peer_of(&pc_id), NOW).unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);

        let late = NOW + HELLO_TS_WINDOW_MS + 1;
        assert!(matches!(
            pc.on_frame(&hello, late).as_slice(),
            [SessionAction::Close(
                "HELLO timestamp outside replay window"
            )]
        ));
        assert!(pc.is_closed());
    }

    #[test]
    fn hello_from_the_future_is_also_rejected() {
        let (ph_id, pc_id) = identities();
        let future = NOW + HELLO_TS_WINDOW_MS + 5_000;
        let (_, hello) = Session::start_phone(ph_id.clone(), peer_of(&pc_id), future).unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);
        assert!(matches!(
            pc.on_frame(&hello, NOW).as_slice(),
            [SessionAction::Close(
                "HELLO timestamp outside replay window"
            )]
        ));
    }

    #[test]
    fn hello_at_window_edge_is_accepted() {
        let (ph_id, pc_id) = identities();
        let (_, hello) = Session::start_phone(ph_id.clone(), peer_of(&pc_id), NOW).unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);
        let edge = NOW + HELLO_TS_WINDOW_MS;
        assert!(matches!(
            pc.on_frame(&hello, edge).as_slice(),
            [SessionAction::Send(_), SessionAction::Emit(_)]
        ));
    }

    #[test]
    fn hello_from_unpaired_device_closes_silently() {
        let (ph_id, pc_id) = identities();
        let stranger = IdentityKeypair::from_seed([0x77; 32]);
        let (_, hello) = Session::start_phone(stranger, peer_of(&pc_id), NOW).unwrap();
        // PC only knows the real phone.
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);

        let acts = pc.on_frame(&hello, NOW);
        // No ERROR frame — PROTOCOL §6.1 forbids an oracle.
        assert!(matches!(acts.as_slice(), [SessionAction::Close(_)]));
        assert!(!acts.iter().any(|a| matches!(a, SessionAction::Send(_))));
    }

    #[test]
    fn hello_with_forged_mac_is_rejected() {
        let (ph_id, pc_id) = identities();
        let (_, hello) = Session::start_phone(ph_id.clone(), peer_of(&pc_id), NOW).unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);

        // Rebuild the HELLO with a garbage MAC but otherwise valid fields.
        let r = MapReader::from_slice(&hello.payload).unwrap();
        let forged = MapBuilder::new()
            .u64(key::VERSION, r.u64(key::VERSION).unwrap())
            .bytes(
                key::INITIATOR_ID,
                &r.byte_array::<16>(key::INITIATOR_ID).unwrap(),
            )
            .bytes(key::EPH_PK_I, &r.byte_array::<32>(key::EPH_PK_I).unwrap())
            .u64(key::TS, r.u64(key::TS).unwrap())
            .bytes(key::HELLO_MAC, &[0u8; 32])
            .to_vec()
            .unwrap();

        assert!(matches!(
            pc.on_frame(&Frame::new(FrameType::Hello, forged), NOW)
                .as_slice(),
            [SessionAction::Close("HELLO mac mismatch")]
        ));
    }

    #[test]
    fn hello_ack_with_forged_mac_is_rejected() {
        // An evil-twin PC that answers mDNS but lacks sk_id_pc cannot pass this.
        let (ph_id, pc_id) = identities();
        let (mut phone, _) = Session::start_phone(ph_id, peer_of(&pc_id), NOW).unwrap();
        let evil = EphemeralKeypair::from_seed([0x66; 32]);
        let forged = MapBuilder::new()
            .bytes(key::EPH_PK_R, &evil.public_bytes())
            .bytes(key::ACK_MAC, &[0u8; 32])
            .to_vec()
            .unwrap();
        assert!(matches!(
            phone
                .on_frame(&Frame::new(FrameType::HelloAck, forged), NOW)
                .as_slice(),
            [SessionAction::Close("HELLO_ACK mac mismatch")]
        ));
    }

    #[test]
    fn hello_ack_keyed_only_by_phone_secrets_is_rejected() {
        // Key-compromise impersonation (PROTOCOL §6.1, §10): with the phone's identity key
        // leaked, ss_static, ss_si and ss_ee are all computable without sk_id_pc. v1 keyed
        // the ACK MAC with ss_static, so that sufficed to pose as the PC. v2 keys it with
        // k_confirm, which also needs ss_ie = DH(eph_i, id_pc).
        const PHONE_EPH: [u8; 32] = [0x5A; 32];
        let (ph_id, pc_id) = identities();
        let eph_pk_i = EphemeralKeypair::from_seed(PHONE_EPH).public_bytes();
        let eph_r = EphemeralKeypair::from_seed([0x66; 32]);
        let eph_pk_r = eph_r.public_bytes();
        let basis = ack_basis(&eph_pk_r, &eph_pk_i);

        let ss_static = ph_id.dh(&pc_id.public_bytes());
        let without_ss_ie = crypto::derive_session_keys(
            &eph_r.dh(&eph_pk_i),
            &ph_id.dh(&eph_pk_r),
            &[0u8; 32],
            &ss_static,
            &ph_id.device_id(),
            &pc_id.device_id(),
        )
        .unwrap();

        for mac_key in [*ss_static, *without_ss_ie.confirm] {
            let (mut phone, _) = Session::start_phone_with_ephemeral(
                ph_id.clone(),
                peer_of(&pc_id),
                NOW,
                EphemeralKeypair::from_seed(PHONE_EPH),
            )
            .unwrap();
            let ack = MapBuilder::new()
                .bytes(key::EPH_PK_R, &eph_pk_r)
                .bytes(key::ACK_MAC, &crypto::keyed_mac(&mac_key, &basis))
                .to_vec()
                .unwrap();
            assert!(matches!(
                phone
                    .on_frame(&Frame::new(FrameType::HelloAck, ack), NOW)
                    .as_slice(),
                [SessionAction::Close("HELLO_ACK mac mismatch")]
            ));
            assert!(!phone.is_established());
        }
    }

    #[test]
    fn honest_hello_ack_mac_uses_confirm_key() {
        // Positive control for the test above: the same fixed ephemeral completes a
        // handshake with the real PC, so the rejection there is about the key, not setup.
        let (ph_id, pc_id) = identities();
        let (mut phone, hello) = Session::start_phone_with_ephemeral(
            ph_id.clone(),
            peer_of(&pc_id),
            NOW,
            EphemeralKeypair::from_seed([0x5A; 32]),
        )
        .unwrap();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);
        let ack = match pc.on_frame(&hello, NOW).as_slice() {
            [SessionAction::Send(f), ..] => f.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        assert!(matches!(
            phone.on_frame(&ack, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::Established { .. })]
        ));
    }

    #[test]
    fn unsupported_version_gets_wire_error_semantics() {
        let (ph_id, pc_id) = identities();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);
        let payload = MapBuilder::new()
            .u64(key::VERSION, 99)
            .bytes(key::INITIATOR_ID, &ph_id.device_id().0)
            .bytes(key::EPH_PK_I, &[0u8; 32])
            .u64(key::TS, NOW)
            .bytes(key::HELLO_MAC, &[0u8; 32])
            .to_vec()
            .unwrap();
        let acts = pc.on_frame(&Frame::new(FrameType::Hello, payload), NOW);
        assert!(matches!(acts.last(), Some(SessionAction::Close(_))));
        assert!(pc.is_closed());
    }

    // --- traffic ---

    #[test]
    fn clip_push_round_trip_with_ack() {
        let (mut phone, mut pc) = handshake();
        let (push, clip_id) = phone
            .push_clip(
                ContentType::Text,
                b"hello from iPhone",
                "Bernhard's iPhone",
                NOW,
            )
            .unwrap();

        let acts = pc.on_frame(&push, NOW);
        let (arrived, ack) = match acts.as_slice() {
            [SessionAction::Emit(e), SessionAction::Send(f)] => (e.clone(), f.clone()),
            other => panic!("unexpected: {other:?}"),
        };
        match arrived {
            SessionEvent::ClipArrived {
                content_type,
                body,
                source_name,
                clip_id: got_id,
                ..
            } => {
                assert_eq!(content_type, ContentType::Text);
                assert_eq!(body, b"hello from iPhone");
                assert_eq!(source_name, "Bernhard's iPhone");
                assert_eq!(got_id, clip_id);
            }
            other => panic!("expected ClipArrived, got {other:?}"),
        }

        // Phone receives the ACK.
        assert!(matches!(
            phone.on_frame(&ack, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipAcked {
                status: 0,
                ..
            })]
        ));
    }

    #[test]
    fn replayed_frame_closes_the_session() {
        // T-04 acceptance: counter reuse must terminate the session.
        let (mut phone, mut pc) = handshake();
        let (push, _) = phone
            .push_clip(ContentType::Text, b"once", "iPhone", NOW)
            .unwrap();
        assert!(pc
            .on_frame(&push, NOW)
            .iter()
            .any(|a| matches!(a, SessionAction::Emit(SessionEvent::ClipArrived { .. }))));

        assert!(matches!(
            pc.on_frame(&push, NOW).as_slice(),
            [SessionAction::Close("AEAD open failed")]
        ));
        assert!(pc.is_closed());
    }

    #[test]
    fn tampered_ciphertext_closes_the_session() {
        let (mut phone, mut pc) = handshake();
        let (mut push, _) = phone
            .push_clip(ContentType::Text, b"data", "iPhone", NOW)
            .unwrap();
        let last = push.payload.len() - 1;
        push.payload[last] ^= 0xFF;
        assert!(matches!(
            pc.on_frame(&push, NOW).as_slice(),
            [SessionAction::Close("AEAD open failed")]
        ));
    }

    #[test]
    fn paused_pc_rejects_clips_with_wire_error() {
        let (mut phone, mut pc) = handshake();
        pc.set_paused(true);
        let (push, _) = phone
            .push_clip(ContentType::Text, b"nope", "iPhone", NOW)
            .unwrap();

        let acts = pc.on_frame(&push, NOW);
        // ERROR frame out, then close (PROTOCOL §9 code 5).
        assert!(matches!(acts.first(), Some(SessionAction::Send(f)) if f.ty == FrameType::Error));
        assert!(matches!(acts.last(), Some(SessionAction::Close(_))));

        // The phone can still decrypt and surface it.
        let err = match acts.first() {
            Some(SessionAction::Send(f)) => f.clone(),
            _ => unreachable!(),
        };
        assert!(matches!(
            phone.on_frame(&err, NOW).as_slice(),
            [
                SessionAction::Emit(SessionEvent::PeerError { code: 5, .. }),
                SessionAction::Close(_)
            ]
        ));
    }

    #[test]
    fn oversize_clip_is_refused_by_sender_and_receiver() {
        let (mut phone, mut pc) = handshake();
        let too_big = vec![b'x'; MAX_TEXT_CLIP + 1];
        assert!(phone
            .push_clip(ContentType::Text, &too_big, "iPhone", NOW)
            .is_err());

        // And if a non-conforming client sends one anyway, the PC refuses it.
        let payload = MapBuilder::new()
            .bytes(key::CLIP_ID, &[1u8; 8])
            .u64(key::CONTENT_TYPE, ContentType::Text as u64)
            .bytes(key::BODY, &too_big)
            .u64(key::CREATED_AT, NOW)
            .text(key::SOURCE_NAME, "rogue")
            .to_vec()
            .unwrap();
        let frame = phone.seal_frame(FrameType::ClipPush, &payload).unwrap();
        let acts = pc.on_frame(&frame, NOW);
        assert!(matches!(acts.last(), Some(SessionAction::Close(_))));
    }

    #[test]
    fn unknown_content_type_closes_session() {
        let (mut phone, mut pc) = handshake();
        let payload = MapBuilder::new()
            .bytes(key::CLIP_ID, &[1u8; 8])
            .u64(key::CONTENT_TYPE, 42) // reserved / unimplemented
            .bytes(key::BODY, b"x")
            .u64(key::CREATED_AT, NOW)
            .text(key::SOURCE_NAME, "iPhone")
            .to_vec()
            .unwrap();
        let frame = phone.seal_frame(FrameType::ClipPush, &payload).unwrap();
        assert!(matches!(
            pc.on_frame(&frame, NOW).as_slice(),
            [SessionAction::Close("unknown content type")]
        ));
    }

    #[test]
    fn stage_pull_round_trip() {
        let (mut phone, mut pc) = handshake();
        let mut ring = StageRing::default();
        for i in 0..3u8 {
            ring.push_with_id(
                [i; 8],
                ContentType::Text,
                format!("clip {i}").into_bytes(),
                NOW + i as u64,
            )
            .unwrap();
        }

        // Phone asks for the list.
        let req = phone.request_stage_list().unwrap();
        assert!(matches!(
            pc.on_frame(&req, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::StageListRequested)]
        ));
        let list_frame = pc.send_stage_list(&ring.list()).unwrap();

        let list = match phone.on_frame(&list_frame, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::StageList(l))] => l.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].preview, "clip 2", "newest first");
        assert_eq!(list[0].stage_id, [2u8; 8]);

        // Phone fetches one body.
        let get = phone.request_stage_item(&list[0].stage_id).unwrap();
        let asked = match pc.on_frame(&get, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::StageItemRequested { stage_id })] => *stage_id,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(asked, [2u8; 8]);

        let item_frame = pc.send_stage_item(ring.get(&asked).unwrap()).unwrap();
        match phone.on_frame(&item_frame, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::StageItem {
                stage_id,
                body,
                content_type,
            })] => {
                assert_eq!(*stage_id, [2u8; 8]);
                assert_eq!(body, b"clip 2");
                assert_eq!(*content_type, ContentType::Text);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ping_is_answered_with_pong() {
        let (mut phone, mut pc) = handshake();
        let ping = phone.ping().unwrap();
        let pong = match pc.on_frame(&ping, NOW).as_slice() {
            [SessionAction::Send(f)] => f.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(pong.ty, FrameType::Pong);
        // Pong itself produces no further actions.
        assert!(phone.on_frame(&pong, NOW).is_empty());
    }

    #[test]
    fn idle_timeout_tracks_last_activity() {
        let (mut phone, mut pc) = handshake();
        assert!(!pc.is_idle(NOW));
        assert!(pc.is_idle(NOW + SESSION_IDLE_TIMEOUT_MS));

        let ping = phone.ping().unwrap();
        pc.on_frame(&ping, NOW + 30_000);
        assert!(!pc.is_idle(NOW + 30_000 + SESSION_IDLE_TIMEOUT_MS - 1));
        assert!(pc.is_idle(NOW + 30_000 + SESSION_IDLE_TIMEOUT_MS));
    }

    #[test]
    fn plaintext_frame_after_handshake_is_rejected() {
        let (_, mut pc) = handshake();
        // A second HELLO on an established session is a protocol violation.
        assert!(matches!(
            pc.on_frame(&Frame::new(FrameType::Hello, vec![]), NOW)
                .as_slice(),
            [SessionAction::Close(_)]
        ));
    }

    #[test]
    fn encrypted_frame_before_handshake_is_rejected() {
        let (ph_id, pc_id) = identities();
        let mut pc = Session::new_pc(pc_id, vec![peer_of(&ph_id)], NOW);
        assert!(matches!(
            pc.on_frame(&Frame::new(FrameType::ClipPush, vec![0; 32]), NOW)
                .as_slice(),
            [SessionAction::Close(_)]
        ));
    }

    #[test]
    fn frames_after_close_are_refused() {
        let (_, mut pc) = handshake();
        pc.on_frame(&Frame::new(FrameType::Hello, vec![]), NOW);
        assert!(pc.is_closed());
        assert!(matches!(
            pc.on_frame(&Frame::new(FrameType::Ping, vec![]), NOW)
                .as_slice(),
            [SessionAction::Close("frame after close")]
        ));
    }

    #[test]
    fn malformed_encrypted_payloads_never_panic() {
        for bad in [vec![], vec![0xFF], vec![0xA1, 0x01], b"garbage".to_vec()] {
            let (mut phone, mut pc) = handshake();
            let frame = phone.seal_frame(FrameType::ClipPush, &bad).unwrap();
            let acts = pc.on_frame(&frame, NOW);
            assert!(matches!(acts.last(), Some(SessionAction::Close(_))));
        }
    }

    #[test]
    fn hello_mac_basis_is_stable() {
        // Guards against an accidental reordering that would break interop.
        let id = DeviceId([0xAB; 16]);
        let a = hello_mac_basis(&id, &[0x11; 32], 1234).unwrap();
        let b = hello_mac_basis(&id, &[0x11; 32], 1234).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, hello_mac_basis(&id, &[0x11; 32], 1235).unwrap());
        assert_ne!(a, hello_mac_basis(&id, &[0x12; 32], 1234).unwrap());
    }

    // --- PC-initiated push (§8.4) and chunked images (§8.3) ---

    /// A PNG-signed body of `len` bytes; content beyond the signature is irrelevant to
    /// the protocol, which only checks the magic.
    fn fake_png(len: usize) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend((0..len - 8).map(|i| (i % 251) as u8));
        v
    }

    fn held_pair() -> (Session, Session) {
        let (mut phone, mut pc) = handshake();
        let hold = phone.request_hold().unwrap();
        assert!(matches!(
            pc.on_frame(&hold, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::HoldRequested)]
        ));
        assert!(phone.is_held() && pc.is_held());
        (phone, pc)
    }

    /// Feed `frames` to `rx` and return the final actions (all earlier ones must be empty).
    fn deliver(rx: &mut Session, frames: &[Frame]) -> Vec<SessionAction> {
        let (last, rest) = frames.split_last().unwrap();
        for f in rest {
            let acts = rx.on_frame(f, NOW);
            assert!(acts.is_empty(), "mid-transfer frame produced {acts:?}");
        }
        rx.on_frame(last, NOW)
    }

    fn chunked(tx: &mut Session, ct: ContentType, body: &[u8]) -> (Vec<Frame>, [u8; 8]) {
        let (begin, mut out) = tx.begin_clip(ct, body, "src", NOW).unwrap();
        let mut frames = vec![begin];
        while let Some(f) = tx.next_chunk(&mut out, body).unwrap() {
            frames.push(f);
        }
        assert!(out.is_complete());
        (frames, out.clip_id)
    }

    #[test]
    fn pc_pushes_text_on_a_held_connection() {
        let (mut phone, mut pc) = held_pair();
        let (push, clip_id) = pc
            .push_clip(ContentType::Url, b"https://example.com", "PC", NOW)
            .unwrap();
        let ack = match phone.on_frame(&push, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::ClipArrived {
                content_type: ContentType::Url,
                body,
                ..
            }), SessionAction::Send(ack)] => {
                assert_eq!(body, b"https://example.com");
                ack.clone()
            }
            other => panic!("unexpected: {other:?}"),
        };
        assert!(matches!(
            pc.on_frame(&ack, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipAcked { clip_id: id, status: 0 })] if *id == clip_id
        ));
    }

    #[test]
    fn pc_cannot_push_without_hold() {
        let (mut phone, mut pc) = handshake();
        assert!(pc.push_clip(ContentType::Text, b"x", "PC", NOW).is_err());
        assert!(pc
            .begin_clip(ContentType::Png, &fake_png(64), "PC", NOW)
            .is_err());

        // A PC that pushes anyway (buggy or hostile) is cut off by the phone: on an
        // unheld connection the phone is mid-request and must not take a clip.
        pc.held = true;
        let (push, _) = pc.push_clip(ContentType::Text, b"x", "PC", NOW).unwrap();
        assert!(matches!(
            phone.on_frame(&push, NOW).as_slice(),
            [SessionAction::Close(
                "clip pushed on a connection that was not held"
            )]
        ));
    }

    #[test]
    fn hold_is_phone_to_pc_only_and_once() {
        let (mut phone, mut pc) = handshake();
        assert!(pc.request_hold().is_err());

        let hold = phone.request_hold().unwrap();
        pc.on_frame(&hold, NOW);
        let again = phone.seal_frame(FrameType::Hold, &[0xA0]).unwrap();
        assert!(matches!(
            pc.on_frame(&again, NOW).as_slice(),
            [SessionAction::Close("duplicate HOLD")]
        ));

        let (mut phone, mut pc) = handshake();
        pc.held = true; // let the PC seal one, as a confused peer might
        let bogus = pc.seal_frame(FrameType::Hold, &[0xA0]).unwrap();
        assert!(matches!(
            phone.on_frame(&bogus, NOW).as_slice(),
            [SessionAction::Close("HOLD sent to the phone")]
        ));
    }

    #[test]
    fn image_round_trips_in_chunks_phone_to_pc() {
        let (mut phone, mut pc) = handshake();
        // Not a multiple of the chunk size, so the last chunk is short.
        let body = fake_png(2 * CLIP_CHUNK_LEN + 12_345);
        let (frames, clip_id) = chunked(&mut phone, ContentType::Png, &body);
        assert_eq!(frames.len(), 1 + 3, "BEGIN + three chunks");

        let ack = match deliver(&mut pc, &frames).as_slice() {
            [SessionAction::Emit(SessionEvent::ClipArrived {
                content_type: ContentType::Png,
                body: got,
                clip_id: id,
                ..
            }), SessionAction::Send(ack)] => {
                assert_eq!(got, &body);
                assert_eq!(*id, clip_id);
                ack.clone()
            }
            other => panic!("unexpected: {other:?}"),
        };
        assert!(matches!(
            phone.on_frame(&ack, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipAcked {
                status: 0,
                ..
            })]
        ));
    }

    #[test]
    fn image_round_trips_in_chunks_pc_to_phone() {
        let (mut phone, mut pc) = held_pair();
        let mut body = vec![0xFF, 0xD8, 0xFF, 0xE0];
        body.resize(CLIP_CHUNK_LEN + 1, 7);
        let (frames, _) = chunked(&mut pc, ContentType::Jpeg, &body);
        assert!(matches!(
            deliver(&mut phone, &frames).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipArrived { content_type: ContentType::Jpeg, body: got, .. }),
             SessionAction::Send(_)] if *got == body
        ));
    }

    #[test]
    fn a_dropped_chunk_closes_the_connection() {
        let (mut phone, mut pc) = handshake();
        let body = fake_png(3 * CLIP_CHUNK_LEN);
        let (frames, _) = chunked(&mut phone, ContentType::Png, &body);
        // AEAD counters only require *increasing* nonces, so a frame silently removed
        // from the stream would still decrypt; the offset check is what catches it.
        assert!(pc.on_frame(&frames[0], NOW).is_empty());
        assert!(pc.on_frame(&frames[1], NOW).is_empty());
        assert!(matches!(
            pc.on_frame(&frames[3], NOW).as_slice(),
            [SessionAction::Close("CLIP_CHUNK out of sequence")]
        ));
        assert!(pc.is_closed());
    }

    #[test]
    fn chunk_without_begin_or_second_begin_is_refused() {
        let (mut phone, mut pc) = handshake();
        let body = fake_png(1000);
        let (frames, _) = chunked(&mut phone, ContentType::Png, &body);
        assert!(matches!(
            pc.on_frame(&frames[1], NOW).as_slice(),
            [SessionAction::Close(_)]
        ));

        let (mut phone, mut pc) = handshake();
        let (a, _) = chunked(&mut phone, ContentType::Png, &body);
        let (b, _) = chunked(&mut phone, ContentType::Png, &body);
        assert!(pc.on_frame(&a[0], NOW).is_empty());
        assert!(matches!(
            pc.on_frame(&b[0], NOW).as_slice(),
            [SessionAction::Close(
                "CLIP_BEGIN while another clip is in flight"
            )]
        ));
    }

    #[test]
    fn image_types_and_limits_are_enforced_on_both_ends() {
        let (mut phone, mut pc) = handshake();
        let png = fake_png(100);
        // Sender side.
        assert!(
            phone.push_clip(ContentType::Png, &png, "s", NOW).is_err(),
            "images must chunk"
        );
        assert!(
            phone
                .begin_clip(ContentType::Text, b"hi", "s", NOW)
                .is_err(),
            "text must not"
        );
        assert!(
            phone.begin_clip(ContentType::Jpeg, &png, "s", NOW).is_err(),
            "magic mismatch"
        );
        assert!(phone
            .begin_clip(
                ContentType::Png,
                &fake_png(crate::MAX_IMAGE_CLIP + 1),
                "s",
                NOW
            )
            .is_err());

        // Receiver side: a sender that skips its own checks.
        let begin = |s: &mut Session, ct: u64, total: u64| {
            let p = MapBuilder::new()
                .bytes(key::CLIP_ID, &[1; 8])
                .u64(key::CONTENT_TYPE, ct)
                .u64(key::TOTAL_LEN, total)
                .to_vec()
                .unwrap();
            s.seal_frame(FrameType::ClipBegin, &p).unwrap()
        };
        let too_big = begin(
            &mut phone,
            ContentType::Png as u64,
            crate::MAX_IMAGE_CLIP as u64 + 1,
        );
        let acts = pc.on_frame(&too_big, NOW);
        assert!(
            matches!(acts.as_slice(), [SessionAction::Send(f), SessionAction::Close(_)] if f.ty == FrameType::Error)
        );

        let (mut phone, mut pc) = handshake();
        let text_begin = begin(&mut phone, ContentType::Text as u64, 10);
        assert!(matches!(
            pc.on_frame(&text_begin, NOW).as_slice(),
            [SessionAction::Close("text clips must use CLIP_PUSH")]
        ));

        // An image smuggled into CLIP_PUSH.
        let (mut phone, mut pc) = handshake();
        let p = MapBuilder::new()
            .bytes(key::CLIP_ID, &[2; 8])
            .u64(key::CONTENT_TYPE, ContentType::Png as u64)
            .bytes(key::BODY, &png)
            .to_vec()
            .unwrap();
        let smuggled = phone.seal_frame(FrameType::ClipPush, &p).unwrap();
        assert!(matches!(
            pc.on_frame(&smuggled, NOW).as_slice(),
            [SessionAction::Close("images must use CLIP_BEGIN")]
        ));
    }

    #[test]
    fn body_that_lies_about_its_type_is_refused_on_arrival() {
        let (mut phone, mut pc) = handshake();
        let not_png = vec![0u8; 64];
        let begin = MapBuilder::new()
            .bytes(key::CLIP_ID, &[3; 8])
            .u64(key::CONTENT_TYPE, ContentType::Png as u64)
            .u64(key::TOTAL_LEN, 64)
            .to_vec()
            .unwrap();
        let chunk = MapBuilder::new()
            .bytes(key::CHUNK_CLIP_ID, &[3; 8])
            .u64(key::CHUNK_OFFSET, 0)
            .bytes(key::CHUNK_DATA, &not_png)
            .to_vec()
            .unwrap();
        let frames = [
            phone.seal_frame(FrameType::ClipBegin, &begin).unwrap(),
            phone.seal_frame(FrameType::ClipChunk, &chunk).unwrap(),
        ];
        assert!(matches!(
            deliver(&mut pc, &frames).as_slice(),
            [SessionAction::Close(
                "clip body does not match its content type"
            )]
        ));
    }

    #[test]
    fn paused_pc_refuses_images_too() {
        let (mut phone, mut pc) = handshake();
        pc.set_paused(true);
        let (frames, _) = chunked(&mut phone, ContentType::Png, &fake_png(100));
        let acts = pc.on_frame(&frames[0], NOW);
        assert!(
            matches!(acts.as_slice(), [SessionAction::Send(f), SessionAction::Close("beaming paused")] if f.ty == FrameType::Error)
        );
    }

    // ---- CLIP_REQ (PROTOCOL §8.5) ----

    /// Phone asks; returns the PC after it has seen the request.
    fn asked_pair() -> (Session, Session) {
        let (mut phone, mut pc) = handshake();
        let req = phone.request_clip().unwrap();
        assert!(matches!(
            pc.on_frame(&req, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipRequested)]
        ));
        (phone, pc)
    }

    #[test]
    fn clip_req_is_answered_once_with_text() {
        let (mut phone, mut pc) = asked_pair();
        let (push, clip_id) = pc
            .push_clip(ContentType::Text, b"from the PC", "PC", NOW)
            .unwrap();
        let ack = match phone.on_frame(&push, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::ClipArrived { body, .. }), SessionAction::Send(a)] =>
            {
                assert_eq!(body, b"from the PC");
                a.clone()
            }
            other => panic!("unexpected: {other:?}"),
        };
        assert!(matches!(
            pc.on_frame(&ack, NOW).as_slice(),
            [SessionAction::Emit(SessionEvent::ClipAcked { clip_id: id, .. })] if *id == clip_id
        ));

        // The answer is spent on both ends: the PC may not push again, and a second
        // push forced through anyway closes the phone's side.
        assert!(pc.push_clip(ContentType::Text, b"more", "PC", NOW).is_err());
        pc.asked = true;
        let (extra, _) = pc.push_clip(ContentType::Text, b"more", "PC", NOW).unwrap();
        assert!(matches!(
            phone.on_frame(&extra, NOW).as_slice(),
            [SessionAction::Close(_)]
        ));
    }

    #[test]
    fn clip_req_can_be_answered_with_a_chunked_image() {
        let (mut phone, mut pc) = asked_pair();
        let png = fake_png(CLIP_CHUNK_LEN + 99);
        let (frames, _) = chunked(&mut pc, ContentType::Png, &png);
        assert!(frames.len() > 2, "more than one chunk");
        match deliver(&mut phone, &frames).as_slice() {
            [SessionAction::Emit(SessionEvent::ClipArrived {
                content_type: ContentType::Png,
                body,
                ..
            }), SessionAction::Send(_)] => assert_eq!(body, &png),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(pc.push_clip(ContentType::Text, b"x", "PC", NOW).is_err());
    }

    #[test]
    fn clip_req_nothing_is_error_7_and_ends_the_session() {
        let (mut phone, mut pc) = asked_pair();
        let nothing = pc.reply_nothing().unwrap();
        assert!(pc.is_closed());
        match phone.on_frame(&nothing, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::PeerError { code, .. }), SessionAction::Close(_)] => {
                assert_eq!(*code, WireErrorCode::NothingToSend as u16)
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clip_req_roles_and_duplicates() {
        let (mut phone, mut pc) = handshake();
        assert!(pc.request_clip().is_err(), "only the phone asks");
        assert!(pc.reply_nothing().is_err(), "nothing was asked");

        let first = phone.request_clip().unwrap();
        assert!(phone.request_clip().is_err(), "one request at a time");
        pc.on_frame(&first, NOW);
        phone.asked = false; // a confused phone asking again
        let second = phone.request_clip().unwrap();
        assert!(matches!(
            pc.on_frame(&second, NOW).as_slice(),
            [SessionAction::Close(_)]
        ));

        // A CLIP_REQ arriving at the phone closes it.
        let (mut phone, mut pc) = handshake();
        pc.role = Role::Phone;
        let bogus = pc.request_clip().unwrap();
        assert!(matches!(
            phone.on_frame(&bogus, NOW).as_slice(),
            [SessionAction::Close(_)]
        ));
    }

    #[test]
    fn paused_pc_answers_clip_req_with_error_5() {
        let (mut phone, mut pc) = handshake();
        pc.set_paused(true);
        let req = phone.request_clip().unwrap();
        let err = match pc.on_frame(&req, NOW).as_slice() {
            [SessionAction::Send(f), SessionAction::Close(_)] => f.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        assert!(matches!(
            phone.on_frame(&err, NOW).as_slice(),
            [
                SessionAction::Emit(SessionEvent::PeerError { code: 5, .. }),
                SessionAction::Close(_)
            ]
        ));
    }
}
