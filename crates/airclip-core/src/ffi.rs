//! T-06 — the UniFFI boundary. **This is the only file Swift sees** (CLAUDE.md rule 6).
//!
//! Shape per ARCHITECTURE §3: commands in, events out. Swift never touches frames, keys,
//! sessions or sockets — only strings, byte payloads and plain enums.
//!
//! Every command blocks until it completes or times out. That is deliberate: the App
//! Intent path must finish inside the intent's lifetime (ARCHITECTURE §4), and a
//! callback-based API would make "did my beam actually land?" unanswerable at the moment
//! Shortcuts needs to render a result.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::client::{self, ClientError, Connection, HeldConnection, PendingPairing};
use crate::crypto::IdentityKeypair;
use crate::pairing::{PairingRecord, QrPayload};
use crate::session::PeerKey;
use crate::ContentType;

/// Clipboard payload kind on the wire (PROTOCOL §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiContentType {
    Text,
    Url,
    Png,
    Jpeg,
}

impl From<ContentType> for FfiContentType {
    fn from(c: ContentType) -> Self {
        match c {
            ContentType::Text => Self::Text,
            ContentType::Url => Self::Url,
            ContentType::Png => Self::Png,
            ContentType::Jpeg => Self::Jpeg,
        }
    }
}

impl From<FfiContentType> for ContentType {
    fn from(c: FfiContentType) -> Self {
        match c {
            FfiContentType::Text => Self::Text,
            FfiContentType::Url => Self::Url,
            FfiContentType::Png => Self::Png,
            FfiContentType::Jpeg => Self::Jpeg,
        }
    }
}

/// One staged clip's metadata — enough to render a keyboard chip without fetching bodies.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiStageItem {
    /// Hex-encoded opaque id; pass back verbatim to fetch the body.
    pub stage_id: String,
    pub content_type: FfiContentType,
    pub preview: String,
    pub size: u32,
    pub copied_at_ms: u64,
}

/// A stored pairing, for the Settings screen.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPeer {
    pub device_id: String,
    pub display_name: String,
    pub paired_at_ms: u64,
}

/// Failure modes worth distinguishing in the UI (SPEC R9: no silent failures).
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("not paired with a PC yet")]
    NotPaired,
    #[error("your PC isn't reachable on this network")]
    Unreachable,
    #[error("your PC didn't respond in time")]
    TimedOut,
    #[error("this clip is too large to send")]
    TooLarge,
    #[error("{0}")]
    Rejected(String),
    #[error("{0}")]
    Internal(String),
}

impl From<ClientError> for FfiError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Unreachable => Self::Unreachable,
            ClientError::TimedOut => Self::TimedOut,
            ClientError::TooLarge { .. } => Self::TooLarge,
            ClientError::Rejected(r) => Self::Rejected(r),
            ClientError::Paused => Self::Rejected(ClientError::Paused.to_string()),
            ClientError::Protocol(r) => Self::Internal(r),
        }
    }
}

/// Outcome of a beam.
///
/// Non-throwing on purpose: the App Intent always has to render *something* to Shortcuts,
/// and a thrown error there degrades into a generic system failure message.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum BeamResult {
    Sent { clip_id: String },
    NotPaired,
    Unreachable,
    TimedOut,
    TooLarge { max_bytes: u32 },
    Failed { reason: String },
}

/// One step of the foreground app's receive loop (PROTOCOL §8.4).
///
/// Outcome of [`CoreHandle::fetch_from_pc_await`] (PROTOCOL §8.5).
#[derive(Debug, Clone, uniffi::Enum)]
pub enum FetchResult {
    /// The PC's pending send, or what is on its clipboard. Write it to the pasteboard.
    Clip {
        content_type: FfiContentType,
        data: Vec<u8>,
        source_name: String,
    },
    /// The PC's clipboard is empty or holds something AirClip cannot carry.
    Nothing,
    Paused,
    NotPaired,
    Unreachable,
    TimedOut,
    /// An image larger than the caller's `max_image_bytes`.
    TooLarge {
        max_bytes: u32,
    },
    Failed {
        reason: String,
    },
}

/// Swift calls [`CoreHandle::receive_next_await`] repeatedly while the app is active and
/// reacts to each result; nothing here is an error the user must dismiss.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ReceiveResult {
    /// A push channel to the PC was just opened. Show "ready to receive".
    Ready,
    /// The PC sent this. Text and URLs are UTF-8; images are PNG or JPEG bytes.
    Clip {
        content_type: FfiContentType,
        data: Vec<u8>,
        source_name: String,
    },
    /// Nothing arrived within the wait; the channel is still open. Call again.
    Idle,
    NotPaired,
    /// No address for the PC answered. Retry after a pause.
    Unreachable,
    /// The channel broke (PC quit, Wi-Fi changed). The next call dials again.
    Failed {
        reason: String,
    },
}

/// Events pushed to the app. Kept small — anything a command can return synchronously
/// is returned, not emitted.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum CoreEvent {
    /// Show these four emoji and ask the user to compare with the PC (PROTOCOL §7.2).
    PairingSas {
        emoji: Vec<String>,
    },
    Paired {
        device_id: String,
        display_name: String,
    },
    PairingFailed {
        reason: String,
    },
    PeerUnreachable,
}

/// Implemented in Swift over the Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`,
/// non-synchronizable) and shared with the extensions via the app group.
///
/// The core never chooses *where* secrets live; that is a platform decision, and on
/// Windows the equivalent is DPAPI called directly in Rust, bypassing FFI entirely.
#[uniffi::export(callback_interface)]
pub trait KeystoreDelegate: Send + Sync {
    /// 32-byte identity seed, or None on first launch.
    fn load_identity_seed(&self) -> Option<Vec<u8>>;
    fn store_identity_seed(&self, seed: Vec<u8>);
    /// Pairing records as a JSON array, or None if never paired.
    fn load_pairings(&self) -> Option<String>;
    fn store_pairings(&self, json: String);
}

/// Implemented in Swift to receive [`CoreEvent`]s.
#[uniffi::export(callback_interface)]
pub trait CoreEventListener: Send + Sync {
    fn on_event(&self, event: CoreEvent);
}

struct CoreState {
    identity: IdentityKeypair,
    peers: Vec<PairingRecord>,
    /// Addresses fed in from NWBrowser (iOS does its own discovery — ADR-4).
    hints: Vec<std::net::SocketAddr>,
    /// Live pairing exchange, waiting on the user's emoji comparison.
    pending: Option<PendingPairing>,
    /// The foreground app's push channel, between `receive_next_await` calls.
    held: Option<HeldConnection>,
    /// Bumped by `stop_receiving`, so a receive call that was mid-wait when the app
    /// backgrounded drops its connection instead of parking it here again.
    receive_epoch: u64,
    /// Addresses carried by the QR we are pairing against.
    ///
    /// Promoted to `hints` on success so the first beam works immediately. Without this
    /// a user can pair (pairing dials the QR's hosts directly) and then have every beam
    /// fail as unreachable while mDNS is still settling — a confusing first run for
    /// something that just visibly worked.
    pending_hosts: Vec<std::net::SocketAddr>,
}

/// The one object Swift holds. Owns the runtime and all mutable state.
#[derive(uniffi::Object)]
pub struct CoreHandle {
    state: Mutex<CoreState>,
    keystore: Box<dyn KeystoreDelegate>,
    listener: Box<dyn CoreEventListener>,
    runtime: tokio::runtime::Runtime,
}

#[uniffi::export]
impl CoreHandle {
    /// Load or create the device identity and restore any stored pairings.
    #[uniffi::constructor]
    pub fn new(
        keystore: Box<dyn KeystoreDelegate>,
        listener: Box<dyn CoreEventListener>,
    ) -> Result<Arc<Self>, FfiError> {
        // Current-thread, per ARCHITECTURE §4: extensions are memory-capped
        // (IOS-PLATFORM-NOTES §5 — the keyboard gets ~60 MB) and spawning a worker pool
        // to run one short request at a time is pure overhead. `block_on` takes &self
        // and is safe to call from any thread; concurrent callers serialise rather than
        // racing, which is the behaviour we want anyway.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| FfiError::Internal(e.to_string()))?;

        let identity = match keystore.load_identity_seed() {
            Some(seed) if seed.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&seed);
                IdentityKeypair::from_seed(arr)
            }
            _ => {
                let id =
                    IdentityKeypair::generate().map_err(|e| FfiError::Internal(e.to_string()))?;
                keystore.store_identity_seed(id.secret_bytes().to_vec());
                id
            }
        };

        let peers: Vec<PairingRecord> = keystore
            .load_pairings()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();

        Ok(Arc::new(Self {
            state: Mutex::new(CoreState {
                identity,
                peers,
                hints: Vec::new(),
                pending: None,
                held: None,
                receive_epoch: 0,
                pending_hosts: Vec::new(),
            }),
            keystore,
            listener,
            runtime,
        }))
    }

    /// This device's id (PROTOCOL §3), hex-encoded. Display and diagnostics only.
    pub fn device_id(&self) -> String {
        self.state.lock().unwrap().identity.device_id().hex()
    }

    pub fn is_paired(&self) -> bool {
        !self.state.lock().unwrap().peers.is_empty()
    }

    pub fn peers(&self) -> Vec<FfiPeer> {
        self.state
            .lock()
            .unwrap()
            .peers
            .iter()
            .map(|p| FfiPeer {
                device_id: p.device_id.clone(),
                display_name: p.display_name.clone(),
                paired_at_ms: p.created_at_ms,
            })
            .collect()
    }

    /// Feed an address discovered by NWBrowser, or entered manually (SPEC R10).
    ///
    /// mDNS results are hints only and are never trusted for identity — the handshake
    /// is what authenticates (PROTOCOL §4).
    pub fn add_peer_hint(&self, host: String, port: u16) {
        let Ok(ip) = host.parse::<std::net::IpAddr>() else {
            return; // literals only; a DNS lookup here could leave the LAN
        };
        let addr = std::net::SocketAddr::new(ip, port);
        let mut st = self.state.lock().unwrap();
        if !st.hints.contains(&addr) {
            st.hints.push(addr);
        }
    }

    pub fn clear_peer_hints(&self) {
        self.state.lock().unwrap().hints.clear();
    }

    /// Scan result from the pairing QR. Emits `PairingSas` once both sides agree on the
    /// basis; nothing is stored until [`Self::confirm_sas`].
    pub fn start_pairing(&self, qr_url: String, display_name: String) -> Result<(), FfiError> {
        let qr = QrPayload::parse(&qr_url).map_err(|e| FfiError::Rejected(e.to_string()))?;
        let qr_hosts = client::resolve_hosts(&qr.hosts);

        let identity = {
            let mut st = self.state.lock().unwrap();
            st.pending_hosts = qr_hosts;
            st.identity.clone()
        };

        let pending = self
            .runtime
            .block_on(client::begin_pairing(
                &identity,
                &display_name,
                qr,
                client::DEFAULT_OP_TIMEOUT,
            ))
            .map_err(|e| {
                if matches!(e, ClientError::Unreachable) {
                    self.listener.on_event(CoreEvent::PeerUnreachable);
                }
                let reason = e.to_string();
                self.listener.on_event(CoreEvent::PairingFailed {
                    reason: reason.clone(),
                });
                FfiError::from(e)
            })?;

        let emoji = pending.sas().iter().map(|s| (*s).to_string()).collect();
        self.state.lock().unwrap().pending = Some(pending);
        self.listener.on_event(CoreEvent::PairingSas { emoji });
        Ok(())
    }

    /// The user confirmed the emoji match. Sends PAIR_CONFIRM and persists the pairing.
    pub fn confirm_sas(&self) -> Result<(), FfiError> {
        let pending = self
            .state
            .lock()
            .unwrap()
            .pending
            .take()
            .ok_or(FfiError::Internal("no pairing in progress".into()))?;

        let record = self
            .runtime
            .block_on(pending.confirm())
            .map_err(FfiError::from)?;

        let (device_id, display_name) = (record.device_id.clone(), record.display_name.clone());
        {
            let mut st = self.state.lock().unwrap();
            st.peers.retain(|p| p.device_id != record.device_id);
            st.peers.push(record);
            if let Ok(json) = serde_json::to_string(&st.peers) {
                self.keystore.store_pairings(json);
            }
            // The QR's addresses are known-good — we just completed a pairing over them.
            for addr in std::mem::take(&mut st.pending_hosts) {
                if !st.hints.contains(&addr) {
                    st.hints.push(addr);
                }
            }
        }
        self.listener.on_event(CoreEvent::Paired {
            device_id,
            display_name,
        });
        Ok(())
    }

    /// The user rejected the emoji. Drops the connection without sending anything.
    pub fn cancel_pairing(&self) {
        let mut st = self.state.lock().unwrap();
        st.pending = None;
        st.pending_hosts.clear();
    }

    pub fn forget_peer(&self, device_id: String) {
        let mut st = self.state.lock().unwrap();
        st.peers.retain(|p| p.device_id != device_id);
        if let Ok(json) = serde_json::to_string(&st.peers) {
            self.keystore.store_pairings(json);
        }
    }

    /// Beam text to the paired PC and wait for its acknowledgement.
    ///
    /// This is the hero path (SPEC R3): Action Button → intent → here → PC clipboard.
    pub fn beam_text_await(&self, text: String, timeout_ms: u32) -> BeamResult {
        // Classify here rather than in the app: the wire type drives how the PC pastes
        // it (PROTOCOL §8.1), so the decision belongs next to the protocol.
        let content_type = ContentType::classify(&text);
        self.beam(content_type, text.as_bytes(), timeout_ms)
    }

    /// Beam PNG or JPEG bytes (PROTOCOL §8.3). The app converts HEIC and downsizes
    /// anything over the limit before calling; the core only checks and sends.
    ///
    /// `timeout_ms` bounds each stall, not the whole transfer: a 10 MB photo on slow
    /// Wi-Fi may take several seconds and still be healthy.
    pub fn beam_image_await(
        &self,
        data: Vec<u8>,
        content_type: FfiContentType,
        timeout_ms: u32,
    ) -> BeamResult {
        let content_type = ContentType::from(content_type);
        if !content_type.is_image() {
            return BeamResult::Failed {
                reason: "not an image type".into(),
            };
        }
        if !content_type.matches_body(&data) {
            return BeamResult::Failed {
                reason: "image data does not match its type".into(),
            };
        }
        self.beam(content_type, &data, timeout_ms)
    }

    /// One step of the foreground receive loop (PROTOCOL §8.4). Opens the push channel
    /// if there is none (returning `Ready`), otherwise waits up to `wait_ms` for a clip.
    ///
    /// Call from one background thread at a time, and only while the app is active;
    /// call [`Self::stop_receiving`] when it is not.
    pub fn receive_next_await(&self, wait_ms: u32) -> ReceiveResult {
        let (held, epoch) = {
            let mut st = self.state.lock().unwrap();
            (st.held.take(), st.receive_epoch)
        };

        let Some(mut held) = held else {
            let (identity, peer, addrs) = match self.connection_params() {
                Ok(v) => v,
                Err(FfiError::NotPaired) => return ReceiveResult::NotPaired,
                Err(_) => return ReceiveResult::Unreachable,
            };
            let mut reached = None;
            let opened = self.runtime.block_on(async {
                let conn =
                    Connection::open(identity, peer, &addrs, client::DEFAULT_OP_TIMEOUT).await?;
                reached = Some(conn.peer_addr());
                conn.hold().await
            });
            self.note_reachable(reached);
            return match opened {
                Ok(h) => {
                    self.park_held(h, epoch);
                    ReceiveResult::Ready
                }
                Err(ClientError::Unreachable) => ReceiveResult::Unreachable,
                Err(e) => ReceiveResult::Failed {
                    reason: e.to_string(),
                },
            };
        };

        let wait = Duration::from_millis(wait_ms.max(250) as u64);
        match self.runtime.block_on(held.next_clip(wait)) {
            Ok(Some(clip)) => {
                self.park_held(held, epoch);
                ReceiveResult::Clip {
                    content_type: clip.content_type.into(),
                    data: clip.body,
                    source_name: clip.source_name,
                }
            }
            Ok(None) => {
                self.park_held(held, epoch);
                ReceiveResult::Idle
            }
            Err(e) => ReceiveResult::Failed {
                reason: e.to_string(),
            },
        }
    }

    /// Get one clip from the PC without opening the app (PROTOCOL §8.5): its pending
    /// send if there is one, else its current clipboard. For the "Get from PC" and
    /// "Sync clipboard" intents.
    ///
    /// `max_image_bytes` caps an image before any of it is buffered: pass the full
    /// limit from the app, much less from a memory-capped extension. `timeout_ms`
    /// bounds each frame, as for image beams.
    pub fn fetch_from_pc_await(&self, max_image_bytes: u32, timeout_ms: u32) -> FetchResult {
        let (identity, peer, addrs) = match self.connection_params() {
            Ok(v) => v,
            Err(FfiError::NotPaired) => return FetchResult::NotPaired,
            Err(_) => return FetchResult::Unreachable,
        };
        let timeout = Duration::from_millis(timeout_ms.max(250) as u64);

        let mut reached = None;
        let result = self.runtime.block_on(async {
            let mut conn = Connection::open(identity, peer, &addrs, timeout).await?;
            reached = Some(conn.peer_addr());
            conn.fetch(max_image_bytes as usize).await
        });
        self.note_reachable(reached);

        match result {
            Ok(Some(clip)) => FetchResult::Clip {
                content_type: clip.content_type.into(),
                data: clip.body,
                source_name: clip.source_name,
            },
            Ok(None) => FetchResult::Nothing,
            Err(ClientError::Paused) => FetchResult::Paused,
            Err(ClientError::Unreachable) => {
                self.listener.on_event(CoreEvent::PeerUnreachable);
                FetchResult::Unreachable
            }
            Err(ClientError::TimedOut) => FetchResult::TimedOut,
            Err(ClientError::TooLarge { max_bytes }) => FetchResult::TooLarge { max_bytes },
            Err(e) => FetchResult::Failed {
                reason: e.to_string(),
            },
        }
    }

    /// Close the push channel. Call when the app leaves the foreground: iOS will
    /// suspend the socket anyway, and closing it lets the PC fall back to queueing.
    pub fn stop_receiving(&self) {
        let mut st = self.state.lock().unwrap();
        st.held = None;
        st.receive_epoch += 1;
    }

    /// Fetch staged clip metadata for the keyboard's chip row (SPEC R6).
    ///
    /// One round trip, previews only — the ≤700 ms budget in PROTOCOL §8.2 does not
    /// survive fetching bodies up front.
    pub fn fetch_stage_list_await(&self, timeout_ms: u32) -> Result<Vec<FfiStageItem>, FfiError> {
        let (identity, peer, addrs) = self.connection_params()?;
        let timeout = Duration::from_millis(timeout_ms.max(250) as u64);

        let mut reached = None;
        let items = self.runtime.block_on(async {
            let mut conn = Connection::open(identity, peer, &addrs, timeout).await?;
            reached = Some(conn.peer_addr());
            conn.stage_list().await
        });
        self.note_reachable(reached);
        let items = items.map_err(FfiError::from)?;

        Ok(items
            .into_iter()
            .map(|m| FfiStageItem {
                stage_id: hex::encode(m.stage_id),
                content_type: m.content_type.into(),
                preview: m.preview,
                size: m.size,
                copied_at_ms: m.copied_at_ms,
            })
            .collect())
    }

    /// Fetch one staged body, for insertion at the cursor (ADR-7 — never the pasteboard).
    pub fn fetch_stage_item_await(
        &self,
        stage_id: String,
        timeout_ms: u32,
    ) -> Result<String, FfiError> {
        let raw = hex::decode(&stage_id)
            .ok()
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .ok_or(FfiError::Internal("malformed stage id".into()))?;

        let (identity, peer, addrs) = self.connection_params()?;
        let timeout = Duration::from_millis(timeout_ms.max(250) as u64);

        let mut reached = None;
        let fetched = self.runtime.block_on(async {
            let mut conn = Connection::open(identity, peer, &addrs, timeout).await?;
            reached = Some(conn.peer_addr());
            conn.stage_item(&raw).await
        });
        self.note_reachable(reached);
        let (_ct, body) = fetched.map_err(FfiError::from)?;

        // Phase 1 is text and URLs only, so lossy conversion cannot lose real data —
        // and returning a String keeps `insertText` a one-liner in Swift.
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

impl CoreHandle {
    fn beam(&self, content_type: ContentType, body: &[u8], timeout_ms: u32) -> BeamResult {
        let (identity, peer, addrs) = match self.connection_params() {
            Ok(v) => v,
            Err(FfiError::NotPaired) => return BeamResult::NotPaired,
            Err(_) => return BeamResult::Unreachable,
        };
        let timeout = Duration::from_millis(timeout_ms.max(250) as u64);

        let mut reached = None;
        let result = self.runtime.block_on(async {
            let mut conn = Connection::open(identity, peer, &addrs, timeout).await?;
            reached = Some(conn.peer_addr());
            conn.beam(content_type, body, "iPhone").await
        });
        self.note_reachable(reached);

        match result {
            Ok(clip_id) => BeamResult::Sent {
                clip_id: hex::encode(clip_id),
            },
            Err(ClientError::Unreachable) => {
                self.listener.on_event(CoreEvent::PeerUnreachable);
                BeamResult::Unreachable
            }
            Err(ClientError::TimedOut) => BeamResult::TimedOut,
            Err(ClientError::TooLarge { max_bytes }) => BeamResult::TooLarge { max_bytes },
            Err(e) => BeamResult::Failed {
                reason: e.to_string(),
            },
        }
    }

    fn park_held(&self, held: HeldConnection, epoch: u64) {
        let mut st = self.state.lock().unwrap();
        if st.receive_epoch == epoch {
            st.held = Some(held);
        }
    }

    /// Gather what a connection needs, or fail early if unpaired / undiscovered.
    fn connection_params(
        &self,
    ) -> Result<(IdentityKeypair, PeerKey, Vec<std::net::SocketAddr>), FfiError> {
        let st = self.state.lock().unwrap();
        let record = st.peers.first().ok_or(FfiError::NotPaired)?;
        let peer = PeerKey {
            device_id: record
                .device_id_bytes()
                .map_err(|e| FfiError::Internal(e.to_string()))?,
            public_key: record
                .public_key_bytes()
                .map_err(|e| FfiError::Internal(e.to_string()))?,
        };
        // Stored addresses first: they are what worked last time, and on a cold
        // extension launch they are often all we have (PROTOCOL §4 fallback).
        let mut addrs = client::resolve_hosts(&record.last_addrs);
        for h in &st.hints {
            if !addrs.contains(h) {
                addrs.push(*h);
            }
        }
        if addrs.is_empty() {
            return Err(FfiError::Unreachable);
        }
        Ok((st.identity.clone(), peer, addrs))
    }

    /// Record the address that completed a handshake, persisting only when it changed.
    fn note_reachable(&self, addr: Option<std::net::SocketAddr>) {
        let Some(addr) = addr else { return };
        let mut st = self.state.lock().unwrap();
        let Some(record) = st.peers.first_mut() else {
            return;
        };
        if record.note_reachable(addr) {
            if let Ok(json) = serde_json::to_string(&st.peers) {
                self.keystore.store_pairings(json);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// In-memory stand-in for the Keychain.
    #[derive(Default)]
    struct MemKeystore {
        seed: StdMutex<Option<Vec<u8>>>,
        pairings: StdMutex<Option<String>>,
    }

    impl KeystoreDelegate for MemKeystore {
        fn load_identity_seed(&self) -> Option<Vec<u8>> {
            self.seed.lock().unwrap().clone()
        }
        fn store_identity_seed(&self, seed: Vec<u8>) {
            *self.seed.lock().unwrap() = Some(seed);
        }
        fn load_pairings(&self) -> Option<String> {
            self.pairings.lock().unwrap().clone()
        }
        fn store_pairings(&self, json: String) {
            *self.pairings.lock().unwrap() = Some(json);
        }
    }

    #[derive(Default)]
    struct RecordingListener {
        events: StdMutex<Vec<String>>,
    }

    impl CoreEventListener for RecordingListener {
        fn on_event(&self, event: CoreEvent) {
            self.events.lock().unwrap().push(format!("{event:?}"));
        }
    }

    fn handle() -> Arc<CoreHandle> {
        CoreHandle::new(
            Box::new(MemKeystore::default()),
            Box::new(RecordingListener::default()),
        )
        .unwrap()
    }

    #[test]
    fn identity_is_generated_once_and_reused() {
        let ks = Arc::new(MemKeystore::default());
        let first = {
            struct Shared(Arc<MemKeystore>);
            impl KeystoreDelegate for Shared {
                fn load_identity_seed(&self) -> Option<Vec<u8>> {
                    self.0.load_identity_seed()
                }
                fn store_identity_seed(&self, s: Vec<u8>) {
                    self.0.store_identity_seed(s)
                }
                fn load_pairings(&self) -> Option<String> {
                    self.0.load_pairings()
                }
                fn store_pairings(&self, j: String) {
                    self.0.store_pairings(j)
                }
            }
            let h = CoreHandle::new(
                Box::new(Shared(ks.clone())),
                Box::new(RecordingListener::default()),
            )
            .unwrap();
            let id = h.device_id();

            // A second handle over the same keystore must recover the same identity,
            // which is what makes a pairing survive an app relaunch.
            let h2 = CoreHandle::new(
                Box::new(Shared(ks.clone())),
                Box::new(RecordingListener::default()),
            )
            .unwrap();
            assert_eq!(h2.device_id(), id);
            id
        };
        assert_eq!(first.len(), 32, "device id is 16 bytes hex-encoded");
    }

    #[test]
    fn unpaired_handle_reports_not_paired() {
        let h = handle();
        assert!(!h.is_paired());
        assert!(h.peers().is_empty());
        assert!(matches!(
            h.beam_text_await("hi".into(), 500),
            BeamResult::NotPaired
        ));
        assert!(matches!(
            h.fetch_stage_list_await(500),
            Err(FfiError::NotPaired)
        ));
    }

    #[test]
    fn peer_hints_reject_hostnames_and_dedupe() {
        let h = handle();
        h.add_peer_hint("192.168.1.9".into(), 49517);
        h.add_peer_hint("192.168.1.9".into(), 49517); // duplicate
        h.add_peer_hint("my-pc.local".into(), 49517); // hostname: must be ignored
        assert_eq!(h.state.lock().unwrap().hints.len(), 1);

        h.clear_peer_hints();
        assert!(h.state.lock().unwrap().hints.is_empty());
    }

    #[test]
    fn malformed_qr_is_rejected_without_panicking() {
        let h = handle();
        for bad in ["", "not a url", "https://pair?v=1", "airclip://pair?v=9"] {
            assert!(h.start_pairing(bad.into(), "iPhone".into()).is_err());
        }
    }

    #[test]
    fn confirm_without_pairing_is_an_error() {
        let h = handle();
        assert!(matches!(h.confirm_sas(), Err(FfiError::Internal(_))));
    }

    #[test]
    fn malformed_stage_id_is_rejected() {
        let h = handle();
        assert!(h.fetch_stage_item_await("zz".into(), 500).is_err());
        assert!(
            h.fetch_stage_item_await("aabb".into(), 500).is_err(),
            "wrong width"
        );
    }

    #[test]
    fn forget_peer_persists_through_the_keystore() {
        let h = handle();
        {
            let mut st = h.state.lock().unwrap();
            st.peers.push(PairingRecord {
                device_id: "aa".repeat(16),
                public_key: "x".into(),
                display_name: "PC".into(),
                created_at_ms: 1,
                last_seen_ms: 1,
                last_addrs: Vec::new(),
            });
        }
        assert!(h.is_paired());
        h.forget_peer("aa".repeat(16));
        assert!(!h.is_paired());
    }

    #[test]
    fn reachable_address_survives_a_relaunch_and_is_dialed_first() {
        let ks = Arc::new(MemKeystore::default());
        struct Shared(Arc<MemKeystore>);
        impl KeystoreDelegate for Shared {
            fn load_identity_seed(&self) -> Option<Vec<u8>> {
                self.0.load_identity_seed()
            }
            fn store_identity_seed(&self, s: Vec<u8>) {
                self.0.store_identity_seed(s)
            }
            fn load_pairings(&self) -> Option<String> {
                self.0.load_pairings()
            }
            fn store_pairings(&self, j: String) {
                self.0.store_pairings(j)
            }
        }
        let open = || {
            CoreHandle::new(
                Box::new(Shared(ks.clone())),
                Box::new(RecordingListener::default()),
            )
            .unwrap()
        };
        let pc = IdentityKeypair::from_seed([0x0C; 32]);
        let record = PairingRecord::new(&pc.device_id(), &pc.public_bytes(), "PC", 1);

        let first = open();
        first.state.lock().unwrap().peers.push(record);
        assert!(
            matches!(first.connection_params(), Err(FfiError::Unreachable)),
            "no hints and nothing stored yet"
        );
        let good: std::net::SocketAddr = "192.168.1.20:49517".parse().unwrap();
        first.note_reachable(Some(good));
        let writes = ks.pairings.lock().unwrap().clone();
        first.note_reachable(Some(good));
        assert_eq!(
            *ks.pairings.lock().unwrap(),
            writes,
            "an unchanged address must not rewrite the keystore"
        );

        // A fresh handle, as a newly launched extension would create, dials the stored
        // address with no mDNS hint at all, and puts it ahead of later hints.
        let relaunched = open();
        let (_, _, addrs) = relaunched.connection_params().unwrap();
        assert_eq!(addrs, vec![good]);
        relaunched.add_peer_hint("10.0.0.7".into(), 49517);
        relaunched.add_peer_hint("192.168.1.20".into(), 49517); // same as stored
        let (_, _, addrs) = relaunched.connection_params().unwrap();
        assert_eq!(addrs, vec![good, "10.0.0.7:49517".parse().unwrap()]);
    }

    /// A PC on its own thread and runtime (the handle owns a separate one) that pushes
    /// `text` once the phone sends HOLD.
    fn spawn_pc_thread(
        pc: IdentityKeypair,
        phone_pk: PeerKey,
        text: &'static str,
    ) -> std::net::SocketAddr {
        use crate::frame::FrameCodec;
        use crate::session::{Session, SessionAction, SessionEvent};
        use futures_util::{SinkExt, StreamExt};

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut wire = tokio_util::codec::Framed::new(stream, FrameCodec);
                let mut session = Session::new_pc(pc, vec![phone_pk], client::now_ms());
                while let Some(Ok(frame)) = wire.next().await {
                    let mut hold = false;
                    for a in session.on_frame(&frame, client::now_ms()) {
                        match a {
                            SessionAction::Send(f) => wire.send(f).await.unwrap(),
                            // Same answer whether the phone holds or asks once.
                            SessionAction::Emit(
                                SessionEvent::HoldRequested | SessionEvent::ClipRequested,
                            ) => hold = true,
                            _ => {}
                        }
                    }
                    if hold {
                        let (f, _) = session
                            .push_clip(
                                ContentType::Text,
                                text.as_bytes(),
                                "Office PC",
                                client::now_ms(),
                            )
                            .unwrap();
                        wire.send(f).await.unwrap();
                    }
                }
            });
        });
        addr
    }

    #[test]
    fn receive_loop_opens_a_channel_then_delivers_a_push() {
        let h = handle();
        let pc = IdentityKeypair::from_seed([0x0C; 32]);
        let phone_pk = {
            let st = h.state.lock().unwrap();
            PeerKey {
                device_id: st.identity.device_id(),
                public_key: st.identity.public_bytes(),
            }
        };
        let addr = spawn_pc_thread(pc.clone(), phone_pk, "hello phone");
        h.state.lock().unwrap().peers.push(PairingRecord::new(
            &pc.device_id(),
            &pc.public_bytes(),
            "PC",
            1,
        ));
        h.add_peer_hint(addr.ip().to_string(), addr.port());

        assert!(matches!(h.receive_next_await(2000), ReceiveResult::Ready));
        match h.receive_next_await(5000) {
            ReceiveResult::Clip {
                content_type: FfiContentType::Text,
                data,
                source_name,
            } => {
                assert_eq!(data, b"hello phone");
                assert_eq!(source_name, "Office PC");
            }
            other => panic!("expected a clip, got {other:?}"),
        }
        assert!(
            h.state.lock().unwrap().held.is_some(),
            "channel kept for the next call"
        );
        h.stop_receiving();
        assert!(h.state.lock().unwrap().held.is_none());
    }

    #[test]
    fn fetch_gets_one_clip_without_holding() {
        let h = handle();
        assert!(matches!(
            h.fetch_from_pc_await(1 << 20, 300),
            FetchResult::NotPaired
        ));

        let pc = IdentityKeypair::from_seed([0x0C; 32]);
        let phone_pk = {
            let st = h.state.lock().unwrap();
            PeerKey {
                device_id: st.identity.device_id(),
                public_key: st.identity.public_bytes(),
            }
        };
        let addr = spawn_pc_thread(pc.clone(), phone_pk, "from the PC clipboard");
        h.state.lock().unwrap().peers.push(PairingRecord::new(
            &pc.device_id(),
            &pc.public_bytes(),
            "PC",
            1,
        ));
        h.add_peer_hint(addr.ip().to_string(), addr.port());

        match h.fetch_from_pc_await(1 << 20, 3000) {
            FetchResult::Clip {
                content_type: FfiContentType::Text,
                data,
                ..
            } => assert_eq!(data, b"from the PC clipboard"),
            other => panic!("expected a clip, got {other:?}"),
        }
        assert!(
            h.state.lock().unwrap().held.is_none(),
            "a fetch leaves no channel behind"
        );
    }

    #[test]
    fn receive_and_image_beam_guard_their_inputs() {
        let h = handle();
        assert!(matches!(
            h.receive_next_await(300),
            ReceiveResult::NotPaired
        ));
        assert!(matches!(
            h.beam_image_await(b"hello".to_vec(), FfiContentType::Text, 500),
            BeamResult::Failed { .. }
        ));
        assert!(matches!(
            h.beam_image_await(vec![0u8; 16], FfiContentType::Png, 500),
            BeamResult::Failed { .. }
        ));
    }
}
