//! T-10 — TCP accept loop feeding `airclip-core` sessions.
//!
//! ADR-3: the PC only ever listens. One connection carries either a pairing exchange
//! (plaintext PAIR_* frames) or a session (HELLO then encrypted frames); the first frame
//! decides which. A session the phone turns into a push channel with HOLD is how the PC
//! sends on its own initiative (PROTOCOL §8.4).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use airclip_core::crypto::IdentityKeypair;
use airclip_core::frame::{Frame, FrameCodec, FrameType};
use airclip_core::pairing::{PairingAction, PairingRecord, PcPairing};
use airclip_core::session::{PeerKey, Session, SessionAction, SessionEvent};
use airclip_core::stage::StageRing;
use airclip_core::{ContentType, DEFAULT_PORT};
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::codec::Framed;

use crate::keystore::Keystore;

/// Unauthenticated connection attempts per address per minute (PROTOCOL §9 code 5).
const RATE_LIMIT_PER_MIN: u32 = 20;
const RATE_LIMIT_BAN_MS: u64 = 5 * 60 * 1000;
/// How long a send made while no phone is listening waits for one (PROTOCOL §8.4).
pub const OUTBOX_TTL_MS: u64 = 10 * 60 * 1000;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Things the agent's UI layer reacts to (tray status, toasts, pairing window).
#[derive(Debug, Clone)]
pub enum AgentEvent {
    PeerConnected {
        device_id: String,
    },
    PeerDisconnected {
        device_id: String,
    },
    /// A clip arrived and should be written to the Windows clipboard.
    ClipArrived {
        content_type: ContentType,
        body: Vec<u8>,
        source_name: String,
    },
    /// Pairing produced a SAS to display next to the QR.
    PairingSas([&'static str; 4]),
    Paired {
        record: Box<PairingRecord>,
    },
    PairingFailed {
        reason: String,
    },
    /// A phone opened a push channel: "Send to iPhone" will deliver immediately.
    PhoneListening {
        device_id: String,
    },
    /// The last push channel closed: sends now wait in the outbox.
    PhoneStoppedListening,
    /// The phone acknowledged a clip the PC sent it.
    DeliveredToPhone {
        content_type: ContentType,
    },
    /// A push could not be written; the phone will not get it.
    SendFailed {
        reason: String,
    },
    /// The phone asked for a clip (PROTOCOL §8.5) and acknowledged what it got.
    PhoneFetched {
        content_type: ContentType,
    },
}

/// Reads what "Get from PC" returns when nothing is queued (PROTOCOL §8.5). Blocking.
pub type ClipboardSource = Arc<dyn Fn() -> Option<(ContentType, Vec<u8>)> + Send + Sync>;

/// A clip the user asked to send to the phone. The body is shared, not copied, when
/// more than one phone is listening.
#[derive(Debug, Clone)]
pub struct OutboundClip {
    pub content_type: ContentType,
    pub body: Arc<Vec<u8>>,
    pub queued_ms: u64,
}

/// What [`AgentState::send_to_phone`] did with a clip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Handed to this many open push channels; `DeliveredToPhone` follows per ACK.
    Pushing {
        phones: usize,
    },
    /// No phone listening; kept for [`OUTBOX_TTL_MS`] and sent when one connects.
    Queued,
    Paused,
    TooLarge {
        max_bytes: usize,
    },
    /// The bytes are not what the content type says (should not happen for clipboard
    /// reads; checked because the phone would close the connection on it).
    Invalid,
}

struct Holder {
    id: u64,
    tx: mpsc::UnboundedSender<OutboundClip>,
}

/// Shared agent state. Cheap to clone; every connection task gets a handle.
#[derive(Clone)]
pub struct AgentState {
    pub identity: IdentityKeypair,
    pub display_name: String,
    pub stage: Arc<Mutex<StageRing>>,
    pub peers: Arc<Mutex<Vec<PairingRecord>>>,
    pub keystore: Arc<Keystore>,
    pub events: mpsc::UnboundedSender<AgentEvent>,
    /// Set by the tray's Pause item (T-12). Change it through [`AgentState::set_paused`],
    /// which also enforces what pausing means for staged clips.
    pub paused: Arc<Mutex<bool>>,
    /// Shared by the clipboard watcher and every clipboard write, so the watcher can
    /// recognise our own writes. One instance per agent: a fresh guard per write is never
    /// seen by the watcher, and beamed clips would be re-staged and offered back.
    pub clipboard_guard: crate::clipboard::OwnWriteGuard,
    /// Active pairing token, present only while the pairing window is open.
    pub pairing: Arc<Mutex<Option<PairingOffer>>>,
    /// Port actually bound (may be ephemeral if 49517 was taken).
    port: Arc<Mutex<u16>>,
    /// Tray tooltip sink. Absent until the shell starts, and always absent off-Windows.
    #[cfg(windows)]
    tray: Arc<Mutex<Option<crate::tray::TrayHandle>>>,
    rate: Arc<Mutex<RateLimiter>>,
    /// Open push channels (PROTOCOL §8.4), one per phone connection that sent HOLD.
    holders: Arc<Mutex<Vec<Holder>>>,
    next_holder_id: Arc<AtomicU64>,
    /// The latest send made while no phone was listening.
    outbox: Arc<Mutex<Option<OutboundClip>>>,
    /// Live clipboard reader installed by the Windows shell. When absent (tests, other
    /// hosts) the newest staged clip answers instead; when present it is authoritative,
    /// so an empty clipboard never falls back to an older copy.
    clipboard_source: Arc<Mutex<Option<ClipboardSource>>>,
}

/// Tray tooltip sink that silently does nothing before the shell exists.
#[cfg(windows)]
pub struct TrayStatusSink(Option<crate::tray::TrayHandle>);

#[cfg(windows)]
impl TrayStatusSink {
    pub fn set_status(&self, status: crate::tray::Status, peer_name: Option<&str>) {
        if let Some(h) = &self.0 {
            h.set_status(status, peer_name);
        }
    }
}

/// A pairing window's token and the hosts printed into its QR.
#[derive(Debug, Clone)]
pub struct PairingOffer {
    pub token: [u8; 16],
    pub issued_ms: u64,
    pub hosts: Vec<String>,
}

impl AgentState {
    pub fn new(
        identity: IdentityKeypair,
        display_name: String,
        keystore: Arc<Keystore>,
        peers: Vec<PairingRecord>,
        events: mpsc::UnboundedSender<AgentEvent>,
    ) -> Self {
        Self {
            identity,
            display_name,
            stage: Arc::new(Mutex::new(StageRing::default())),
            peers: Arc::new(Mutex::new(peers)),
            keystore,
            events,
            paused: Arc::new(Mutex::new(false)),
            clipboard_guard: crate::clipboard::OwnWriteGuard::default(),
            pairing: Arc::new(Mutex::new(None)),
            port: Arc::new(Mutex::new(DEFAULT_PORT)),
            #[cfg(windows)]
            tray: Arc::new(Mutex::new(None)),
            holders: Arc::new(Mutex::new(Vec::new())),
            next_holder_id: Arc::new(AtomicU64::new(1)),
            outbox: Arc::new(Mutex::new(None)),
            clipboard_source: Arc::new(Mutex::new(None)),
            rate: Arc::new(Mutex::new(RateLimiter::default())),
        }
    }

    pub fn is_paused(&self) -> bool {
        *self.paused.lock().unwrap()
    }

    /// Pause or resume beaming (PROTOCOL §8.2, SPEC R5).
    ///
    /// Pausing stops traffic in both directions: inbound clips get ERROR 5, nothing new is
    /// staged, and the staged ring is wiped so a paused PC offers the phone nothing.
    pub fn set_paused(&self, paused: bool) {
        *self.paused.lock().unwrap() = paused;
        if paused {
            self.stage.lock().unwrap().clear();
            self.outbox.lock().unwrap().take();
        }
    }

    /// Send a clip to the phone on the user's initiative (PROTOCOL §8.4): straight down
    /// every open push channel, or into the one-slot outbox if none is open.
    pub fn send_to_phone(&self, content_type: ContentType, body: Vec<u8>) -> SendOutcome {
        if self.is_paused() {
            return SendOutcome::Paused;
        }
        if body.len() > content_type.max_len() {
            return SendOutcome::TooLarge {
                max_bytes: content_type.max_len(),
            };
        }
        if body.is_empty() || !content_type.matches_body(&body) {
            return SendOutcome::Invalid;
        }
        tracing::info!(
            bytes = body.len(),
            ?content_type,
            hash = %short_hash(&body),
            "send to phone requested"
        );
        let clip = OutboundClip {
            content_type,
            body: Arc::new(body),
            queued_ms: now_ms(),
        };
        let mut holders = self.holders.lock().unwrap();
        holders.retain(|h| !h.tx.is_closed());
        let mut phones = 0;
        for h in holders.iter() {
            if h.tx.send(clip.clone()).is_ok() {
                phones += 1;
            }
        }
        if phones > 0 {
            self.outbox.lock().unwrap().take();
            SendOutcome::Pushing { phones }
        } else {
            *self.outbox.lock().unwrap() = Some(clip);
            SendOutcome::Queued
        }
    }

    pub fn has_listening_phone(&self) -> bool {
        self.holders
            .lock()
            .unwrap()
            .iter()
            .any(|h| !h.tx.is_closed())
    }

    /// A phone sent HOLD. Returns the channel the session task drains, pre-loaded with
    /// the outbox if it holds a send that has not expired.
    fn register_holder(&self) -> (u64, mpsc::UnboundedReceiver<OutboundClip>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = self.next_holder_id.fetch_add(1, Ordering::Relaxed);
        if let Some(clip) = self.take_outbox() {
            let _ = tx.send(clip);
        }
        self.holders.lock().unwrap().push(Holder { id, tx });
        (id, rx)
    }

    /// The outbox clip, if it is still fresh and the agent is not paused. Consumed.
    fn take_outbox(&self) -> Option<OutboundClip> {
        let clip = self.outbox.lock().unwrap().take()?;
        if now_ms().saturating_sub(clip.queued_ms) <= OUTBOX_TTL_MS && !self.is_paused() {
            Some(clip)
        } else {
            tracing::debug!("outbox clip expired before a phone connected");
            None
        }
    }

    /// Cancel a queued send (toast "Cancel" action). True if there was one.
    pub fn cancel_outbox(&self) -> bool {
        self.outbox.lock().unwrap().take().is_some()
    }

    /// Where "Get from PC" reads when nothing is queued. The Windows shell installs a
    /// live clipboard reader; without one the newest staged clip answers.
    pub fn set_clipboard_source(&self, source: ClipboardSource) {
        *self.clipboard_source.lock().unwrap() = Some(source);
    }

    /// PROTOCOL §8.5: the outbox first, else the clipboard now. `None` is ERROR 7.
    async fn answer_request(&self) -> Option<OutboundClip> {
        if self.is_paused() {
            return None;
        }
        if let Some(clip) = self.take_outbox() {
            return Some(clip);
        }
        let source = self.clipboard_source.lock().unwrap().clone();
        let stage = self.stage.clone();
        // Clipboard access blocks (retries, PNG encoding); keep it off the reactor.
        let read = tokio::task::spawn_blocking(move || match source {
            Some(read) => read(),
            None => {
                let ring = stage.lock().unwrap();
                ring.newest().map(|c| (c.content_type, c.body.clone()))
            }
        })
        .await
        .ok()
        .flatten()?;
        let (content_type, body) = read;
        if body.is_empty()
            || body.len() > content_type.max_len()
            || !content_type.matches_body(&body)
        {
            tracing::debug!(bytes = body.len(), ?content_type, "clipboard not sendable");
            return None;
        }
        tracing::info!(
            bytes = body.len(),
            ?content_type,
            hash = %short_hash(&body),
            "answering phone's clip request"
        );
        Some(OutboundClip {
            content_type,
            body: Arc::new(body),
            queued_ms: now_ms(),
        })
    }

    fn unregister_holder(&self, id: u64) {
        let mut holders = self.holders.lock().unwrap();
        holders.retain(|h| h.id != id && !h.tx.is_closed());
        if holders.is_empty() {
            drop(holders);
            self.emit(AgentEvent::PhoneStoppedListening);
        }
    }

    /// Stage a locally copied clip, unless beaming is paused.
    pub fn stage_local_clip(&self, content_type: ContentType, body: Vec<u8>, now_ms: u64) {
        if self.is_paused() {
            tracing::debug!("paused; local clip not staged");
            return;
        }
        let mut ring = self.stage.lock().unwrap();
        match ring.push(content_type, body, now_ms) {
            Ok(_) => tracing::debug!(staged = ring.len(), "staged local clip"),
            Err(e) => tracing::debug!(error = %e, "clip not staged"),
        }
    }

    /// Port the agent actually bound, so a later pairing window advertises the right one.
    pub fn listen_port(&self) -> u16 {
        *self.port.lock().unwrap()
    }

    pub fn set_listen_port(&self, port: u16) {
        *self.port.lock().unwrap() = port;
    }

    #[cfg(windows)]
    pub fn set_tray(&self, handle: crate::tray::TrayHandle) {
        *self.tray.lock().unwrap() = Some(handle);
    }

    /// Tooltip updater. Returns a no-op sink before the shell has started so callers
    /// never have to branch on whether the tray exists yet.
    #[cfg(windows)]
    pub fn tray(&self) -> TrayStatusSink {
        TrayStatusSink(self.tray.lock().unwrap().clone())
    }

    pub fn peer_keys(&self) -> Vec<PeerKey> {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| {
                Some(PeerKey {
                    device_id: r.device_id_bytes().ok()?,
                    public_key: r.public_key_bytes().ok()?,
                })
            })
            .collect()
    }

    fn emit(&self, e: AgentEvent) {
        let _ = self.events.send(e);
    }
}

/// Per-source-address connection throttle (PROTOCOL §9).
#[derive(Default)]
struct RateLimiter {
    window_start_ms: HashMap<IpAddr, u64>,
    counts: HashMap<IpAddr, u32>,
    banned_until_ms: HashMap<IpAddr, u64>,
}

impl RateLimiter {
    fn allow(&mut self, ip: IpAddr, now: u64) -> bool {
        if let Some(&until) = self.banned_until_ms.get(&ip) {
            if now < until {
                return false;
            }
            self.banned_until_ms.remove(&ip);
        }
        let start = self.window_start_ms.entry(ip).or_insert(now);
        if now.saturating_sub(*start) >= 60_000 {
            *start = now;
            self.counts.insert(ip, 0);
        }
        let c = self.counts.entry(ip).or_insert(0);
        *c += 1;
        if *c > RATE_LIMIT_PER_MIN {
            self.banned_until_ms.insert(ip, now + RATE_LIMIT_BAN_MS);
            return false;
        }
        true
    }
}

/// Bind `DEFAULT_PORT`, falling back to an ephemeral port (PROTOCOL §4).
pub async fn bind() -> Result<TcpListener> {
    match TcpListener::bind(("0.0.0.0", DEFAULT_PORT)).await {
        Ok(l) => Ok(l),
        Err(e) => {
            tracing::warn!(port = DEFAULT_PORT, error = %e, "default port unavailable, using ephemeral");
            TcpListener::bind(("0.0.0.0", 0))
                .await
                .context("binding ephemeral port")
        }
    }
}

/// Accept loop. Runs until the listener errors unrecoverably.
pub async fn serve(listener: TcpListener, state: AgentState) -> Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "listening");

    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                continue;
            }
        };

        let allowed = state.rate.lock().unwrap().allow(peer_addr.ip(), now_ms());
        if !allowed {
            tracing::warn!(%peer_addr, "rate limited, dropping");
            continue;
        }

        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, peer_addr, st).await {
                tracing::debug!(%peer_addr, error = %e, "connection ended");
            }
        });
    }
}

/// One connection: either a pairing exchange or a session, decided by the first frame.
async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: AgentState,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut wire = Framed::new(stream, FrameCodec);

    let Some(first) = wire.next().await else {
        return Ok(()); // closed before sending anything
    };
    let first = first.context("decoding first frame")?;

    match first.ty {
        FrameType::PairReq => run_pairing(&mut wire, first, state).await,
        FrameType::Hello => run_session(&mut wire, first, state).await,
        other => {
            tracing::debug!(%peer_addr, ?other, "unexpected opening frame");
            Ok(())
        }
    }
}

async fn run_pairing(
    wire: &mut Framed<TcpStream, FrameCodec>,
    first: Frame,
    state: AgentState,
) -> Result<()> {
    let Some(offer) = state.pairing.lock().unwrap().clone() else {
        tracing::debug!("PAIR_REQ with no pairing window open");
        return Ok(());
    };

    let mut fsm = PcPairing::with_token(
        &state.identity,
        state.display_name.clone(),
        offer.hosts.clone(),
        offer.token,
        offer.issued_ms,
    );

    let mut frame = first;
    loop {
        for action in fsm.on_frame(&frame, now_ms()) {
            match action {
                PairingAction::Send(f) => wire.send(f).await?,
                PairingAction::ShowSas(sas) => state.emit(AgentEvent::PairingSas(sas)),
                PairingAction::Completed(record) => {
                    let all = state.keystore.upsert_pairing((*record).clone())?;
                    *state.peers.lock().unwrap() = all;
                    // Token is single-use: close the window as soon as it succeeds.
                    *state.pairing.lock().unwrap() = None;
                    tracing::info!(device_id = %record.device_id, "paired");
                    state.emit(AgentEvent::Paired { record });
                    return Ok(());
                }
                PairingAction::Failed(reason) => {
                    tracing::warn!(reason, "pairing failed");
                    state.emit(AgentEvent::PairingFailed {
                        reason: reason.to_string(),
                    });
                    return Ok(());
                }
            }
        }
        let Some(next) = wire.next().await else {
            return Ok(());
        };
        frame = next.context("decoding pairing frame")?;
    }
}

async fn run_session(
    wire: &mut Framed<TcpStream, FrameCodec>,
    first: Frame,
    state: AgentState,
) -> Result<()> {
    let mut ctx = SessionCtx::default();
    let result = session_loop(wire, first, &state, &mut ctx).await;
    // Runs on every exit path, including `?` above: a holder left registered would
    // swallow sends meant for the outbox.
    if let Some(id) = ctx.holder_id.take() {
        state.unregister_holder(id);
    }
    if let Some(id) = ctx.connected_id.take() {
        state.emit(AgentEvent::PeerDisconnected { device_id: id });
    }
    result
}

#[derive(Default)]
struct SessionCtx {
    connected_id: Option<String>,
    holder_id: Option<u64>,
}

async fn session_loop(
    wire: &mut Framed<TcpStream, FrameCodec>,
    first: Frame,
    state: &AgentState,
    ctx: &mut SessionCtx,
) -> Result<()> {
    let mut session = Session::new_pc(state.identity.clone(), state.peer_keys(), now_ms());
    let mut outbound: Option<mpsc::UnboundedReceiver<OutboundClip>> = None;
    // Pushes awaiting CLIP_ACK, so the toast can say what arrived.
    let mut unacked: HashMap<[u8; 8], ContentType> = HashMap::new();
    // Clips sent in answer to CLIP_REQ, so the ACK is reported as a fetch.
    let mut fetched: Option<[u8; 8]> = None;
    let mut pending = Some(first);

    loop {
        if let Some(frame) = pending.take() {
            // Pause can be toggled from the tray mid-session.
            session.set_paused(state.is_paused());
            for action in session.on_frame(&frame, now_ms()) {
                match action {
                    SessionAction::Send(f) => wire.send(f).await?,
                    SessionAction::Emit(SessionEvent::HoldRequested) => {
                        let (id, rx) = state.register_holder();
                        ctx.holder_id = Some(id);
                        outbound = Some(rx);
                        let device_id = ctx.connected_id.clone().unwrap_or_default();
                        tracing::info!(%device_id, "phone is listening for sends");
                        state.emit(AgentEvent::PhoneListening { device_id });
                    }
                    SessionAction::Emit(SessionEvent::ClipRequested) => {
                        let Some(clip) = state.answer_request().await else {
                            wire.send(session.reply_nothing()?).await?;
                            return Ok(());
                        };
                        let clip_id =
                            push_clip(wire, &mut session, &clip, &state.display_name).await?;
                        unacked.insert(clip_id, clip.content_type);
                        fetched = Some(clip_id);
                    }
                    SessionAction::Emit(SessionEvent::ClipAcked { clip_id, status }) => {
                        let Some(content_type) = unacked.remove(&clip_id) else {
                            tracing::debug!("CLIP_ACK for a clip we did not push");
                            continue;
                        };
                        if status == 0 && fetched == Some(clip_id) {
                            state.emit(AgentEvent::PhoneFetched { content_type });
                        } else if status == 0 {
                            state.emit(AgentEvent::DeliveredToPhone { content_type });
                        } else {
                            state.emit(AgentEvent::SendFailed {
                                reason: format!("the iPhone refused it (status {status})"),
                            });
                        }
                    }
                    SessionAction::Emit(event) => {
                        if let Some(reply) =
                            handle_event(event, &mut session, state, &mut ctx.connected_id)?
                        {
                            wire.send(reply).await?;
                        }
                    }
                    SessionAction::Close(why) => {
                        tracing::debug!(why, "closing session");
                        return Ok(());
                    }
                }
            }
        }

        let idle = std::time::Duration::from_millis(airclip_core::session::SESSION_IDLE_TIMEOUT_MS);
        tokio::select! {
            // Framed::next is cancel-safe: a frame half-read when a push wins the race
            // stays buffered for the next iteration.
            next = tokio::time::timeout(idle, wire.next()) => match next {
                Ok(Some(f)) => pending = Some(f.context("decoding session frame")?),
                // Peer closed, or idle timeout elapsed (PROTOCOL §2). A held connection
                // is pinged every 20 s, so only a dead phone reaches the timeout.
                Ok(None) | Err(_) => return Ok(()),
            },
            Some(clip) = recv_outbound(&mut outbound) => {
                match push_clip(wire, &mut session, &clip, &state.display_name).await {
                    Ok(clip_id) => {
                        unacked.insert(clip_id, clip.content_type);
                    }
                    Err(e) => {
                        state.emit(AgentEvent::SendFailed { reason: e.to_string() });
                        return Err(e);
                    }
                }
            }
        }
    }
}

/// Pending forever when this connection is not a push channel, so `select!` only ever
/// wakes on the wire.
async fn recv_outbound(
    rx: &mut Option<mpsc::UnboundedReceiver<OutboundClip>>,
) -> Option<OutboundClip> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Write one PC-initiated clip (PROTOCOL §8.1 or §8.3). The ACK comes back through the
/// normal read path as `ClipAcked`.
async fn push_clip(
    wire: &mut Framed<TcpStream, FrameCodec>,
    session: &mut Session,
    clip: &OutboundClip,
    source_name: &str,
) -> Result<[u8; 8]> {
    let body = clip.body.as_slice();
    let clip_id = if clip.content_type.is_image() {
        let (begin, mut out) =
            session.begin_clip(clip.content_type, body, source_name, now_ms())?;
        wire.send(begin).await?;
        while let Some(chunk) = session.next_chunk(&mut out, body)? {
            wire.send(chunk).await?;
        }
        out.clip_id
    } else {
        let (frame, clip_id) = session.push_clip(clip.content_type, body, source_name, now_ms())?;
        wire.send(frame).await?;
        clip_id
    };
    tracing::info!(bytes = body.len(), content_type = ?clip.content_type, "pushed clip to phone");
    Ok(clip_id)
}

/// Translate a core event into agent-level effects, optionally producing a reply frame.
fn handle_event(
    event: SessionEvent,
    session: &mut Session,
    state: &AgentState,
    connected_id: &mut Option<String>,
) -> Result<Option<Frame>> {
    match event {
        SessionEvent::Established { peer } => {
            let id = peer.hex();
            tracing::info!(device_id = %id, "session established");
            *connected_id = Some(id.clone());
            state.emit(AgentEvent::PeerConnected { device_id: id });
            Ok(None)
        }
        SessionEvent::ClipArrived {
            content_type,
            body,
            source_name,
            ..
        } => {
            // Length and type only — never the content (CLAUDE.md rule 4).
            tracing::info!(
                bytes = body.len(),
                ?content_type,
                hash = %short_hash(&body),
                "clip arrived"
            );
            state.emit(AgentEvent::ClipArrived {
                content_type,
                body,
                source_name,
            });
            Ok(None)
        }
        // A paused PC answers stage requests as if nothing were staged. The ring is
        // already cleared on pause; checking here as well closes the window between a
        // clip being copied and the pause landing.
        SessionEvent::StageListRequested => {
            let items = if state.is_paused() {
                Vec::new()
            } else {
                state.stage.lock().unwrap().list()
            };
            Ok(Some(session.send_stage_list(&items)?))
        }
        SessionEvent::StageItemRequested { stage_id } => {
            let clip = if state.is_paused() {
                None
            } else {
                state.stage.lock().unwrap().get(&stage_id).cloned()
            };
            match clip {
                Some(c) => Ok(Some(session.send_stage_item(&c)?)),
                None => {
                    // Evicted between LIST and GET; an empty list is a benign answer.
                    tracing::debug!("STAGE_GET for an evicted id");
                    Ok(Some(session.send_stage_list(&[])?))
                }
            }
        }
        SessionEvent::PeerError { code, msg } => {
            tracing::warn!(code, %msg, "peer reported an error");
            Ok(None)
        }
        // Intercepted in `session_loop`, which owns the push channel.
        SessionEvent::HoldRequested => Ok(None),
        // Intercepted in `session_loop`: answering may push several frames.
        SessionEvent::ClipRequested => Ok(None),
        // Also intercepted in `session_loop`, which knows what was pushed.
        SessionEvent::ClipAcked { .. } => Ok(None),
        SessionEvent::StageList(_) | SessionEvent::StageItem { .. } => Ok(None), // phone-role events
    }
}

/// First 8 hex of BLAKE3 — the only content-derived value allowed in logs.
pub fn short_hash(bytes: &[u8]) -> String {
    blake3_hex8(bytes)
}

fn blake3_hex8(bytes: &[u8]) -> String {
    let h = airclip_core::crypto::content_digest(bytes);
    h[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000_000;

    fn peer_of(id: &IdentityKeypair) -> PeerKey {
        PeerKey {
            device_id: id.device_id(),
            public_key: id.public_bytes(),
        }
    }

    /// An established phone/PC pair plus an `AgentState` for the PC side.
    fn established() -> (Session, Session, AgentState) {
        let phone_id = IdentityKeypair::generate().unwrap();
        let pc_id = IdentityKeypair::generate().unwrap();
        let (mut phone, hello) =
            Session::start_phone(phone_id.clone(), peer_of(&pc_id), NOW).unwrap();
        let mut pc = Session::new_pc(pc_id.clone(), vec![peer_of(&phone_id)], NOW);
        let ack = match pc.on_frame(&hello, NOW).as_slice() {
            [SessionAction::Send(f), SessionAction::Emit(SessionEvent::Established { .. })] => {
                f.clone()
            }
            other => panic!("unexpected PC actions: {other:?}"),
        };
        phone.on_frame(&ack, NOW);
        assert!(phone.is_established() && pc.is_established());

        let dir = std::env::temp_dir().join(format!(
            "airclip-agent-test-{}-{}",
            std::process::id(),
            short_hash(&pc_id.public_bytes())
        ));
        let keystore = Arc::new(Keystore::at(dir).unwrap());
        let (tx, _rx) = mpsc::unbounded_channel();
        let state = AgentState::new(pc_id, "pc".into(), keystore, Vec::new(), tx);
        (phone, pc, state)
    }

    /// Phone asks for the stage list; the agent answers through `handle_event`.
    fn phone_sees_stage(phone: &mut Session, pc: &mut Session, state: &AgentState) -> usize {
        let req = phone.request_stage_list().unwrap();
        let event = match pc.on_frame(&req, NOW).as_slice() {
            [SessionAction::Emit(e)] => e.clone(),
            other => panic!("unexpected: {other:?}"),
        };
        let reply = handle_event(event, pc, state, &mut None)
            .unwrap()
            .expect("stage list reply");
        match phone.on_frame(&reply, NOW).as_slice() {
            [SessionAction::Emit(SessionEvent::StageList(l))] => l.len(),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn pause_clears_and_blocks_staging() {
        let (mut phone, mut pc, state) = established();
        state.stage_local_clip(ContentType::Text, b"one".to_vec(), NOW);
        state.stage_local_clip(ContentType::Text, b"two".to_vec(), NOW + 1);
        assert_eq!(phone_sees_stage(&mut phone, &mut pc, &state), 2);

        state.set_paused(true);
        assert!(
            state.stage.lock().unwrap().list().is_empty(),
            "pause wipes the ring"
        );
        state.stage_local_clip(ContentType::Text, b"three".to_vec(), NOW + 2);
        assert!(
            state.stage.lock().unwrap().list().is_empty(),
            "nothing staged while paused"
        );
        assert_eq!(phone_sees_stage(&mut phone, &mut pc, &state), 0);

        state.set_paused(false);
        state.stage_local_clip(ContentType::Text, b"four".to_vec(), NOW + 3);
        assert_eq!(phone_sees_stage(&mut phone, &mut pc, &state), 1);
    }

    #[test]
    fn paused_agent_hides_a_clip_staged_before_the_flag_landed() {
        let (mut phone, mut pc, state) = established();
        state.stage_local_clip(ContentType::Text, b"late".to_vec(), NOW);
        // Simulate the race: flag set without going through set_paused.
        *state.paused.lock().unwrap() = true;
        assert_eq!(phone_sees_stage(&mut phone, &mut pc, &state), 0);
    }

    #[test]
    fn rate_limiter_bans_after_threshold() {
        let mut rl = RateLimiter::default();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        for i in 0..RATE_LIMIT_PER_MIN {
            assert!(rl.allow(ip, 1000), "attempt {i} should be allowed");
        }
        assert!(!rl.allow(ip, 1000), "threshold+1 must be refused");
        // Still banned inside the ban window.
        assert!(!rl.allow(ip, 1000 + RATE_LIMIT_BAN_MS - 1));
        // Released afterwards.
        assert!(rl.allow(ip, 1000 + RATE_LIMIT_BAN_MS + 1));
    }

    #[test]
    fn rate_limiter_is_per_address() {
        let mut rl = RateLimiter::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        for _ in 0..=RATE_LIMIT_PER_MIN {
            rl.allow(a, 0);
        }
        assert!(!rl.allow(a, 0));
        assert!(rl.allow(b, 0), "a different address is unaffected");
    }

    #[test]
    fn rate_limiter_window_rolls_over() {
        let mut rl = RateLimiter::default();
        let ip: IpAddr = "10.0.0.3".parse().unwrap();
        for _ in 0..RATE_LIMIT_PER_MIN {
            assert!(rl.allow(ip, 0));
        }
        // A minute later the window resets.
        assert!(rl.allow(ip, 60_001));
    }

    // ---- PC-initiated send (PROTOCOL §8.4) ----

    fn fake_png(len: usize) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.resize(len, 0xAB);
        v
    }

    /// A PC-side state that knows `phone` as a paired device, plus its event stream.
    fn agent_for(phone: &IdentityKeypair) -> (AgentState, mpsc::UnboundedReceiver<AgentEvent>) {
        let pc_id = IdentityKeypair::generate().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "airclip-agent-send-{}-{}",
            std::process::id(),
            short_hash(&pc_id.public_bytes())
        ));
        let keystore = Arc::new(Keystore::at(dir).unwrap());
        let record = PairingRecord::new(&phone.device_id(), &phone.public_bytes(), "phone", NOW);
        let (tx, rx) = mpsc::unbounded_channel();
        (
            AgentState::new(pc_id, "Desk PC".into(), keystore, vec![record], tx),
            rx,
        )
    }

    #[test]
    fn send_to_phone_checks_before_it_queues() {
        let (_, _, state) = established();
        assert_eq!(
            state.send_to_phone(ContentType::Png, b"not a png".to_vec()),
            SendOutcome::Invalid
        );
        assert_eq!(
            state.send_to_phone(ContentType::Text, Vec::new()),
            SendOutcome::Invalid
        );
        assert_eq!(
            state.send_to_phone(
                ContentType::Text,
                vec![b'a'; ContentType::Text.max_len() + 1]
            ),
            SendOutcome::TooLarge {
                max_bytes: ContentType::Text.max_len()
            }
        );
        assert!(state.outbox.lock().unwrap().is_none());

        state.set_paused(true);
        assert_eq!(
            state.send_to_phone(ContentType::Text, b"hi".to_vec()),
            SendOutcome::Paused
        );
        assert!(state.outbox.lock().unwrap().is_none());
    }

    #[test]
    fn outbox_holds_one_send_until_a_phone_listens() {
        let (_, _, state) = established();
        assert!(!state.has_listening_phone());
        assert_eq!(
            state.send_to_phone(ContentType::Text, b"first".to_vec()),
            SendOutcome::Queued
        );
        // One slot: the newer send replaces the older one.
        assert_eq!(
            state.send_to_phone(ContentType::Png, fake_png(64)),
            SendOutcome::Queued
        );

        let (id, mut rx) = state.register_holder();
        assert!(state.has_listening_phone());
        let got = rx.try_recv().expect("outbox flushed into the new channel");
        assert_eq!(got.content_type, ContentType::Png);
        assert!(rx.try_recv().is_err());
        assert!(state.outbox.lock().unwrap().is_none());

        // With a listener, sends go straight down the channel and skip the outbox.
        assert_eq!(
            state.send_to_phone(ContentType::Text, b"live".to_vec()),
            SendOutcome::Pushing { phones: 1 }
        );
        assert_eq!(rx.try_recv().unwrap().body.as_slice(), b"live");
        assert!(state.outbox.lock().unwrap().is_none());

        state.unregister_holder(id);
        assert!(!state.has_listening_phone());
        assert_eq!(
            state.send_to_phone(ContentType::Text, b"later".to_vec()),
            SendOutcome::Queued
        );
    }

    #[test]
    fn expired_or_paused_outbox_is_not_delivered() {
        let (_, _, state) = established();
        state.send_to_phone(ContentType::Text, b"stale".to_vec());
        state.outbox.lock().unwrap().as_mut().unwrap().queued_ms -= OUTBOX_TTL_MS + 1;
        let (_, mut rx) = state.register_holder();
        assert!(rx.try_recv().is_err());

        let (_, _, state) = established();
        state.send_to_phone(ContentType::Text, b"x".to_vec());
        state.set_paused(true);
        let (_, mut rx) = state.register_holder();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_dropped_channel_does_not_count_as_listening() {
        let (_, _, state) = established();
        let (_, rx) = state.register_holder();
        drop(rx); // session task died without unregistering
        assert!(!state.has_listening_phone());
        assert_eq!(
            state.send_to_phone(ContentType::Text, b"x".to_vec()),
            SendOutcome::Queued
        );
    }

    async fn next_event(
        rx: &mut mpsc::UnboundedReceiver<AgentEvent>,
        want: impl Fn(&AgentEvent) -> bool,
    ) -> AgentEvent {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let ev = rx.recv().await.expect("event stream open");
                if want(&ev) {
                    return ev;
                }
            }
        })
        .await
        .expect("event in time")
    }

    /// The whole path over real TCP: core client dials, HOLDs, and the agent pushes a
    /// queued text, a live text and a chunked image down the held connection.
    #[tokio::test]
    async fn phone_holding_a_connection_receives_pc_sends() {
        use airclip_core::client::{Connection, DEFAULT_OP_TIMEOUT};
        use std::time::Duration;

        let phone = IdentityKeypair::generate().unwrap();
        let (state, mut events) = agent_for(&phone);
        let pc_key = peer_of(&state.identity);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state.clone()));

        // Sent before the phone is around: waits in the outbox.
        assert_eq!(
            state.send_to_phone(ContentType::Url, b"https://example.com/".to_vec()),
            SendOutcome::Queued
        );

        let conn = Connection::open(phone.clone(), pc_key, &[addr], DEFAULT_OP_TIMEOUT)
            .await
            .unwrap();
        let mut held = conn.hold().await.unwrap();
        next_event(&mut events, |e| {
            matches!(e, AgentEvent::PhoneListening { .. })
        })
        .await;

        let wait = Duration::from_secs(5);
        let first = held.next_clip(wait).await.unwrap().expect("outbox clip");
        assert_eq!(first.content_type, ContentType::Url);
        assert_eq!(first.body, b"https://example.com/");
        assert_eq!(first.source_name, "Desk PC");
        next_event(&mut events, |e| {
            matches!(e, AgentEvent::DeliveredToPhone { .. })
        })
        .await;

        assert_eq!(
            state.send_to_phone(ContentType::Text, b"hello phone".to_vec()),
            SendOutcome::Pushing { phones: 1 }
        );
        let text = held.next_clip(wait).await.unwrap().expect("live clip");
        assert_eq!(text.body, b"hello phone");
        next_event(&mut events, |e| {
            matches!(
                e,
                AgentEvent::DeliveredToPhone {
                    content_type: ContentType::Text
                }
            )
        })
        .await;

        // Larger than one chunk, so it exercises CLIP_BEGIN + several CLIP_CHUNKs.
        let png = fake_png(airclip_core::CLIP_CHUNK_LEN * 2 + 17);
        assert_eq!(
            state.send_to_phone(ContentType::Png, png.clone()),
            SendOutcome::Pushing { phones: 1 }
        );
        let img = held.next_clip(wait).await.unwrap().expect("image");
        assert_eq!(img.content_type, ContentType::Png);
        assert_eq!(img.body, png);
        next_event(&mut events, |e| {
            matches!(
                e,
                AgentEvent::DeliveredToPhone {
                    content_type: ContentType::Png
                }
            )
        })
        .await;

        drop(held);
        next_event(&mut events, |e| {
            matches!(e, AgentEvent::PhoneStoppedListening)
        })
        .await;
        assert!(!state.has_listening_phone());
    }

    // ---- Get from PC (PROTOCOL §8.5) ----

    async fn serving(state: &AgentState) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state.clone()));
        addr
    }

    async fn fetch_once(
        phone: &IdentityKeypair,
        state: &AgentState,
        addr: SocketAddr,
    ) -> Result<Option<airclip_core::client::ReceivedClip>, airclip_core::client::ClientError> {
        use airclip_core::client::{Connection, DEFAULT_OP_TIMEOUT};
        let mut conn = Connection::open(
            phone.clone(),
            peer_of(&state.identity),
            &[addr],
            DEFAULT_OP_TIMEOUT,
        )
        .await
        .unwrap();
        conn.fetch(airclip_core::MAX_IMAGE_CLIP).await
    }

    #[tokio::test]
    async fn fetch_prefers_the_outbox_then_the_live_clipboard() {
        let phone = IdentityKeypair::generate().unwrap();
        let (state, mut events) = agent_for(&phone);
        let png = fake_png(airclip_core::CLIP_CHUNK_LEN + 3);
        let live = png.clone();
        state.set_clipboard_source(Arc::new(move || Some((ContentType::Png, live.clone()))));
        let addr = serving(&state).await;

        // A queued send wins over the clipboard, and is consumed.
        state.send_to_phone(ContentType::Text, b"queued".to_vec());
        let got = fetch_once(&phone, &state, addr).await.unwrap().unwrap();
        assert_eq!(got.body, b"queued");
        assert_eq!(got.source_name, "Desk PC");
        next_event(&mut events, |e| {
            matches!(
                e,
                AgentEvent::PhoneFetched {
                    content_type: ContentType::Text
                }
            )
        })
        .await;
        assert!(state.outbox.lock().unwrap().is_none());

        // Then the clipboard as it is now, image included.
        let got = fetch_once(&phone, &state, addr).await.unwrap().unwrap();
        assert_eq!(got.content_type, ContentType::Png);
        assert_eq!(got.body, png);
        next_event(&mut events, |e| {
            matches!(
                e,
                AgentEvent::PhoneFetched {
                    content_type: ContentType::Png
                }
            )
        })
        .await;
        assert!(
            !state.has_listening_phone(),
            "a fetch is not a held connection"
        );
    }

    #[tokio::test]
    async fn fetch_falls_back_to_the_stage_only_without_a_live_source() {
        let phone = IdentityKeypair::generate().unwrap();
        let (state, _events) = agent_for(&phone);
        let addr = serving(&state).await;

        assert_eq!(
            fetch_once(&phone, &state, addr).await,
            Ok(None),
            "empty stage"
        );
        state.stage_local_clip(ContentType::Text, b"staged".to_vec(), NOW);
        let got = fetch_once(&phone, &state, addr).await.unwrap().unwrap();
        assert_eq!(got.body, b"staged");

        // A live source is authoritative: an empty clipboard does not fall back to
        // an older staged copy.
        state.set_clipboard_source(Arc::new(|| None));
        assert_eq!(fetch_once(&phone, &state, addr).await, Ok(None));

        // Neither does content the phone would reject.
        state.set_clipboard_source(Arc::new(|| Some((ContentType::Png, b"not png".to_vec()))));
        assert_eq!(fetch_once(&phone, &state, addr).await, Ok(None));
    }

    #[tokio::test]
    async fn paused_agent_refuses_a_fetch() {
        let phone = IdentityKeypair::generate().unwrap();
        let (state, _events) = agent_for(&phone);
        state.set_clipboard_source(Arc::new(|| Some((ContentType::Text, b"secret".to_vec()))));
        let addr = serving(&state).await;
        state.set_paused(true);
        assert_eq!(
            fetch_once(&phone, &state, addr).await,
            Err(airclip_core::client::ClientError::Paused)
        );
    }

    #[test]
    fn cancel_empties_the_outbox() {
        let (_, _, state) = established();
        assert!(!state.cancel_outbox());
        state.send_to_phone(ContentType::Text, b"x".to_vec());
        assert!(state.cancel_outbox());
        assert!(state.outbox.lock().unwrap().is_none());
    }
}
