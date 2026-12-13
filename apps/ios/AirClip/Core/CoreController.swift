import Foundation
import SwiftUI
import UniformTypeIdentifiers

/// Everything the UI knows about the core. One instance, injected as an environment
/// object; screens stay dumb (CLAUDE.md working style).
@MainActor
final class CoreController: ObservableObject {
    enum PairingPhase: Equatable {
        case idle
        case scanning
        case connecting
        /// Both sides computed these four emoji; the user must compare them.
        case confirming(emoji: [String])
        case paired(name: String)
        case failed(reason: String)
    }

    @Published private(set) var isPaired = false
    @Published private(set) var peerName: String?
    @Published private(set) var pairingPhase: PairingPhase = .idle
    @Published private(set) var lastError: String?
    @Published private(set) var isBeaming = false
    @Published private(set) var lastBeamSummary: String?
    @Published private(set) var stagedClips: [FfiStageItem] = []
    @Published private(set) var localNetworkDenied = false

    /// The foreground push channel (PROTOCOL §8.4). Only meaningful while the app is
    /// active: iOS suspends the socket in the background (IOS-PLATFORM-NOTES §4).
    enum ReceiveState: Equatable {
        case off
        case connecting
        /// The PC can send to us right now.
        case ready
        /// Last attempt failed; retrying with backoff.
        case unreachable
    }

    struct ReceivedClip: Identifiable {
        let id = UUID()
        let summary: String
        let source: String
        let thumbnail: UIImage?
        let at: Date
    }

    @Published private(set) var receiveState: ReceiveState = .off
    @Published private(set) var lastReceived: ReceivedClip?

    private var receiveTask: Task<Void, Never>?
    /// Bumped per loop so a late result from a stopped loop is ignored.
    private var receiveGeneration = 0
    private var isForeground = false

    private let handle: CoreHandle
    private let keychain: KeychainStore
    private var discovery: LocalNetworkDiscovery?

    /// Set once and reused; the PC shows this in its pairing window and toasts.
    private var deviceDisplayName: String {
        UIDevice.current.name
    }

    init() throws {
        let keychain = KeychainStore()
        self.keychain = keychain

        // The listener is created before the handle so no event can be missed between
        // construction and assignment.
        let relay = EventRelay()
        handle = try CoreHandle(keystore: keychain, listener: relay)
        relay.controller = self

        refreshPeers()
        startDiscovery()
    }

    var deviceId: String { handle.deviceId() }

    // MARK: - Discovery

    func startDiscovery() {
        if discovery == nil {
            discovery = LocalNetworkDiscovery { [weak self] host, port in
                self?.handle.addPeerHint(host: host, port: port)
            }
        }
        discovery?.start()
    }

    func stopDiscovery() {
        discovery?.stop()
    }

    /// Called when a screen appears. Hints are cleared first so a stale address from a
    /// previous network cannot keep us dialling somewhere unreachable.
    func refreshDiscovery() {
        handle.clearPeerHints()
        discovery?.stop()
        discovery?.start()
        localNetworkDenied = discovery?.permissionDenied ?? false
    }

    // MARK: - Pairing

    func beginPairing(qrURL: String) {
        pairingPhase = .connecting
        // Off the main actor: this blocks on the network until the PC answers.
        Task.detached { [handle, deviceDisplayName] in
            do {
                try handle.startPairing(qrUrl: qrURL, displayName: deviceDisplayName)
            } catch {
                await MainActor.run { [weak self] in
                    self?.pairingPhase = .failed(reason: Self.describe(error))
                }
            }
        }
    }

    /// The user says the emoji match. Only now is anything persisted (PROTOCOL §7.2).
    func confirmPairing() {
        Task.detached { [handle] in
            do {
                try handle.confirmSas()
            } catch {
                await MainActor.run { [weak self] in
                    self?.pairingPhase = .failed(reason: Self.describe(error))
                }
            }
        }
    }

    /// The user says they differ — abort without sending the confirming MAC.
    func cancelPairing() {
        handle.cancelPairing()
        pairingPhase = .idle
    }

    func forgetPeer() {
        stopReceiving()
        for peer in handle.peers() {
            handle.forgetPeer(deviceId: peer.deviceId)
        }
        refreshPeers()
        pairingPhase = .idle
    }

    // MARK: - Beaming

    /// Beam text from the in-app button (SPEC R4). The Action Button path uses the same
    /// core call from the intent extension, not this method.
    func beam(text: String) {
        guard !text.isEmpty else { return }
        isBeaming = true
        lastError = nil

        Task.detached { [handle] in
            let result = handle.beamTextAwait(text: text, timeoutMs: 2000)
            await MainActor.run { [weak self] in
                self?.isBeaming = false
                self?.apply(result)
            }
        }
    }

    /// Beam a photo picked from the library. Encoding (HEIC → JPEG, downsizing) runs off
    /// the main actor; a 48 MP decode takes long enough to drop frames.
    func beam(photoData data: Data) {
        isBeaming = true
        lastError = nil

        Task.detached { [handle] in
            guard let image = ImagePayload.fromPhotoData(data) else {
                await MainActor.run { [weak self] in
                    self?.isBeaming = false
                    self?.lastError = "That photo couldn't be converted for sending."
                }
                return
            }
            let result = handle.beamImageAwait(
                data: image.data, contentType: image.type, timeoutMs: 4000
            )
            await MainActor.run { [weak self] in
                self?.isBeaming = false
                self?.apply(result)
            }
        }
    }

    /// Beam PNG/JPEG bytes already sized by `ImagePayload`.
    func beam(image: ImagePayload.Encoded) {
        isBeaming = true
        lastError = nil

        Task.detached { [handle] in
            // Per-stall timeout, not whole-transfer: a 10 MB photo can take a few seconds.
            let result = handle.beamImageAwait(
                data: image.data, contentType: image.type, timeoutMs: 4000
            )
            await MainActor.run { [weak self] in
                self?.isBeaming = false
                self?.apply(result)
            }
        }
    }

    /// Beam the pasteboard. Images win over text here, unlike on the PC: an image copied
    /// in Safari or Photos also carries its URL, and the image is what the user meant.
    func beamPasteboard() {
        let pasteboard = UIPasteboard.general
        // has* checks do not trip the paste banner; only the read below does.
        if pasteboard.hasImages {
            guard let image = ImagePayload.fromPasteboard(pasteboard) else {
                lastError = "That image couldn't be read."
                return
            }
            beam(image: image)
        } else if pasteboard.hasStrings || pasteboard.hasURLs {
            beam(text: pasteboard.string ?? pasteboard.url?.absoluteString ?? "")
        } else {
            lastError = "The clipboard is empty."
        }
    }

    // MARK: - Receiving (PC → iPhone, PROTOCOL §8.4)

    /// Scene phase changed. The channel exists exactly while the app is in front.
    func setForeground(_ active: Bool) {
        isForeground = active
        if active {
            startReceiving()
        } else {
            stopReceiving()
        }
    }

    private func startReceiving() {
        guard isForeground, isPaired, receiveTask == nil else { return }
        receiveState = .connecting
        receiveGeneration += 1
        let gen = receiveGeneration

        receiveTask = Task.detached(priority: .utility) { [handle, weak self] in
            var backoff: Double = 1
            while true {
                // Bounded wait so cancellation is noticed within one interval.
                let result = handle.receiveNextAwait(waitMs: 10_000)
                switch result {
                case let .clip(contentType, data, sourceName):
                    // Deliver even if cancelled meanwhile: the PC already has our ACK.
                    backoff = 1
                    await self?.deliver(contentType: contentType, data: data, source: sourceName)
                case .ready:
                    backoff = 1
                    await self?.setReceiveState(.ready, gen)
                case .idle:
                    break
                case .notPaired:
                    await self?.receiveLoopEnded(gen)
                    return
                case .unreachable, .failed:
                    if Task.isCancelled { return }
                    await self?.setReceiveState(.unreachable, gen)
                    try? await Task.sleep(for: .seconds(backoff))
                    // Short cap: the usual cause is mDNS not having resolved yet at launch.
                    backoff = min(backoff * 2, 8)
                }
                if Task.isCancelled { return }
            }
        }
    }

    func stopReceiving() {
        receiveTask?.cancel()
        receiveTask = nil
        receiveGeneration += 1
        // Non-blocking: drops the parked channel; an in-flight wait ends on its own.
        handle.stopReceiving()
        receiveState = .off
    }

    private func setReceiveState(_ state: ReceiveState, _ gen: Int) {
        guard gen == receiveGeneration else { return }
        receiveState = state
    }

    private func receiveLoopEnded(_ gen: Int) {
        guard gen == receiveGeneration else { return }
        receiveTask = nil
        receiveState = .off
    }

    private func deliver(contentType: FfiContentType, data: Data, source: String) {
        let pasteboard = UIPasteboard.general
        let summary: String
        var thumbnail: UIImage?
        switch contentType {
        case .text:
            let text = String(decoding: data, as: UTF8.self)
            pasteboard.string = text
            summary = text.count > 80 ? String(text.prefix(80)) + "…" : text
        case .url:
            let text = String(decoding: data, as: UTF8.self)
            if let url = URL(string: text) {
                pasteboard.url = url
            } else {
                pasteboard.string = text
            }
            summary = text
        case .png, .jpeg:
            let type: UTType = contentType == .png ? .png : .jpeg
            pasteboard.setData(data, forPasteboardType: type.identifier)
            thumbnail = ImagePayload.thumbnail(data)
            let kb = data.count / 1024
            summary = kb >= 1024 ? String(format: "Image, %.1f MB", Double(kb) / 1024) : "Image, \(kb) KB"
        }
        lastReceived = ReceivedClip(summary: summary, source: source, thumbnail: thumbnail, at: Date())
    }

    private func apply(_ result: BeamResult) {
        switch result {
        case .sent:
            lastBeamSummary = "Sent to \(peerName ?? "your PC")"
            lastError = nil
        case .notPaired:
            lastError = "Pair with your PC first."
        case .unreachable:
            lastError = "Your PC isn't reachable on this Wi-Fi."
        case .timedOut:
            lastError = "Your PC didn't respond. Is AirClip running on it?"
        case let .tooLarge(maxBytes):
            lastError = "That clip is too large (max \(maxBytes / 1024) KB)."
        case let .failed(reason):
            lastError = reason
        }
    }

    // MARK: - Staged clips (PC → iPhone)

    func refreshStagedClips() {
        Task.detached { [handle] in
            let items = (try? handle.fetchStageListAwait(timeoutMs: 2000)) ?? []
            await MainActor.run { [weak self] in
                self?.stagedClips = items
            }
        }
    }

    func fetchStagedBody(stageId: String) async -> String? {
        let handle = self.handle
        return await Task.detached {
            try? handle.fetchStageItemAwait(stageId: stageId, timeoutMs: 2000)
        }.value
    }

    // MARK: - Events from the core

    fileprivate func handle(event: CoreEvent) {
        switch event {
        case let .pairingSas(emoji):
            pairingPhase = .confirming(emoji: emoji)
        case let .paired(_, displayName):
            refreshPeers()
            pairingPhase = .paired(name: displayName)
            startReceiving()
        case let .pairingFailed(reason):
            pairingPhase = .failed(reason: reason)
        case .peerUnreachable:
            lastError = "Your PC isn't reachable on this Wi-Fi."
        }
    }

    private func refreshPeers() {
        let peers = handle.peers()
        isPaired = !peers.isEmpty
        peerName = peers.first?.displayName
    }

    private static func describe(_ error: Error) -> String {
        (error as? FfiError)?.localizedDescription ?? error.localizedDescription
    }
}

/// Bridges the core's callback interface onto the main actor.
///
/// Separate from `CoreController` because the core may deliver events from its own
/// thread, and `CoreEventListener` cannot itself be `@MainActor`.
private final class EventRelay: CoreEventListener, @unchecked Sendable {
    weak var controller: CoreController?

    func onEvent(event: CoreEvent) {
        Task { @MainActor [weak self] in
            self?.controller?.handle(event: event)
        }
    }
}
