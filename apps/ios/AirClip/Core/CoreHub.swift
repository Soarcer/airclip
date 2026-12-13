import Foundation

/// One `CoreHandle` per process, shared by the app's UI and by App Intents, which can
/// run with no UI at all (Action Button, Siri, Spotlight, Control Center).
///
/// Also compiled into the controls extension, so it must not reference app-only types.
final class CoreHub: @unchecked Sendable {
    static let shared = CoreHub()

    /// Forwards core events to the app's controller when one exists.
    let relay = EventRelay()

    private let lock = NSLock()
    private var handle: CoreHandle?

    func coreHandle() throws -> CoreHandle {
        lock.lock()
        defer { lock.unlock() }
        if let handle { return handle }
        // The listener exists before the handle, so no event is lost in between.
        let made = try CoreHandle(keystore: KeychainStore(), listener: relay)
        handle = made
        return made
    }

    /// Image cap for a fetch. Extensions get roughly 30–60 MB (CLAUDE.md rule 7); a
    /// 16 MiB image plus the copies made on the way to the pasteboard does not fit.
    static var maxImageBytes: UInt32 {
        isExtension ? 6 * 1024 * 1024 : UInt32(ImagePayload.maxBytes)
    }

    static var isExtension: Bool {
        Bundle.main.bundlePath.hasSuffix(".appex")
    }
}

/// The core may call back from its own thread; the sink decides where to hop.
final class EventRelay: CoreEventListener, @unchecked Sendable {
    private let lock = NSLock()
    private var sink: (@Sendable (CoreEvent) -> Void)?

    func setSink(_ sink: (@Sendable (CoreEvent) -> Void)?) {
        lock.lock()
        self.sink = sink
        lock.unlock()
    }

    func onEvent(event: CoreEvent) {
        lock.lock()
        let sink = self.sink
        lock.unlock()
        sink?(event)
    }
}
