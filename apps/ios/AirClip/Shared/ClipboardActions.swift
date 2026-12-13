import Foundation
import UIKit

/// The three things the Action Button, Siri, Spotlight and Control Center can do
/// without opening the app (PROTOCOL §8.5 for the fetch). Each returns a message for
/// the system to show; none throws, so the UI decides how to present failure.
enum ClipboardActions {
    struct Outcome: Sendable {
        let ok: Bool
        let message: String
    }

    /// One button for both directions: send if this iPhone copied something since the
    /// last sync, otherwise fetch from the PC.
    static func sync() async -> Outcome {
        let phoneIsNewer = await MainActor.run { SyncMarker.phoneHasNewClip() }
        return phoneIsNewer ? await sendToPC() : await getFromPC()
    }

    static func getFromPC() async -> Outcome {
        let handle: CoreHandle
        do {
            handle = try CoreHub.shared.coreHandle()
        } catch {
            return Outcome(ok: false, message: "AirClip couldn't start: \(error.localizedDescription)")
        }
        let maxImage = CoreHub.maxImageBytes
        let result = await offMain {
            handle.fetchFromPcAwait(maxImageBytes: maxImage, timeoutMs: 3000)
        }
        switch result {
        case let .clip(contentType, data, sourceName):
            let summary = await MainActor.run { PasteboardWriter.write(contentType, data) }
            return Outcome(ok: true, message: "Copied from \(sourceName): \(summary)")
        case .nothing:
            return Outcome(ok: false, message: "Your PC's clipboard is empty.")
        case .paused:
            return Outcome(ok: false, message: "AirClip is paused on your PC.")
        case .notPaired:
            return Outcome(ok: false, message: "Open AirClip and pair with your PC first.")
        case .unreachable:
            return Outcome(ok: false, message: "Your PC isn't reachable on this Wi-Fi.")
        case .timedOut:
            return Outcome(ok: false, message: "Your PC didn't respond. Is AirClip running on it?")
        case .tooLarge:
            return Outcome(ok: false, message: "That image is too large here. Open AirClip and tap Get from PC.")
        case let .failed(reason):
            return Outcome(ok: false, message: reason)
        }
    }

    static func sendToPC() async -> Outcome {
        let handle: CoreHandle
        do {
            handle = try CoreHub.shared.coreHandle()
        } catch {
            return Outcome(ok: false, message: "AirClip couldn't start: \(error.localizedDescription)")
        }
        let isExtension = CoreHub.isExtension
        // Reading the pasteboard is what shows the paste prompt; has* checks do not.
        let payload: Payload = await MainActor.run {
            let pasteboard = UIPasteboard.general
            if pasteboard.hasImages {
                // Re-encoding a photo can take more memory than an extension has.
                if isExtension { return .needsApp }
                return ImagePayload.fromPasteboard(pasteboard).map(Payload.image) ?? .unreadable
            }
            if pasteboard.hasStrings || pasteboard.hasURLs {
                let text = pasteboard.string ?? pasteboard.url?.absoluteString ?? ""
                return text.isEmpty ? .empty : .text(text)
            }
            return .empty
        }

        let result: BeamResult
        switch payload {
        case let .text(text):
            result = await offMain { handle.beamTextAwait(text: text, timeoutMs: 2000) }
        case let .image(image):
            result = await offMain {
                handle.beamImageAwait(data: image.data, contentType: image.type, timeoutMs: 4000)
            }
        case .empty:
            return Outcome(ok: false, message: "The clipboard is empty.")
        case .unreadable:
            return Outcome(ok: false, message: "That image couldn't be read.")
        case .needsApp:
            return Outcome(ok: false, message: "Open AirClip to send images.")
        }

        switch result {
        case .sent:
            await MainActor.run { SyncMarker.markSynced() }
            return Outcome(ok: true, message: "Sent to your PC.")
        case .notPaired:
            return Outcome(ok: false, message: "Open AirClip and pair with your PC first.")
        case .unreachable:
            return Outcome(ok: false, message: "Your PC isn't reachable on this Wi-Fi.")
        case .timedOut:
            return Outcome(ok: false, message: "Your PC didn't respond. Is AirClip running on it?")
        case let .tooLarge(maxBytes):
            return Outcome(ok: false, message: "That clip is too large (max \(maxBytes / 1024) KB).")
        case let .failed(reason):
            return Outcome(ok: false, message: reason)
        }
    }

    private enum Payload: Sendable {
        case text(String)
        case image(ImagePayload.Encoded)
        case empty
        case unreadable
        case needsApp
    }

    /// The core's `*_await` calls block their thread on network I/O; keep them off the
    /// main actor and off Swift's cooperative pool.
    private static func offMain<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: work())
            }
        }
    }
}
