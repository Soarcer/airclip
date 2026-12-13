import UIKit
import UniformTypeIdentifiers

/// Writes a clip from the PC to the system pasteboard. Shared by the app's receive loop
/// and the "Get from PC" intent.
enum PasteboardWriter {
    /// Returns a one-line summary for the UI. Never logged (CLAUDE.md rule 4).
    @MainActor
    static func write(_ contentType: FfiContentType, _ data: Data) -> String {
        let pasteboard = UIPasteboard.general
        let summary: String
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
            let kb = data.count / 1024
            summary = kb >= 1024
                ? String(format: "Image, %.1f MB", Double(kb) / 1024)
                : "Image, \(kb) KB"
        }
        SyncMarker.markSynced()
        return summary
    }
}

/// Remembers the pasteboard's change count at the last sync, so "Sync clipboard" can
/// tell which side has the newer clip. `changeCount` is readable without the paste
/// prompt. Stored in the App Group so the app and the controls extension agree; it is
/// a counter, not a secret.
enum SyncMarker {
    private static let key = "lastSyncedChangeCount"

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: "group.com.narrion.airclip")
    }

    /// True when something was copied on this iPhone since the last send or receive.
    @MainActor
    static func phoneHasNewClip() -> Bool {
        let pasteboard = UIPasteboard.general
        guard pasteboard.hasStrings || pasteboard.hasURLs || pasteboard.hasImages else {
            return false
        }
        guard let defaults, defaults.object(forKey: key) != nil else { return true }
        return defaults.integer(forKey: key) != pasteboard.changeCount
    }

    @MainActor
    static func markSynced() {
        defaults?.set(UIPasteboard.general.changeCount, forKey: key)
    }
}
