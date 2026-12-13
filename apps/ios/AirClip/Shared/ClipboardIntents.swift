import AppIntents

// Compiled into the app and the controls extension. `openAppWhenRun` stays false: the
// point is to move a clip without leaving whatever app the user is in.

struct GetFromPCIntent: AppIntent {
    static let title: LocalizedStringResource = "Get from PC"
    static let description = IntentDescription(
        "Puts your PC's clipboard, text or image, on this iPhone's clipboard."
    )

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try finish(await ClipboardActions.getFromPC())
    }
}

struct SendToPCIntent: AppIntent {
    static let title: LocalizedStringResource = "Send Clipboard to PC"
    static let description = IntentDescription(
        "Sends this iPhone's clipboard, text or image, to your PC's clipboard."
    )

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try finish(await ClipboardActions.sendToPC())
    }
}

struct SyncClipboardIntent: AppIntent {
    static let title: LocalizedStringResource = "Sync Clipboard"
    static let description = IntentDescription(
        "Sends this iPhone's clipboard if you copied something since the last sync; otherwise gets your PC's."
    )

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try finish(await ClipboardActions.sync())
    }
}

/// Failure is thrown, not shown as a success dialog, so Shortcuts stops and says why
/// (SPEC R9: no silent failures).
struct ClipIntentError: Error, CustomLocalizedStringResourceConvertible {
    let message: String
    var localizedStringResource: LocalizedStringResource { "\(message)" }
}

private func finish(_ outcome: ClipboardActions.Outcome) throws -> some IntentResult & ProvidesDialog {
    guard outcome.ok else { throw ClipIntentError(message: outcome.message) }
    return .result(dialog: "\(outcome.message)")
}
