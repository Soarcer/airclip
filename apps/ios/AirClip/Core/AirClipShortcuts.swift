import AppIntents

/// Zero-setup entry points: Siri phrases, Spotlight, and the Action Button's
/// "Shortcut" picker list these without the user building a Shortcut. App target only;
/// an app may declare one provider.
struct AirClipShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: SyncClipboardIntent(),
            phrases: [
                "Sync clipboard with \(.applicationName)",
                "\(.applicationName) sync",
            ],
            shortTitle: "Sync Clipboard",
            systemImageName: "arrow.left.arrow.right"
        )
        AppShortcut(
            intent: GetFromPCIntent(),
            phrases: [
                "Paste from my PC with \(.applicationName)",
                "Get my PC clipboard with \(.applicationName)",
            ],
            shortTitle: "Get from PC",
            systemImageName: "arrow.down.doc"
        )
        AppShortcut(
            intent: SendToPCIntent(),
            phrases: [
                "Send clipboard to my PC with \(.applicationName)",
                "Beam with \(.applicationName)",
            ],
            shortTitle: "Send to PC",
            systemImageName: "arrow.up.doc"
        )
    }
}
