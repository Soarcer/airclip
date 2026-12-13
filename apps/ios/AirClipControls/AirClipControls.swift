import AppIntents
import SwiftUI
import WidgetKit

/// Control Center, Lock Screen and Action Button controls (iOS 18). Each runs an intent
/// from `AirClip/Shared` without opening the app.
@main
struct AirClipControls: WidgetBundle {
    var body: some Widget {
        SyncClipboardControl()
        GetFromPCControl()
        SendToPCControl()
    }
}

struct SyncClipboardControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "com.narrion.airclip.sync") {
            ControlWidgetButton(action: SyncClipboardIntent()) {
                Label("Sync Clipboard", systemImage: "arrow.left.arrow.right")
            }
        }
        .displayName("Sync Clipboard")
        .description("Send what you copied, or get your PC's clipboard.")
    }
}

struct GetFromPCControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "com.narrion.airclip.get") {
            ControlWidgetButton(action: GetFromPCIntent()) {
                Label("Get from PC", systemImage: "arrow.down.doc")
            }
        }
        .displayName("Get from PC")
        .description("Put your PC's clipboard on this iPhone.")
    }
}

struct SendToPCControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "com.narrion.airclip.send") {
            ControlWidgetButton(action: SendToPCIntent()) {
                Label("Send to PC", systemImage: "arrow.up.doc")
            }
        }
        .displayName("Send to PC")
        .description("Send this iPhone's clipboard to your PC.")
    }
}
