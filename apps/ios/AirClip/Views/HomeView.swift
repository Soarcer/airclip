import PhotosUI
import SwiftUI
import UIKit

/// Status, the in-app Beam button (SPEC R4), what the PC sent, and its staged clips.
///
/// The Action Button path does not come through here — it runs in the intent extension
/// without launching the app (SPEC R3). This screen exists for the first beam, for
/// troubleshooting, and for pulling clips from the PC.
struct HomeView: View {
    @EnvironmentObject private var core: CoreController
    @State private var showPairing = false
    @State private var photoItem: PhotosPickerItem?

    var body: some View {
        NavigationStack {
            List {
                statusSection
                if core.isPaired {
                    beamSection
                    receivedSection
                    stagedSection
                }
            }
            .navigationTitle("AirClip")
            .refreshable { core.refreshStagedClips() }
            .sheet(isPresented: $showPairing) {
                PairView().environmentObject(core)
            }
        }
    }

    private var statusSection: some View {
        Section {
            if core.localNetworkDenied {
                // A denied Local Network permission leaves the app dead, so recovery has
                // to be one tap away (IOS-PLATFORM-NOTES §3).
                VStack(alignment: .leading, spacing: 8) {
                    Label("Local Network access is off", systemImage: "wifi.slash")
                        .foregroundStyle(.orange)
                    Text("AirClip can only reach your PC over your Wi-Fi network.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url)
                        }
                    }
                }
            } else if core.isPaired {
                Label {
                    VStack(alignment: .leading) {
                        Text(core.peerName ?? "Your PC")
                        receiveStatus
                    }
                } icon: {
                    Image(systemName: "desktopcomputer").foregroundStyle(.green)
                }
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Not paired yet")
                        .font(.headline)
                    Text("Open AirClip on your PC, choose \u{201C}Pair new iPhone\u{201D}, and scan the code.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button {
                        showPairing = true
                    } label: {
                        Label("Scan pairing code", systemImage: "qrcode.viewfinder")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
    }

    private var beamSection: some View {
        Section("Send") {
            Button {
                core.beamPasteboard()
            } label: {
                HStack {
                    Label("Beam clipboard to PC", systemImage: "paperplane.fill")
                    Spacer()
                    if core.isBeaming { ProgressView() }
                }
            }
            .disabled(core.isBeaming)

            Button {
                core.getFromPC()
            } label: {
                Label("Get from PC", systemImage: "arrow.down.doc")
            }
            .disabled(core.isBeaming)

            // Out-of-process picker: no photo-library permission prompt needed.
            PhotosPicker(selection: $photoItem, matching: .images) {
                Label("Send a photo to PC", systemImage: "photo.on.rectangle")
            }
            .disabled(core.isBeaming)
            .onChange(of: photoItem) { _, item in
                guard let item else { return }
                photoItem = nil
                sendPhoto(item)
            }

            if let summary = core.lastBeamSummary {
                Label(summary, systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                    .font(.footnote)
            }
            if let error = core.lastError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .font(.footnote)
            }
        }
    }

    @ViewBuilder
    private var receiveStatus: some View {
        switch core.receiveState {
        case .ready:
            Label("Ready to receive", systemImage: "arrow.down.circle.fill")
                .font(.caption)
                .foregroundStyle(.green)
        case .connecting:
            Text("Connecting…").font(.caption).foregroundStyle(.secondary)
        case .unreachable:
            Text("Not reachable — retrying").font(.caption).foregroundStyle(.orange)
        case .off:
            Text("Paired").font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var receivedSection: some View {
        if let clip = core.lastReceived {
            Section("Received") {
                HStack(spacing: 12) {
                    if let thumb = clip.thumbnail {
                        Image(uiImage: thumb)
                            .resizable()
                            .scaledToFill()
                            .frame(width: 48, height: 48)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(clip.summary).lineLimit(2)
                        Text("From \(clip.source) · on your clipboard")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private var stagedSection: some View {
        Section("Recently copied on your PC") {
            if core.stagedClips.isEmpty {
                Text("Copy something on your PC, then pull to refresh.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(core.stagedClips, id: \.stageId) { item in
                    Button {
                        copyToPasteboard(item)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.preview)
                                .lineLimit(2)
                                .foregroundStyle(.primary)
                            Text(byteLabel(item.size))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private func sendPhoto(_ item: PhotosPickerItem) {
        Task {
            // Original bytes (often HEIC); the controller converts and sizes them.
            guard let data = try? await item.loadTransferable(type: Data.self) else { return }
            core.beam(photoData: data)
        }
    }

    private func copyToPasteboard(_ item: FfiStageItem) {
        Task {
            // Writing the pasteboard is unrestricted from a foreground app; the keyboard
            // extension deliberately does not do this (ADR-7).
            if let body = await core.fetchStagedBody(stageId: item.stageId) {
                UIPasteboard.general.string = body
            }
        }
    }

    private func byteLabel(_ size: UInt32) -> String {
        size < 1024 ? "\(size) bytes" : "\(size / 1024) KB"
    }
}
