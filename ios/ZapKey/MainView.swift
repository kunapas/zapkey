// MainView.swift — the main screen, laid out like the Mac's lock screen.

import SwiftUI

struct MainView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showPairing = false
    @State private var confirmUnpair = false

    var body: some View {
        ZStack {
            background
            if model.pairing == nil { welcome } else { paired }
        }
        .preferredColorScheme(.dark)
        .sheet(isPresented: $showPairing) {
            PairView().environmentObject(model)
        }
        .confirmationDialog("Unpair \(model.pairing?.macName ?? "this Mac")?",
                            isPresented: $confirmUnpair, titleVisibility: .visible) {
            Button("Unpair", role: .destructive) { model.unpair() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This erases the key on this device. Also remove this device on the Mac: ZapKey menu > Paired Phones.")
        }
    }

    // MARK: Background: the Mac's wallpaper, greyed out while the Mac can't be reached

    private var background: some View {
        GeometryReader { proxy in
            ZStack {
                LinearGradient(colors: [Color(red: 0.14, green: 0.22, blue: 0.56), Color(red: 0.04, green: 0.06, blue: 0.15)],
                               startPoint: .top, endPoint: .bottom)
                if let wallpaper = model.wallpaper {
                    Image(decorative: wallpaper, scale: 1)
                        .resizable()
                        .scaledToFill()
                        .frame(width: proxy.size.width, height: proxy.size.height)
                        .clipped()
                        .saturation(model.isReachable ? 1 : 0)
                }
                LinearGradient(colors: [.black.opacity(0.45), .black.opacity(0.2), .black.opacity(0.8)],
                               startPoint: .top, endPoint: .bottom)
            }
        }
        .ignoresSafeArea()
    }

    // MARK: Before pairing

    private var welcome: some View {
        VStack(spacing: 24) {
            Image(systemName: "lock.open")
                .font(.system(size: 64, weight: .light))
            Text("Use \(KeyStore.biometryName) on this device to unlock your Mac.\n\nOn the Mac, open ZapKey from the menu bar and choose “Pair a Phone…”.")
                .multilineTextAlignment(.center)
            Button("Pair with your Mac") { showPairing = true }
                .buttonStyle(ZapButtonStyle(filled: true))
                .frame(maxWidth: 260)
        }
        .foregroundStyle(.white)
        .padding(32)
    }

    // MARK: Paired

    private var paired: some View {
        VStack(spacing: 0) {
            ZStack {
                statusPill
                HStack {
                    Spacer()
                    Menu {
                        Toggle("Ask for \(KeyStore.biometryName) when opened", isOn: $model.autoPrompt)
                        Button("Unpair this Mac", role: .destructive) { confirmUnpair = true }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.title2)
                            .foregroundStyle(.white)
                            .frame(width: 44, height: 44)
                    }
                }
            }
            .padding(.top, 4)

            Spacer(minLength: 16)

            avatar
            Text(model.profile.userName.isEmpty ? (model.pairing?.macName ?? "") : model.profile.userName)
                .font(.title.weight(.semibold))
                .multilineTextAlignment(.center)
                .shadow(color: .black.opacity(0.6), radius: 6, y: 1)
                .padding(.top, 18)
            if !model.profile.userName.isEmpty {
                Text(model.pairing?.macName ?? "")
                    .font(.headline)
                    .foregroundStyle(.white.opacity(0.85))
                    .shadow(color: .black.opacity(0.6), radius: 6, y: 1)
                    .padding(.top, 2)
            }
            specs

            Spacer(minLength: 16)
            Spacer(minLength: 0)

            Text(model.message)
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .frame(minHeight: 40)
                .padding(.bottom, 16)

            Button("Unlock with \(KeyStore.biometryName)") { Task { await model.unlock() } }
                .buttonStyle(ZapButtonStyle(filled: true))
                .disabled(model.link != .locked || model.busy)
            if model.isReachable || !model.canWake {
                Button("Lock Mac") { Task { await model.lock() } }
                    .buttonStyle(ZapButtonStyle(filled: false))
                    .disabled(model.link != .unlocked || model.busy)
                    .padding(.top, 12)
            }
            if model.canWake {
                // The Mac says it is asleep, or isn't answering and may be asleep: offer to wake it.
                Button(model.waking ? "Waking…" : "Wake Mac") { model.wake() }
                    .buttonStyle(ZapButtonStyle(filled: false))
                    .disabled(model.waking || model.busy)
                    .padding(.top, 12)
            }
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 28)
        .padding(.bottom, 20)
    }

    private var statusPill: some View {
        let (icon, text, tint): (String, String, Color) = {
            switch model.link {
            case .locked: return ("lock.fill", model.asleep ? "Asleep · Locked" : "Locked", Color(red: 1.0, green: 0.70, blue: 0.54))
            case .unlocked: return ("lock.open.fill", model.asleep ? "Asleep · Unlocked" : "Unlocked", Color(red: 0.55, green: 0.91, blue: 0.60))
            case .offline: return ("wifi.slash", "Not on Wi-Fi", .white.opacity(0.7))
            case .searching:
                let name = model.pairing?.macName ?? "your Mac"
                return model.waking ? ("powersleep", "Waking \(name)…", .white.opacity(0.7))
                    : ("magnifyingglass", "Looking for \(name)…", .white.opacity(0.7))
            case .refused(let error): return ("exclamationmark.triangle", error == "not_paired" ? "Not paired" : "Not ready", .white.opacity(0.7))
            }
        }()
        return HStack(spacing: 8) {
            Image(systemName: icon).foregroundStyle(tint)
            Text(text).font(.subheadline.weight(.semibold))
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Capsule().fill(.black.opacity(0.4)))
    }

    private var avatar: some View {
        Group {
            if let picture = model.avatar {
                Image(decorative: picture, scale: 1).resizable().scaledToFill()
            } else {
                Image(systemName: "person.fill")
                    .font(.system(size: 56))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.white.opacity(0.25))
            }
        }
        .frame(width: 124, height: 124)
        .clipShape(Circle())
        .overlay(Circle().stroke(.white.opacity(0.9), lineWidth: 3))
    }

    /// Chip and memory on one line; the serial number (masked by the Mac) on the next.
    @ViewBuilder
    private var specs: some View {
        let hardware = [model.profile.chip, model.profile.memory].filter { !$0.isEmpty }.joined(separator: "  ·  ")
        if !hardware.isEmpty || !model.profile.serial.isEmpty {
            VStack(spacing: 2) {
                if !hardware.isEmpty {
                    Text(hardware).font(.subheadline)
                }
                if !model.profile.serial.isEmpty {
                    Text("Serial  \(model.profile.serial)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.white.opacity(0.8))
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 10)
            .background(RoundedRectangle(cornerRadius: 22).fill(.black.opacity(0.4)))
            .padding(.top, 14)
        }
    }
}

/// White filled or white outlined capsule; clearly dimmed when disabled.
struct ZapButtonStyle: ButtonStyle {
    let filled: Bool

    func makeBody(configuration: Configuration) -> some View {
        Label(configuration: configuration, filled: filled)
    }

    /// A separate view so it can read whether the button is enabled.
    private struct Label: View {
        let configuration: ButtonStyleConfiguration
        let filled: Bool
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            let dim = isEnabled ? (configuration.isPressed ? 0.75 : 1.0) : 0.3
            configuration.label
                .font(.headline)
                .frame(maxWidth: .infinity, minHeight: filled ? 60 : 54)
                .foregroundStyle(filled && isEnabled ? Color(red: 0.06, green: 0.09, blue: 0.16) : Color.white.opacity(isEnabled ? 1 : 0.5))
                .background(
                    Group {
                        if filled {
                            Capsule().fill(Color.white.opacity(dim))
                        } else {
                            Capsule().stroke(Color.white.opacity(dim), lineWidth: 1.5)
                        }
                    }
                )
                .contentShape(Capsule())
        }
    }
}
