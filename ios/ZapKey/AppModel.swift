// AppModel.swift — app state: the pairing, whether the Mac is reachable and locked, and the actions.

import CoreGraphics
import Foundation
import ImageIO
import Network
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    /// What we currently know about the paired Mac. The buttons work only for `.locked` / `.unlocked`.
    enum Link: Equatable {
        case searching          // on Wi-Fi, Mac not answering (yet)
        case offline            // phone isn't on Wi-Fi
        case locked
        case unlocked
        case refused(String)    // the Mac answered but won't work with this phone
    }

    @Published private(set) var pairing: Pairing?
    @Published private(set) var link: Link = .searching
    @Published private(set) var busy = false
    @Published var message = ""
    @Published private(set) var profile = MacProfile()
    @Published private(set) var wallpaper: CGImage?
    @Published private(set) var avatar: CGImage?
    @Published var autoPrompt: Bool {
        didSet { defaults.set(autoPrompt, forKey: "autoPrompt") }
    }

    var isReachable: Bool { link == .locked || link == .unlocked }

    /// A wake signal has been sent and we are waiting for the Mac to answer.
    @Published private(set) var waking = false
    /// The Mac answers but says it is asleep or its screens are off.
    @Published private(set) var asleep = false
    /// Offer the Wake Mac button: the Mac says it is asleep, or it isn't answering and we know
    /// how to send it a wake signal.
    var canWake: Bool { (isReachable && asleep) || (link == .searching && !profile.wake.isEmpty) }
    private var wakingUntil = Date.distantPast
    private var wakeTried = false

    private let defaults = UserDefaults.standard
    private let pathMonitor = NWPathMonitor()
    private var onLocalNetwork = true
    private var pollTask: Task<Void, Never>?
    private var failedPolls = 0
    /// The Face ID prompt is offered automatically once each time the app comes to the front.
    private var autoOffered = false
    private var issueShown = false
    private var profileTriedAt = Date.distantPast

    init() {
        autoPrompt = defaults.object(forKey: "autoPrompt") as? Bool ?? true
        if let data = defaults.data(forKey: "pairing") {
            pairing = try? JSONDecoder().decode(Pairing.self, from: data)
        }
        loadStoredProfile()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let local = path.status == .satisfied &&
                (path.usesInterfaceType(.wifi) || path.usesInterfaceType(.wiredEthernet))
            Task { @MainActor in self?.networkChanged(local) }
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.zapkey.path"))
    }

    // MARK: Lifecycle

    /// The app came to the front: start checking on the Mac.
    func becameActive() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                let pause: Double = (self?.isReachable ?? false) ? 4 : 2.5
                try? await Task.sleep(nanoseconds: UInt64(pause * 1_000_000_000))
            }
        }
    }

    /// The app went to the background: stop checking, and offer Face ID again next time.
    func wentToBackground() {
        pollTask?.cancel()
        pollTask = nil
        autoOffered = false
    }

    private func networkChanged(_ local: Bool) {
        onLocalNetwork = local
        if !local, pairing != nil, !busy { showUnreachable() }
    }

    // MARK: Talking to the Mac

    /// Background check: is the Mac there, and is it locked? Never prompts, changes nothing on the Mac.
    private func poll() async {
        guard let pairing, !busy else { return }
        guard onLocalNetwork else { showUnreachable(); return }
        guard let reply = try? await MacSession(pairing: pairing).status() else {
            if !busy {
                failedPolls += 1
                if waking {
                    if Date() > wakingUntil { waking = false } else { sendWakeSignal() }   // keep nudging
                }
                showUnreachable()
            }
            return
        }
        if let address = MacClient.lastAddress, address != defaults.string(forKey: "lastAddress") {
            defaults.set(address, forKey: "lastAddress")
        }
        guard !busy, self.pairing == pairing else { return }
        guard reply["ok"] as? Bool == true else {
            showRefused(reply["error"] as? String ?? "")
            return
        }
        let locked = reply["locked"] as? Bool ?? false
        let justWoken = waking
        showState(locked: locked, asleep: reply["asleep"] as? Bool ?? false)
        showIssue(reply["issue"] as? String ?? "")
        fetchProfileIfChanged(reply["profile"] as? String ?? "")
        if justWoken {
            await wakeFully()
            autoOffered = true
        } else if locked, autoPrompt, !autoOffered {
            autoOffered = true
            await unlock()
        } else {
            autoOffered = true
        }
    }

    func unlock() async {
        guard let pairing, !busy, link == .locked else { return }
        busy = true
        defer { busy = false }
        message = ""
        issueShown = false
        let session = MacSession(pairing: pairing)

        guard let hello = try? await session.hello() else { failedPolls += 1; showUnreachable(); return }
        guard hello["ok"] as? Bool == true, let nonce = hello["nonce"] as? String else {
            showRefused(hello["error"] as? String ?? ""); return
        }
        // Sign only for the Mac this device was paired with, using the identity stored then.
        let macId = pairing.macId
        guard hello["macId"] as? String == macId else {
            message = "The computer that answered is not the Mac this device is paired with, so nothing was sent to it."
            return
        }
        guard hello["locked"] as? Bool == true else {
            showState(locked: false)
            message = "Your Mac is already unlocked."
            return
        }
        if let issue = hello["issue"] as? String, !issue.isEmpty { showIssue(issue); return }

        let signature: Data
        do {
            signature = try await KeyStore.signUnlock(
                Proto.actMessage(action: "unlock", macId: macId, nonce: nonce), reason: "Unlock \(pairing.macName)")
        } catch KeyError.cancelled {
            return
        } catch KeyError.missing {
            message = "Face ID or Touch ID changed since pairing, so the old key no longer works. Unpair (menu, top right) and pair with your Mac again."
            return
        } catch KeyError.biometryUnavailable {
            message = "Face ID or Touch ID isn't set up on this device. Set it up in Settings, then pair again."
            return
        } catch KeyError.failed(let reason) {
            message = reason
            return
        } catch {
            message = "Couldn't sign the request."
            return
        }
        await send("unlock", nonce: nonce, signature: signature, session: session)
    }

    func lock() async {
        guard let pairing, !busy, link == .unlocked else { return }
        busy = true
        defer { busy = false }
        message = ""
        issueShown = false
        let session = MacSession(pairing: pairing)

        guard let hello = try? await session.hello() else { failedPolls += 1; showUnreachable(); return }
        guard hello["ok"] as? Bool == true, let nonce = hello["nonce"] as? String else {
            showRefused(hello["error"] as? String ?? ""); return
        }
        // Sign only for the Mac this device was paired with, using the identity stored then.
        let macId = pairing.macId
        guard hello["macId"] as? String == macId else {
            message = "The computer that answered is not the Mac this device is paired with, so nothing was sent to it."
            return
        }
        guard hello["locked"] as? Bool == false else {
            showState(locked: true)
            message = "Your Mac is already locked."
            return
        }
        guard let signature = try? KeyStore.signDevice(Proto.actMessage(action: "lock", macId: macId, nonce: nonce)) else {
            message = "Couldn't use this device's key. Unpair and pair again."
            return
        }
        await send("lock", nonce: nonce, signature: signature, session: session)
    }

    /// Wakes the Mac. Needs no Face ID: it can't unlock anything. A sleeping Mac that still
    /// answers is asked directly; one that doesn't answer is sent the Wake-on-LAN signal.
    func wake() {
        guard pairing != nil, !busy, canWake, !waking else { return }
        if isReachable {
            message = ""
            issueShown = false
            Task { await wakeFully() }   // waking only wakes; unlocking stays a separate tap
            return
        }
        waking = true
        wakeTried = true
        wakingUntil = Date().addingTimeInterval(45)
        message = "Wake signal sent. This can take up to half a minute."
        sendWakeSignal()
    }

    private func sendWakeSignal() {
        let addresses = profile.wake
        let last = MacClient.lastAddress ?? defaults.string(forKey: "lastAddress")
        Task.detached { await Waker.send(addresses: addresses, lastAddress: last) }
    }

    /// The Mac has started answering after a wake signal. That signal only half-wakes it, so ask it
    /// (signed with this device's key) to wake fully and light its displays.
    private func wakeFully() async {
        guard let pairing, !busy else { return }
        busy = true
        defer { busy = false }
        let session = MacSession(pairing: pairing)
        guard let hello = try? await session.hello(), hello["ok"] as? Bool == true,
              let nonce = hello["nonce"] as? String, hello["macId"] as? String == pairing.macId,
              let signature = try? KeyStore.signDevice(Proto.actMessage(action: "wake", macId: pairing.macId, nonce: nonce)),
              let reply = try? await session.act("wake", nonce: nonce, signature: signature),
              reply["ok"] as? Bool == true else { return }
        let locked = reply["locked"] as? Bool ?? false
        showState(locked: locked)
        message = locked ? "Your Mac is awake. It is still locked." : "Your Mac is awake."
    }

    private func send(_ action: String, nonce: String, signature: Data, session: MacSession) async {
        guard let reply = try? await session.act(action, nonce: nonce, signature: signature) else {
            failedPolls += 1
            showUnreachable()
            return
        }
        if reply["ok"] as? Bool == true {
            showState(locked: reply["locked"] as? Bool ?? false)
            switch reply["result"] as? String {
            case "unlocked": message = "Unlocked."
            case "already_unlocked": message = "Your Mac was already unlocked."
            case "locked": message = "Locked."
            default: message = ""
            }
        } else if let locked = reply["locked"] as? Bool {
            showState(locked: locked)
            message = Self.describe(reply["error"] as? String ?? "")
        } else {
            showRefused(reply["error"] as? String ?? "")
        }
    }

    // MARK: Pairing

    /// Returns nil on success, or the reason to show.
    func pair(endpoint: MacEndpoint, code: String, onFingerprint: @escaping @Sendable (String) -> Void) async -> String? {
        do {
            let pairing = try await MacSession.pair(
                endpoint: endpoint, code: code, deviceName: Self.deviceName, onFingerprint: onFingerprint)
            self.pairing = pairing
            defaults.set(try? JSONEncoder().encode(pairing), forKey: "pairing")
            link = .searching
            message = ""
            failedPolls = 0
            autoOffered = true   // don't ask for Face ID the moment pairing finishes
            return nil
        } catch let failure as PairingFailure {
            return failure.message
        } catch {
            return "Pairing failed."
        }
    }

    func unpair() {
        KeyStore.delete()
        pairing = nil
        defaults.removeObject(forKey: "pairing")
        for key in ["profileHash", "userName", "serial", "chip", "memory", "wake", "lastAddress"] {
            defaults.removeObject(forKey: key)
        }
        waking = false
        wakeTried = false
        try? FileManager.default.removeItem(at: Self.imageURL("wallpaper"))
        try? FileManager.default.removeItem(at: Self.imageURL("avatar"))
        profile = MacProfile()
        wallpaper = nil
        avatar = nil
        link = .searching
        message = ""
    }

    private static var deviceName: String {
        #if os(iOS)
        return UIDevice.current.name
        #else
        return Host.current().localizedName ?? "Mac"
        #endif
    }

    // MARK: Profile (wallpaper, account picture, names, specs)

    private func fetchProfileIfChanged(_ hash: String) {
        guard let pairing, !hash.isEmpty, hash != profile.hash || wallpaper == nil else { return }
        guard Date().timeIntervalSince(profileTriedAt) > 20 else { return }
        profileTriedAt = Date()
        Task {
            guard let fetched = try? await MacSession(pairing: pairing).fetchProfile(), self.pairing == pairing else { return }
            store(fetched)
        }
    }

    private func store(_ fetched: MacProfile) {
        defaults.set(fetched.hash, forKey: "profileHash")
        defaults.set(fetched.userName, forKey: "userName")
        defaults.set(fetched.serial, forKey: "serial")
        defaults.set(fetched.chip, forKey: "chip")
        defaults.set(fetched.memory, forKey: "memory")
        if !fetched.wake.isEmpty { defaults.set(fetched.wake, forKey: "wake") }
        try? FileManager.default.createDirectory(
            at: Self.imageURL("x").deletingLastPathComponent(), withIntermediateDirectories: true)
        for (name, data) in [("wallpaper", fetched.wallpaper), ("avatar", fetched.avatar)] {
            if let data {
                try? data.write(to: Self.imageURL(name), options: .atomic)
            } else {
                try? FileManager.default.removeItem(at: Self.imageURL(name))
            }
        }
        if !fetched.macName.isEmpty, var updated = pairing, updated.macName != fetched.macName {
            updated.macName = fetched.macName
            pairing = updated
            defaults.set(try? JSONEncoder().encode(updated), forKey: "pairing")
        }
        loadStoredProfile()
    }

    private func loadStoredProfile() {
        guard pairing != nil else { return }
        func text(_ key: String) -> String { defaults.string(forKey: key) ?? "" }
        profile = MacProfile(hash: text("profileHash"), userName: text("userName"), macName: pairing?.macName ?? "",
                             serial: text("serial"), chip: text("chip"), memory: text("memory"),
                             wake: defaults.stringArray(forKey: "wake") ?? [])
        wallpaper = Self.loadImage("wallpaper")
        avatar = Self.loadImage("avatar")
    }

    private static func imageURL(_ name: String) -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ZapKeyProfile", isDirectory: true).appendingPathComponent("\(name).jpg")
    }

    private static func loadImage(_ name: String) -> CGImage? {
        guard let source = CGImageSourceCreateWithURL(imageURL(name) as CFURL, nil) else { return nil }
        return CGImageSourceCreateImageAtIndex(source, 0, nil)
    }

    // MARK: Display state

    private func showState(locked: Bool, asleep: Bool = false) {
        self.asleep = asleep
        failedPolls = 0
        waking = false
        wakeTried = false
        link = locked ? .locked : .unlocked
    }

    private func showUnreachable() {
        asleep = false
        issueShown = false
        if onLocalNetwork {
            link = .searching
            if waking {
                message = "Wake signal sent. This can take up to half a minute."
            } else if wakeTried {
                message = "No answer to the wake signal. A Mac listens for it only while plugged in, with “Wake for network access” on. Otherwise press a key on the Mac."
            } else if failedPolls >= 1, canWake {
                message = "Not answering. If it is asleep, tap Wake Mac."
            } else {
                message = failedPolls >= 3
                    ? "Make sure the Mac is awake, on this Wi-Fi, and ZapKey is running in its menu bar." : ""
            }
        } else {
            link = .offline
            message = "Connect this device to the same Wi-Fi as your Mac."
        }
    }

    private func showRefused(_ error: String) {
        asleep = false
        waking = false
        wakeTried = false
        link = .refused(error)
        message = Self.describe(error)
    }

    /// Shows (or clears) a setup problem the Mac reports about itself.
    private func showIssue(_ issue: String) {
        if !issue.isEmpty {
            message = Self.describe(issue)
            issueShown = true
        } else if issueShown {
            message = ""
            issueShown = false
        }
    }

    static func describe(_ error: String) -> String {
        switch error {
        case "not_paired": return "This device is no longer paired with the Mac. Unpair (menu, top right) and pair again."
        case "no_password": return "The Mac doesn't have your login password saved yet. On the Mac: ZapKey menu > Save Mac Password…"
        case "no_accessibility": return "The Mac needs Accessibility access for ZapKey. On the Mac: ZapKey menu > Grant Accessibility Access…"
        case "password_changed": return "Your Mac password changed. On the Mac: ZapKey menu > Change Saved Mac Password…"
        case "unlock_failed": return "The Mac got the request but the screen stayed locked. Try once more."
        case "lock_failed": return "The Mac did NOT lock: macOS didn't confirm the screen locked. Lock it at the Mac."
        case "cancelled": return "The unlock was called off on the Mac: it was locked again or its setup changed meanwhile."
        case "unavailable": return "The Mac couldn't save a change to its paired phones, so it is refusing requests for now. Check the ZapKey menu on the Mac."
        case "other_user": return "Someone else is signed in on the Mac's screen, so ZapKey won't type your password there."
        case "expired": return "That took too long. Try again."
        case "bad_signature": return "The Mac rejected this device's key. Unpair and pair again."
        case "busy": return "The Mac is already working on an unlock."
        case "bad_request": return "The ZapKey app on your Mac is older than this one. Update it on the Mac."
        default: return "The Mac replied: \(error)"
        }
    }
}
