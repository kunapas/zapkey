// System.swift — the parts that touch macOS itself: lock state, locking, typing the password, Keychain.

import Cocoa
import Collaboration
import CryptoKit
import IOKit.ps
import IOKit.pwr_mgt
import LocalAuthentication
import OpenDirectory
import Security

enum LockControl {
    /// True only when the session positively reports a locked screen. Anything unclear counts as
    /// "not locked", because the password is typed only while this is true.
    static var isLocked: Bool {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        if let flag = info["CGSSessionScreenIsLocked"] as? Bool { return flag }
        if let flag = info["CGSSessionScreenIsLocked"] as? Int { return flag != 0 }
        return false
    }

    /// True only while this login session is the one on the screens and keyboard. After fast user
    /// switching it is not, and keystrokes would land in someone else's session.
    static var onConsole: Bool {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        if let flag = info[kCGSessionOnConsoleKey as String] as? Bool { return flag }
        if let flag = info[kCGSessionOnConsoleKey as String] as? Int { return flag != 0 }
        return false
    }

    /// The only state in which the password may be typed.
    static var safeToType: Bool { isLocked && onConsole }

    static var displayAsleep: Bool { CGDisplayIsAsleep(CGMainDisplayID()) != 0 }

    /// False while the Mac is asleep, including the short "dark wakes" in which it answers the
    /// network with its screens off. nil if macOS doesn't say.
    static var fullyAwake: Bool? {
        let root = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"))
        guard root != 0 else { return nil }
        defer { IOObjectRelease(root) }
        let value = IORegistryEntryCreateCFProperty(root, "System Capabilities" as CFString, kCFAllocatorDefault, 0)?
            .takeRetainedValue()
        guard let capabilities = (value as? NSNumber)?.intValue else { return nil }
        return capabilities & 0x02 != 0   // the graphics capability: off in sleep and dark wake
    }

    static var screenSaverRunning: Bool {
        NSWorkspace.shared.runningApplications.contains { $0.bundleIdentifier == "com.apple.ScreenSaver.Engine" }
    }

    static var accessibilityGranted: Bool { AXIsProcessTrusted() }

    static func lockFunction() -> (@convention(c) () -> Int32)? {
        let path = "/System/Library/PrivateFrameworks/login.framework/Versions/Current/login"
        guard let handle = dlopen(path, RTLD_NOW), let symbol = dlsym(handle, "SACLockScreenImmediate") else {
            return nil
        }
        return unsafeBitCast(symbol, to: (@convention(c) () -> Int32).self)
    }

    /// Asks macOS to lock the screen (same as Apple menu > Lock Screen), then waits until the
    /// screen is seen to be locked. Asking is not the same as it having happened, so "locked" is
    /// reported only on that evidence; otherwise the answer is false.
    static func lock(completion: @escaping (_ locked: Bool) -> Void) {
        if isLocked { completion(true); return }
        if let fn = lockFunction() {
            _ = fn()
        } else if accessibilityGranted {
            // Fallback: the Control-Command-Q shortcut. Needs Accessibility access.
            let source = CGEventSource(stateID: .hidSystemState)
            for down in [true, false] {
                let event = CGEvent(keyboardEventSource: source, virtualKey: 12, keyDown: down) // Q
                event?.flags = [.maskCommand, .maskControl]
                event?.post(tap: .cghidEventTap)
            }
        } else {
            completion(false); return
        }
        let deadline = Date().addingTimeInterval(4)
        func poll() {
            if isLocked { completion(true); return }
            if Date() > deadline { completion(false); return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { poll() }
        }
        poll()
    }

    static func wakeDisplay() {
        var assertion: IOPMAssertionID = 0
        if IOPMAssertionDeclareUserActivity("ZapKey unlock" as CFString, kIOPMUserActiveLocal, &assertion) == kIOReturnSuccess {
            IOPMAssertionRelease(assertion)
        }
    }

    /// A one-pixel pointer move: enough to dismiss a screen saver, harmless everywhere.
    private static func nudgePointer() {
        let location = CGEvent(source: nil)?.location ?? .zero
        CGEvent(mouseEventSource: nil, mouseType: .mouseMoved,
                mouseCursorPosition: CGPoint(x: location.x + 1, y: location.y), mouseButton: .left)?
            .post(tap: .cghidEventTap)
    }

    /// Types the password into the lock screen's password field and presses Return. The lock
    /// screen is re-checked before every piece and before Return: if the screen unlocks some other
    /// way meanwhile (Touch ID, Apple Watch, the keyboard), typing stops at once so the rest of the
    /// password can't land in an app. Returns false if it stopped early.
    @discardableResult
    private static func typePassword(_ password: String, stillWanted: () -> Bool) -> Bool {
        let source = CGEventSource(stateID: .hidSystemState)
        func key(_ virtualKey: CGKeyCode, _ text: [UInt16]?) {
            for down in [true, false] {
                guard let event = CGEvent(keyboardEventSource: source, virtualKey: virtualKey, keyDown: down) else { continue }
                event.flags = []
                if down, let text { event.keyboardSetUnicodeString(stringLength: text.count, unicodeString: text) }
                event.post(tap: .cghidEventTap)
            }
        }
        return PasswordTyping.run(password, stillSafe: { safeToType && stillWanted() },
                                  send: { key(49, $0) }, sendReturn: { key(36, nil) }, pause: { usleep($0) })
    }

    /// Wakes the display if needed, types the password at the lock screen, then reports whether the
    /// screen actually unlocked. The lock state is re-checked immediately before and during typing.
    static func unlock(password: String, stillWanted: @escaping () -> Bool,
                       completion: @escaping (_ ok: Bool, _ result: String) -> Void) {
        guard isLocked else { completion(true, "already_unlocked"); return }
        guard onConsole else { completion(false, "other_user"); return }
        let needsWake = displayAsleep || screenSaverRunning
        wakeDisplay()
        if needsWake { nudgePointer() }
        DispatchQueue.main.asyncAfter(deadline: .now() + (needsWake ? 1.5 : 0.3)) {
            // Everything is decided again here, at the last moment before anything is typed.
            guard stillWanted() else { completion(false, "cancelled"); return }
            guard isLocked else { completion(true, "unlocked"); return }
            guard onConsole else { completion(false, "other_user"); return }
            if !typePassword(password, stillWanted: stillWanted), !stillWanted() {
                completion(false, "cancelled"); return
            }
            let deadline = Date().addingTimeInterval(6)
            func poll() {
                if !isLocked { completion(true, "unlocked"); return }
                if Date() > deadline { completion(false, "unlock_failed"); return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { poll() }
            }
            poll()
        }
    }
}

/// Proof that the person at the Mac is its owner, from macOS itself (Touch ID or the login password).
enum Owner {
    static func confirm(reason: String, completion: @escaping (Bool) -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { completion(false); return }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { completion(ok) }
        }
    }
}

enum Account {
    /// Checks a password against this user's account without changing anything.
    static func verify(password: String) -> Bool {
        do {
            let node = try ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication))
            let record = try node.record(withRecordType: kODRecordTypeUsers, name: NSUserName(), attributes: nil)
            try record.verifyPassword(password)
            return true
        } catch {
            return false
        }
    }
}

enum Keychain {
    private static func item(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.zapkey.mac",
         kSecAttrAccount as String: account]
    }
    private static let passwordItem = item("mac-login-password")

    static func set(_ data: Data, account: String, label: String) -> Bool {
        // Change the existing item in place; delete-then-add could lose it if the add failed.
        let status = SecItemUpdate(item(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var new = item(account)
        new[kSecValueData as String] = data
        new[kSecAttrLabel as String] = label
        return SecItemAdd(new as CFDictionary, nil) == errSecSuccess
    }

    static func get(account: String) -> Data? {
        var query = item(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    static func setPassword(_ password: String) -> Bool {
        set(Data(password.utf8), account: "mac-login-password", label: "ZapKey (Mac login password)")
    }

    static func password() -> String? {
        get(account: "mac-login-password").flatMap { String(data: $0, encoding: .utf8) }
    }

    /// Deletes the saved password. True only when the Keychain confirms it is gone.
    static func clear() -> Bool {
        let status = SecItemDelete(passwordItem as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { return false }
        return get(account: "mac-login-password") == nil
    }
}

/// The fingerprint of the paired-phone list, kept in the Keychain next to the password.
struct KeychainSeal: TrustSeal {
    func read() -> Data? { Keychain.get(account: "paired-phones-seal") }
    func write(_ digest: Data) -> Bool {
        Keychain.set(digest, account: "paired-phones-seal", label: "ZapKey (paired phones check)")
    }
}

enum NetworkInfo {
    /// IPv4 addresses of active, non-loopback interfaces — shown in the menu for manual entry on the phone.
    static func localIPv4Addresses() -> [String] {
        var result: [String] = []
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return [] }
        defer { freeifaddrs(list) }
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
                  flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                let text = String(cString: host)
                if !text.hasPrefix("169.254.") { result.append(text) }
            }
        }
        return result
    }
}

extension NetworkInfo {
    /// Hardware (MAC) addresses of the interfaces this Mac is on the network with: both the address
    /// in use (Wi-Fi may use a private one) and the built-in one. The phone puts these in the
    /// wake signal it sends when the Mac is asleep.
    static func hardwareAddresses() -> [String] {
        func text(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined(separator: ":") }
        var active: Set<String> = []
        var result: [String] = []
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return [] }
        defer { freeifaddrs(list) }
        // Pass 1: interfaces that have a usable IPv4 address.
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
                  flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, flags & IFF_POINTOPOINT == 0 else { continue }
            let ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            if ip >> 16 != 0xA9FE { active.insert(String(cString: entry.pointee.ifa_name)) }
        }
        // Pass 2: the address each of those is using right now.
        cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == UInt8(AF_LINK),
                  active.contains(String(cString: entry.pointee.ifa_name)) else { continue }
            let raw = UnsafeRawPointer(address)
            let link = raw.assumingMemoryBound(to: sockaddr_dl.self).pointee
            guard link.sdl_alen == 6, let offset = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data) else { continue }
            let start = offset + Int(link.sdl_nlen)
            let bytes = (0..<6).map { raw.load(fromByteOffset: start + $0, as: UInt8.self) }
            // macOS hands apps a placeholder (02:00:00:00:00:00) here; keep only a real address.
            if bytes != [2, 0, 0, 0, 0, 0], bytes.contains(where: { $0 != 0 }) { result.append(text(bytes)) }
        }
        // The built-in addresses of the same interfaces.
        var iterator: io_iterator_t = 0
        if IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOEthernetInterface"), &iterator) == KERN_SUCCESS {
            defer { IOObjectRelease(iterator) }
            while case let service = IOIteratorNext(iterator), service != 0 {
                defer { IOObjectRelease(service) }
                func property(_ entry: io_registry_entry_t, _ key: String) -> Any? {
                    IORegistryEntryCreateCFProperty(entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
                }
                guard let name = property(service, "BSD Name") as? String, active.contains(name) else { continue }
                // The interface's driver holds the built-in address; on Wi-Fi the driver above it
                // holds the private address in use. Collect both by walking up a few levels.
                var entry = service
                var owned: [io_registry_entry_t] = []
                for _ in 0..<4 {
                    if let data = property(entry, "IOMACAddress") as? Data, data.count == 6, data.contains(where: { $0 != 0 }) {
                        result.append(text([UInt8](data)))
                    }
                    var parent: io_registry_entry_t = 0
                    guard IORegistryEntryGetParentEntry(entry, kIOServicePlane, &parent) == KERN_SUCCESS, parent != 0 else { break }
                    owned.append(parent)
                    entry = parent
                }
                owned.forEach { IOObjectRelease($0) }
            }
        }
        var seen: Set<String> = []
        return result.filter { seen.insert($0).inserted }
    }
}

/// Keeps the Mac from going to sleep by itself while it is plugged in, so a phone can still reach it
/// to unlock. The display still sleeps and the screen still locks as usual; on battery nothing is held.
final class AwakeKeeper {
    private var assertion: IOPMAssertionID = 0
    private var holding = false
    private var source: CFRunLoopSource?
    var wanted = false { didSet { evaluate() } }
    private(set) var note = ""

    init() {
        let context = Unmanaged.passUnretained(self).toOpaque()
        let callback: IOPowerSourceCallbackType = { context in
            guard let context else { return }
            Unmanaged<AwakeKeeper>.fromOpaque(context).takeUnretainedValue().evaluate()
        }
        if let source = IOPSNotificationCreateRunLoopSource(callback, context)?.takeRetainedValue() {
            CFRunLoopAddSource(CFRunLoopGetMain(), source, .defaultMode)
            self.source = source
        }
    }

    static var onMainsPower: Bool {
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let type = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue() else { return true }
        return (type as String) == kIOPMACPowerKey
    }

    private func evaluate() {
        let shouldHold = wanted && AwakeKeeper.onMainsPower
        if shouldHold && !holding {
            let result = IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleSystemSleep as CFString,
                                                     IOPMAssertionLevel(kIOPMAssertionLevelOn),
                                                     "ZapKey: reachable from your phone" as CFString, &assertion)
            holding = result == kIOReturnSuccess
        } else if !shouldHold && holding {
            IOPMAssertionRelease(assertion)
            holding = false
        }
        note = holding ? "Staying awake (on power)" : (wanted ? "On battery: Mac may sleep" : "")
    }
}

/// Hardware details shown on the phone.
enum MacInfo {
    /// The serial number with everything but the last 6 characters replaced by "•".
    /// Masked here, on the Mac, so the full serial never leaves it.
    static var maskedSerial: String {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return "" }
        defer { IOObjectRelease(service) }
        let value = IORegistryEntryCreateCFProperty(service, kIOPlatformSerialNumberKey as CFString, kCFAllocatorDefault, 0)
        guard let serial = value?.takeRetainedValue() as? String, !serial.isEmpty else { return "" }
        return mask(serial)
    }

    static func mask(_ serial: String, visible: Int = 6) -> String {
        guard serial.count > visible else { return serial }
        return String(repeating: "•", count: serial.count - visible) + serial.suffix(visible)
    }

    /// For example "Apple M3 Pro".
    static var chip: String {
        var size = 0
        guard sysctlbyname("machdep.cpu.brand_string", nil, &size, nil, 0) == 0, size > 0 else { return "" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("machdep.cpu.brand_string", &buffer, &size, nil, 0) == 0 else { return "" }
        return String(cString: buffer).trimmingCharacters(in: .whitespaces)
    }

    /// For example "36 GB".
    static var memory: String {
        let gigabytes = Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824
        return "\(Int(gigabytes.rounded())) GB"
    }
}

/// What the phone shows to look like this Mac: wallpaper, account picture, names.
/// Built off the main thread and rebuilt when the wallpaper changes.
final class ProfileCache {
    private(set) var current: (hash: String, payload: Data)?
    private let macName: String
    private var signature = ""
    private var builtAt = Date.distantPast
    private var building = false
    /// Whether the wallpaper, account picture, name and hardware details go to paired phones.
    var sharePersonal = false

    init(macName: String) { self.macName = macName }

    /// Call on the main thread; cheap unless something changed.
    func refreshIfNeeded() {
        guard !building else { return }
        let screen = NSScreen.main ?? NSScreen.screens.first
        let url = screen.flatMap { NSWorkspace.shared.desktopImageURL(for: $0) }
        let modified = url.flatMap { try? FileManager.default.attributesOfItem(atPath: $0.path)[.modificationDate] as? Date }
        let wake = NetworkInfo.hardwareAddresses()
        let personal = sharePersonal
        let newSignature = "\(personal)|\(url?.path ?? "-")|\(modified?.timeIntervalSince1970 ?? 0)|\(wake.joined(separator: ","))"
        // The account picture has no change signal, so also rebuild every 15 minutes.
        guard newSignature != signature || Date().timeIntervalSince(builtAt) > 900 else { return }
        building = true
        let avatar = CBIdentity(name: NSUserName(), authority: .default())?.image
        let userName = NSFullUserName()
        let macName = self.macName
        DispatchQueue.global(qos: .utility).async {
            // Always sent: what the phone needs to name and wake this Mac. The rest is the owner's choice.
            var fields: [String: Any] = ["macName": macName, "wake": wake]
            if personal {
                fields["userName"] = userName
                fields["serial"] = MacInfo.maskedSerial
                fields["chip"] = MacInfo.chip
                fields["memory"] = MacInfo.memory
            }
            if personal, let url, let image = NSImage(contentsOf: url),
               let data = ProfileCache.squareJPEG(image, side: 1600, quality: 0.75) {
                fields["wallpaper"] = data.base64EncodedString()
            }
            if personal, let avatar, let data = ProfileCache.squareJPEG(avatar, side: 320, quality: 0.85) {
                fields["avatar"] = data.base64EncodedString()
            }
            let payload = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])
            DispatchQueue.main.async {
                self.building = false
                self.signature = newSignature
                self.builtAt = Date()
                if let payload {
                    let hash = SHA256.hash(data: payload).prefix(8).map { String(format: "%02x", $0) }.joined()
                    self.current = (hash, payload)
                }
            }
        }
    }

    /// Centre-crops to a square, scales down to `side` pixels and encodes as JPEG.
    static func squareJPEG(_ image: NSImage, side: Int, quality: CGFloat) -> Data? {
        var rect = CGRect(origin: .zero, size: image.size)
        guard let full = image.cgImage(forProposedRect: &rect, context: nil, hints: nil) else { return nil }
        let edge = min(full.width, full.height)
        let crop = CGRect(x: (full.width - edge) / 2, y: (full.height - edge) / 2, width: edge, height: edge)
        guard edge > 0, let cropped = full.cropping(to: crop) else { return nil }
        let out = min(side, edge)
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let context = CGContext(data: nil, width: out, height: out, bitsPerComponent: 8, bytesPerRow: 0,
                                      space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
        context.interpolationQuality = .high
        context.draw(cropped, in: CGRect(x: 0, y: 0, width: out, height: out))
        guard let scaled = context.makeImage() else { return nil }
        return NSBitmapImageRep(cgImage: scaled).representation(using: .jpeg, properties: [.compressionFactor: quality])
    }
}
