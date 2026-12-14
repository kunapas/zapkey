// main.swift — ZapKey menu-bar app: owns the server, the menu, and the setup windows.

import Cocoa
import ServiceManagement

final class PairingWindow: NSObject, NSWindowDelegate {
    private let window: NSWindow
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private var expiry: Timer?
    var onClose: (() -> Void)?

    init(code: String, addresses: [String], port: UInt16, lifetime: TimeInterval) {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 290),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
        super.init()
        window.title = "Pair a Phone"
        window.isReleasedWhenClosed = false
        window.delegate = self

        let intro = NSTextField(wrappingLabelWithString:
            "Open ZapKey on your Android phone, choose this Mac, and enter this code:")
        intro.alignment = .center

        let spaced = code.prefix(3) + " " + code.suffix(3)
        let codeLabel = NSTextField(labelWithString: String(spaced))
        codeLabel.font = .monospacedDigitSystemFont(ofSize: 52, weight: .semibold)
        codeLabel.alignment = .center

        let where_ = addresses.isEmpty ? "No network connection found." :
            "If the Mac isn't listed on the phone, enter its address manually:\n" +
            addresses.map { "\($0)  (port \(port))" }.joined(separator: "\n")
        let addressLabel = NSTextField(wrappingLabelWithString: where_)
        addressLabel.alignment = .center
        addressLabel.textColor = .secondaryLabelColor
        addressLabel.font = .systemFont(ofSize: 11)

        statusLabel.stringValue = "Waiting for your phone…  (code valid for \(Int(lifetime / 60)) minutes)"
        statusLabel.alignment = .center
        statusLabel.textColor = .secondaryLabelColor

        let stack = NSStackView(views: [intro, codeLabel, statusLabel, addressLabel])
        stack.orientation = .vertical
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 24, left: 28, bottom: 24, right: 28)
        stack.translatesAutoresizingMaskIntoConstraints = false
        window.contentView = NSView()
        window.contentView?.addSubview(stack)
        if let content = window.contentView {
            NSLayoutConstraint.activate([
                stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
                stack.topAnchor.constraint(equalTo: content.topAnchor),
                stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            ])
        }

        expiry = Timer.scheduledTimer(withTimeInterval: lifetime, repeats: false) { [weak self] _ in
            self?.finish(message: "The code expired. Start pairing again.", closeAfter: 4)
        }
        window.center()
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func finish(message: String, closeAfter seconds: TimeInterval) {
        expiry?.invalidate()
        statusLabel.stringValue = message
        statusLabel.textColor = .labelColor
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in self?.window.close() }
    }

    func windowWillClose(_ notification: Notification) {
        expiry?.invalidate()
        let callback = onClose
        onClose = nil
        callback?()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, EngineHost {
    private var statusItem: NSStatusItem!
    private var store: ConfigStore!
    private var engine: Engine!
    private var server: Server?
    private var serverNote = "Starting…"
    private var cachedPassword: String?
    private var pairingWindow: PairingWindow?
    private let macName = Host.current().localizedName ?? "Mac"
    private lazy var profileCache = ProfileCache(macName: macName)
    private let awakeKeeper = AwakeKeeper()
    /// Set between macOS announcing sleep and announcing a full wake.
    private var sleeping = false
    /// On unless switched off: a sleeping Mac can't hear the phone.
    private var stayAwake: Bool {
        get { UserDefaults.standard.object(forKey: "stayAwakeOnPower") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "stayAwakeOnPower") }
    }
    /// Whether paired phones are sent the wallpaper, account picture, name and hardware details.
    /// Off unless the owner chose it (or was already using it before this became a choice).
    private var sharePersonal: Bool {
        get { UserDefaults.standard.bool(forKey: "sharePersonalDetails") }
        set {
            UserDefaults.standard.set(newValue, forKey: "sharePersonalDetails")
            profileCache.sharePersonal = newValue
            profileCache.refreshIfNeeded()
        }
    }
    private static let maxLogBytes = 1_000_000
    private let logURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/ZapKey.log")

    // MARK: Launch

    func applicationDidFinishLaunching(_ notification: Notification) {
        let directory: URL
        // ZAPKEY_CONFIG_DIR is for tests: a separate config, and the Keychain is left alone.
        let testDirectory = ProcessInfo.processInfo.environment["ZAPKEY_CONFIG_DIR"]
        if let override = testDirectory {
            directory = URL(fileURLWithPath: override, isDirectory: true)
        } else {
            directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("ZapKey", isDirectory: true)
        }
        store = ConfigStore(directory: directory, seal: testDirectory == nil ? KeychainSeal() : nil)
        engine = Engine(store: store, macName: macName, host: self)
        // Phones paired before sharing became a choice keep what they already show.
        if UserDefaults.standard.object(forKey: "sharePersonalDetails") == nil {
            UserDefaults.standard.set(!(store.config.devices.isEmpty && store.unverified.isEmpty), forKey: "sharePersonalDetails")
        }
        profileCache.sharePersonal = sharePersonal
        // Read once at launch: the Keychain can't show a permission prompt behind the lock screen.
        cachedPassword = testDirectory == nil ? Keychain.password() : nil

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let image = NSImage(systemSymbolName: "key.fill", accessibilityDescription: "ZapKey") {
            image.isTemplate = true
            statusItem.button?.image = image
        } else {
            statusItem.button?.title = "🔑"
        }
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu

        profileCache.refreshIfNeeded()
        startServer(port: store.config.port)
        log("ZapKey started")
        updateAwakeKeeper()
        let workspace = NSWorkspace.shared.notificationCenter
        workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            self?.sleeping = true
            self?.log("Mac going to sleep")
        }
        workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.sleeping = false
            self?.log("Mac woke")
        }
        // A request approved before the screen locked, or before another user took over the
        // screen, must not work afterwards.
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            self?.engine.clearChallenges()
        }
        workspace.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.engine.clearChallenges()
            self?.engine.cancelPendingUnlock()
        }

        if !store.unverified.isEmpty {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.reviewUnverifiedPhones() }
        } else if store.config.devices.isEmpty && cachedPassword == nil {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.runSetup() }
        }
    }

    /// The saved list of phones doesn't match ZapKey's own record of it (or predates that record).
    /// Nothing on it works until the owner has looked at it and proved who they are.
    private func reviewUnverifiedPhones() {
        let phones = store.unverified
        guard !phones.isEmpty else { return }
        log("Paired phones need confirming: the saved list is not the one ZapKey last wrote")
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Confirm your paired phones"
        alert.informativeText = """
            ZapKey now keeps a protected record of which phones may unlock this Mac. The saved list \
            doesn't match that record: either this is the first run of this version, or the list was \
            changed outside ZapKey.

            \(phones.map { "•  \($0.name)   \(Crypto.fingerprint($0.id))" }.joined(separator: "\n"))

            Keep them only if you recognise every phone. Until you decide, none of them can do anything.
            """
        alert.addButton(withTitle: "Remove All")
        alert.addButton(withTitle: "Keep These Phones…")
        guard alert.runModal() == .alertSecondButtonReturn else {
            _ = store.resolveUnverified(keep: false)
            log("Unconfirmed paired phones were removed")
            updateAwakeKeeper()
            return
        }
        Owner.confirm(reason: "keep \(phones.count == 1 ? "this phone" : "these phones") paired, able to unlock this Mac") { [weak self] ok in
            guard let self else { return }
            if ok, self.store.resolveUnverified(keep: true) {
                self.log("Paired phones confirmed by the owner: \(phones.map(\.name).joined(separator: ", "))")
            } else {
                _ = self.store.resolveUnverified(keep: false)
                self.log("Paired phones were not confirmed and have been removed")
                self.notify("Phones removed", "The phones were not confirmed, so they have been removed. Pair again from the ZapKey menu.")
            }
            self.updateAwakeKeeper()
        }
    }

    /// Hold the Mac awake only when asked to and there is a phone that could need it.
    private func updateAwakeKeeper() {
        let wanted = stayAwake && !store.config.devices.isEmpty
        if wanted != awakeKeeper.wanted {
            awakeKeeper.wanted = wanted
            log(wanted ? "Stay awake on power: on" : "Stay awake on power: off")
        }
    }

    private func startServer(port: UInt16) {
        do {
            let server = try Server(port: port, serviceName: macName) { [weak self] request, peer, reply in
                guard let self else { reply(["ok": false, "error": "unavailable"]); return }
                self.engine.handle(request, from: peer, reply: reply)
            }
            self.server = server
            server.start(onReady: { [weak self] in
                guard let self else { return }
                self.serverNote = "Listening on port \(server.port)"
                self.log(self.serverNote)
            }, onFailure: { [weak self] message in
                guard let self else { return }
                server.stop()
                self.server = nil
                if port != 0 {
                    self.log("Port \(port) unavailable (\(message)); picking another")
                    self.startServer(port: 0)
                } else {
                    self.serverNote = "Not listening: \(message)"
                    self.log(self.serverNote)
                }
            })
        } catch {
            serverNote = "Not listening: \(error.localizedDescription)"
            log(serverNote)
        }
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func info(_ title: String) {
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            item.isEnabled = false
            menu.addItem(item)
        }
        func action(_ title: String, _ selector: Selector, state: NSControl.StateValue = .off) -> NSMenuItem {
            let item = NSMenuItem(title: title, action: selector, keyEquivalent: "")
            item.target = self
            item.state = state
            menu.addItem(item)
            return item
        }

        info("ZapKey — \(serverNote)")
        info(cachedPassword == nil ? "⚠︎ Mac password not saved" : "✓ Mac password saved")
        info(LockControl.accessibilityGranted ? "✓ Accessibility access granted" : "⚠︎ Accessibility access needed")
        menu.addItem(.separator())

        _ = action(cachedPassword == nil ? "Save Mac Password…" : "Change Saved Mac Password…", #selector(setPassword))
        if cachedPassword != nil {
            _ = action("Forget Saved Mac Password…", #selector(forgetPassword))
        }
        if !LockControl.accessibilityGranted {
            _ = action("Grant Accessibility Access…", #selector(grantAccessibility))
        }
        _ = action(store.config.devices.isEmpty ? "Pair a Phone…" : "Pair a Different Phone…", #selector(startPairing))

        let devices = store.config.devices
        if !devices.isEmpty {
            let parent = NSMenuItem(title: devices.count == 1 ? "Paired Phone" : "Paired Phones", action: nil, keyEquivalent: "")
            let submenu = NSMenu()
            let formatter = RelativeDateTimeFormatter()
            for device in devices {
                let seen = engine.lastSeen[device.id].map {
                    Date().timeIntervalSince($0) < 15 ? "in contact now" : "last seen \(formatter.localizedString(for: $0, relativeTo: Date()))"
                } ?? "not seen since ZapKey started"
                let line = NSMenuItem(title: "\(device.name) — \(seen)" + (device.recoveryKey == nil ? "" : " · backup restore allowed"),
                                      action: nil, keyEquivalent: "")
                line.isEnabled = false
                submenu.addItem(line)
                let item = NSMenuItem(title: "Remove \(device.name)  (\(Crypto.fingerprint(device.id)))",
                                      action: #selector(removeDevice(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = device.id
                submenu.addItem(item)
            }
            parent.submenu = submenu
            menu.addItem(parent)
        }

        menu.addItem(.separator())
        _ = action("Lock Mac Now", #selector(lockNow))
        _ = action("Open at Login", #selector(toggleLoginItem),
                   state: SMAppService.mainApp.status == .enabled ? .on : .off)
        _ = action("Stay Awake on Power (so your phone can reach this Mac)", #selector(toggleStayAwake),
                   state: stayAwake ? .on : .off)
        _ = action("Show My Wallpaper, Picture and Mac Details on Paired Phones", #selector(toggleSharePersonal),
                   state: sharePersonal ? .on : .off)
        menu.addItem(.separator())
        _ = action("Quit ZapKey", #selector(quit))
    }

    // MARK: Actions

    private func runSetup() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Set up ZapKey"
        alert.informativeText = """
            ZapKey unlocks this Mac when your Android phone confirms your fingerprint.

            Three steps:
            1. Save your Mac login password (kept in your Keychain; it is typed at the lock screen for you).
            2. Allow ZapKey under Accessibility, so it can type at the lock screen.
            3. Pair your phone.
            """
        alert.addButton(withTitle: "Set Up Now")
        alert.addButton(withTitle: "Later")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        setPassword()
        guard cachedPassword != nil else { return }
        if !LockControl.accessibilityGranted { grantAccessibility() }
        startPairing()
    }

    @objc private func setPassword() {
        NSApp.activate(ignoringOtherApps: true)
        var note = "Enter the password you use to log in to this Mac."
        while true {
            let alert = NSAlert()
            alert.messageText = "Mac Login Password"
            alert.informativeText = note + "\n\nIt is stored in your login Keychain and typed at the lock screen only after your phone verifies your fingerprint."
            let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
            alert.accessoryView = field
            alert.addButton(withTitle: "Save")
            alert.addButton(withTitle: "Cancel")
            alert.window.initialFirstResponder = field
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            let password = field.stringValue
            if password.isEmpty { continue }
            guard Account.verify(password: password) else {
                note = "That password didn't match your account. Try again."
                continue
            }
            if Keychain.setPassword(password) {
                cachedPassword = password
                log("Mac password saved to Keychain")
            } else {
                notify("Couldn't save to the Keychain", "The password was not stored. Try again.")
            }
            return
        }
    }

    @objc private func grantAccessibility() {
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        if !AXIsProcessTrustedWithOptions(options) {
            notify("Allow ZapKey to control the keyboard",
                   "In System Settings > Privacy & Security > Accessibility, switch on ZapKey. It needs this to type your password at the lock screen.")
        }
    }

    @objc private func startPairing() {
        if pairingWindow != nil { NSApp.activate(ignoringOtherApps: true); return }
        guard let server else { notify("ZapKey isn't listening", serverNote); return }
        let code = engine.beginPairing()
        let window = PairingWindow(code: code, addresses: NetworkInfo.localIPv4Addresses(),
                                   port: server.port, lifetime: Engine.pairingLifetime)
        window.onClose = { [weak self] in
            self?.engine.cancelPairing()
            self?.pairingWindow = nil
        }
        pairingWindow = window
    }

    @objc private func removeDevice(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        let name = store.config.devices.first { $0.id == id }?.name ?? "phone"
        if engine.removeDevice(id: id) {
            log("Removed paired phone \(name)")
        } else {
            log("Removed paired phone \(name), but the change could NOT be saved")
            notify("The removal couldn't be saved",
                   "\(name) is blocked for now, and ZapKey will refuse all phones until the change is saved. If you quit ZapKey before then, the phone would be trusted again. Check that your disk isn't full, then choose any item in the ZapKey menu to retry.")
        }
        updateAwakeKeeper()
        if store.config.devices.isEmpty, cachedPassword != nil { offerToForgetPassword() }
    }

    /// With no phone left there is nothing to use the saved password for.
    private func offerToForgetPassword() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Forget the saved Mac password too?"
        alert.informativeText = "No phone is paired any more, so ZapKey has no use for your login password. You can save it again when you pair a phone."
        alert.addButton(withTitle: "Forget Password")
        alert.addButton(withTitle: "Keep It")
        if alert.runModal() == .alertFirstButtonReturn { erasePassword() }
    }

    @objc private func forgetPassword() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Forget the saved Mac password?"
        alert.informativeText = "Phones will still be able to lock and wake this Mac, but not unlock it, until you save the password again."
        alert.addButton(withTitle: "Forget Password")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn { erasePassword() }
    }

    private func erasePassword() {
        // Stop using it first, whatever the Keychain then says.
        cachedPassword = nil
        engine.cancelPendingUnlock()
        engine.clearChallenges()
        if Keychain.clear() {
            log("Saved Mac password forgotten")
        } else {
            log("Saved Mac password dropped from memory, but the Keychain item could not be deleted")
            notify("Couldn't delete the Keychain item",
                   "ZapKey has stopped using the password, but it is still in your Keychain. Open Keychain Access, search for “ZapKey”, and delete “ZapKey (Mac login password)”.")
        }
    }

    @objc private func toggleStayAwake() {
        stayAwake.toggle()
        updateAwakeKeeper()
    }

    @objc private func toggleSharePersonal() {
        sharePersonal.toggle()
        log(sharePersonal ? "Sharing wallpaper, picture and details with paired phones: on" : "Sharing wallpaper, picture and details with paired phones: off")
    }

    @objc private func lockNow() {
        LockControl.lock { [weak self] locked in
            if !locked { self?.notify("The screen didn't lock", "macOS didn't lock the screen. Use Apple menu > Lock Screen instead.") }
        }
    }

    @objc private func toggleLoginItem() {
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            notify("Couldn't change the login item", error.localizedDescription)
        }
    }

    @objc private func quit() { NSApp.terminate(nil) }

    private func notify(_ title: String, _ text: String) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
    }

    // MARK: EngineHost

    var isLocked: Bool { LockControl.isLocked }

    var isAsleep: Bool {
        if LockControl.displayAsleep { return true }
        if let awake = LockControl.fullyAwake { return !awake }
        return sleeping
    }

    var readinessIssue: String? {
        if cachedPassword == nil { return "no_password" }
        if !LockControl.accessibilityGranted { return "no_accessibility" }
        return nil
    }

    var profile: (hash: String, payload: Data)? {
        profileCache.refreshIfNeeded()
        return profileCache.current
    }

    func performUnlock(stillWanted: @escaping () -> Bool, completion: @escaping (Bool, String) -> Void) {
        guard let password = cachedPassword else { completion(false, "no_password"); return }
        // Never type a password that no longer matches the account.
        guard Account.verify(password: password) else { completion(false, "password_changed"); return }
        LockControl.unlock(password: password, stillWanted: stillWanted, completion: completion)
    }

    func performLock(completion: @escaping (Bool) -> Void) { LockControl.lock(completion: completion) }

    func performWake() { LockControl.wakeDisplay() }

    func confirmPairing(name: String, fingerprint: String, offersRestore: Bool, replacing: [String],
                        completion: @escaping (Bool, Bool) -> Void) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Pair with “\(name)”?"
        alert.informativeText = """
            Check that your phone shows this same fingerprint:

            \(fingerprint)

            Only allow if it matches. This phone will then be able to unlock, lock and wake this Mac, \
            and will be told the Mac's name and network hardware address. You will be asked to prove \
            you are this Mac's owner.
            """
        if !replacing.isEmpty {
            // One phone per Mac: say plainly which one is about to stop working.
            let names = replacing.map { "“\($0)”" }.joined(separator: " and ")
            alert.informativeText += "\n\nThis Mac works with one phone at a time. \(names) is paired now and will stop working with this Mac."
        }
        let share = NSButton(checkboxWithTitle: "Also show my wallpaper, picture, name and Mac details on paired phones",
                             target: nil, action: nil)
        share.state = sharePersonal ? .on : .off
        // Offered only when the phone asks for it. Whoever holds the phone's backup file and its
        // password can then take this phone's place without coming to the Mac, so it is a choice.
        let restore = NSButton(checkboxWithTitle: "Let this phone be moved to a new phone from its encrypted backup",
                               target: nil, action: nil)
        restore.state = .on
        restore.isHidden = !offersRestore
        let options = NSStackView(views: offersRestore ? [share, restore] : [share])
        options.orientation = .vertical
        options.alignment = .leading
        options.spacing = 6
        options.setFrameSize(options.fittingSize)
        alert.accessoryView = options
        alert.addButton(withTitle: "Don't Allow")
        alert.addButton(withTitle: "Allow…")
        guard alert.runModal() == .alertSecondButtonReturn else { completion(false, false); return }
        let wantsSharing = share.state == .on
        let allowRestore = offersRestore && restore.state == .on
        // A click is not enough to hand out the ability to unlock: macOS confirms it is the owner.
        Owner.confirm(reason: "pair “\(name)” so that it can unlock this Mac") { [weak self] ok in
            if ok, let self, wantsSharing != self.sharePersonal { self.sharePersonal = wantsSharing }
            if !ok { self?.log("Pairing with \(name) stopped: the Mac's owner was not confirmed") }
            completion(ok, ok && allowRestore)
        }
    }

    func phoneRestored(name: String, fingerprint: String) {
        updateAwakeKeeper()
        // Said out loud, not only logged: if this wasn't you, someone has your backup and its password.
        // Shown after this request has been fully dealt with, since the notice waits for a click.
        DispatchQueue.main.async { [weak self] in
            self?.notify("A paired phone was moved to a new phone",
                         "“\(name)” (\(fingerprint)) was restored from its backup and has taken the place of the phone that was paired before, which no longer works with this Mac.\n\nIf you didn't do this, remove it now: ZapKey menu > Paired Phones.")
        }
    }

    func pairingEnded(device: PairedDevice?, reason: String) {
        pairingWindow?.finish(message: device == nil ? reason : "✓ \(reason)", closeAfter: device == nil ? 4 : 2)
        updateAwakeKeeper()
    }

    func log(_ message: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        guard let data = "\(stamp)  \(message)\n".data(using: .utf8) else { return }
        let files = FileManager.default
        // Keep at most two files of about 1 MB: the current one and the one before it.
        if let size = (try? files.attributesOfItem(atPath: logURL.path))?[.size] as? Int, size > AppDelegate.maxLogBytes {
            let old = logURL.appendingPathExtension("1")
            try? files.removeItem(at: old)
            try? files.moveItem(at: logURL, to: old)
        }
        if !files.fileExists(atPath: logURL.path) {
            files.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        } else if !logModeChecked {
            try? files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: logURL.path)
        }
        logModeChecked = true
        guard let handle = try? FileHandle(forWritingTo: logURL) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        try? handle.write(contentsOf: data)
    }
    private var logModeChecked = false
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
