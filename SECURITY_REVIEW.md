# ZapKey security review

- **Repository:** https://github.com/kunapas/zapkey
- **Commit reviewed:** `f99468a9f6a3f928b9edf011d9a76538c47c9d33` (`main`, the public state)
- **Release artefact reviewed:** `ZapKey.apk` from release v1.0, SHA-256 `1fca309be0f3e057186e63a4e5fd156bd8648c00d5ae051841d7a5deb53168e2`
- **Review date:** 13 December 2026
- **Type:** production-readiness assessment. No source code was changed.

## 1. Verdict

ZapKey is **not ready for a public production release**. It is reasonable for its author's personal use on a home network they control, provided the pairing fingerprint is actually compared.

| Area | Recommendation |
|---|---|
| macOS app | **Not ready for release.** Acceptable for personal use on a single-user Mac. |
| Android app | **Not ready for release.** Acceptable for personal use; the published file is a debug build. |
| Cross-device trust | **Not ready for release.** Sound only on a trusted home network. |

The property that matters most does hold: **the Mac never types its password without a fresh, biometric-gated signature from a key enrolled at pairing, and a delivered message cannot be replayed.** No finding lets a network attacker unlock the Mac outright without either a user's fingerprint touch or a user's click on "Allow" at pairing.

What stops it being production-ready:

1. **Pairing can be hijacked by a device on the same Wi-Fi** if the user clicks Allow without comparing the 16-character fingerprint. The 6-digit code does not protect against this (X-01).
2. **The phone never checks it is talking to the real Mac.** Any device on the network can pose as the Mac, show a false "Locked", and collect a real unlock signature (X-02).
3. **The Mac types the login password into the global keyboard stream** after a single lock check. If the screen unlocks another way in that instant, the password goes to whatever app is in front (M-01).
4. **The published Android file is a debuggable debug build**, signed with a throwaway key (A-01).
5. **The Mac app cannot be distributed as it is:** self-signed, not notarised, rejected by Gatekeeper (M-06).

Finding counts: 22 confirmed (2 High, 8 Medium, 9 Low, 3 Info); 8 unverified concerns (one potentially High); 6 optional improvements.

## 2. Scope, method and limits

**In scope.** `mac/` (menu-bar app, build and signing scripts), `android/` (app and build configuration), the wire protocol and pairing, and the README's security and privacy claims. `ios/` was reviewed as a protocol client only.

**Method.**
- Three independent reviews, one per requested perspective: macOS security engineer, Android security engineer, security architect for cross-device trust. Each read the committed source in full and reported separately.
- Every finding below was then re-checked against the source at the cited lines.
- Runtime checks on the author's Mac, marked **[runtime]**: listening sockets, file permissions, code signature, Keychain item attributes (not the secret), power assertions, and harmless unauthenticated requests to the running app on `127.0.0.1`.
- The published APK was downloaded and its manifest and signature inspected with `aapt2` and `apksigner`.

**Limits. Read these before relying on the report.**
- **The "attached security review prompt" was not attached.** Only the instruction text arrived, so the section list below is a standard one, not the one that prompt specifies.
- **Independence.** The review was run by the same assistant that wrote the code. The three reviewers were separate agents with no access to the development conversation, which reduces but does not remove that bias. A release decision should have a human security reviewer.
- **No attack was executed against a second device.** Man-in-the-middle, rogue-Bonjour and relay scenarios are derived from the code, not demonstrated on a network.
- **No Android runtime testing.** Behaviour that depends on the phone (biometric class, lock-screen tile, backup transfer) is marked unverified.
- **The iPhone app has never been built or run.** Statements about it describe source code only.
- **Local uncommitted changes** (a tip-reminder popup) are not in the reviewed commit and were not reviewed.
- macOS behaviour under fast user switching, screen sharing and managed-device policies was not tested.

**Classification used.**
- **Confirmed issue:** the faulty code path is identified at exact lines, and where marked, observed at runtime.
- **Unverified concern:** plausible from the code, but needs a runtime test that was not done.
- **Optional improvement:** hardening; not a defect.

## 3. How it works, as implemented

**Transport.** Plain TCP, one JSON line in and one out per connection (`mac/Sources/Server.swift:66-95`). No TLS. Advertised over Bonjour as `_zapkey._tcp` under the Mac's computer name.

**Identities.**
- Phone: two P-256 keys. `authKey` is bound to a biometric match; `deviceKey` needs no user presence.
- `keyId`: first 8 bytes of SHA-256 over both public keys, in hex. The pairing "fingerprint" is the same 64 bits with dashes (`mac/Sources/Core.swift:87-99`).
- Mac: `macId`, a random UUID. It is an identifier, **not a key**. The Mac has no key pair.

**Operations.**

| Op | Sent by phone | Mac checks | Signed? |
|---|---|---|---|
| `pair` | name, both public keys, `proof` = HMAC-SHA256 keyed by the 6-digit code over the keys | pairing open, HMAC valid (5 tries, 180 s), user clicks Allow | HMAC only |
| `hello` | `keyId` | `keyId` is paired | **No** |
| `status` | `keyId` | `keyId` is paired | **No** |
| `act` | `keyId`, action, nonce, signature | nonce is live and belongs to this device; ECDSA signature over `zapkey-v1\|action\|macId\|nonce` with `authKey` (unlock) or `deviceKey` (lock, wake) | Yes |
| `profile` | `keyId`, nonce, one-time ECDH key, signature | as `act`, with `deviceKey` | Request only |

**Unlock on the Mac.** The login password is read from the Keychain at launch and held in memory. On a valid unlock request the app wakes the display and posts the password as synthetic keystrokes, then Return (`mac/Sources/System.swift:81-125`).

## 4. Findings at a glance

| ID | Title | Class | Severity | Confidence |
|---|---|---|---|---|
| X-01 | Pairing code is recoverable offline; hijack depends only on a human comparing a fingerprint | Confirmed | High | High |
| X-02 | The phone never authenticates the Mac | Confirmed | High | High |
| X-03 | An unlock signature stays valid for 120 s and survives a lock | Confirmed | Medium | High |
| X-04 | Lock state is answered on a public device id; most traffic is cleartext | Confirmed | Medium | High |
| X-05 | Profile replies are unauthenticated and parsed without limits | Confirmed | Medium | High |
| X-06 | Any network device can stop it working | Confirmed | Low | High |
| X-07 | Smaller pairing gaps | Confirmed | Low | Medium |
| M-01 | Password is typed into the global keystroke stream after a one-off lock check | Confirmed | Medium | High (code) |
| M-02 | The list of trusted phones is an unauthenticated, user-writable file | Confirmed | Medium | High |
| M-03 | Listener accepts connections on every interface | Confirmed | Low | High |
| M-04 | "Locked" is reported without checking the screen locked | Confirmed | Low | High |
| M-05 | Password stays in memory for the life of the process; no way to forget it | Confirmed | Low | High |
| M-06 | Self-signed, un-notarised; signing key briefly on disk in clear | Confirmed | Medium (release) | High |
| M-07 | Log is unbounded, spoofable, and omits failed pairing attempts | Confirmed | Low | High |
| M-08 | Test hook in production; power assertion never released; thin tests | Confirmed | Info | High |
| A-01 | Published APK is a debuggable debug build; no release signing | Confirmed | Medium | High |
| A-02 | Any app can drive lock, wake or the unlock prompt through an intent extra | Confirmed | Medium | High |
| A-03 | Pairing and fallback traffic is not bound to Wi-Fi | Confirmed | Low | Medium |
| A-04 | No data-extraction rules for device-to-device transfer | Confirmed | Low | Medium |
| A-05 | Pairing is not atomic across attempts | Confirmed | Low | Medium |
| A-06 | Two unused permissions | Confirmed | Info | Medium |
| I-01 | iPhone client is unbuilt and shares X-01 to X-05 | Confirmed | Info | High |
| U-01 | Fast user switching: password may be typed into another user's session | Unverified | High if real | Low |
| U-02 | A strong face match may unlock the Mac with no deliberate gesture | Unverified | Medium | Medium |
| U-03 | Pairing dialog may stall the listener | Unverified | Low | Medium |
| U-04 | Typing may start before the password field is ready | Unverified | Low | Medium |
| U-05 | Port reuse lets another local account co-bind the port | Unverified | Low | Low |
| U-06 | Android `busy` flag can stick | Unverified | Low | Medium |
| U-07 | Tile behaviour on a locked phone | Unverified | Low | Low |
| U-08 | Gradle wrapper integrity is not pinned | Unverified | Low | Medium |

## 5. Confirmed issues: cross-device trust

### X-01. Pairing code is recoverable offline; hijack depends only on a human comparing a fingerprint

- **Severity:** High. Attacker: any device on the same Wi-Fi during the 3-minute pairing window. Precondition: the user clicks Allow without comparing all 16 characters. Result: the attacker's own keys are enrolled, giving permanent unlock from the network with no biometric.
- **Confidence:** High for the code path. Bonjour behaviour with duplicate names is not runtime-tested.
- **Affected:** `mac/Sources/Core.swift:101-109, 202-207, 340-391`; `android/.../Core.kt:81-94`; `android/.../PairActivity.kt:98, 141-152, 165-171`; `ios/ZapKey/Protocol.swift`, `MacSession.swift`.
- **Evidence:**
  - `Core.swift:102`: the HMAC key is the six ASCII digits: `SymmetricKey(data: Data(code.utf8))`.
  - `Core.swift:204`: `String(format: "%06d", Int.random(in: 0..<1_000_000, ...))`.
  - `PairActivity.kt:150`: the proof and the keys it covers travel together in clear.
  - `PairActivity.kt:98`: `if (services.size == 1) macList.check(button.id)` preselects the first service found.
  - **[runtime]** A synthetic proof built the same way was reversed to its code by trying all 10^6 values in 1.2 s in plain Python.
- **What does hold:** online guessing is limited (5 attempts, 180 s, single use). A passive listener learns the code but cannot use it. Substituting keys under the same 64-bit fingerprint is not feasible.
- **Scenario:**
  1. Attacker advertises `_zapkey._tcp` under the Mac's name.
  2. User starts pairing, picks (or is given) the rogue entry and types the code.
  3. Attacker receives the keys and proof, recovers the code, and holds the phone's connection open.
  4. Attacker sends its own keys to the real Mac with a valid proof and the phone's name.
  5. The Mac shows "Pair with 'My Phone'?" with the attacker's fingerprint. The phone shows its own.
  6. If the user clicks Allow, the attacker forges the Mac's reply so the phone reports success, then proxies the phone's traffic so everything appears to work.
- **Remediation:** make the pairing secret high-entropy. Show a QR code in the pairing window carrying 128 random bits plus host and port, with a typed fallback of about 20 base32 characters; the existing HMAC then becomes sound in both directions. Extend the MACed text to cover the device name and the Mac identity key from X-02. If six digits must stay, use a PAKE (CPace or SPAKE2).
- **Regression tests:** pairing secret is at least 100 bits; a `pair` request whose name or keys changed after the proof was computed is refused; a client rejects a reply whose proof was made with a different secret.

### X-02. The phone never authenticates the Mac

- **Severity:** High. Attacker: active on the phone's current network (ARP or Bonjour spoofing), or any host at the stored address on a foreign Wi-Fi. Exploiting it needs physical access to the Mac. The attacker never obtains an unlock without a fresh fingerprint touch.
- **Confidence:** High.
- **Affected:** `mac/Sources/Core.swift:248-272`; `android/.../Core.kt:420, 488-493, 508-512`; `android/.../MainActivity.kt:198-202, 291-298, 329-330`; `ios/ZapKey/AppModel.swift:143-156`.
- **Evidence:**
  - No reply from the Mac carries anything the phone verifies after pairing.
  - `MainActivity.kt:330`: the phone signs the `macId` the responder just supplied: `Proto.actMessage("unlock", hello.getString("macId"), nonce)`. The `macId` stored at pairing is never read back.
  - `Core.kt:420`: rediscovery accepts any service whose name merely starts with the stored name: `if (!info.serviceName.startsWith(serviceName)) return`.
  - `Core.kt:493`: the new address is saved before any reply is checked.
  - `MainActivity.kt:296`: `"lock" -> if (!locked) lock(hello) else message.text = "Your Mac is already locked."`
- **Scenarios:**
  - **False "Locked".** The attacker answers as the Mac with `locked: true`. The user taps Lock Mac while leaving; no lock is sent; the phone shows "already locked" while the Mac stays open.
  - **Signature collection.** The attacker fetches a real nonce from the Mac using the public `keyId`, passes it to the phone, and the phone's auto-prompt gets it fingerprint-signed. The attacker delivers it when it chooses within the nonce lifetime (X-03).
  - **Address hijack.** After one failed connection the Android app adopts the attacker's address and keeps it while that host answers.
- **Remediation:** give the Mac a long-term P-256 key, created at first launch and kept in the Keychain. Return its public key in the pairing reply, covered by the pairing proof and the fingerprint. The phone pins it, sends a random client nonce with `hello` and `status`, and verifies the Mac's signature over the reply before showing state or prompting. The phone signs with its stored `macId`. On Android, match the service name exactly and save a new address only after a verified reply.
- **Regression tests:** against a rogue server with the right `macId` and device list but a different key, the client shows no state and produces no signature; the signed message uses the stored `macId`; rediscovery ignores `"<name> (2)"` and `"<name>X"`.

### X-03. An unlock signature stays valid for 120 s and survives a lock

- **Severity:** Medium. Attacker: on the path, holding back one request the user approved.
- **Confidence:** High.
- **Affected:** `mac/Sources/Core.swift:170, 251-256, 299, 323`.
- **Evidence:** `Core.swift:170`: `static let nonceLifetime: TimeInterval = 120`. Only the presented nonce is removed (`:299`); nothing clears a device's other nonces on a successful unlock, on lock, or on a new `hello`.
- **Scenario:** the attacker drops the phone's unlock. The user retries or types the password, works briefly, locks and steps away. Within 120 s of the original challenge the attacker delivers the held request, and the Mac types the password.
- **Remediation:** cut the lifetime to 15 to 30 s; delete all of a device's outstanding nonces after any accepted request and all nonces when the screen locks; fetch the challenge after the biometric succeeds; use a monotonic clock for expiry.
- **Regression tests:** with an injected clock, an old nonce is refused; after a successful unlock, a valid signature on an older nonce is refused; after a lock, every earlier nonce is refused.

### X-04. Lock state is answered on a public device id; most traffic is cleartext

- **Severity:** Medium (privacy). Attacker: a passive listener on the Wi-Fi, then any host that has seen one packet.
- **Confidence:** High.
- **Affected:** `mac/Sources/Core.swift:234-272`; `android/.../Core.kt:508-512`.
- **Evidence:**
  - `Core.swift:267`: `guard let host, device(req) != nil else { reply(fail("not_paired")); return }`. No nonce, no signature.
  - **[runtime]** A request containing only the paired device id returned `{"ok": true, "locked": false, "profile": ...}`; `hello` with the same id returned the Mac's name, id and a fresh nonce.
  - The `keyId` is sent in clear with every request and is the same value shown as the pairing fingerprint.
- **What leaks:** a stable phone identifier every few seconds while the app is open; the Mac's id and computer name (usually the owner's name); whether the Mac is locked or asleep; whether a password is saved; each action and its result. With a sniffed `keyId`, anyone can poll "is the owner at the Mac" on demand.
- **Remediation:** sign `status` and `hello` with the device key over a client nonce and coarse timestamp, and drop the Mac name from replies. Better: derive a per-pairing symmetric key (safe once X-01 is fixed) and encrypt everything after pairing.
- **Regression tests:** `status` and `hello` with a valid id but no valid authenticator return the same error as an unknown id; a capture test asserts the Mac name and lock state never appear in clear.

### X-05. Profile replies are unauthenticated and parsed without limits

- **Severity:** Medium. Attacker: same position as X-02. Nothing secret is gained; the real profile stays confidential.
- **Confidence:** High for the overwrite and the missing-field crash; Medium for the image crash.
- **Affected:** `mac/Sources/Core.swift:128-137, 274-290`; `android/.../Core.kt:375, 448-462, 515-533`; `android/.../MainActivity.kt:329, 360`.
- **Evidence:**
  - The phone's one-time key is signed; the Mac's (`macKey`) is not, so any responder can produce a profile the phone accepts.
  - `Core.kt:375`: `readLine()` with no size cap.
  - `Core.kt:461`: `BitmapFactory.decodeFile(wallpaperFile.path)` with no bounds, on the main thread.
  - `MainActivity.kt:329`: `hello.getString("nonce")` outside any try, on the UI thread.
- **Scenario:** a fake Mac sends a new profile. The phone stores the attacker's wallpaper, picture, user name, and a Mac name that becomes the title of the fingerprint prompt (`MainActivity.kt:360`), plus a list of hardware addresses to send wake packets to. A reply with no nonce, an endless line, or an oversized image can crash the app, possibly on every launch.
- **Remediation:** with the X-02 key, have the Mac sign the profile reply (ids, nonce, both one-time keys, hash). On Android, bound the read (about 64 KiB, 4 MiB for profile), validate fields, decode images off the main thread with a dimension cap, and validate wake addresses against a strict pattern.
- **Regression tests:** a profile sealed by a key other than the pinned Mac's is rejected and nothing is written; a fake server returning a reply with no nonce, a 50 MB line, and a 30000×30000 image causes no crash.

### X-06. Any network device can stop it working

- **Severity:** Low. Availability only; typing the password still works.
- **Confidence:** High.
- **Affected:** `mac/Sources/Server.swift:12, 48, 61-62`; `mac/Sources/Core.swift:251-256, 298-301, 351-356`.
- **Evidence:**
  - `Server.swift:48`: `guard active < Server.maxConnections else { connection.cancel(); return }`, with 16 slots and no per-peer limit.
  - **[runtime]** With 16 idle connections held open, the next legitimate request was reset; it recovered when they were released. Each idle connection lasts 10 s.
  - `Core.swift:298`: a nonce is consumed before the signature is checked.
- **Scenarios:** hold 16 connections; send the user's nonce with a junk signature before their finger lands; send 64 `hello`s to evict every live nonce; send five wrong proofs to end a pairing session.
- **Remediation:** limit connections per source address and shorten the idle timeout to about 3 s; verify the signature before removing the nonce; cap nonces per device.
- **Regression tests:** 16 idle connections from one address do not block another; a bad-signature request followed by a correct one on the same nonce succeeds.

### X-07. Smaller pairing gaps

- **Severity:** Low. **Confidence:** Medium.
- **Affected:** `mac/Sources/Core.swift:341, 362-364, 370, 381`; `mac/Sources/main.swift:387-395`.
- **Evidence and items:**
  - The device name is not covered by the proof and is shown in the dialog title; an on-path party can change it.
  - Expiry is checked only when the request arrives (`:341`), not when Allow is clicked (`:370`).
  - Pairing a sixth phone silently drops the oldest (`:381`).
  - The name filter strips control characters but not Unicode line separators (`:362`).
- **Remediation:** include the name in the proof; re-check expiry in the callback; ask before evicting; strip `CharacterSet.newlines`.
- **Regression tests:** Allow after expiry is refused; a renamed request fails; a sixth pairing needs confirmation.

## 6. Confirmed issues: macOS

### M-01. Password is typed into the global keystroke stream after a one-off lock check

- **Severity:** Medium. Precondition: the session unlocks another way (Touch ID, Apple Watch, the user typing) in the roughly 0.1 s between the check and Return. Impact: the plaintext login password, then Return, goes to the focused app.
- **Confidence:** High on the code; Medium on how often the race occurs.
- **Affected:** `mac/Sources/System.swift:81-105, 109-125`.
- **Evidence:**
  - `:115-116`: `guard isLocked else { completion(true, "unlocked"); return }` then `typePassword(password)`.
  - `:94`: `event.post(tap: .cghidEventTap)`, repeated per 16-character chunk with `usleep(15_000)` between, then `usleep(60_000)` and Return.
  - Nothing re-checks the lock state between chunks or before Return, and nothing checks which app has keyboard focus.
- **Scenario:** the unlock request wakes the display, which is also the moment an Apple Watch unlock fires. The session unlocks mid-typing; the rest of the password and Return land in the frontmost app, such as a chat window.
- **Remediation:** re-check the lock state before every chunk and before Return. Also require that the login window is frontmost and secure input is on before each post, and evaluate posting directly to the login window process. The last two need testing at the lock screen.
- **Regression test:** with lock state and event posting behind test doubles, flip to unlocked after the first chunk and assert no further chunk and no Return is posted.

### M-02. The list of trusted phones is an unauthenticated, user-writable file

- **Severity:** Medium. Precondition: code running as the user, with no special permissions. Gain: a silent, lasting way to make the Mac type its password on a network command, bypassing the Allow dialog.
- **Confidence:** High.
- **Affected:** `mac/Sources/Core.swift:49, 62-68`.
- **Evidence:**
  - `:49`: `if let data = try? Data(contentsOf: url), let c = try? decoder.decode(Config.self, from: data) { config = c }`. No signature or integrity check.
  - **[runtime]** `~/Library/Application Support/ZapKey/config.json` is mode 0600 and holds only public keys, the Mac id and port. Mode 0600 does not stop another process of the same user.
- **Scenario:** malware appends its own public keys to the file and restarts the app. An accomplice on the network can then unlock the screen at will, with a plausible name in the log.
- **Remediation:** authenticate the list with something a same-user process cannot forge: store it in the same Keychain item as the password, or add an HMAC keyed from the stored password. Refuse to load on mismatch. Log a decode failure instead of silently starting fresh.
- **Regression test:** pair, append a device to the file on disk, reload, and assert the injected device is rejected.

### M-03. Listener accepts connections on every interface

- **Severity:** Low. Widens exposure for X-04, X-06 and M-07.
- **Confidence:** High.
- **Affected:** `mac/Sources/Server.swift:22-26`.
- **Evidence:** `let params = NWParameters.tcp` with no interface or local-only restriction. **[runtime]** `lsof` shows the app listening on `*:47600`; the macOS firewall is off on this machine.
- **Scenario:** on a VPN, campus or routed network, hosts outside the Wi-Fi segment can reach the port.
- **Remediation:** set `acceptLocalOnly = true` and prohibit cellular interfaces; remove `allowLocalEndpointReuse` (see U-05).
- **Regression test:** assert the parameters; a connection from a non-local source is refused.

### M-04. "Locked" is reported without checking the screen locked

- **Severity:** Low. No attacker needed: the user walks away trusting "Locked".
- **Confidence:** High on the code.
- **Affected:** `mac/Sources/System.swift:50-65`; `mac/Sources/Core.swift:317-319`.
- **Evidence:** `if let fn = lockFunction() { _ = fn(); return true }` discards the result of a private call (`SACLockScreenImmediate`). The engine then replies with a hard-coded `"locked": true`. The keyboard-shortcut fallback uses a fixed key code that is only "Q" on QWERTY-position layouts.
- **Remediation:** after the call, poll the lock state for up to about 2 s and reply `lock_failed` if it never turns true. Drop or fix the fallback.
- **Regression test:** a host whose lock call leaves the screen unlocked produces `lock_failed`.

### M-05. Password stays in memory for the life of the process; no way to forget it

- **Severity:** Low. Attacker must read the app's memory (root or a future bug).
- **Confidence:** High.
- **Affected:** `mac/Sources/main.swift:86, 116, 289`; `mac/Sources/System.swift:168`.
- **Evidence:** `cachedPassword = testDirectory == nil ? Keychain.password() : nil` at launch. `Keychain.clear()` exists but is never called.
- **Scenario:** the password sits as an immutable string for weeks. Removing the last phone, or quitting, leaves the Keychain item in place, and the menu offers no way to delete it.
- **Remediation:** read the item on demand into a byte buffer and zero it after typing. Add "Forget Saved Password" and offer it when the last phone is removed.
- **Regression test:** after clearing, the app reports `no_password` without a restart.

### M-06. Self-signed, un-notarised; signing key briefly on disk in clear

- **Severity:** Medium for a public release; Low for personal use.
- **Confidence:** High.
- **Affected:** `mac/setup-signing.sh:18-30`; `mac/build.sh:25-31`.
- **Evidence:**
  - `setup-signing.sh:22-23`: `openssl req ... -nodes ... -keyout "$TMP/key.pem"` writes the private key unencrypted to a temporary directory.
  - **[runtime]** Signature: `Authority=ZapKey Local Signing`, `TeamIdentifier=not set`, hardened runtime on, no entitlements. `spctl` result: `rejected`.
  - **[runtime]** The Keychain item is in the legacy login keychain with no explicit access policy (`System.swift:143-155`); its protection rests on that one signing identity.
- **Scenario:** a process that copies the key during setup, or one click on "Always Allow" at the signing prompt, can sign a binary that inherits ZapKey's Accessibility grant and Keychain access. Separately, a downloaded build will not open on another Mac.
- **Remediation:** for release, a Developer ID certificate, notarisation, and the data-protection keychain with an access group. For the local script, generate the key without a plaintext file and print the "never Always Allow" warning from the script itself.
- **Regression test:** CI asserts team id, runtime flag and notarisation ticket; a shell test asserts no `.pem` file is created during setup.

### M-07. Log is unbounded, spoofable, and omits failed pairing attempts

- **Severity:** Low. **Confidence:** High.
- **Affected:** `mac/Sources/main.swift:402-412`; `mac/Sources/Core.swift:240-244, 305, 351-359`.
- **Evidence:** the log is appended with no size limit. "is in contact from …" is written on the unauthenticated `keyId` (X-04). The wrong-code branch (`Core.swift:351-359`) writes nothing.
- **[runtime]** The file is mode 0644, but `~/Library` and `~/Library/Logs` are 0700, so other accounts on the Mac cannot reach it. It keeps an indefinite history of unlock times and phone addresses.
- **Remediation:** rotate at about 1 MB; log failed proofs, lockouts and declines with the peer address; log contact only after a verified signature; create the file 0600.
- **Regression test:** the file stays under the cap; a wrong-code attempt produces an entry.

### M-08. Test hook in production; power assertion never released; thin tests

- **Severity:** Info. **Confidence:** High.
- **Affected:** `mac/Sources/main.swift:105-116`; `mac/Sources/System.swift:67-70`; `mac/build.sh:13`.
- **Evidence:** `ZAPKEY_CONFIG_DIR` redirects the trust store in the shipped binary. `wakeDisplay()` never releases its assertion id. The test target compiles `Core.swift` only, so the typing, lock detection, Keychain and socket code have no tests.
- **Remediation:** compile the hook out of release builds; release the assertion; add tests for `System.swift` and `Server.swift`.

## 7. Confirmed issues: Android

### A-01. Published APK is a debuggable debug build; no release signing

- **Severity:** Medium. Any computer with authorised USB debugging can run code inside the app; update integrity rests on a debug keystore with a well-known password.
- **Confidence:** High.
- **Affected:** `android/app/build.gradle.kts:14, 18-22`; `README.md:53-66`.
- **Evidence:**
  - `build.gradle.kts:18-22`: `buildTypes { release { isMinifyEnabled = false } }` with no signing configuration.
  - **[runtime]** The released file's manifest has `debuggable=true`. Its signer is `C=US, O=Android, CN=Android Debug`, v2 scheme only.
- **Scenario:** from an authorised computer, `run-as com.zapkey.app` can read stored data and use the no-prompt key to lock, wake and fetch the profile. If the debug keystore is lost, no update can be installed over the existing app.
- **Remediation:** add a release signing configuration fed from a protected key; ship a non-debuggable, minified release build with an incrementing version code; publish the APK's SHA-256 and the certificate fingerprint.
- **Regression test:** CI asserts `debuggable` is false and the certificate matches the pinned release certificate.

### A-02. Any app can drive lock, wake or the unlock prompt through an intent extra

- **Severity:** Medium. A foreground app with no permissions can lock or wake the Mac with no user interaction, and raise the unlock prompt at a moment it chooses.
- **Confidence:** High.
- **Affected:** `android/app/src/main/AndroidManifest.xml:17-25`; `android/.../MainActivity.kt:146, 149-153, 198-202, 293-298`.
- **Evidence:**
  - The launcher activity is exported (it must be) and reads `requestedAction = intent?.getStringExtra(EXTRA_ACTION)` at `:146`.
  - `:296-297`: `"lock" -> if (!locked) lock(hello) ...` and `"wake" -> wakeFully(hello)`, both signed with the no-prompt key.
- **Scenario:** another app starts the activity with the extra set to `lock`. With `unlock`, it raises the "Unlock" prompt on demand, even if the user turned auto-prompt off.
- **Remediation:** stop reading action extras in the exported activity. Point the Quick Settings tile at a non-exported activity that hands the action over in-process.
- **Regression test:** launching the activity with the extra set to `lock` sends no request.

### A-03. Pairing and fallback traffic is not bound to Wi-Fi

- **Severity:** Low. **Confidence:** Medium.
- **Affected:** `android/.../PairActivity.kt:152`; `android/.../Core.kt:343, 364-365`.
- **Evidence:** `MacClient.send(host, port, request, 120_000)` passes no network, unlike every other request. `network?.getByName(host) ?: InetAddress.getByName(host)` falls back to the default route.
- **Scenario:** with a VPN or mobile data as the default network, the pairing request, including the proof that reveals the code (X-01), leaves on that network.
- **Remediation:** pass the Wi-Fi network when pairing; fail when no Wi-Fi network is found instead of falling back; accept only local addresses in manual entry.
- **Regression test:** with no Wi-Fi network, a request throws without opening a socket.

### A-04. No data-extraction rules for device-to-device transfer

- **Severity:** Low. **Confidence:** Medium (transfer behaviour not runtime-tested).
- **Affected:** `android/app/src/main/AndroidManifest.xml:11`.
- **Evidence:** `android:allowBackup="false"` with no `dataExtractionRules`. **[runtime]** confirmed `allowBackup=false` in the released file.
- **Scenario:** on a phone-to-phone transfer, stored data (pairing ids, Mac address, owner's name, masked serial, hardware addresses, cached pictures) can move to a phone that has no keys. The app then wrongly says "Your fingerprints changed since pairing".
- **Remediation:** add data-extraction rules excluding preferences and files for both cloud backup and device transfer. If paired but the keys are missing, reset with an accurate message.
- **Regression test:** a manifest check; "paired but no key" resets to unpaired.

### A-05. Pairing is not atomic across attempts

- **Severity:** Low. No key exposure. **Confidence:** Medium.
- **Affected:** `android/.../Core.kt:109`; `android/.../PairActivity.kt:137, 155, 171`.
- **Evidence:** `Keys.generate()` deletes existing keys first; a second attempt while the first waits on the Mac's dialog deletes the first attempt's keys, and the first can still save its pairing.
- **Remediation:** generate under per-attempt aliases and record the alias only on success; cancel the pending socket when the screen closes.
- **Regression test:** two overlapping attempts always leave a saved id that matches the keys present.

### A-06. Two unused permissions

- **Severity:** Info. **Confidence:** Medium.
- **Affected:** `android/app/src/main/AndroidManifest.xml:6-7`.
- **Evidence:** `ACCESS_WIFI_STATE` and `CHANGE_WIFI_MULTICAST_STATE` are declared; no `WifiManager` or multicast lock is used.
- **Remediation:** remove both.

### I-01. iPhone client is unbuilt and shares X-01 to X-05

- **Severity:** Info. **Confidence:** High.
- **Affected:** `ios/ZapKey/AppModel.swift:143-156`; `ios/ZapKey/KeyStore.swift`; `ios/Tests/main.swift:104`.
- **Evidence:** the iPhone client signs the `macId` taken from `hello`, as Android does. It has a software-key path when the Secure Enclave is unavailable. Its test signs with the stored `macId`, which the app does not do, so the test does not reflect app behaviour.
- **Remediation:** apply the X-01 to X-05 fixes to both clients; refuse the software-key path on real devices; build and run it on hardware before making claims.

## 8. Unverified concerns

Each needs the runtime test named before it can be confirmed or dismissed.

| ID | Concern | Where | Test needed | Suggested fix |
|---|---|---|---|---|
| U-01 | **Fast user switching.** The lock check never asks whether this session is on the console. If user A is switched out and user B is active, A's app may post A's password where B's focused app receives it. High if event routing works that way. | `System.swift:14-19, 109-116` | Two accounts, switch out, send unlock | Require `kCGSessionOnConsoleKey`; refuse actions while the session is inactive |
| U-02 | **Passive face unlock.** The prompt allows any strong biometric with `setConfirmationRequired(false)`. On phones whose face unlock is rated strong, opening the app while looking at it could sign an unlock with no deliberate touch. | `MainActivity.kt:359-366` | A phone with strong-class face unlock enrolled | Remove `setConfirmationRequired(false)` |
| U-03 | **Pairing dialog stalls the listener.** The Allow dialog runs modally inside a network callback on the main queue, which likely stops all requests and timers while it is open. | `Server.swift:39`; `main.swift:387-395` | Send `status` while the dialog is up | Run the listener on its own queue; show the dialog non-modally |
| U-04 | **Typing before the field is ready.** Typing starts after a fixed 0.3 s or 1.5 s. **[runtime]** The author's log shows 7 `unlock_failed` against 62 successes, several within seconds of a lock. A partial password plus Return may be submitted, which on managed Macs could count toward lockout. | `System.swift:114-121`; `main.swift:379` | Lock, wait, unlock repeatedly; watch the field | Detect readiness; back off after a failure |
| U-05 | **Port reuse.** `allowLocalEndpointReuse = true` may let another account on the same Mac co-bind the port. | `Server.swift:23` | Second account binding 47600 | Remove the option |
| U-06 | **`busy` can stick** if the challenge arrives after the activity stops, leaving both buttons disabled. | `MainActivity.kt:287-288, 331` | Background the app mid-request | Prompt only when resumed |
| U-07 | **Tile on a locked phone.** The tile starts the activity without `unlockAndRun`. It cannot unlock the Mac without a biometric either way. | `UnlockTileService.kt:10-24` | Tap the tile from the lock screen on several Android versions | `if (isLocked) unlockAndRun { ... }` |
| U-08 | **Gradle wrapper not pinned.** No `distributionSha256Sum`; the committed wrapper jar's origin was not checked. Build-machine risk only. | `gradle-wrapper.properties:3` | Compare the jar hash with Gradle's published list | Add the checksum and a wrapper-validation step |

## 9. Optional improvements

| ID | Improvement | Where |
|---|---|---|
| O-01 | After generating keys, check they are hardware-backed (`KeyInfo`), try StrongBox, set `setUnlockedDeviceRequired(true)`; longer term, verify key attestation on the Mac at pairing. The Mac currently accepts any two valid public keys. | `Core.kt:113-131`; `Core.swift:346` |
| O-02 | Use the data-protection keychain with an explicit accessibility class and access group, and update the item in place instead of delete-then-add. Needs a Developer ID build. | `System.swift:143-155` |
| O-03 | Set `FLAG_SECURE` on the pairing screen and hide the main screen from Recents; it shows the owner's name, photo, wallpaper and lock state. | `MainActivity.kt`, `PairActivity.kt` |
| O-04 | `filterTouchesWhenObscured` on the action buttons and an empty task affinity, for Android 9 to 11. | `activity_main.xml`; manifest |
| O-05 | Send wake packets only on the network where the Mac was last reached; they broadcast the Mac's hardware address. | `Core.kt:334-356` |
| O-06 | Move the "verify the Mac's reply, then build the message" logic into testable units and add rogue-Mac tests. No client-side trust decision is tested today. | `mac/Tests`, `ios/Tests` |

## 10. README claims against the code

| # | Claim (README line) | Verdict | Basis |
|---|---|---|---|
| 1 | "The Mac app listens on the local network" (12) | Partly | Listens on all interfaces (M-03) |
| 2 | "A key held in the phone's secure hardware signs the challenge — that key cannot sign anything without a fingerprint match" (14) | Partly | Per-use biometric binding is real (`Core.kt:118-126`, `MainActivity.kt:366`). Hardware backing is never checked (O-01). Any strong biometric qualifies, not only fingerprint (U-02) |
| 3 | "Locking uses a second key that needs no fingerprint" (19) | True, incomplete | The same key also signs wake and the profile request |
| 4 | "choose Allow … so nothing else can sign as ZapKey" (48) | Partly | The key is in a plaintext temp file during setup (M-06) |
| 5 | "Both screens then show a fingerprint … click Allow only if they match" (69) | True | And it is the only defence against key substitution (X-01) |
| 6 | iPhone: "keys live in the Secure Enclave" (75) | Cannot verify | Code matches but has never run; a software fallback exists (I-01) |
| 7 | Serial: "the rest is masked on the Mac and never sent" (101) | True | `System.swift:306-318, 364` |
| 8 | "It only wakes: the Mac stays locked" | True | `Core.swift:309-314`; tested |
| 9 | "If you add or remove a fingerprint … Android erases the unlock key" (131) | Partly | True for adding. Removing one while others remain does not invalidate the key |
| 10 | "The phone always talks to the Mac over Wi-Fi" (145) | Partly | Not for pairing, and it falls back to the default route (A-03) |
| 11 | "Your Mac password … never goes to the phone or over the network" (150) | True | No reply or profile field carries it. It is also held in process memory (M-05) |
| 12 | "The phone stores no secret that can be copied off it" (152) | Partly | Keys are generated in the Keystore and nothing secret is in files. Hardware backing is unverified, and the debug build lets an authorised computer use the no-prompt key in place (A-01) |
| 13 | "**Every request is signed** over a single-use challenge bound to the action and to this Mac" (154) | **False** | `hello`, `status` and `pair` carry no signature (`Core.swift:248-272`). The "this Mac" binding holds on the Mac only; the phone signs any `macId` it is given (X-02). An undelivered request is usable for 120 s (X-03) |
| 14 | "Lock, unlock and **status messages are signed** … nothing secret is in them" (156) | **False for status** | Confirmed at runtime (X-04). Exposure is wider than "a lock or unlock happened" |
| 15 | "The wallpaper, account picture and your name are encrypted in transit … only sent to a paired phone" (158) | Partly | True for the profile. The Mac's computer name, which usually contains the owner's name, goes in clear in `hello` and Bonjour |
| 16 | "The Mac app writes a log of lock/unlock/pairing events" | Partly | Successes yes; failed pairing attempts no (M-07) |
| 17 | "learns the Mac's hardware address … from the Mac itself (sent encrypted)" | Partly | Encrypted, but "from the Mac itself" is not verified (X-05) |

Lines 154 and 156 should be corrected now, independent of any code change.

## 11. Cross-reference by topic

| Topic | State | Findings |
|---|---|---|
| **Sensitive information** (login password) | Stored only in the Mac's Keychain, verified before each use, never logged or sent. Weak points: typed into the global key stream, cached in memory, no way to delete. | M-01, M-05, M-06, U-01, U-04 |
| **Verification codes** | Six digits, system random, 5 tries, 3 minutes, single use. Recoverable offline from one captured message. | X-01 |
| **Device pairing** | Needs an explicit Allow with a safe default button. Security rests on a human comparing 16 characters. | X-01, X-07, A-03, A-05 |
| **Permissions** | Mac: Accessibility (broad). Android: five normal permissions, two unused; one exported activity accepts actions from other apps. | A-02, A-06, M-06 |
| **Encryption** | Profile only (ECDH, HKDF, AES-GCM), confidential and forward secret, authenticated one way. All other traffic is cleartext. No TLS. | X-04, X-05 |
| **Background processes** | Mac: login item after login only; holds a sleep-prevention assertion on mains power (**[runtime]** held for 63 h). Android: no background service; polls only while open. | M-08 |
| **User privacy** | Stable device id, Mac name and live lock state visible on the network; log keeps presence history indefinitely; main screen visible in Recents. | X-04, M-07, O-03, O-05 |

## 12. What is done well

Verified in the code:

- **Server-side verification is correct.** Signature, action, the Mac's own id and a server-issued 256-bit single-use nonce bound to the device are all checked (`Core.swift:255-256, 299-304`).
- **Key separation is enforced for every action.** A no-prompt signature is never accepted for unlock, and no signature can be replayed as a different action; tests cover each crossing.
- **The biometric binding is real.** The unlock signature comes from the `CryptoObject` returned by the system prompt, not from a callback the app merely trusts (`MainActivity.kt:338-340, 366`).
- **Lock detection fails closed.** An unknown state counts as "not locked", so nothing is typed (`System.swift:14-19`).
- **Password hygiene.** Entered in a secure field, verified against the account before saving and before every use, and absent from logs, preferences, the config file and every network reply.
- **Online guessing of the pairing code is limited**, compared in constant time, and enrolment always needs a click.
- **The profile channel is confidential against an active attacker and forward secret.**
- **Small Android surface:** no providers, receivers, deep links or WebView; the pairing screen is not exported; backups are off; no logging.
- **Hardened runtime is on** with no weakening entitlements, and the config file holds only public keys.

## 13. Release recommendations

### macOS release readiness: **not ready**

Acceptable for personal use on a single-user Mac the author controls. Blocking for release:

1. Make password typing safe: on-console check, re-check per chunk and before Return, confirm the login window has focus; test under fast user switching and Apple Watch unlock (M-01, U-01).
2. Authenticate the trusted-phone list (M-02).
3. Developer ID signing, notarisation and the data-protection keychain; no plaintext key in the setup script (M-06).
4. Local-only listener, per-peer limits, bounded and complete log (M-03, X-06, M-07).
5. Verify that a lock actually happened; add tests for the system and network code (M-04, M-08).

### Android release readiness: **not ready**

Acceptable for personal use. Blocking for release:

1. Ship a non-debuggable release build signed with a protected key, with published checksums (A-01).
2. Remove action handling from the exported activity and restore biometric confirmation (A-02, U-02).
3. Bound and validate everything read from the network; decode images safely (X-05).
4. Bind pairing to Wi-Fi and add data-extraction rules (A-03, A-04).
5. Stop trusting unauthenticated state and addresses, in step with X-02.

### Combined cross-device security readiness: **not ready**

Sound only on a trusted home network, with Android, and with the fingerprint compared at pairing. The Mac-to-iPhone combination is unverified. Blocking for any shared, office or public use:

1. Replace the 6-digit HMAC pairing with a high-entropy secret or a PAKE (X-01).
2. Give the Mac an identity key and have the phone verify every reply (X-02, X-05).
3. Shorten and invalidate unlock challenges (X-03).
4. Authenticate or encrypt state queries, and correct the README (X-04).
5. Add rogue-Mac and man-in-the-middle tests that run the real client code (O-06).

## 14. Suggested order of work

1. **Now, no code:** correct README lines 154 and 156, and state plainly that it is for personal use on a trusted network.
2. **Small, high value:** remove `setConfirmationRequired(false)` (U-02); stop reading the intent extra in the exported activity (A-02); re-check lock state while typing and add the on-console check (M-01, U-01); cut nonce lifetime and clear nonces on lock (X-03).
3. **Protocol version 2:** Mac identity key, high-entropy pairing, signed replies, signed or encrypted `status` and `hello` (X-01, X-02, X-04, X-05). These change the wire format for all three apps and need re-pairing.
4. **Release engineering:** release-signed Android build; Developer ID and notarisation for the Mac (A-01, M-06).
5. **Then** the Low and Info items and the missing tests.

## 15. Fixes applied after this review

Made on 13 December 2026, after the review above. They were committed together with the fixes in section 16. **The APK on the Releases page (v1.0) predates them.** The findings above describe commit `f99468a` and are left as written.

| Finding | Change | Checked by |
|---|---|---|
| README claims 13 and 14 | Security notes rewritten: status checks are unsigned, most traffic is unencrypted, the phone does not verify the Mac, personal use on a trusted network only | Read-through |
| M-01 | The lock screen is re-checked before every piece of the password and before Return; typing stops with no Return the moment the screen is no longer locked | New tests on the typing loop (`mac/Tests/main.swift`); not yet exercised at a real lock screen |
| U-01 | Unlock is refused (`other_user`) unless this login session is the one on the screen | Compiles; session flag confirmed present on this Mac; **not tested with a second user account** |
| X-03 | Challenges last 30 s instead of 120 s, on a clock that cannot be set back; a phone's other challenges are cancelled when one is acted on; all are cancelled when the screen locks or the user is switched out | New tests with an injected clock |
| A-02 | The launcher activity no longer accepts an action from the launch request; the Quick Settings tile hands its request over inside the app, valid for 10 s | Builds; old extra name absent from the built app; **not tested on the phone** |
| U-02 | `setConfirmationRequired(false)` removed, so a face match needs a confirming tap | Builds; not tested on a face-unlock phone |

Still open: everything else, including both High findings (X-01, X-02), which need a new protocol version and re-pairing.

## 16. Second review and the fixes made for it

A second, independent report ("ZapKey production security review", 13 December 2026, same commit) was supplied after the sections above were written. It reaches the same verdict (hold on all three counts) with a stricter reading: 19 confirmed findings, 7 of them High. Its IDs are used below. **The APK on the Releases page (v1.0) predates these fixes.**

| ID | Finding | Status | What changed | Evidence |
|---|---|---|---|---|
| M1 | Password typed with no verified destination | **Open (reduced)** | Typed only while locked and on the console; re-checked before every piece and before Return; stops on a later lock, removal or lost setup. macOS gives apps no way to deliver a password to the lock screen directly, so this cannot be closed without removing unlock. Lock-and-wake-only use is now possible via **Forget Saved Mac Password…**. | Mac tests on the typing loop and cancellation |
| M2 | Phone list has no integrity boundary | **Fixed** | SHA-256 of the list file kept in the Keychain; an edited, restored-old or unsealed list trusts nobody until the owner confirms it with macOS owner authentication. | Mac tests: edited file, restored old file, missing seal, kept, dropped |
| X1 | Phone can't authenticate the Mac | **Open (reduced)** | Phone signs only with the Mac identity stored at pairing and refuses a reply naming another; rediscovery needs the exact service name; a new address is saved only after an accepted reply; nothing is pre-selected at pairing. A real fix needs a Mac key and a new protocol version. | Builds; not tested on a phone |
| X2 | Earlier unlock can run after a later lock | **Fixed** | An accepted unlock is re-decided immediately before typing; a lock request, phone removal, forgotten password, lost Accessibility or session change cancels it. Challenges are cancelled too (section 15). | Mac tests: lock, removal, lost setup and session change while an unlock waits |
| M3 | "Locked" reported before the screen locks | **Fixed** | The Mac waits up to 4 s to see the screen locked and reports `lock_failed` otherwise; the menu's Lock Mac Now warns on failure. | Mac test with a failing lock; after installing: two locks confirmed and reported from a paired phone |
| M4 | New phone added with one click | **Fixed** | macOS owner authentication (Touch ID or login password) is required after Allow; a sixth phone is refused instead of replacing the oldest. | Owner check confirmed available on this Mac; after installing: a phone was paired through the owner prompt |
| M5 | Trust changes reported without confirming the save | **Fixed** | Saves are read back; a pairing that can't be saved is not added; a removal that can't be saved blocks the phone, warns, and refuses all requests until it is saved. | Mac tests with a failing disk and failing seal |
| A1 | Launcher accepts tile commands | **Fixed** | Section 15. | Builds; not tested on a phone |
| A2 | Unbounded replies, unchecked fields | **Fixed** | Replies capped (64 KiB, 6 MiB for the profile); challenge and Mac identity validated before signing; pictures size- and dimension-checked before decoding; wake list validated. | Reply-size check run against the built code; rest builds only |
| X3 | Status answered on the phone's id alone | **Open (reduced)** | Per-phone challenge quota so one id can't evict others'. Signed status needs the new protocol version. README now says contact lines are unverified. | Mac test |
| X4 | Pairing code guessable offline | **Open** | Needs the new protocol version (high-entropy secret or PAKE). Owner authentication (M4) now stands between a captured code and enrolment. | — |
| X5 | Pairing lacks a final validity check | **Fixed** | Expiry re-checked when Allow is answered; leaving the phone's pairing screen abandons the attempt and erases its keys. | Mac test with an injected clock; Android builds only |
| R1 | Debug build published as the install path | **Open** | README now says the published file is a development build. A release build needs a signing key, which is the owner's to create. | — |
| M6 | No way to withdraw the saved password | **Fixed** | **Forget Saved Mac Password…**; offered when the last phone is removed; pending unlocks cancelled; Keychain item updated in place. | Compiles; not exercised |
| A3 | Unpair leaves an unclean state | **Fixed** | Unpair and profile saving share a lock; a download that finishes after unpair is dropped; half-written files deleted; a surviving key is reported. | Builds only |
| X6 | Wi-Fi boundary not enforced | **Fixed** | Phone sends nothing without Wi-Fi, including pairing and wake; wake only on the network where the Mac was last reached; Mac accepts local-network connections only. | Builds; after installing: a phone on the same Wi-Fi connects; not tested from outside the local network |
| P1 | Personal details bundled with access | **Fixed** | Sharing is a choice at pairing and in the menu; off for new setups; the approval window says what a phone gets. | Compiles; not exercised |
| B1 | Unverified build toolchain | **Open** | Needs a Gradle/Kotlin upgrade and a pinned distribution hash, which means downloads. The advisory ranges in that report were not independently checked. | — |
| M7 | Log grows without limit | **Fixed** | Owner-only file, rotated at 1 MB, failed pairing attempts logged. | Compiles; not exercised |
| A4 | Key protection and prompt intent | **Partly** | Confirmation restored; wording no longer promises fingerprint-only or secure hardware. Needs checks on real phones. | — |
| V1 | Signing setup unproven | **Open** | Needs Developer ID signing and notarisation. Note the Keychain seal (M2) is only as strong as the app's signing identity. | — |
| V2 | Device transfer and previews | **Fixed** | Data-extraction rules exclude everything; pairing details without both keys are discarded at start; pairing screen blocks screenshots; main screen hidden from recents on Android 13+. | Builds only |
| H1 | Request size check order | **Fixed** | Finished line length checked before parsing. | Compiles |

Test totals after these changes: Mac 146 checks, iPhone core 27 checks, Android builds. The Mac app was then installed and used with a phone running the published v1.0 Android app: pairing, two locks and two unlocks at the real lock screen succeeded. The Android changes have not run on a phone, and the first-launch phone-list confirmation was exercised only on its Remove All path.

## 17. Added in 1.1: several Macs per phone, and encrypted backup

Two features were added after the reviews above. Neither has been independently reviewed; this section records what they change about the trust model so a later review can start from it.

**Several Macs.** The phone keeps a separate settings file, key pair and picture cache per Mac ("slot"). Signing always uses the slot's own keys and the Mac identity stored in that slot, so a reply from one Mac cannot be answered with another Mac's key. An answer that arrives after the screen has turned to a different Mac is dropped.

**Backup.** The unlock and lock keys stay non-exportable. A third key per phone, the recovery key, is generated in app memory, stored encrypted under an Android Keystore RSA key that requires a biometric match per use, and its public half is given to each Mac at pairing (covered by a second pairing proof so it cannot be substituted in transit). The backup file holds the recovery private key and the list of Macs, encrypted with AES-256-GCM under PBKDF2-HMAC-SHA256 (600,000 rounds, 16-byte salt, authenticated header). A new `restore` request, signed by the recovery key over the Mac id, the old phone id and the three new public keys, replaces a phone's entry on the Mac.

What this adds to the attack surface, stated plainly:

- **A restore needs no one at the Mac.** It deliberately bypasses the owner check that pairing requires (M4). The compensations are: the owner opts in per phone at pairing; a restore replaces the old phone, so the legitimate phone stops working and the takeover is noticed; the Mac shows a notice and logs it; the recovery key rotates, so a backup is single-use per Mac; removing the phone on the Mac voids its backups.
- **The file is an offline-guessable secret.** Its strength is the password's. Twelve characters is the enforced minimum and a 120-bit random password is offered. PBKDF2 was used because it needs no added dependency; a memory-hard function (Argon2id) would resist guessing hardware better and is the obvious improvement.
- **The recovery private key exists in app memory** when it is created, when a backup is made and when one is restored. Buffers are zeroed after use, which on a managed runtime is best effort.
- **The biometric step at restore is a local gate, not cryptography**: on an attacker's own phone it is the attacker's fingerprint. Only the password protects the file.
- **Until a Mac has been reached after a restore, the old phone still works with it**, and a second restore of the same file on another phone would race the first.
- The open protocol findings still apply to the new request: the phone cannot authenticate the Mac (X1), so a restore statement can be captured by an impostor; it is useless to them (it only installs the new phone's public keys) but they can withhold it.

Evidence: 23 Mac engine checks for pairing with a recovery key and for restore (wrong signer, wrong Mac, swapped keys, replay, old key after rotation, pending unlock, failed save, second-generation restore); 19 checks of the backup file format run against the built Android classes (wrong password, every header field tampered, truncation, size and iteration bounds); a cross-check in which pairing and restore requests produced by the Android code are accepted by the Mac engine. The upgrade was installed on a phone and the existing pairing migrated intact. **Not exercised on a device:** the Keystore-wrapped recovery key, the backup and restore screens, pairing a second Mac, the Mac's new pairing checkbox and restore notice.

**One phone per Mac (added after the section above).** A Mac now trusts a single phone. Pairing another replaces it in one saved step: the Allow window names the phone that will stop working, the owner check applies as for any pairing, and the replaced phone's challenges and any unlock it had waiting are cancelled. A replacement that is declined, or that cannot be saved, leaves the existing phone paired. Evidence: 7 further Mac engine checks (176 in all). The Mac's replacement wording in the Allow window has not been seen on screen.
