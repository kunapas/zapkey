# ZapKey

Unlock (and lock) a Mac from an Android phone's fingerprint reader. Built for a MacBook running
lid-closed on external displays, where Touch ID is out of reach.

- `mac/` — menu-bar app for the Mac (Swift, builds with the Xcode Command Line Tools)
- `android/` — the Android app (Kotlin, Gradle project)
- `ios/` — the iPhone app (SwiftUI, Xcode project)

## How it works

1. The Mac app listens on the local network (TCP port 47600, advertised over Bonjour).
2. The phone asks the Mac for a one-time random challenge.
3. The phone shows the biometric prompt. A key in the Android Keystore signs the challenge — the
   key is created so that it cannot sign without a fresh biometric match (a fingerprint, or face
   unlock on phones where Android rates it as strong).
4. The Mac checks the signature against the key it stored at pairing. If it is valid, the Mac wakes
   the display and types your login password into the lock screen.

Locking and waking use a second key that needs no fingerprint, so they are one tap.

## Set up the Mac

```bash
mac/build.sh install
```

This builds the app, copies it to `~/Applications/ZapKey.app` and opens it. A key icon appears in
the menu bar and a setup window walks through:

1. **Save Mac Password** — your login password, checked against your account and stored in your
   login Keychain.
2. **Grant Accessibility Access** — switch on ZapKey in System Settings > Privacy & Security >
   Accessibility. Needed to type at the lock screen.
3. **Pair a Phone** — shows a 6-digit code. Before a phone is added, macOS asks you to prove you
   are the Mac's owner (Touch ID or your login password), so someone who finds the Mac unlocked
   can't pair their own phone with a click. Up to five phones; a sixth is refused until you
   remove one.

Without a saved password ZapKey still locks and wakes the Mac; it just can't unlock it. **Forget
Saved Mac Password…** in the menu removes the password from the Keychain at any time.

Also choose **Open at Login** in the menu so it starts by itself.

### Keeping permissions across rebuilds

macOS ties the Accessibility and Keychain permissions to the app's signature. Run this once:

```bash
mac/setup-signing.sh
```

It creates a self-signed certificate, "ZapKey Local Signing", in your login keychain, and
`build.sh` signs with it from then on. Each build asks for your login password to use the key —
choose **Allow**, not "Always Allow", so nothing else can sign as ZapKey. Without the certificate
the app is signed ad hoc and every rebuild has to be re-approved under Accessibility.

## Set up the phone

A ready-built app, `ZapKey.apk`, is on this repository's Releases page. Either copy that file to the phone and open it
(Android will ask you to allow installing from that source), or install over USB with USB
debugging switched on:

```bash
adb install -r ZapKey.apk
```

To rebuild it after changing the code (needs JDK 17–23 and the Android SDK; put the SDK's path
in `android/local.properties` as `sdk.dir=/path/to/sdk`, a file that is not kept in the
repository):

```bash
cd android && ./gradlew assembleDebug
```

Open ZapKey on the phone, tap **Pair with your Mac**, pick the Mac, type the 6-digit code. Both
screens then show a fingerprint like `A1B2-C3D4-E5F6-0718` — click **Allow** on the Mac only if they
match, then confirm you are the Mac's owner when macOS asks.

The Allow window has a tick box for showing your wallpaper, account picture, name and Mac details
on the phone. On a new setup it is off unless you tick it, and **Show My Wallpaper, Picture and Mac Details on
Paired Phones** in the menu changes it later. With it off the phone shows only the Mac's name.

## iPhone

The iPhone app does the same job with Face ID or Touch ID. Its keys live in the Secure Enclave;
the unlock key signs only after a biometric match and stops working if the enrolled faces or
fingerprints change.

Building it needs Xcode (free from the Mac App Store) and an Apple ID:

1. Open `ios/ZapKey.xcodeproj` in Xcode.
2. Select the ZapKey target > Signing & Capabilities, tick "Automatically manage signing" and
   choose your team (your Apple ID). If Xcode says the bundle identifier is taken, change
   `com.zapkey.ios` to something of your own.
3. Plug in the iPhone, pick it as the run destination, press Run. The first time, the phone asks
   you to trust the developer (Settings > General > VPN & Device Management) and to switch on
   Developer Mode.
4. In the app, tap "Pair with your Mac", allow local network access when asked, and pair exactly
   as on Android.

With a free Apple ID the installed app expires after 7 days and has to be re-run from Xcode; a
paid Apple Developer membership makes that a year. The pairing survives re-installs.

`ios/test.sh` runs the iPhone app's protocol, networking and key code against the Mac app's real
engine on macOS, without Xcode.

## Daily use

- Open ZapKey on the phone. If the Mac is locked, the fingerprint prompt appears straight away.
- The screen shows whether the Mac is locked and, if you allowed it when pairing, your Mac's
  wallpaper, your account picture and name, its chip, memory and serial number (only the last 6
  characters; the rest is masked on the Mac and never sent). It checks every few seconds; the buttons work only while the paired Mac is reachable and
  are greyed out otherwise (for example when the phone is off Wi-Fi).
- The menu (top right) has **Buy me a coffee**, which opens the author's tip page in the
  browser. It is voluntary and unlocks nothing in the app.
- After the 10th successful unlock, and then at most once every 14 days, a reminder offers the
  same link. Tapping **I've already tipped** stops it for good. The app takes your word for it:
  it has no way to check a payment.
- Or add the **Unlock Mac** tile to Quick Settings (pull down, edit tiles) for one-swipe access.
- **Lock Mac** locks the screen. The phone says "Locked" only after the Mac has seen its screen
  lock; if macOS doesn't confirm it within a few seconds the phone says the lock failed. A lock
  sent while an unlock is still in progress cancels that unlock.
- **Wake Mac** appears when the Mac is asleep or its screens are off (the status then reads
  "Asleep"). A sleeping Mac on mains power still answers the phone for a few seconds at a time,
  so the phone asks it directly to wake fully and light its displays. It only wakes: the Mac
  stays locked until you tap Unlock. (Unlock on a sleeping Mac wakes it too, since a Mac can't
  be unlocked while asleep.)
- If the Mac doesn't answer at all, Wake Mac appears in place of Lock Mac and sends the standard
  Wake-on-LAN signal over Wi-Fi instead. Waking never unlocks anything by itself. The signal
  contains the Mac's hardware address and is a broadcast, so it is sent only on the Wi-Fi network
  where the phone last reached the Mac.

## Limits to know about

- Phone and Mac must be on the same Wi-Fi / local network.
- The Mac must be awake (display sleep is fine). A Mac that is fully asleep is off the network.
  To prevent that, the menu has **Stay Awake on Power**, on by default: while the Mac is plugged
  in and a phone is paired, ZapKey stops it going to sleep by itself. The display still sleeps
  and the screen still locks. On battery it sleeps as usual.
- **Wake Mac** on a Mac that doesn't answer works only if the Mac listens for the wake signal while asleep: System Settings >
  Battery > Options > **Wake for network access** (a MacBook does this only while plugged in),
  and the Mac must still be on the network. A Mac that is shut down, or asleep on battery, has
  to be woken by hand. The phone learns the Mac's hardware address for the signal from the Mac
  itself (sent encrypted), so it must have reached the Mac once since this feature was installed.
- After a restart, log in with the keyboard once; ZapKey starts after login.
- If you change your Mac password, update it in the ZapKey menu. ZapKey checks the saved
  password still matches before typing it, so it never types a stale one.
- If you add a fingerprint on the phone (or remove them all), Android makes the unlock key
  unusable. Unpair and pair again.

## If the phone can't find the Mac

- **Different Wi-Fi network** on the phone means it joined another network from the Mac's (a
  guest, IoT or second network on the same router). The screen shows both addresses. Switch the
  phone to the Mac's network, and turn off auto-connect for the other one so it doesn't recur.
- After a few failed attempts the phone shows its own Wi-Fi address and exactly what it tried
  (the address and why it failed: no answer, refused, no route, name not found).
- On the Mac, **Paired Phones** in the ZapKey menu shows when each phone was last in contact,
  and `~/Library/Logs/ZapKey.log` records each time a phone turns up after a gap, with its address.
  If the Mac shows no contact, the phone's requests are not arriving: check both are on the same
  network (not a guest network, which usually blocks devices from seeing each other).
- The phone talks to the Mac over Wi-Fi (or Ethernet) only, including when pairing, even when a
  VPN or mobile data is its main connection. With no Wi-Fi it sends nothing. The Mac accepts
  connections from its local network only.

## Security notes

- Your Mac password is stored only on the Mac, in the login Keychain. It never goes to the phone or
  over the network.
- The phone stores no secret that can be copied off it: both keys are generated inside the Android
  Keystore and are not exportable.
- Lock, unlock, wake and profile requests are signed over a single-use challenge bound to the
  action, so a message the Mac has received cannot be replayed or turned from "lock" into
  "unlock". A challenge lasts 30 seconds and is cancelled as soon as the Mac acts on a request or
  its screen locks.
- Status checks are **not** signed and nothing except the profile is encrypted. Someone on your
  network can see the Mac's name, whether it is locked or asleep, and each lock or unlock; having
  seen one of the phone's messages, they can also ask the Mac for its lock state themselves.
- The phone does not yet verify that the computer answering is your Mac. On a network you don't
  control, another device could pose as it and show a false "Locked" or "Unlocked".
- ZapKey is built for personal use on a network you trust (your home Wi-Fi). It has not been
  hardened for offices, shared or public networks.
- The wallpaper, account picture and your name are sent only if you chose to share them, only to
  a paired phone, and encrypted in transit (one-time ECDH keys, AES-256-GCM).
- The Mac keeps a fingerprint of its list of paired phones in the Keychain. If the list file is
  edited or replaced with an old copy outside ZapKey, no phone on it works until you confirm the
  list and prove you are the Mac's owner. A phone you remove is blocked at once; if the removal
  can't be saved to disk, ZapKey tells you and refuses all phones until it can.
- Typing the password is the weakest step: macOS offers apps no way to hand a password to the
  lock screen directly, so ZapKey types it as keystrokes. It types only while the screen is
  locked and your session is the one on screen, re-checks before every few characters and before
  Return, and stops if anything changes. That narrows the risk of the password reaching another
  window; it cannot remove it. If that is not acceptable, use **Forget Saved Mac Password…** and
  keep ZapKey for locking and waking only.
- Pair on a network you trust and compare the fingerprint shown on both screens before clicking
  Allow.
- Anyone who can pass the phone's biometric check can unlock the Mac. Remove a lost
  phone from the ZapKey menu > Paired Phones.
- The Mac app writes a log of lock/unlock/pairing events, including failed pairing attempts, to
  `~/Library/Logs/ZapKey.log`. It is readable only by you and kept to about 2 MB (the current
  file and the one before it). "In contact" lines come from unsigned status checks, so they show
  that something used the phone's id, not proof that it was the phone.
- The app on the Releases page is a development (debug) build, not a signed production release.

## Tests

```bash
mac/build.sh test
```

Runs the protocol checks (pairing, replay, wrong key, wrong action, removed phone, and so on).
`mac/Tests/InteropTest.java` drives the real app over a socket using the same Java crypto calls
the Android app uses.
