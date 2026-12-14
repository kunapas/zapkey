package com.zapkey.app

import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.os.Build
import android.view.View
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var settings: AppSettings
    /** The Mac on screen: its details, the connection to it and its cached pictures. */
    private lateinit var prefs: Prefs
    private lateinit var link: MacLink
    private lateinit var profile: ProfileStore
    /** Goes up whenever the screen turns to another Mac, so a late answer about the last one is dropped. */
    private var generation = 0
    /** When each restored Mac was last sent its hand-over statements (elapsed time), by slot. */
    private val restoreTriedAt = ConcurrentHashMap<String, Long>()
    /** Lock / unlock requests. */
    private val io = Executors.newSingleThreadExecutor()
    /** Background status checks and profile downloads, kept off the action thread. */
    private val background = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())

    private lateinit var toolbar: MaterialToolbar
    private lateinit var macBar: ChipGroup
    private lateinit var macBarScroll: View
    private lateinit var unpairedView: View
    private lateinit var pairedView: View
    private lateinit var wallpaper: ImageView
    private lateinit var avatar: ImageView
    private lateinit var stateIcon: ImageView
    private lateinit var userName: TextView
    private lateinit var macName: TextView
    private lateinit var specs: TextView
    private lateinit var serial: TextView
    private lateinit var status: TextView
    private lateinit var message: TextView
    private lateinit var unlockButton: MaterialButton
    private lateinit var lockButton: MaterialButton
    private lateinit var wakeButton: MaterialButton

    /** True while a lock/unlock request or the fingerprint prompt is in flight. */
    private var busy = false
    /** True while a background status check is in flight. */
    private var polling = false
    /** Whether the last contact attempt reached the paired Mac. Buttons work only when true. */
    private var reachable = false
    private var failedPolls = 0
    /** The Mac answers but says it is asleep or its screens are off: Wake Mac is offered. */
    private var asleep = false
    /** While this is in the future, a wake signal has been sent and we are waiting for the Mac. */
    private var wakingUntil = 0L
    /** A wake signal was sent since the Mac last answered. */
    private var wakeTried = false
    private val waking: Boolean get() = SystemClock.elapsedRealtime() < wakingUntil
    private var resumed = false
    /** The fingerprint prompt is offered automatically once per visit to the app. */
    private var autoOffered = false
    /** True when the app is being opened, as opposed to carrying on: it then shows the last unlocked Mac. */
    private var freshVisit = true
    /** Action requested from outside the app (the Quick Settings tile). */
    private var requestedAction: String? = null
    /** True when `message` is showing a setup problem reported by the Mac. */
    private var issueShown = false
    private var shownProfileHash: String? = null
    private var tipDialog: androidx.appcompat.app.AlertDialog? = null
    private var profileTriedAt = 0L

    private val grayscale = ColorMatrixColorFilter(ColorMatrix().apply { setSaturation(0f) })

    private val pollTick = object : Runnable {
        override fun run() {
            poll()
            handler.postDelayed(this, if (reachable) 4000L else 2500L)
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { handler.post { if (resumed) poll() } }
        override fun onLost(network: Network) {
            handler.post { if (resumed && prefs.paired && !busy && !onLocalNetwork()) showSearching() }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        setContentView(R.layout.activity_main)
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }
        settings = AppSettings(this)
        Macs.migrate(this)
        // Pairing details without the keys (app data copied from another phone, or keys erased by
        // Android) are not a pairing: drop them instead of showing a Mac this phone can't unlock.
        val lost = Macs.all(this).filter { mac -> try { !Keys.complete(mac.slot) } catch (e: Exception) { false } }
            .map { Macs.forget(this, it.slot); it.macName }
        use(Macs.current(this))

        toolbar = findViewById(R.id.toolbar)
        macBar = findViewById(R.id.macBar)
        macBarScroll = findViewById(R.id.macBarScroll)
        unpairedView = findViewById(R.id.unpaired)
        pairedView = findViewById(R.id.paired)
        wallpaper = findViewById(R.id.wallpaper)
        avatar = findViewById(R.id.avatar)
        stateIcon = findViewById(R.id.stateIcon)
        userName = findViewById(R.id.userName)
        macName = findViewById(R.id.macName)
        specs = findViewById(R.id.specs)
        serial = findViewById(R.id.serial)
        status = findViewById(R.id.status)
        message = findViewById(R.id.message)
        unlockButton = findViewById(R.id.unlockButton)
        lockButton = findViewById(R.id.lockButton)
        wakeButton = findViewById(R.id.wakeButton)
        wakeButton.setOnClickListener { wake() }

        findViewById<View>(R.id.pairButton).setOnClickListener {
            startActivity(Intent(this, PairActivity::class.java))
        }
        findViewById<View>(R.id.restoreButton).setOnClickListener {
            startActivity(Intent(this, BackupActivity::class.java))
        }
        unlockButton.setOnClickListener { start("unlock") }
        lockButton.setOnClickListener { start("lock") }
        toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.menu_auto -> {
                    settings.autoPrompt = !settings.autoPrompt
                    item.isChecked = settings.autoPrompt
                    true
                }
                R.id.menu_switch -> { showMacPicker(); true }
                R.id.menu_add -> { startActivity(Intent(this, PairActivity::class.java)); true }
                R.id.menu_backup -> { startActivity(Intent(this, BackupActivity::class.java)); true }
                R.id.menu_unpair -> { confirmUnpair(); true }
                R.id.menu_support -> { openSupportPage(); true }
                else -> false
            }
        }
        requestedAction = TileRequest.take()

        // The Mac's name, the owner's name and picture shouldn't linger in the recent-apps view.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        if (lost.isNotEmpty()) {
            message.text = "This phone no longer has its key for ${lost.joinToString(", ")}, so it has been unpaired. " +
                "Pair again, and remove the old entry on the Mac (ZapKey menu > Paired Phones)."
        }
    }

    /** Points the screen at one Mac (or at none) and forgets what was known about the last one. */
    private fun use(mac: Prefs) {
        generation++
        prefs = mac
        link = MacLink(applicationContext, mac)
        profile = ProfileStore(applicationContext, mac.slot)
        shownProfileHash = null
        profileTriedAt = 0L
        polling = false
        reachable = false
        asleep = false
        failedPolls = 0
        wakingUntil = 0L
        wakeTried = false
        issueShown = false
    }

    /**
     * Decides which Mac the screen shows. Each time the app is opened that is the Mac unlocked most
     * recently (or one just paired or restored), so the usual unlock is always one touch away.
     * A different Mac picked from the row or the menu stays on screen until the app is left.
     */
    private fun syncMacs() {
        val shown = Macs.all(this).firstOrNull { it.slot == prefs.slot }
        if (busy && shown != null) return
        val wanted = if (freshVisit || shown == null) Macs.current(this) else shown
        freshVisit = false
        if (wanted.slot != prefs.slot || wanted.paired != prefs.paired) {
            use(wanted)
            message.text = ""
        }
    }

    /**
     * The row at the top of the main screen: one name per paired Mac (tap to turn to it) and, at
     * the end, "+ Add Mac". Always shown once a Mac is paired, so pairing a second one and
     * choosing between them never means hunting through the menu.
     */
    private fun buildMacBar() {
        val macs = Macs.all(this)
        macBarScroll.visibility = if (macs.isNotEmpty()) View.VISIBLE else View.GONE
        macBar.removeAllViews()
        if (macs.isEmpty()) return
        for (mac in macs) {
            val chip = layoutInflater.inflate(R.layout.chip_mac, macBar, false) as Chip
            chip.text = mac.macName
            chip.isChecked = mac.slot == prefs.slot
            chip.setOnClickListener { choose(mac.slot) }
            macBar.addView(chip)
        }
        if (macs.size < Macs.MAX) {
            val add = layoutInflater.inflate(R.layout.chip_add_mac, macBar, false) as Chip
            add.setOnClickListener { if (!busy) startActivity(Intent(this, PairActivity::class.java)) }
            macBar.addView(add)
        }
    }

    /**
     * Turns the screen to another Mac. Picking a Mac means wanting to act on it, so if it is locked
     * the fingerprint prompt is offered just as when the app is opened.
     */
    private fun choose(slot: String) {
        val mac = Prefs(this, slot)
        if (!busy && slot != prefs.slot && mac.paired) {
            use(mac)
            message.text = ""
            autoOffered = false
        }
        render()
    }

    /** The same choice as the row of names, as a list: easier to find, and to read with long names. */
    private fun showMacPicker() {
        val macs = Macs.all(this)
        if (macs.size < 2) return
        val names = macs.map { mac ->
            val person = mac.userName
            if (person.isEmpty()) mac.macName else "${mac.macName}  ·  $person"
        }.toTypedArray()
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.menu_switch)
            .setSingleChoiceItems(names, macs.indexOfFirst { it.slot == prefs.slot }) { dialog, which ->
                dialog.dismiss()
                choose(macs[which].slot)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Erases this phone's keys, pairing details and pictures for the Mac on screen. False if a key survived. */
    private fun forgetPairing(): Boolean {
        val keysGone = Macs.forget(this, prefs.slot)
        use(Macs.current(this))
        return keysGone
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        requestedAction = TileRequest.take()
        autoOffered = false
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        try {
            // Watch Wi-Fi itself: the "default" network can be mobile data even while Wi-Fi is connected.
            val wifi = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
            getSystemService(ConnectivityManager::class.java).registerNetworkCallback(wifi, networkCallback)
        } catch (e: Exception) { /* polling still covers it */ }
        syncMacs()
        render()
        handler.removeCallbacks(pollTick)
        handler.postDelayed(pollTick, 2500L)
    }

    override fun onPause() {
        super.onPause()
        resumed = false
        handler.removeCallbacks(pollTick)
        try {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback)
        } catch (e: Exception) { /* was not registered */ }
    }

    override fun onStop() {
        super.onStop()
        autoOffered = false
        freshVisit = true
    }

    override fun onDestroy() {
        super.onDestroy()
        tipDialog?.dismiss()
        io.shutdownNow()
        background.shutdownNow()
    }

    /** Shows the paired or unpaired screen and, when paired, starts looking for the Mac. */
    private fun render() {
        val paired = prefs.paired
        unpairedView.visibility = if (paired) View.GONE else View.VISIBLE
        pairedView.visibility = if (paired) View.VISIBLE else View.GONE
        toolbar.menu.findItem(R.id.menu_auto)?.apply { isVisible = paired; isChecked = settings.autoPrompt }
        toolbar.menu.findItem(R.id.menu_unpair)?.isVisible = paired
        toolbar.menu.findItem(R.id.menu_add)?.isVisible = paired
        toolbar.menu.findItem(R.id.menu_switch)?.isVisible = Macs.all(this).size > 1
        buildMacBar()
        applyProfile()
        if (!paired || busy) return

        val action = requestedAction ?: if (settings.autoPrompt && !autoOffered) "auto" else null
        requestedAction = null
        autoOffered = true
        if (!reachable) showSearching()
        if (action != null && onLocalNetwork()) refresh(then = action) else poll()
    }

    /** Puts the Mac's wallpaper, account picture and names on screen from the copy kept on the phone. */
    private fun applyProfile() {
        val paired = prefs.paired
        val hash = if (paired) prefs.profileHash else ""
        if (hash != shownProfileHash) {
            shownProfileHash = hash
            wallpaper.setImageBitmap(if (paired) profile.wallpaper() else null)
            val picture = if (paired) profile.avatar() else null
            if (picture != null) avatar.setImageBitmap(picture) else avatar.setImageResource(R.drawable.ic_person)
        }
        val person = prefs.userName
        userName.text = person.ifEmpty { prefs.macName }
        macName.text = prefs.macName
        macName.visibility = if (person.isEmpty()) View.GONE else View.VISIBLE
        // Chip and memory on one line, the masked serial number on the next.
        val hardware = listOf(prefs.chip, prefs.memory).filter { it.isNotEmpty() }.joinToString("  ·  ")
        specs.text = hardware
        specs.visibility = if (hardware.isEmpty()) View.GONE else View.VISIBLE
        serial.text = getString(R.string.serial_label, prefs.serial)
        serial.visibility = if (prefs.serial.isEmpty()) View.GONE else View.VISIBLE
    }

    /** True when the phone is connected to Wi-Fi (or Ethernet), whatever its default network is. */
    private fun onLocalNetwork(): Boolean = LocalNet.find(this) != null

    // region Talking to the Mac

    /** Background check: is the Mac there, and is it locked? Never prompts, never changes anything on the Mac. */
    private fun poll() {
        if (!prefs.paired || busy || polling) return
        if (!onLocalNetwork()) { showSearching(); return }
        polling = true
        // If the Mac doesn't answer at its known address, look it up by name straight away and then
        // on every 3rd attempt (a lookup takes a few seconds, so not every time).
        val rediscover = failedPolls % 3 == 0
        val mac = link
        val slot = prefs.slot
        val asked = generation
        background.execute {
            var reply = try { mac.status(rediscover) } catch (e: Exception) { null }
            // Restored from a backup and this Mac hasn't been told yet: tell it, then ask again.
            if (reply?.optString("error") == "not_paired" && mac.hasRestoreToFinish) {
                val now = SystemClock.elapsedRealtime()
                if (now - (restoreTriedAt[slot] ?: -60_000L) >= 30_000L) {
                    restoreTriedAt[slot] = now
                    try { if (mac.finishRestore()) reply = mac.status(false) } catch (e: Exception) { /* next time */ }
                }
            }
            runOnUiThread {
                if (asked != generation) return@runOnUiThread   // the screen has turned to another Mac
                polling = false
                if (isFinishing || isDestroyed || busy || !prefs.paired) return@runOnUiThread
                when {
                    reply == null -> {
                        failedPolls++
                        if (waking) sendWakeSignal()   // keep nudging until it answers
                        showSearching()
                    }
                    !reply.optBoolean("ok") -> showRefused(reply.optString("error"))
                    else -> {
                        showState(reply.optBoolean("locked"), reply.optBoolean("asleep"))
                        showIssue(reply.optString("issue"))
                        fetchProfileIfChanged(reply.optString("profile"))
                    }
                }
            }
        }
    }

    private fun fetchProfileIfChanged(hash: String) {
        if (hash.isEmpty() || (hash == prefs.profileHash && profile.hasWallpaper)) return
        val now = SystemClock.elapsedRealtime()
        if (now - profileTriedAt < 20_000) return
        profileTriedAt = now
        // This Mac's own objects: the screen may turn to another Mac while this downloads.
        val mac = prefs
        val via = link
        val pictures = profile
        val pairedAs = mac.keyId
        val asked = generation
        background.execute {
            try {
                val fetched = via.fetchProfile() ?: return@execute
                synchronized(ProfileStore.LOCK) {
                    // Unpaired (or replaced by a restore) while this was downloading: drop it.
                    if (mac.keyId != pairedAs || pairedAs.isEmpty()) return@execute
                    pictures.save(fetched)
                    mac.saveProfile(fetched)
                }
                runOnUiThread { if (!isFinishing && !isDestroyed && asked == generation) { shownProfileHash = null; applyProfile() } }
            } catch (e: Exception) {
                // Cosmetic only; the next status check tries again.
            }
        }
    }

    /** Fresh challenge from the Mac, then `then`: "unlock", "lock" or "auto" (unlock only if locked). */
    private fun refresh(then: String) {
        busy = true
        setButtons(unlock = false, lock = false)
        if (!reachable) status.text = "Looking for ${prefs.macName}…"
        val mac = link
        val asked = generation
        io.execute {
            val hello = try { mac.hello() } catch (e: Exception) { null }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                busy = false
                if (asked != generation) { render(); return@runOnUiThread }
                if (hello == null) { failedPolls++; showSearching(); return@runOnUiThread }
                if (!hello.optBoolean("ok")) { showRefused(hello.optString("error")); return@runOnUiThread }
                val locked = hello.optBoolean("locked")
                showState(locked, hello.optBoolean("asleep"))
                when (then) {
                    "unlock" -> if (locked) unlock(hello) else message.text = "Your Mac is already unlocked."
                    "auto" -> if (locked) unlock(hello)
                    "lock" -> if (!locked) lock(hello) else message.text = "Your Mac is already locked."
                    "wake" -> wakeFully(hello)
                }
            }
        }
    }

    private fun start(action: String) {
        if (busy || !reachable) return
        message.text = ""
        issueShown = false
        refresh(then = action)
    }

    private fun unlock(hello: JSONObject) {
        val issue = hello.optString("issue")
        if (issue.isNotEmpty()) { showIssue(issue); return }

        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            message.text = "No fingerprint is set up on this phone. Add one in Settings, then pair again."
            return
        }
        val signature = try {
            Keys.authSignature(prefs.slot)
        } catch (e: KeyPermanentlyInvalidatedException) {
            message.text = "Your fingerprints changed since pairing, so the old key was erased. " +
                "Unpair (menu, top right) and pair with your Mac again."
            return
        } catch (e: Exception) {
            message.text = "Couldn't use the phone's key: ${e.message}"
            return
        }

        val nonce = challenge(hello) ?: return
        val text = Proto.actMessage("unlock", prefs.macId, nonce)
        busy = true
        setButtons(unlock = false, lock = false)

        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val signed = try {
                        val s = result.cryptoObject?.signature ?: throw IllegalStateException("no signature")
                        s.update(text.toByteArray(Charsets.UTF_8))
                        s.sign()
                    } catch (e: Exception) {
                        busy = false
                        setButtons(unlock = reachable, lock = false)
                        message.text = "Couldn't sign the request: ${e.message}"
                        return
                    }
                    send("unlock", nonce, signed)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    busy = false
                    setButtons(unlock = reachable, lock = false)
                    val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    message.text = if (cancelled) "" else errString
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock ${prefs.macName}")
            .setSubtitle("Touch the fingerprint sensor")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
    }

    /**
     * The challenge to sign, or null (with an explanation on screen) if the reply is incomplete or
     * comes from a computer other than the Mac this phone was paired with.
     */
    private fun challenge(hello: JSONObject): String? {
        val nonce = Replies.challenge(hello, prefs.macId)
        if (nonce == null) {
            message.text = "The computer that answered is not the Mac this phone is paired with, " +
                "so nothing was sent to it."
        }
        return nonce
    }

    private fun lock(hello: JSONObject) {
        val nonce = challenge(hello) ?: return
        val signed = try {
            Keys.deviceSign(prefs.slot, Proto.actMessage("lock", prefs.macId, nonce))
        } catch (e: Exception) {
            message.text = "Couldn't use the phone's key. Unpair and pair again."
            return
        }
        send("lock", nonce, signed)
    }

    /**
     * Wakes the Mac. Needs no fingerprint: it can't unlock anything. A sleeping Mac that still
     * answers is asked directly; one that doesn't answer is sent the Wake-on-LAN signal.
     */
    private fun wake() {
        if (busy) return
        if (reachable) {
            message.text = ""
            issueShown = false
            refresh(then = "wake")
            return
        }
        if (prefs.wakeAddresses.isEmpty()) return
        if (!Waker.allowed(this, prefs)) {
            message.text = "The wake signal is only sent on the Wi-Fi network where this phone last reached your Mac."
            return
        }
        wakingUntil = SystemClock.elapsedRealtime() + 45_000
        wakeTried = true
        sendWakeSignal()
        showSearching()
    }

    private fun sendWakeSignal() {
        val context = applicationContext
        val mac = prefs
        Thread {
            try { Waker.send(context, mac) } catch (e: Exception) { /* the next check reports it */ }
        }.start()
    }

    /**
     * The Mac has started answering after a wake signal. That signal only half-wakes it, so ask it
     * (signed with this phone's key) to wake fully and light its displays.
     */
    private fun wakeFully(hello: JSONObject) {
        val nonce = challenge(hello) ?: return
        val signed = try {
            Keys.deviceSign(prefs.slot, Proto.actMessage("wake", prefs.macId, nonce))
        } catch (e: Exception) {
            return
        }
        send("wake", nonce, signed)
    }

    private fun send(action: String, nonce: String, signature: ByteArray) {
        busy = true
        setButtons(unlock = false, lock = false)
        status.text = when (action) { "unlock" -> "Unlocking…"; "wake" -> "Waking…"; else -> "Locking…" }
        val mac = link
        val asked = generation
        io.execute {
            val reply = try { mac.act(action, nonce, signature) } catch (e: Exception) { null }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                busy = false
                if (asked != generation) { render(); return@runOnUiThread }
                when {
                    reply == null -> { failedPolls++; showSearching() }
                    reply.optBoolean("ok") -> {
                        showState(reply.optBoolean("locked"))
                        if (reply.optString("result") == "unlocked") {
                            // This is now the Mac the app opens on and the tile unlocks.
                            settings.current = prefs.slot
                            settings.unlockCount = settings.unlockCount + 1
                            maybeAskForTip()
                        }
                        message.text = when (reply.optString("result")) {
                            "unlocked" -> "Unlocked."
                            "already_unlocked" -> "Your Mac was already unlocked."
                            "locked" -> "Locked."
                            // Waking only wakes: unlocking stays a separate, deliberate tap.
                            "awake" -> if (reply.optBoolean("locked")) "Your Mac is awake. It is still locked."
                                       else "Your Mac is awake."
                            else -> ""
                        }
                    }
                    action == "wake" -> poll()   // an older ZapKey on the Mac: it is awake enough to answer
                    reply.has("locked") -> {
                        showState(reply.optBoolean("locked"))
                        message.text = describe(reply.optString("error"))
                    }
                    else -> showRefused(reply.optString("error"))
                }
            }
        }
    }

    // endregion

    // region Display

    private fun setButtons(unlock: Boolean, lock: Boolean) {
        unlockButton.isEnabled = unlock
        lockButton.isEnabled = lock
        wakeButton.isEnabled = (unlock || lock) && asleep
    }

    /** The Mac answered: show its state and enable the one button that makes sense. */
    private fun showState(locked: Boolean, asleep: Boolean = false) {
        reachable = true
        this.asleep = asleep
        failedPolls = 0
        LocalNet.segment(this)?.let { prefs.goodSegment = it }
        val justWoken = waking
        wakingUntil = 0L
        wakeTried = false
        // Asleep but answering: Wake Mac sits under the other two buttons.
        wakeButton.visibility = if (asleep) View.VISIBLE else View.GONE
        lockButton.visibility = View.VISIBLE
        if (justWoken) handler.post { if (!busy && reachable) refresh(then = "wake") }
        wallpaper.colorFilter = null
        val color = ContextCompat.getColor(this, if (locked) R.color.locked else R.color.unlocked)
        stateIcon.setImageResource(if (locked) R.drawable.ic_lock else R.drawable.ic_lock_open)
        stateIcon.imageTintList = ColorStateList.valueOf(color)
        status.text = when {
            asleep && locked -> "Asleep · Locked"
            asleep -> "Asleep · Unlocked"
            locked -> "Locked"
            else -> "Unlocked"
        }
        setButtons(unlock = locked, lock = !locked)
    }

    /** The Mac can't be reached: grey everything out. Background checks keep looking for it. */
    private fun showSearching() {
        reachable = false
        asleep = false
        wallpaper.colorFilter = grayscale
        stateIcon.setImageResource(R.drawable.ic_lock)
        stateIcon.imageTintList = ColorStateList.valueOf(ContextCompat.getColor(this, R.color.searching))
        setButtons(unlock = false, lock = false)
        issueShown = false
        // The Mac may simply be asleep: offer to wake it, in place of the Lock button.
        val canWake = onLocalNetwork() && prefs.wakeAddresses.isNotEmpty()
        wakeButton.visibility = if (canWake) View.VISIBLE else View.GONE
        lockButton.visibility = if (canWake) View.GONE else View.VISIBLE
        wakeButton.isEnabled = canWake && !waking
        if (canWake && waking) {
            status.text = "Waking ${prefs.macName}…"
            message.text = "Wake signal sent. This can take up to half a minute."
            return
        }
        val segment = LocalNet.segment(this)
        val worked = prefs.goodSegment
        if (failedPolls >= 1 && segment != null && worked.isNotEmpty() && segment != worked) {
            // On Wi-Fi, but not the network the Mac was last reached from: the usual reason a Mac
            // "disappears" at home (the phone joined a guest or second network).
            status.text = "Different Wi-Fi network"
            message.text = "This phone can't reach ${prefs.macName} from the Wi-Fi network it is on now. " +
                "Switch back to the Wi-Fi you normally use at home.\n\n" +
                "Now on: $segment\nLast worked on: $worked"
        } else if (onLocalNetwork()) {
            status.text = "Looking for ${prefs.macName}…"
            // Say exactly what was tried, so a problem can be pinned down.
            val tried = "This phone: ${LocalNet.address(this)}\nTried ${link.lastFailure.ifEmpty { "the Mac, no answer" }}"
            message.text = when {
                wakeTried -> "No answer to the wake signal. A Mac listens for it only while plugged in, " +
                    "with “Wake for network access” on. Otherwise press a key on the Mac.\n\n$tried"
                failedPolls >= 3 && canWake -> "Not answering. If it is asleep, tap Wake Mac.\n\n$tried"
                failedPolls >= 3 ->
                    "Make sure the Mac is awake, on this Wi-Fi, and ZapKey is running in its menu bar.\n\n$tried"
                failedPolls >= 1 && canWake -> "Not answering. If it is asleep, tap Wake Mac."
                else -> ""
            }
        } else {
            status.text = "Not on Wi-Fi"
            message.text = "Connect this phone to the same Wi-Fi as your Mac."
        }
    }

    /** The Mac answered but won't work with this phone (for example, it was unpaired there). */
    private fun showRefused(error: String) {
        reachable = false
        wallpaper.colorFilter = null
        stateIcon.setImageResource(R.drawable.ic_lock)
        stateIcon.imageTintList = ColorStateList.valueOf(ContextCompat.getColor(this, R.color.searching))
        status.text = if (error == "not_paired") "Not paired" else "Not ready"
        asleep = false
        wakingUntil = 0L
        wakeTried = false
        wakeButton.visibility = View.GONE
        lockButton.visibility = View.VISIBLE
        setButtons(unlock = false, lock = false)
        message.text = if (error == "not_paired" && link.hasRestoreToFinish) {
            "${prefs.macName} hasn't accepted this phone's restored backup. Either ZapKey on that Mac needs " +
                "updating, or the phone was removed there, or the backup was already restored to another phone. " +
                "If updating doesn't help, unpair (menu, top right) and pair again."
        } else {
            describe(error)
        }
    }

    /** Shows (or clears) a setup problem the Mac reports about itself. */
    private fun showIssue(issue: String) {
        if (issue.isNotEmpty()) {
            message.text = describe(issue)
            issueShown = true
        } else if (issueShown) {
            message.text = ""
            issueShown = false
        }
    }

    private fun describe(error: String): String = when (error) {
        "not_paired" -> "This phone is no longer paired with the Mac. Unpair (menu, top right) and pair again."
        "no_password" -> "The Mac doesn't have your login password saved yet. On the Mac: ZapKey menu > Save Mac Password…"
        "no_accessibility" -> "The Mac needs Accessibility access for ZapKey. On the Mac: ZapKey menu > Grant Accessibility Access…"
        "password_changed" -> "Your Mac password changed. On the Mac: ZapKey menu > Change Saved Mac Password…"
        "unlock_failed" -> "The Mac got the request but the screen stayed locked. Try once more."
        "lock_failed" -> "The Mac did NOT lock: macOS didn't confirm the screen locked. Lock it at the Mac."
        "cancelled" -> "The unlock was called off on the Mac: it was locked again or its setup changed meanwhile."
        "unavailable" -> "The Mac couldn't save a change to its paired phones, so it is refusing requests for now. Check the ZapKey menu on the Mac."
        "other_user" -> "Someone else is signed in on the Mac's screen, so ZapKey won't type your password there."
        "expired" -> "That took too long. Try again."
        "bad_signature" -> "The Mac rejected this phone's key. Unpair and pair again."
        "busy" -> "The Mac is already working on an unlock."
        "bad_request" -> "The ZapKey app on your Mac is older than this one. Update it on the Mac."
        "no_restore" -> "Restoring from a backup wasn't allowed for this phone when it was paired with that Mac. Unpair and pair again."
        else -> "The Mac replied: $error"
    }

    /** Opens the tip page in the phone's browser. Nothing in the app depends on it. */
    private fun openSupportPage() {
        val url = getString(R.string.support_url)
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: Exception) {
            Toast.makeText(this, getString(R.string.support_no_browser, url), Toast.LENGTH_LONG).show()
        }
    }

    /**
     * Now and then, after a successful unlock, asks whether the person would like to tip. It stops
     * for good once they say they have. Nothing in the app depends on the answer.
     */
    private fun maybeAskForTip() {
        if (tipDialog?.isShowing == true) return
        val now = System.currentTimeMillis()
        if (!TipReminder.due(settings.tipped, settings.unlockCount, settings.tipAskedAt, now)) return
        settings.tipAskedAt = now
        tipDialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.tip_title)
            .setMessage(R.string.tip_message)
            .setPositiveButton(R.string.menu_support) { _, _ -> openSupportPage() }
            .setNegativeButton(R.string.tip_done) { _, _ ->
                settings.tipped = true
                Toast.makeText(this, R.string.tip_thanks, Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton(R.string.tip_later, null)
            .show()
    }

    private fun confirmUnpair() {
        MaterialAlertDialogBuilder(this)
            .setTitle("Unpair ${prefs.macName}?")
            .setMessage("This erases this phone's key for ${prefs.macName}. Also remove this phone on that Mac: ZapKey menu > Paired Phones." +
                (if (Macs.all(this).size > 1) "\n\nYour other Macs stay paired." else ""))
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Unpair") { _, _ ->
                val keysGone = forgetPairing()
                message.text = if (keysGone) "" else
                    "Unpaired, but Android didn't erase the old key. Remove this phone on the Mac " +
                    "(ZapKey menu > Paired Phones) so the key is worthless."
                render()
            }
            .show()
    }

    // endregion
}
