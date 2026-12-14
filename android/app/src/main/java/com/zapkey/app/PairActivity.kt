package com.zapkey.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import org.json.JSONObject
import java.util.concurrent.Executors

class PairActivity : AppCompatActivity() {

    private val io = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var nsd: NsdManager
    private var discovery: NsdManager.DiscoveryListener? = null
    private var macSearch: NsdManager.DiscoveryListener? = null
    /** Macs running ZapKey seen so far, keyed by Bonjour name. */
    private val services = LinkedHashMap<String, NsdServiceInfo>()
    /**
     * Other things on the network that announce AirPlay, which every recent Mac does, keyed by
     * name. The value is the model they report once it has been looked up ("" until then), which
     * is how a Mac is told apart from a TV or a speaker.
     */
    private val airplay = LinkedHashMap<String, String>()
    private val toLookUp = ArrayDeque<NsdServiceInfo>()
    private var lookingUp = false
    /** Goes up with every new search, so answers to an earlier one are ignored. */
    private var searchRound = 0
    private var searchDone = false
    /** True once Pair has been tapped: the network is then left alone for the pairing itself. */
    private var pairingStarted = false

    private lateinit var macList: RadioGroup
    private lateinit var searching: TextView
    private lateinit var alreadyPaired: TextView
    private lateinit var otherMacs: TextView
    private lateinit var searchButton: MaterialButton
    private lateinit var hostField: EditText
    private lateinit var portField: EditText
    private lateinit var codeField: EditText
    private lateinit var pairButton: MaterialButton
    private lateinit var pairStatus: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The pairing code is on this screen: keep it out of screenshots and the recent-apps view.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_pair)
        nsd = getSystemService(Context.NSD_SERVICE) as NsdManager

        findViewById<MaterialToolbar>(R.id.toolbar).apply {
            setNavigationIcon(androidx.appcompat.R.drawable.abc_ic_ab_back_material)
            setNavigationOnClickListener { finish() }
        }
        macList = findViewById(R.id.macList)
        searching = findViewById(R.id.searching)
        alreadyPaired = findViewById(R.id.alreadyPaired)
        otherMacs = findViewById(R.id.otherMacs)
        searchButton = findViewById(R.id.searchButton)
        hostField = findViewById(R.id.hostField)
        portField = findViewById(R.id.portField)
        codeField = findViewById(R.id.codeField)
        pairButton = findViewById(R.id.pairButton)
        pairStatus = findViewById(R.id.pairStatus)
        pairButton.setOnClickListener { pair() }
        searchButton.setOnClickListener { startSearch() }
    }

    override fun onStart() {
        super.onStart()
        startSearch()
    }

    override fun onStop() {
        super.onStop()
        stopSearch()
    }

    override fun onDestroy() {
        super.onDestroy()
        // Leaving this screen abandons the attempt: a late "allowed" from the Mac saves nothing.
        cancelled = true
        handler.removeCallbacksAndMessages(null)
        io.shutdownNow()
    }

    @Volatile private var cancelled = false

    // region Searching the network

    /**
     * Looks afresh for Macs: those running ZapKey (which can be paired) and, separately, any other
     * Mac on the Wi-Fi, so that a Mac missing from the list can be explained ("ZapKey isn't running
     * on it") and not just be absent.
     */
    private fun startSearch() {
        stopSearch()
        val round = ++searchRound
        searchDone = false
        services.clear()
        airplay.clear()
        toLookUp.clear()
        macList.removeAllViews()
        macList.clearCheck()
        searchButton.isEnabled = false
        showLists()
        if (LocalNet.find(this) == null) {
            searchDone = true
            searchButton.isEnabled = true
            searching.text = "This phone is not on Wi-Fi. Connect it to the same Wi-Fi as your Mac, then tap Search again."
            return
        }
        discovery = browse(Discovery.SERVICE_TYPE, round) { info ->
            if (services.containsKey(info.serviceName)) return@browse
            services[info.serviceName] = info
            if (!isPaired(info.serviceName)) addChoice(info.serviceName)
            showLists()
        }
        macSearch = browse(AIRPLAY_TYPE, round) { info ->
            if (airplay.containsKey(info.serviceName)) return@browse
            airplay[info.serviceName] = ""
            toLookUp.addLast(info)
            lookUpNext(round)
        }
        if (discovery == null) {
            searchDone = true
            searchButton.isEnabled = true
            searching.text = "Couldn't search the network. Enter the Mac's address below."
            return
        }
        // A search never "finishes" by itself; after a few seconds say what was (not) found.
        handler.postDelayed({
            if (round != searchRound || isFinishing || isDestroyed) return@postDelayed
            searchDone = true
            searchButton.isEnabled = true
            showLists()
        }, SEARCH_MS)
    }

    private fun stopSearch() {
        for (listener in listOfNotNull(discovery, macSearch)) {
            try { nsd.stopServiceDiscovery(listener) } catch (e: Exception) { /* already stopped */ }
        }
        discovery = null
        macSearch = null
    }

    /** Starts one search; `found` runs on the main thread for each result of the current round. */
    private fun browse(type: String, round: Int, found: (NsdServiceInfo) -> Unit): NsdManager.DiscoveryListener? {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onServiceFound(info: NsdServiceInfo) = runOnUiThread {
                if (round == searchRound && !isFinishing && !isDestroyed) found(info)
            }
            override fun onServiceLost(info: NsdServiceInfo) {}
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        return try {
            nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
            listener
        } catch (e: Exception) {
            null
        }
    }

    /** Asks one AirPlay device at a time what model it is (older Android versions allow only one lookup at once). */
    private fun lookUpNext(round: Int) {
        if (lookingUp || pairingStarted || round != searchRound) return
        val info = toLookUp.removeFirstOrNull() ?: return
        lookingUp = true
        val done = { model: String ->
            runOnUiThread {
                lookingUp = false
                if (round == searchRound && !isFinishing && !isDestroyed) {
                    airplay[info.serviceName] = model
                    showLists()
                    lookUpNext(round)
                }
            }
        }
        try {
            @Suppress("DEPRECATION")
            nsd.resolveService(info, object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = done("")
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) =
                    done(serviceInfo.attributes["model"]?.let { String(it, Charsets.UTF_8) } ?: "")
            })
        } catch (e: Exception) {
            done("")
        }
    }

    /** True if this phone is already paired with the Mac announcing itself under that name. */
    private fun isPaired(serviceName: String): Boolean = Macs.all(this).any { mac ->
        val known = mac.serviceName.ifEmpty { mac.macName }
        serviceName == known || Regex(Regex.escape(known) + " \\(\\d+\\)").matches(serviceName)
    }

    private fun addChoice(name: String) {
        val button = RadioButton(this).apply {
            text = name
            tag = name
            textSize = 17f
            id = View.generateViewId()
        }
        // Nothing is chosen for you: the first name to turn up is not necessarily your Mac.
        macList.addView(button)
    }

    /** Brings the three lists up to date: Macs to pair, Macs already paired, Macs without ZapKey. */
    private fun showLists() {
        val pairable = services.keys.filter { !isPaired(it) }
        val paired = services.keys.filter { isPaired(it) }
        // A Mac says "MacBookPro18,3", "iMac21,1", "Macmini9,1" or "Mac14,7"; a TV or speaker doesn't.
        val without = airplay.filter { (name, model) -> MAC_MODEL.containsMatchIn(model) && name !in services.keys }.keys

        searching.visibility = View.VISIBLE
        searching.text = when {
            pairable.isNotEmpty() -> "Choose the Mac to pair:"
            !searchDone -> getString(R.string.pair_searching)
            paired.isNotEmpty() || Macs.all(this).isNotEmpty() ->
                "No other Mac with ZapKey running was found on this Wi-Fi."
            else -> "No Mac with ZapKey running was found on this Wi-Fi."
        }

        alreadyPaired.visibility = if (paired.isEmpty()) View.GONE else View.VISIBLE
        alreadyPaired.text = "Already paired with this phone:\n" + paired.joinToString("\n") { "  ✓  $it" }

        val explain = without.isNotEmpty() || (searchDone && pairable.isEmpty())
        otherMacs.visibility = if (explain) View.VISIBLE else View.GONE
        otherMacs.text = buildString {
            if (without.isNotEmpty()) {
                append("Other Macs on this Wi-Fi, without ZapKey running:\n")
                append(without.joinToString("\n") { "  •  $it" })
                append("\n\n")
            }
            append("A Mac can be paired only while the ZapKey app is running on it. Install ZapKey on that Mac, " +
                "open it (a key icon appears in its menu bar), choose “Pair a Phone…” there, then tap Search again.")
        }
    }

    // endregion

    private fun pair() {
        val code = codeField.text.toString().trim()
        if (code.length != 6) { pairStatus.text = "Enter the 6-digit code shown on your Mac."; return }
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            pairStatus.text = "Set up a fingerprint on this phone first (Settings > Security), then pair."
            return
        }

        val manualHost = hostField.text.toString().trim()
        val selected = macList.findViewById<RadioButton>(macList.checkedRadioButtonId)?.tag as? String
        val service = if (manualHost.isEmpty()) selected?.let { services[it] } else null
        if (manualHost.isEmpty() && service == null) {
            pairStatus.text = "Choose your Mac from the list, or type its address."
            return
        }
        val manualPort = portField.text.toString().toIntOrNull() ?: Prefs.DEFAULT_PORT

        pairButton.isEnabled = false
        pairStatus.text = "Connecting…"
        // From here the network is for the pairing alone: no more model lookups in its way.
        pairingStarted = true
        toLookUp.clear()

        if (service != null) {
            resolveForPairing(service, triesLeft = 4) { found ->
                if (found == null) {
                    fail("Couldn't get that Mac's address. Try again, or type the address shown on the Mac.")
                } else {
                    io.execute { exchange(found.host, found.port, found.name, code) }
                }
            }
        } else {
            io.execute { exchange(manualHost, manualPort, "", code) }
        }
    }

    /** Gets the chosen Mac's address, trying again briefly if a lookup from the search is still in the way. */
    private fun resolveForPairing(service: NsdServiceInfo, triesLeft: Int, then: (Discovery.Found?) -> Unit) {
        Discovery.resolve(nsd, service) { found ->
            if (found != null || triesLeft <= 1) {
                then(found)
            } else {
                handler.postDelayed({ if (!isFinishing && !isDestroyed) resolveForPairing(service, triesLeft - 1, then) }, 500)
            }
        }
    }

    /** Runs on the background thread: creates keys, sends them, waits for the Mac's approval. */
    private fun exchange(host: String, port: Int, serviceName: String, code: String) {
        if (Macs.all(this).size >= Macs.MAX) {
            fail("This phone already has ${Macs.MAX} Macs paired. Unpair one first.")
            return
        }
        // Each Mac gets keys of its own, so no Mac can use another's.
        val slot = Macs.newSlot()
        try {
            val (auth, device) = Keys.generate(slot)
            val authB64 = Proto.b64(auth)
            val deviceB64 = Proto.b64(device)
            val keyId = Proto.keyId(auth, device)
            // The key that lets a backup move this pairing to a new phone. Pairing works without it.
            val recovery = try { Recovery.ensure(this) } catch (e: Exception) { "" }
            runOnUiThread {
                pairStatus.text = "Now look at your Mac and click Allow if it shows this fingerprint:\n\n" +
                    Proto.fingerprint(keyId)
            }
            val request = JSONObject()
                .put("op", "pair")
                .put("name", Build.MODEL ?: "Android phone")
                .put("authKey", authB64)
                .put("deviceKey", deviceB64)
                .put("proof", Proto.pairProof(code, authB64, deviceB64))
            if (recovery.isNotEmpty()) {
                request.put("recoveryKey", recovery)
                    .put("proofR", Proto.pairRecoveryProof(code, authB64, deviceB64, recovery))
            }
            // Pairing happens on Wi-Fi only, like everything else; never over mobile data or a VPN.
            val network = LocalNet.find(this)
            if (network == null) {
                Keys.delete(slot)
                fail("Connect this phone to the same Wi-Fi as your Mac, then pair.")
                return
            }
            // Long timeout: the Mac holds the connection while you confirm there.
            val reply = MacClient.send(host, port, request, 120_000, network)

            if (!reply.optBoolean("ok")) {
                Keys.delete(slot)
                fail(when (reply.optString("error")) {
                    "bad_code" -> "That code doesn't match the one on your Mac."
                    "not_pairing" -> "The Mac isn't in pairing mode. On the Mac: ZapKey menu > Pair a Phone…"
                    "denied" -> "Pairing was declined on the Mac."
                    "busy" -> "The Mac is busy with another pairing request."
                    "too_many" -> "That Mac already has a phone paired and won't take another. Remove it there (ZapKey menu > Paired Phone), then pair again."
                    "unavailable" -> "The Mac couldn't save the pairing. Nothing was changed. Try again."
                    else -> "The Mac refused: ${reply.optString("error")}"
                })
                return
            }
            val macId = reply.optString("macId")
            if (macId.isEmpty() || !Proto.pairOkProofValid(code, macId, keyId, reply.optString("proof"))) {
                Keys.delete(slot)
                fail("The reply didn't come from the Mac showing that code. Nothing was saved.")
                return
            }
            if (cancelled) {
                // The Mac may have added this phone, but its keys are erased here, so that entry
                // can do nothing; it can be removed on the Mac.
                Keys.delete(slot)
                return
            }
            val macName = reply.optString("macName", "Mac").filter { !it.isISOControl() }.take(80).ifEmpty { "Mac" }
            // The Mac says whether its owner allowed restoring from a backup; only then is it backed up.
            val restorable = recovery.isNotEmpty() && reply.optBoolean("restore")
            val saved = Prefs(this, slot).savePairing(
                keyId, macId, macName, serviceName, host, port, recoveryKey = if (restorable) recovery else "",
            )
            if (!saved) {
                Keys.delete(slot)
                fail("Couldn't save the pairing on this phone. Remove this phone on the Mac (ZapKey menu > Paired Phones) and try again.")
                return
            }
            // Pairing again with a Mac already on this phone replaces the earlier pairing.
            Macs.all(this).filter { it.macId == macId && it.slot != slot }.forEach { Macs.forget(this, it.slot) }
            Macs.add(this, slot)
            runOnUiThread { finish() }
        } catch (e: ConnectFailed) {
            safeDeleteKeys(slot)
            fail("Couldn't connect to the Mac. Check that both are on the same Wi-Fi and ZapKey is running on the Mac.")
        } catch (e: Exception) {
            safeDeleteKeys(slot)
            fail("Pairing failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun safeDeleteKeys(slot: String) {
        try { Keys.delete(slot) } catch (e: Exception) { /* nothing to delete */ }
    }

    private fun fail(text: String) = runOnUiThread {
        if (isFinishing || isDestroyed) return@runOnUiThread
        pairStatus.text = text
        pairButton.isEnabled = true
        pairingStarted = false
    }

    companion object {
        /** Announced by every recent Mac (AirPlay Receiver), whether or not ZapKey is on it. */
        private const val AIRPLAY_TYPE = "_airplay._tcp"
        private val MAC_MODEL = Regex("^(Mac|iMac)")
        private const val SEARCH_MS = 6000L
    }
}
