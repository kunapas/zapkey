package com.zapkey.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Bundle
import android.view.View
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
    private lateinit var nsd: NsdManager
    private var discovery: NsdManager.DiscoveryListener? = null
    /** Bonjour services seen so far, keyed by name. */
    private val services = LinkedHashMap<String, NsdServiceInfo>()

    private lateinit var macList: RadioGroup
    private lateinit var searching: TextView
    private lateinit var hostField: EditText
    private lateinit var portField: EditText
    private lateinit var codeField: EditText
    private lateinit var pairButton: MaterialButton
    private lateinit var pairStatus: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_pair)
        nsd = getSystemService(Context.NSD_SERVICE) as NsdManager

        findViewById<MaterialToolbar>(R.id.toolbar).apply {
            setNavigationIcon(androidx.appcompat.R.drawable.abc_ic_ab_back_material)
            setNavigationOnClickListener { finish() }
        }
        macList = findViewById(R.id.macList)
        searching = findViewById(R.id.searching)
        hostField = findViewById(R.id.hostField)
        portField = findViewById(R.id.portField)
        codeField = findViewById(R.id.codeField)
        pairButton = findViewById(R.id.pairButton)
        pairStatus = findViewById(R.id.pairStatus)
        pairButton.setOnClickListener { pair() }
    }

    override fun onStart() {
        super.onStart()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onServiceFound(info: NsdServiceInfo) = runOnUiThread { addService(info) }
            override fun onServiceLost(info: NsdServiceInfo) {}
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) = runOnUiThread {
                searching.text = "Couldn't search the network. Enter the Mac's address below."
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        try {
            nsd.discoverServices(Discovery.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            discovery = listener
        } catch (e: Exception) {
            searching.text = "Couldn't search the network. Enter the Mac's address below."
        }
    }

    override fun onStop() {
        super.onStop()
        discovery?.let { try { nsd.stopServiceDiscovery(it) } catch (e: Exception) { /* already stopped */ } }
        discovery = null
    }

    override fun onDestroy() {
        super.onDestroy()
        io.shutdownNow()
    }

    private fun addService(info: NsdServiceInfo) {
        if (services.containsKey(info.serviceName)) return
        services[info.serviceName] = info
        searching.visibility = View.GONE
        val button = RadioButton(this).apply {
            text = info.serviceName
            tag = info.serviceName
            textSize = 17f
            id = View.generateViewId()
        }
        macList.addView(button)
        if (services.size == 1) macList.check(button.id)
    }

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

        if (service != null) {
            Discovery.resolve(nsd, service) { found ->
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

    /** Runs on the background thread: creates keys, sends them, waits for the Mac's approval. */
    private fun exchange(host: String, port: Int, serviceName: String, code: String) {
        try {
            val (auth, device) = Keys.generate()
            val authB64 = Proto.b64(auth)
            val deviceB64 = Proto.b64(device)
            val keyId = Proto.keyId(auth, device)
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
            // Long timeout: the Mac holds the connection while you confirm there.
            val reply = MacClient.send(host, port, request, 120_000)

            if (!reply.optBoolean("ok")) {
                Keys.delete()
                fail(when (reply.optString("error")) {
                    "bad_code" -> "That code doesn't match the one on your Mac."
                    "not_pairing" -> "The Mac isn't in pairing mode. On the Mac: ZapKey menu > Pair a Phone…"
                    "denied" -> "Pairing was declined on the Mac."
                    "busy" -> "The Mac is busy with another pairing request."
                    else -> "The Mac refused: ${reply.optString("error")}"
                })
                return
            }
            val macId = reply.getString("macId")
            if (!Proto.pairOkProofValid(code, macId, keyId, reply.optString("proof"))) {
                Keys.delete()
                fail("The reply didn't come from the Mac showing that code. Nothing was saved.")
                return
            }
            Prefs(this).savePairing(keyId, macId, reply.optString("macName", "Mac"), serviceName, host, port)
            runOnUiThread { finish() }
        } catch (e: ConnectFailed) {
            safeDeleteKeys()
            fail("Couldn't connect to the Mac. Check that both are on the same Wi-Fi and ZapKey is running on the Mac.")
        } catch (e: Exception) {
            safeDeleteKeys()
            fail("Pairing failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun safeDeleteKeys() {
        try { Keys.delete() } catch (e: Exception) { /* nothing to delete */ }
    }

    private fun fail(text: String) = runOnUiThread {
        if (isFinishing || isDestroyed) return@runOnUiThread
        pairStatus.text = text
        pairButton.isEnabled = true
    }
}
