package com.zapkey.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Message formats shared with the Mac app (see mac/Sources/Core.swift). */
object Proto {
    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun keyId(authKey: ByteArray, deviceKey: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(authKey + deviceKey)
        return digest.take(8).joinToString("") { "%02X".format(it) }
    }

    fun fingerprint(keyId: String): String = keyId.chunked(4).joinToString("-")

    fun actMessage(action: String, macId: String, nonce: String) = "zapkey-v1|$action|$macId|$nonce"

    fun profileMessage(macId: String, nonce: String, ephKeyB64: String) =
        actMessage("profile", macId, nonce) + "|" + ephKeyB64

    /**
     * Opens the Mac's encrypted profile: ECDH with our one-time key, HKDF-SHA256 (salt = the nonce),
     * then AES-256-GCM. `sealed` is 12-byte nonce || ciphertext || tag.
     */
    fun openProfile(sealed: ByteArray, macKey: ByteArray, ours: PrivateKey, salt: String): ByteArray {
        val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(macKey))
        val secret = KeyAgreement.getInstance("ECDH").run { init(ours); doPhase(peer, true); generateSecret() }
        val hmac = Mac.getInstance("HmacSHA256")
        hmac.init(SecretKeySpec(salt.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        val prk = hmac.doFinal(secret)
        hmac.init(SecretKeySpec(prk, "HmacSHA256"))
        hmac.update("zapkey-profile-v1".toByteArray(Charsets.UTF_8))
        val key = hmac.doFinal(byteArrayOf(1))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, sealed, 0, 12))
        return cipher.doFinal(sealed, 12, sealed.size - 12)
    }

    fun pairProof(code: String, authKeyB64: String, deviceKeyB64: String): String =
        b64(hmac(code, "zapkey-pair-v1|$authKeyB64|$deviceKeyB64"))

    /** Proof of the pairing code that also covers the recovery key, so it can't be swapped on the way. */
    fun pairRecoveryProof(code: String, authKeyB64: String, deviceKeyB64: String, recoveryKeyB64: String): String =
        b64(hmac(code, "zapkey-pair-v2|$authKeyB64|$deviceKeyB64|$recoveryKeyB64"))

    /** What a backup's recovery key signs to hand a Mac's pairing over to keys made on this phone. */
    fun restoreMessage(macId: String, oldKeyId: String, authKeyB64: String, deviceKeyB64: String, recoveryKeyB64: String) =
        "zapkey-restore-v1|$macId|$oldKeyId|$authKeyB64|$deviceKeyB64|$recoveryKeyB64"

    fun pairOkProofValid(code: String, macId: String, keyId: String, proofB64: String): Boolean {
        val expected = hmac(code, "zapkey-pair-ok-v1|$macId|$keyId")
        val actual = try { Base64.getDecoder().decode(proofB64) } catch (e: IllegalArgumentException) { return false }
        return MessageDigest.isEqual(expected, actual)
    }

    private fun hmac(code: String, message: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(code.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(message.toByteArray(Charsets.UTF_8))
    }
}

/**
 * Two P-256 keys for each paired Mac, made inside the Android Keystore and impossible to copy out:
 *  - auth   can sign only right after a biometric match (one signature per match). Used to unlock.
 *  - device signs without a prompt. Used to lock and wake.
 * `slot` names the Mac they belong to (see Macs).
 */
object Keys {
    private const val STORE = "AndroidKeyStore"
    // The first Mac keeps the names its keys had before the app could hold several Macs.
    private fun auth(slot: String) = if (slot == Macs.ORIGINAL) "zapkey_auth" else "zapkey_auth_$slot"
    private fun device(slot: String) = if (slot == Macs.ORIGINAL) "zapkey_device" else "zapkey_device_$slot"
    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }

    /** Creates fresh keys and returns their public halves (X.509 DER) as auth to device. */
    fun generate(slot: String): Pair<ByteArray, ByteArray> {
        delete(slot)
        return create(auth(slot), biometric = true).encoded to create(device(slot), biometric = false).encoded
    }

    private fun create(alias: String, biometric: Boolean): PublicKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (biometric) {
            spec.setUserAuthenticationRequired(true)
            // Enrolling a new fingerprint kills the key, so a newly added finger can't unlock the Mac.
            spec.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                spec.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
        generator.initialize(spec.build())
        return generator.generateKeyPair().public
    }

    /** True while either key is still on the phone. */
    fun exist(slot: String): Boolean = store().let { it.containsAlias(auth(slot)) || it.containsAlias(device(slot)) }

    /** True only when both keys are on the phone: what a working pairing needs. */
    fun complete(slot: String): Boolean = store().let { it.containsAlias(auth(slot)) && it.containsAlias(device(slot)) }

    fun delete(slot: String) {
        val store = store()
        for (alias in listOf(auth(slot), device(slot))) if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    private fun privateKey(alias: String): PrivateKey =
        store().getKey(alias, null) as? PrivateKey ?: throw KeyPermanentlyInvalidatedException("Key $alias is missing")

    /** A signature object that only works after BiometricPrompt approves it. */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun authSignature(slot: String): Signature =
        Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey(auth(slot))) }

    fun deviceSign(slot: String, message: String): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey(device(slot)))
            update(message.toByteArray(Charsets.UTF_8))
            sign()
        }
}

/** Checks on what the Mac sends back, made before anything is signed, shown or stored. */
object Replies {
    private val HARDWARE_ADDRESS = Regex("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

    /**
     * The challenge from a "hello" reply, or null unless the reply is complete and names the Mac
     * this phone was paired with. The phone signs with the Mac identity it stored at pairing,
     * never with one a reply supplies.
     */
    fun challenge(hello: JSONObject, pairedMacId: String): String? {
        if (pairedMacId.isEmpty() || hello.optString("macId") != pairedMacId) return null
        val nonce = hello.optString("nonce")
        if (nonce.length !in 40..64) return null
        if (!nonce.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }) return null
        return nonce
    }

    /** At most 8 well-formed hardware addresses; anything else in the list is dropped. */
    fun wakeAddresses(profile: JSONObject): List<String>? {
        val list = profile.optJSONArray("wake") ?: return null
        return (0 until minOf(list.length(), 32)).map { list.optString(it) }
            .filter { HARDWARE_ADDRESS.matches(it) }.distinct().take(8)
    }

    /** A short single-line text field, or "" if it is missing. */
    fun text(profile: JSONObject, name: String, limit: Int): String =
        profile.optString(name).filter { !it.isISOControl() }.take(limit)
}

/** When to show the "buy me a coffee" reminder: rarely, and never once the person says they tipped. */
object TipReminder {
    /** Not before this many successful unlocks. */
    const val FIRST_AFTER_UNLOCKS = 10
    /** Then at most once in this many days. */
    const val DAYS_BETWEEN = 14

    fun due(tipped: Boolean, unlocks: Int, lastAskedAt: Long, now: Long): Boolean {
        if (tipped || unlocks < FIRST_AFTER_UNLOCKS) return false
        if (lastAskedAt == 0L || now < lastAskedAt) return true   // never asked, or the clock was set back
        return now - lastAskedAt >= DAYS_BETWEEN * 24L * 60 * 60 * 1000
    }
}

/** Settings that belong to the app and the person, not to any one Mac. */
class AppSettings(context: Context) {
    private val sp = context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    var autoPrompt: Boolean
        get() = sp.getBoolean("autoPrompt", true)
        set(value) = sp.edit().putBoolean("autoPrompt", value).apply()

    /** The paired Macs, in the order they were added. Each name is a "slot" (see Macs). */
    var slots: List<String>
        get() = (sp.getString("slots", "") ?: "").split(",").filter { it.isNotEmpty() }
        set(value) { sp.edit().putString("slots", value.joinToString(",")).commit() }

    /**
     * The Mac the app opens on, and the one the Quick Settings tile unlocks: the Mac unlocked most
     * recently, or one that has just been paired or restored. Looking at another Mac doesn't change it.
     */
    var current: String
        get() = sp.getString("current", "") ?: ""
        set(value) { if (value != current) sp.edit().putString("current", value).commit() }

    /** Public half of this phone's recovery key (see Recovery); empty until first needed. */
    val recoveryPublic: String get() = sp.getString("recoveryPublic", "") ?: ""
    /** The private half, readable only through a Keystore key that needs a biometric match. */
    val recoveryWrapped: String get() = sp.getString("recoveryWrapped", "") ?: ""
    fun saveRecovery(publicB64: String, wrappedB64: String) {
        sp.edit().putString("recoveryPublic", publicB64).putString("recoveryWrapped", wrappedB64).commit()
    }

    // The tip reminder. These describe the person, not a pairing, so unpairing keeps them.

    /** The person has said they tipped: the reminder never appears again. */
    var tipped: Boolean
        get() = sp.getBoolean("tipped", false)
        set(value) = sp.edit().putBoolean("tipped", value).apply()

    /** Successful unlocks so far: the reminder waits until the app has proved useful. */
    var unlockCount: Int
        get() = sp.getInt("unlockCount", 0)
        set(value) = sp.edit().putInt("unlockCount", value).apply()

    /** When the reminder was last shown (clock time, milliseconds); 0 if never. */
    var tipAskedAt: Long
        get() = sp.getLong("tipAskedAt", 0L)
        set(value) = sp.edit().putLong("tipAskedAt", value).apply()

    companion object {
        const val FILE = "zapkey"
    }
}

/**
 * The paired Macs. Each has a "slot": a short name that picks out its settings file, its two keys
 * and its cached pictures, so nothing of one Mac is ever used for another.
 */
object Macs {
    /** The slot of a Mac paired before the app could hold several. Its keys and files keep their old names. */
    const val ORIGINAL = "first"
    /** Used for the screen shown when nothing is paired. Never holds anything. */
    const val NONE = "none"
    const val MAX = 12
    private val PAIRING_FIELDS = listOf(
        "keyId", "macId", "macName", "serviceName", "host", "port", "userName", "profileHash",
        "serial", "chip", "memory", "wake", "goodSegment",
    )

    fun newSlot(): String = ByteArray(6).also { java.security.SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it) }

    /** Moves the single pairing kept by earlier versions into a slot of its own. Safe to repeat. */
    fun migrate(context: Context) {
        val old = context.getSharedPreferences(AppSettings.FILE, Context.MODE_PRIVATE)
        if (!old.contains("keyId")) return
        val target = context.getSharedPreferences(Prefs.file(ORIGINAL), Context.MODE_PRIVATE).edit().clear()
        for ((name, value) in old.all) {
            if (name !in PAIRING_FIELDS) continue
            when (value) {
                is String -> target.putString(name, value)
                is Int -> target.putInt(name, value)
                is Boolean -> target.putBoolean(name, value)
                is Long -> target.putLong(name, value)
            }
        }
        if (!target.commit()) return
        val settings = AppSettings(context)
        settings.slots = (listOf(ORIGINAL) + settings.slots).distinct()
        if (settings.current.isEmpty()) settings.current = ORIGINAL
        old.edit().apply { PAIRING_FIELDS.forEach { remove(it) } }.commit()
    }

    fun all(context: Context): List<Prefs> = AppSettings(context).slots.map { Prefs(context, it) }.filter { it.paired }

    /** The Mac to open on: the last one unlocked if it is still paired, else the first, else an empty placeholder. */
    fun current(context: Context): Prefs {
        val macs = all(context)
        val chosen = AppSettings(context).current
        return macs.firstOrNull { it.slot == chosen } ?: macs.firstOrNull() ?: Prefs(context, NONE)
    }

    /**
     * Adds a Mac to the list. A Mac just paired becomes the one the app opens on, so it can be tried
     * at once; a Mac restored from a backup doesn't displace the one unlocked last.
     */
    fun add(context: Context, slot: String, openOnIt: Boolean = true) {
        val settings = AppSettings(context)
        val hadCurrent = all(context).any { it.slot == settings.current }
        settings.slots = (settings.slots + slot).distinct()
        if (openOnIt || !hadCurrent) settings.current = slot
    }

    /**
     * Erases everything this phone holds for one Mac: its keys, its pairing details and its cached
     * pictures. False if Android didn't erase a key (the rest is still erased).
     */
    fun forget(context: Context, slot: String): Boolean {
        try { Keys.delete(slot) } catch (e: Exception) { /* checked below */ }
        val keysGone = try { !Keys.exist(slot) } catch (e: Exception) { false }
        // The lock keeps a profile download that is still finishing from writing after this.
        synchronized(ProfileStore.LOCK) {
            Prefs(context, slot).clearPairing()
            context.deleteSharedPreferences(Prefs.file(slot))
            ProfileStore(context, slot).clear()
        }
        val settings = AppSettings(context)
        settings.slots = settings.slots - slot
        if (settings.current == slot) settings.current = settings.slots.firstOrNull() ?: ""
        return keysGone
    }
}

/** Everything the phone remembers about one paired Mac. */
class Prefs(context: Context, val slot: String) {
    private val sp = context.getSharedPreferences(file(slot), Context.MODE_PRIVATE)

    val paired: Boolean get() = sp.contains("keyId")
    val keyId: String get() = sp.getString("keyId", "") ?: ""
    val macId: String get() = sp.getString("macId", "") ?: ""
    val macName: String get() = sp.getString("macName", "Mac") ?: "Mac"
    val serviceName: String get() = sp.getString("serviceName", "") ?: ""
    val host: String get() = sp.getString("host", "") ?: ""
    val port: Int get() = sp.getInt("port", DEFAULT_PORT)
    /** Name of the person logged in on the Mac, from its profile. Empty until first fetched. */
    val userName: String get() = sp.getString("userName", "") ?: ""
    val profileHash: String get() = sp.getString("profileHash", "") ?: ""

    /** The Mac's serial number, already masked by the Mac to its last 6 characters. */
    val serial: String get() = sp.getString("serial", "") ?: ""
    val chip: String get() = sp.getString("chip", "") ?: ""
    val memory: String get() = sp.getString("memory", "") ?: ""
    /** The Mac's hardware addresses, for the wake signal sent when it is asleep. */
    val wakeAddresses: List<String>
        get() = (sp.getString("wake", "") ?: "").split(",").filter { it.isNotEmpty() }

    /**
     * The recovery key (public half) this Mac holds for this phone; empty if the Mac holds none.
     * The Mac can go into a backup only while this is still the phone's current recovery key.
     */
    val recoveryKey: String get() = sp.getString("recoveryKey", "") ?: ""

    /**
     * Signed hand-over statements this Mac may not have seen yet, oldest first (a JSON array).
     * They come from restoring a backup: each tells the Mac to replace the keys it knows with the
     * next ones. They hold no secret, and a Mac ignores one it has already applied.
     */
    val chain: String get() = sp.getString("chain", "[]") ?: "[]"

    fun saveProfile(profile: JSONObject) {
        val edit = sp.edit()
            .putString("profileHash", Replies.text(profile, "hash", 64))
            .putString("userName", Replies.text(profile, "userName", 80))
            .putString("serial", Replies.text(profile, "serial", 40))
            .putString("chip", Replies.text(profile, "chip", 60))
            .putString("memory", Replies.text(profile, "memory", 40))
        val macName = Replies.text(profile, "macName", 80)
        if (macName.isNotEmpty()) edit.putString("macName", macName)
        Replies.wakeAddresses(profile)?.let { edit.putString("wake", it.joinToString(",")) }
        edit.apply()
    }

    fun savePairing(
        keyId: String, macId: String, macName: String, serviceName: String, host: String, port: Int,
        recoveryKey: String = "", chain: String = "[]", wake: String = "", goodSegment: String = "",
    ): Boolean = sp.edit().clear()
        .putString("keyId", keyId).putString("macId", macId).putString("macName", macName)
        .putString("serviceName", serviceName).putString("host", host).putInt("port", port)
        .putString("recoveryKey", recoveryKey).putString("chain", chain)
        .putString("wake", wake).putString("goodSegment", goodSegment).commit()

    /** The phone's Wi-Fi segment the last time the Mac answered. */
    var goodSegment: String
        get() = sp.getString("goodSegment", "") ?: ""
        set(value) { if (value != goodSegment) sp.edit().putString("goodSegment", value).apply() }

    fun saveAddress(host: String, port: Int) {
        sp.edit().putString("host", host).putInt("port", port).apply()
    }

    /** commit(), not apply(): unpairing must be on disk before the screen says it is done. */
    fun clearPairing() { sp.edit().clear().commit() }

    companion object {
        const val DEFAULT_PORT = 47600
        fun file(slot: String) = "zapkey_mac_$slot"
    }
}

/** The Mac could not be reached at all, so nothing was sent to it. The message says why, in plain words. */
class ConnectFailed(cause: Throwable) : IOException(reason(cause), cause) {
    companion object {
        fun reason(e: Throwable): String = when {
            e is SocketTimeoutException -> "no answer"
            e is UnknownHostException -> "name not found"
            e is ConnectException && e.message?.contains("ECONNREFUSED") == true -> "refused (ZapKey not running there?)"
            e is ConnectException && e.message?.contains("UNREACH") == true -> "no route to it"
            else -> e.message ?: e.javaClass.simpleName
        }
    }
}

/**
 * The phone's Wi-Fi (or Ethernet) network. Requests to the Mac are sent on it explicitly, because
 * Android's "default" network can be mobile data or a VPN even while Wi-Fi is connected.
 */
object LocalNet {
    fun find(context: Context): Network? {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        return manager.allNetworks.firstOrNull { network ->
            val caps = manager.getNetworkCapabilities(network) ?: return@firstOrNull false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        }
    }

    /** This phone's IPv4 address on that network, for the troubleshooting line. */
    fun address(context: Context): String {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = find(context) ?: return "no Wi-Fi"
        val address = manager.getLinkProperties(network)?.linkAddresses
            ?.firstOrNull { it.address is Inet4Address }?.address?.hostAddress
        return address ?: "Wi-Fi (no address yet)"
    }

    /**
     * The network segment this phone's Wi-Fi is on, such as "192.168.10.0/24"; null if unknown.
     * Remembered when the Mac answers, so a later failure can be explained as "you are on a
     * different Wi-Fi network from the one that worked" (a guest or IoT network, say).
     */
    fun segment(context: Context): String? {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = find(context) ?: return null
        val mine = manager.getLinkProperties(network)?.linkAddresses
            ?.firstOrNull { it.address is Inet4Address } ?: return null
        val own = ipv4(mine.address.hostAddress ?: return null) ?: return null
        val bits = mine.prefixLength
        if (bits <= 0 || bits > 32) return null
        val base = own and (if (bits == 32) -1 else (-1 shl (32 - bits)))
        return "${base ushr 24 and 255}.${base ushr 16 and 255}.${base ushr 8 and 255}.${base and 255}/$bits"
    }

    /** The broadcast address of this phone's Wi-Fi segment, such as 192.168.10.255. */
    fun broadcast(context: Context): InetAddress? {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = find(context) ?: return null
        val mine = manager.getLinkProperties(network)?.linkAddresses
            ?.firstOrNull { it.address is Inet4Address } ?: return null
        val own = ipv4(mine.address.hostAddress ?: return null) ?: return null
        val bits = mine.prefixLength
        if (bits <= 0 || bits >= 31) return null
        return address(own or ((-1 shl (32 - bits)).inv()))
    }

    /** `host` as an address if it is written as one (no name lookup); null for a name. */
    fun literal(host: String): InetAddress? {
        ipv4(host)?.let { return address(it) }
        if (!host.contains(':')) return null
        return try { InetAddress.getByName(host) } catch (e: Exception) { null }
    }

    private fun address(value: Int): InetAddress = InetAddress.getByAddress(
        byteArrayOf((value ushr 24).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte())
    )

    /** Parses a dotted IPv4 address without any name lookup. */
    private fun ipv4(text: String): Int? {
        val parts = text.split(".")
        if (parts.size != 4) return null
        var value = 0
        for (part in parts) {
            val number = part.toIntOrNull() ?: return null
            if (number !in 0..255) return null
            value = (value shl 8) or number
        }
        return value
    }
}

/**
 * Wakes a sleeping Mac with the standard "magic packet" (Wake-on-LAN): six 0xFF bytes followed by
 * the Mac's hardware address 16 times. It carries no secret and can only wake the Mac, never
 * unlock it. A Mac listens for it while asleep only if "Wake for network access" is on.
 */
object Waker {
    fun packet(address: String): ByteArray? {
        val parts = address.split(":")
        if (parts.size != 6) return null
        val out = ByteArray(102) { 0xFF.toByte() }
        for (repeat in 0 until 16) {
            for (i in 0 until 6) out[6 + repeat * 6 + i] = (parts[i].toIntOrNull(16) ?: return null).toByte()
        }
        return out
    }

    /**
     * Sends the signal over Wi-Fi: straight to the Mac's last known address (which also works when
     * the router puts the Mac on another segment) and as a broadcast. Returns how many were sent.
     */
    /**
     * The wake signal carries the Mac's hardware address in the clear and is a broadcast, so it is
     * sent only on Wi-Fi, and only on the network where this phone last reached the Mac.
     */
    fun allowed(context: Context, prefs: Prefs): Boolean {
        if (LocalNet.find(context) == null) return false
        val known = prefs.goodSegment
        return known.isEmpty() || LocalNet.segment(context) == known
    }

    fun send(context: Context, prefs: Prefs): Int {
        if (!allowed(context, prefs)) return 0
        val network = LocalNet.find(context) ?: return 0
        val packets = prefs.wakeAddresses.mapNotNull { packet(it) }
        if (packets.isEmpty()) return 0
        val targets = LinkedHashSet<InetAddress>()
        LocalNet.literal(prefs.host)?.let { targets.add(it) }
        LocalNet.broadcast(context)?.let { targets.add(it) }
        targets.add(InetAddress.getByAddress(byteArrayOf(-1, -1, -1, -1)))
        var sent = 0
        DatagramSocket().use { socket ->
            // No falling back to mobile data or a VPN if Wi-Fi can't be used.
            try { network.bindSocket(socket) } catch (e: Exception) { return 0 }
            socket.broadcast = true
            for (round in 0 until 3) {
                for (target in targets) for (port in intArrayOf(9, 7)) for (packet in packets) {
                    try {
                        socket.send(DatagramPacket(packet, packet.size, target, port))
                        sent++
                    } catch (e: Exception) { /* that route isn't available; the others may be */ }
                }
                if (round < 2) Thread.sleep(250)
            }
        }
        return sent
    }
}

object MacClient {
    const val MAX_REPLY_BYTES = 64 * 1024
    /** The profile carries two pictures, so it gets its own, larger limit. */
    const val MAX_PROFILE_REPLY_BYTES = 6 * 1024 * 1024

    /**
     * One JSON line out, one JSON line back, always on `network` (the phone's Wi-Fi): there is no
     * falling back to mobile data or a VPN. A reply longer than `maxReplyBytes` is refused.
     */
    fun send(
        host: String, port: Int, request: JSONObject, readTimeoutMs: Int, network: Network,
        maxReplyBytes: Int = MAX_REPLY_BYTES,
    ): JSONObject {
        Socket().use { socket ->
            try {
                network.bindSocket(socket)
                socket.connect(InetSocketAddress(network.getByName(host), port), 2500)
            } catch (e: Exception) {
                throw ConnectFailed(e)
            }
            socket.soTimeout = readTimeoutMs
            socket.getOutputStream().apply {
                write((request.toString() + "\n").toByteArray(Charsets.UTF_8))
                flush()
            }
            return JSONObject(readLine(socket.getInputStream(), maxReplyBytes))
        }
    }

    /** Reads up to the first newline, giving up as soon as the line is longer than `limit`. */
    fun readLine(input: InputStream, limit: Int): String {
        val line = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            val newline = (0 until count).firstOrNull { buffer[it] == '\n'.code.toByte() }
            line.write(buffer, 0, newline ?: count)
            if (line.size() > limit) throw IOException("The Mac's reply was too long")
            if (newline != null) return line.toString("UTF-8")
        }
        if (line.size() == 0) throw IOException("The Mac closed the connection")
        return line.toString("UTF-8")
    }
}

/** Finds the Mac app on the local network (Bonjour / mDNS service "_zapkey._tcp"). */
object Discovery {
    const val SERVICE_TYPE = "_zapkey._tcp"

    data class Found(val name: String, val host: String, val port: Int)

    fun resolve(nsd: NsdManager, info: NsdServiceInfo, callback: (Found?) -> Unit) {
        try {
            @Suppress("DEPRECATION")
            nsd.resolveService(info, object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = callback(null)
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    // Prefer the IPv4 address: it stays the same, while a Mac's IPv6 addresses rotate.
                    val all = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        serviceInfo.hostAddresses
                    } else {
                        @Suppress("DEPRECATION")
                        listOfNotNull(serviceInfo.host)
                    }
                    val address = (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
                    callback(if (address == null) null else Found(serviceInfo.serviceName, address, serviceInfo.port))
                }
            })
        } catch (e: Exception) {
            callback(null)
        }
    }

    /** Blocking lookup of a previously paired Mac by its Bonjour name. Call off the main thread. */
    fun find(context: Context, serviceName: String, timeoutMs: Long): Found? {
        if (serviceName.isEmpty()) return null
        val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
        val done = CountDownLatch(1)
        var result: Found? = null
        var resolving = false
        val listener = object : NsdManager.DiscoveryListener {
            override fun onServiceFound(info: NsdServiceInfo) {
                // The exact name, or that name with the " (2)" Bonjour appends after a conflict;
                // not just anything that starts the same way.
                val found = info.serviceName
                if (found != serviceName && !Regex(Regex.escape(serviceName) + " \\(\\d+\\)").matches(found)) return
                synchronized(done) { if (resolving) return; resolving = true }
                resolve(nsd, info) { found ->
                    if (found != null) { result = found; done.countDown() } else synchronized(done) { resolving = false }
                }
            }
            override fun onServiceLost(info: NsdServiceInfo) {}
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) = done.countDown()
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        try {
            nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (e: Exception) {
            return null
        }
        done.await(timeoutMs, TimeUnit.MILLISECONDS)
        try { nsd.stopServiceDiscovery(listener) } catch (e: Exception) { /* already stopped */ }
        return result
    }
}

/** The Mac's wallpaper and account picture, kept on the phone so the screen looks right instantly. */
class ProfileStore(context: Context, slot: String) {
    // The first Mac keeps the file names it had before the app could hold several Macs.
    private val suffix = if (slot == Macs.ORIGINAL) "" else "_$slot"
    private val wallpaperFile = File(context.filesDir, "wallpaper$suffix.jpg")
    private val avatarFile = File(context.filesDir, "avatar$suffix.jpg")
    private val all get() = listOf(wallpaperFile, avatarFile).flatMap { listOf(it, File(it.path + ".tmp")) }

    fun save(profile: JSONObject) {
        write(wallpaperFile, profile.optString("wallpaper"))
        write(avatarFile, profile.optString("avatar"))
    }

    /** Replaces the picture only if the new one is a sound image of a sensible size. */
    private fun write(file: File, base64: String) {
        if (base64.isEmpty()) { file.delete(); return }
        if (base64.length > MAX_IMAGE_BYTES * 4 / 3 + 8) return
        val bytes = try { Base64.getDecoder().decode(base64) } catch (e: IllegalArgumentException) { return }
        val temp = File(file.path + ".tmp")
        temp.writeBytes(bytes)
        if (!sound(temp) || !temp.renameTo(file)) temp.delete()
    }

    private fun sound(file: File): Boolean {
        if (!file.exists() || file.length() > MAX_IMAGE_BYTES) return false
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.path, bounds)
        return bounds.outWidth in 1..MAX_IMAGE_SIDE && bounds.outHeight in 1..MAX_IMAGE_SIDE
    }

    private fun load(file: File): Bitmap? =
        if (sound(file)) try { BitmapFactory.decodeFile(file.path) } catch (e: OutOfMemoryError) { null } else null

    val hasWallpaper: Boolean get() = wallpaperFile.exists()
    fun wallpaper(): Bitmap? = load(wallpaperFile)
    fun avatar(): Bitmap? = load(avatarFile)

    /** Deletes the pictures and any half-written copy. True when nothing is left. */
    fun clear(): Boolean {
        all.forEach { it.delete() }
        return all.none { it.exists() }
    }

    companion object {
        /** Held while a profile is stored and while unpairing clears it, so the two can't interleave. */
        val LOCK = Any()
        const val MAX_IMAGE_BYTES = 4 * 1024 * 1024
        const val MAX_IMAGE_SIDE = 4096
    }
}

/** Talks to the paired Mac; if its address changed, looks it up again and retries once. */
class MacLink(private val context: Context, private val prefs: Prefs) {

    /** Why the last attempt to reach the Mac failed, in plain words; empty after a success. */
    @Volatile
    var lastFailure: String = ""
        private set

    fun request(
        request: JSONObject, readTimeoutMs: Int = 8000, rediscover: Boolean = true,
        maxReplyBytes: Int = MacClient.MAX_REPLY_BYTES,
    ): JSONObject {
        val network = LocalNet.find(context) ?: throw ConnectFailed(IOException("this phone is not on Wi-Fi"))
        try {
            val reply = MacClient.send(prefs.host, prefs.port, request, readTimeoutMs, network, maxReplyBytes)
            lastFailure = ""
            return reply
        } catch (e: ConnectFailed) {
            lastFailure = "${prefs.host}:${prefs.port} gave ${e.message}"
            if (!rediscover) throw e
            // The Mac's address may have changed: look it up again by its Bonjour name.
            val found = Discovery.find(context, prefs.serviceName, 4000)
            if (found == null) {
                if (prefs.serviceName.isNotEmpty()) lastFailure += "; search by name found nothing"
                throw e
            }
            try {
                val reply = MacClient.send(found.host, found.port, request, readTimeoutMs, network, maxReplyBytes)
                // Remember the new address only once whatever is there has accepted this phone.
                if (reply.optBoolean("ok")) prefs.saveAddress(found.host, found.port)
                lastFailure = ""
                return reply
            } catch (again: ConnectFailed) {
                lastFailure = "${found.host}:${found.port} gave ${again.message}"
                throw again
            }
        } catch (e: IOException) {
            lastFailure = "${prefs.host}:${prefs.port} connected but sent no reply"
            throw e
        }
    }

    fun hello(): JSONObject = request(JSONObject().put("op", "hello").put("keyId", prefs.keyId))

    /** True if this Mac was restored from a backup and may not have been told yet. */
    val hasRestoreToFinish: Boolean get() = prefs.chain.length > 2

    /**
     * Finishes a restore from backup: sends the Mac the signed hand-over statements, oldest first.
     * A Mac answers "not paired" to one it has already applied, which is fine. True if it accepted any.
     */
    fun finishRestore(): Boolean {
        val chain = try { org.json.JSONArray(prefs.chain) } catch (e: Exception) { return false }
        var accepted = false
        for (i in 0 until minOf(chain.length(), BackupData.MAX_CHAIN)) {
            val statement = chain.optJSONObject(i) ?: continue
            val request = JSONObject(statement.toString()).put("op", "restore")
                .put("name", Build.MODEL ?: "Android phone")
            if (request(request, readTimeoutMs = 8000, rediscover = false).optBoolean("ok")) accepted = true
        }
        return accepted
    }

    /** Cheap "are you there, are you locked" check, used for polling. */
    fun status(rediscover: Boolean): JSONObject =
        request(JSONObject().put("op", "status").put("keyId", prefs.keyId), 4000, rediscover)

    /** Fetches and decrypts the Mac's profile (wallpaper, account picture, names). Null if refused. */
    fun fetchProfile(): JSONObject? {
        val hello = hello()
        if (!hello.optBoolean("ok")) return null
        val nonce = Replies.challenge(hello, prefs.macId) ?: return null
        val oneTime = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val oneTimeB64 = Proto.b64(oneTime.public.encoded)
        val signature = Keys.deviceSign(prefs.slot, Proto.profileMessage(prefs.macId, nonce, oneTimeB64))
        val reply = request(
            JSONObject().put("op", "profile").put("keyId", prefs.keyId).put("nonce", nonce)
                .put("ephKey", oneTimeB64).put("sig", Proto.b64(signature)),
            readTimeoutMs = 15000, maxReplyBytes = MacClient.MAX_PROFILE_REPLY_BYTES,
        )
        if (!reply.optBoolean("ok")) return null
        val decoder = Base64.getDecoder()
        val plain = Proto.openProfile(
            decoder.decode(reply.optString("data")), decoder.decode(reply.optString("macKey")), oneTime.private, nonce,
        )
        return JSONObject(String(plain, Charsets.UTF_8)).put("hash", Replies.text(reply, "hash", 64))
    }

    fun act(action: String, nonce: String, signature: ByteArray): JSONObject =
        request(
            JSONObject().put("op", "act").put("keyId", prefs.keyId).put("action", action)
                .put("nonce", nonce).put("sig", Proto.b64(signature)),
            readTimeoutMs = 20000,
        )
}
