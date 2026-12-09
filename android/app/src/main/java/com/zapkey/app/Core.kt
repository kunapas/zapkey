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
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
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
 * Two P-256 keys that never leave the phone's secure hardware:
 *  - AUTH   can sign only right after a fingerprint match (one signature per match). Used to unlock.
 *  - DEVICE signs without a prompt. Used to lock.
 */
object Keys {
    private const val STORE = "AndroidKeyStore"
    private const val AUTH = "zapkey_auth"
    private const val DEVICE = "zapkey_device"

    /** Creates fresh keys and returns their public halves (X.509 DER) as auth to device. */
    fun generate(): Pair<ByteArray, ByteArray> {
        delete()
        return create(AUTH, biometric = true).encoded to create(DEVICE, biometric = false).encoded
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

    fun delete() {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        for (alias in listOf(AUTH, DEVICE)) if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    private fun privateKey(alias: String): PrivateKey {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        return store.getKey(alias, null) as? PrivateKey
            ?: throw KeyPermanentlyInvalidatedException("Key $alias is missing")
    }

    /** A signature object that only works after BiometricPrompt approves it. */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun authSignature(): Signature =
        Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey(AUTH)) }

    fun deviceSign(message: String): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey(DEVICE))
            update(message.toByteArray(Charsets.UTF_8))
            sign()
        }
}

class Prefs(context: Context) {
    private val sp = context.getSharedPreferences("zapkey", Context.MODE_PRIVATE)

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

    fun saveProfile(profile: JSONObject) {
        val edit = sp.edit()
            .putString("profileHash", profile.optString("hash"))
            .putString("userName", profile.optString("userName"))
            .putString("serial", profile.optString("serial"))
            .putString("chip", profile.optString("chip"))
            .putString("memory", profile.optString("memory"))
        val macName = profile.optString("macName")
        if (macName.isNotEmpty()) edit.putString("macName", macName)
        profile.optJSONArray("wake")?.let { wake ->
            edit.putString("wake", (0 until wake.length()).joinToString(",") { wake.optString(it) })
        }
        edit.apply()
    }

    var autoPrompt: Boolean
        get() = sp.getBoolean("autoPrompt", true)
        set(value) = sp.edit().putBoolean("autoPrompt", value).apply()

    fun savePairing(keyId: String, macId: String, macName: String, serviceName: String, host: String, port: Int) {
        sp.edit().putString("keyId", keyId).putString("macId", macId).putString("macName", macName)
            .putString("serviceName", serviceName).putString("host", host).putInt("port", port).apply()
    }

    /** The phone's Wi-Fi segment the last time the Mac answered. */
    var goodSegment: String
        get() = sp.getString("goodSegment", "") ?: ""
        set(value) { if (value != goodSegment) sp.edit().putString("goodSegment", value).apply() }

    fun saveAddress(host: String, port: Int) {
        sp.edit().putString("host", host).putInt("port", port).apply()
    }

    fun clearPairing() {
        val auto = autoPrompt
        sp.edit().clear().putBoolean("autoPrompt", auto).apply()
    }

    companion object {
        const val DEFAULT_PORT = 47600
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
    fun send(context: Context, prefs: Prefs): Int {
        val packets = prefs.wakeAddresses.mapNotNull { packet(it) }
        if (packets.isEmpty()) return 0
        val targets = LinkedHashSet<InetAddress>()
        LocalNet.literal(prefs.host)?.let { targets.add(it) }
        LocalNet.broadcast(context)?.let { targets.add(it) }
        targets.add(InetAddress.getByAddress(byteArrayOf(-1, -1, -1, -1)))
        var sent = 0
        DatagramSocket().use { socket ->
            try { LocalNet.find(context)?.bindSocket(socket) } catch (e: Exception) { /* use the default route */ }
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
    /** One JSON line out, one JSON line back. `network`, when given, is the network to send it on. */
    fun send(host: String, port: Int, request: JSONObject, readTimeoutMs: Int, network: Network? = null): JSONObject {
        Socket().use { socket ->
            try {
                network?.bindSocket(socket)
                val address = network?.getByName(host) ?: InetAddress.getByName(host)
                socket.connect(InetSocketAddress(address, port), 2500)
            } catch (e: Exception) {
                throw ConnectFailed(e)
            }
            socket.soTimeout = readTimeoutMs
            socket.getOutputStream().apply {
                write((request.toString() + "\n").toByteArray(Charsets.UTF_8))
                flush()
            }
            val line = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8)).readLine()
                ?: throw IOException("The Mac closed the connection")
            return JSONObject(line)
        }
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
                // Bonjour may append " (2)" to the name after a conflict.
                if (!info.serviceName.startsWith(serviceName)) return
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
class ProfileStore(context: Context) {
    private val wallpaperFile = File(context.filesDir, "wallpaper.jpg")
    private val avatarFile = File(context.filesDir, "avatar.jpg")

    fun save(profile: JSONObject) {
        write(wallpaperFile, profile.optString("wallpaper"))
        write(avatarFile, profile.optString("avatar"))
    }

    private fun write(file: File, base64: String) {
        if (base64.isEmpty()) { file.delete(); return }
        val temp = File(file.path + ".tmp")
        temp.writeBytes(Base64.getDecoder().decode(base64))
        temp.renameTo(file)
    }

    val hasWallpaper: Boolean get() = wallpaperFile.exists()
    fun wallpaper(): Bitmap? = if (wallpaperFile.exists()) BitmapFactory.decodeFile(wallpaperFile.path) else null
    fun avatar(): Bitmap? = if (avatarFile.exists()) BitmapFactory.decodeFile(avatarFile.path) else null

    fun clear() {
        wallpaperFile.delete()
        avatarFile.delete()
    }
}

/** Talks to the paired Mac; if its address changed, looks it up again and retries once. */
class MacLink(private val context: Context, private val prefs: Prefs) {

    /** Why the last attempt to reach the Mac failed, in plain words; empty after a success. */
    @Volatile
    var lastFailure: String = ""
        private set

    fun request(request: JSONObject, readTimeoutMs: Int = 8000, rediscover: Boolean = true): JSONObject {
        val network = LocalNet.find(context)
        try {
            val reply = MacClient.send(prefs.host, prefs.port, request, readTimeoutMs, network)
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
            prefs.saveAddress(found.host, found.port)
            try {
                val reply = MacClient.send(found.host, found.port, request, readTimeoutMs, network)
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

    /** Cheap "are you there, are you locked" check, used for polling. */
    fun status(rediscover: Boolean): JSONObject =
        request(JSONObject().put("op", "status").put("keyId", prefs.keyId), 4000, rediscover)

    /** Fetches and decrypts the Mac's profile (wallpaper, account picture, names). Null if refused. */
    fun fetchProfile(): JSONObject? {
        val hello = hello()
        if (!hello.optBoolean("ok")) return null
        val nonce = hello.getString("nonce")
        val oneTime = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val oneTimeB64 = Proto.b64(oneTime.public.encoded)
        val signature = Keys.deviceSign(Proto.profileMessage(hello.getString("macId"), nonce, oneTimeB64))
        val reply = request(
            JSONObject().put("op", "profile").put("keyId", prefs.keyId).put("nonce", nonce)
                .put("ephKey", oneTimeB64).put("sig", Proto.b64(signature)),
            readTimeoutMs = 15000,
        )
        if (!reply.optBoolean("ok")) return null
        val decoder = Base64.getDecoder()
        val plain = Proto.openProfile(
            decoder.decode(reply.getString("data")), decoder.decode(reply.getString("macKey")), oneTime.private, nonce,
        )
        return JSONObject(String(plain, Charsets.UTF_8)).put("hash", reply.optString("hash"))
    }

    fun act(action: String, nonce: String, signature: ByteArray): JSONObject =
        request(
            JSONObject().put("op", "act").put("keyId", prefs.keyId).put("action", action)
                .put("nonce", nonce).put("sig", Proto.b64(signature)),
            readTimeoutMs = 20000,
        )
}
