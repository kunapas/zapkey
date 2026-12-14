package com.zapkey.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

// Backing up the paired Macs.
//
// The keys that unlock a Mac are made inside the Android Keystore and can't be copied out, so a
// backup can't contain them, and shouldn't: a copy of an unlock key would work for ever, unseen.
// What is backed up instead is one extra key, the recovery key. Each Mac is given its public half
// at pairing (if the Mac's owner agrees). On a new phone, the private half signs a statement for
// each Mac: "replace the keys you know for this phone with these new ones". The new keys are made
// in the new phone's Keystore. When a Mac accepts the statement the old phone stops working with
// it, the Mac tells its owner, and the recovery key itself is replaced, so a backup works once.
//
// On this phone the recovery key's private half is stored encrypted under a Keystore key that
// needs a biometric match for every use; in the backup file it is encrypted under the password.

/** The file's contents could not be used; `message` says why in plain words. */
class BadBackup(message: String) : Exception(message)

/**
 * The backup file: a short text header and the data, encrypted with AES-256-GCM under a key
 * stretched from the password with PBKDF2-HMAC-SHA256. The header is authenticated too, so
 * nothing in the file can be changed without the password.
 */
object BackupFile {
    private const val MAGIC = "ZAPKEY-BACKUP 1"
    private const val KDF = "PBKDF2-HMAC-SHA256"
    const val ITERATIONS = 600_000
    const val MIN_PASSWORD = 12
    const val MAX_BYTES = 1 shl 20
    const val EXTENSION = "zapkey"

    /** Why this password won't do, or null if it will. */
    fun passwordProblem(password: CharArray): String? = when {
        password.size < MIN_PASSWORD -> "Use at least $MIN_PASSWORD characters."
        password.toSet().size < 6 -> "Too repetitive. Use more different characters."
        else -> null
    }

    /** 24 random characters in groups of four: about 120 bits, far beyond guessing. */
    fun suggestPassword(): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   // no I, O, 0 or 1 to misread
        val random = SecureRandom()
        return (0 until 6).joinToString("-") { (0 until 4).map { alphabet[random.nextInt(alphabet.length)] }.joinToString("") }
    }

    fun seal(plain: ByteArray, password: CharArray, iterations: Int = ITERATIONS): ByteArray {
        val random = SecureRandom()
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val header = header(iterations, salt, nonce)
        val key = key(password, salt, iterations)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(header.toByteArray(Charsets.UTF_8))
        key.fill(0)
        return (header + "data " + b64(cipher.doFinal(plain)) + "\n").toByteArray(Charsets.UTF_8)
    }

    @Throws(BadBackup::class)
    fun open(file: ByteArray, password: CharArray): ByteArray {
        if (file.size > MAX_BYTES) throw BadBackup("That file is too large to be a ZapKey backup.")
        val lines = String(file, Charsets.UTF_8).split("\n")
        if (lines.size < 6 || lines[0] != MAGIC) throw BadBackup("That is not a ZapKey backup file.")
        val iterations = field(lines[2], "iterations").toIntOrNull()
        if (field(lines[1], "kdf") != KDF || iterations == null || iterations !in 100_000..5_000_000) {
            throw BadBackup("This backup was made by a version of ZapKey this one can't read.")
        }
        val salt = bytes(field(lines[3], "salt"))
        val nonce = bytes(field(lines[4], "nonce"))
        val data = bytes(field(lines[5], "data"))
        if (salt.size != 16 || nonce.size != 12 || data.size < 16) throw BadBackup("The backup file is damaged.")
        val key = key(password, salt, iterations)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(header(iterations, salt, nonce).toByteArray(Charsets.UTF_8))
            return cipher.doFinal(data)
        } catch (e: AEADBadTagException) {
            throw BadBackup("Wrong password, or the backup file is damaged.")
        } finally {
            key.fill(0)
        }
    }

    /** True if the bytes begin like a backup file, to turn away a wrong file before asking for a password. */
    fun looksLikeBackup(file: ByteArray): Boolean =
        file.size in MAGIC.length..MAX_BYTES && String(file, 0, MAGIC.length, Charsets.UTF_8) == MAGIC

    private fun header(iterations: Int, salt: ByteArray, nonce: ByteArray) =
        "$MAGIC\nkdf $KDF\niterations $iterations\nsalt ${b64(salt)}\nnonce ${b64(nonce)}\n"

    private fun field(line: String, name: String): String =
        if (line.startsWith("$name ")) line.substring(name.length + 1).trim() else throw BadBackup("The backup file is damaged.")

    private fun bytes(text: String): ByteArray =
        try { Base64.getDecoder().decode(text) } catch (e: IllegalArgumentException) { throw BadBackup("The backup file is damaged.") }

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    private fun key(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, 256)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}

/** A P-256 key held in memory (not in the Keystore): the recovery key while it is being made or used. */
object SoftKey {
    /** A new key pair as (private PKCS#8, public X.509). */
    fun generate(): Pair<ByteArray, ByteArray> {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        return pair.private.encoded to pair.public.encoded
    }

    fun sign(pkcs8: ByteArray, message: String): ByteArray {
        val key: PrivateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(message.toByteArray(Charsets.UTF_8))
            sign()
        }
    }

    fun verify(x509: ByteArray, message: String, signature: ByteArray): Boolean = try {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(x509))
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(message.toByteArray(Charsets.UTF_8))
            verify(signature)
        }
    } catch (e: Exception) {
        false
    }
}

/**
 * This phone's recovery key. Its private half is kept encrypted under an RSA key in the Android
 * Keystore that can decrypt only right after a biometric match, so making a backup always takes
 * a fingerprint, whatever else has access to the phone.
 */
object Recovery {
    private const val STORE = "AndroidKeyStore"
    private const val WRAP = "zapkey_backup_wrap"
    private const val RSA = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private const val RSA_BYTES = 256
    // Stated on both sides: the Keystore uses SHA-1 inside MGF1 unless told otherwise.
    private val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    /** A cipher that BiometricPrompt must approve before it will unwrap the recovery key. */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun unwrapCipher(): Cipher {
        val key = KeyStore.getInstance(STORE).apply { load(null) }.getKey(WRAP, null)
            ?: throw KeyPermanentlyInvalidatedException("The backup key is missing")
        return Cipher.getInstance(RSA).apply { init(Cipher.DECRYPT_MODE, key, OAEP) }
    }

    private fun usable(): Boolean = try { unwrapCipher(); true } catch (e: Exception) { false }

    /**
     * The public half of the recovery key (base64), creating the key the first time. If the
     * fingerprints on the phone changed, the Keystore key protecting it is dead and a new recovery
     * key is made; Macs paired under the old one have to be paired again to be backed up.
     */
    @Synchronized
    fun ensure(context: Context): String {
        val settings = AppSettings(context)
        if (settings.recoveryPublic.isNotEmpty() && settings.recoveryWrapped.isNotEmpty() && usable()) {
            return settings.recoveryPublic
        }
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        if (store.containsAlias(WRAP)) store.deleteEntry(WRAP)
        val spec = KeyGenParameterSpec.Builder(WRAP, KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(RSA_BYTES * 8)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            spec.setUserAuthenticationValidityDurationSeconds(-1)
        }
        val wrapPublic = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, STORE)
            .apply { initialize(spec.build()) }.generateKeyPair().public

        val (private, public) = SoftKey.generate()
        try {
            val publicB64 = Base64.getEncoder().encodeToString(public)
            settings.saveRecovery(publicB64, Base64.getEncoder().encodeToString(wrap(private, wrapPublic.encoded)))
            return publicB64
        } finally {
            private.fill(0)
        }
    }

    /**
     * Encrypts to the Keystore key's public half. Done with a copy of that public key outside the
     * Keystore, which needs no fingerprint: only reading it back does. RSA wraps a one-time AES key
     * and AES-GCM carries the data: wrapped key || 12-byte nonce || ciphertext.
     */
    private fun wrap(secret: ByteArray, wrapPublicX509: ByteArray): ByteArray {
        val random = SecureRandom()
        val aes = ByteArray(32).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        try {
            val public = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(wrapPublicX509))
            val wrapped = Cipher.getInstance(RSA).run { init(Cipher.ENCRYPT_MODE, public, OAEP); doFinal(aes) }
            val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, nonce))
                doFinal(secret)
            }
            return wrapped + nonce + sealed
        } finally {
            aes.fill(0)
        }
    }

    /** The recovery key's private half (PKCS#8). `approved` is the cipher BiometricPrompt handed back. */
    fun unwrap(approved: Cipher, wrappedB64: String): ByteArray {
        val all = Base64.getDecoder().decode(wrappedB64)
        if (all.size < RSA_BYTES + 12 + 16) throw IllegalStateException("The stored recovery key is damaged")
        val aes = approved.doFinal(all, 0, RSA_BYTES)
        try {
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, all, RSA_BYTES, 12))
                doFinal(all, RSA_BYTES + 12, all.size - RSA_BYTES - 12)
            }
        } finally {
            aes.fill(0)
        }
    }
}

/** One Mac as a backup describes it. */
class BackedUpMac(
    val keyId: String, val macId: String, val macName: String, val serviceName: String,
    val host: String, val port: Int, val wake: String, val segment: String, val chain: JSONArray,
)

/** What goes inside the encrypted file, and how a backup is turned back into paired Macs. */
object BackupData {
    /** Hand-over statements kept per Mac. Each restore adds one; older ones have long been applied. */
    const val MAX_CHAIN = 4
    private val KEY_ID = Regex("^[0-9A-F]{16}$")
    private val HARDWARE_ADDRESS = Regex("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

    /** The Macs that can go into a backup now: those holding this phone's current recovery key. */
    fun eligible(context: Context): List<Prefs> {
        val current = AppSettings(context).recoveryPublic
        return Macs.all(context).filter { current.isNotEmpty() && it.recoveryKey == current }
    }

    fun build(macs: List<Prefs>, recoveryPkcs8: ByteArray, recoveryPublic: String): ByteArray {
        val list = JSONArray()
        for (mac in macs) {
            list.put(
                JSONObject().put("keyId", mac.keyId).put("macId", mac.macId).put("macName", mac.macName)
                    .put("serviceName", mac.serviceName).put("host", mac.host).put("port", mac.port)
                    .put("wake", mac.wakeAddresses.joinToString(",")).put("segment", mac.goodSegment)
                    .put("chain", try { JSONArray(mac.chain) } catch (e: Exception) { JSONArray() }),
            )
        }
        return JSONObject().put("v", 1).put("phone", Build.MODEL ?: "Android phone")
            .put("recoveryKey", Base64.getEncoder().encodeToString(recoveryPkcs8))
            .put("recoveryPublic", recoveryPublic).put("macs", list)
            .toString().toByteArray(Charsets.UTF_8)
    }

    /** The backup's Macs and its recovery key (PKCS#8). Everything is checked before it is used. */
    @Throws(BadBackup::class)
    fun parse(plain: ByteArray): Pair<List<BackedUpMac>, ByteArray> {
        try {
            val root = JSONObject(String(plain, Charsets.UTF_8))
            if (root.optInt("v") != 1) throw BadBackup("This backup was made by a version of ZapKey this one can't read.")
            val recovery = Base64.getDecoder().decode(root.getString("recoveryKey"))
            val list = root.getJSONArray("macs")
            val macs = ArrayList<BackedUpMac>()
            for (i in 0 until minOf(list.length(), Macs.MAX)) {
                val mac = list.getJSONObject(i)
                val keyId = mac.getString("keyId")
                val macId = mac.getString("macId")
                val port = mac.optInt("port", Prefs.DEFAULT_PORT)
                if (!KEY_ID.matches(keyId) || macId.isEmpty() || macId.length > 64 || macId.contains('|') || port !in 1..65535) continue
                val chainIn = mac.optJSONArray("chain") ?: JSONArray()
                val chain = JSONArray()
                for (j in maxOf(0, chainIn.length() - (MAX_CHAIN - 1)) until chainIn.length()) {
                    statement(chainIn.optJSONObject(j))?.let { chain.put(it) }
                }
                macs.add(
                    BackedUpMac(
                        keyId, macId, clean(mac.optString("macName"), 80).ifEmpty { "Mac" },
                        clean(mac.optString("serviceName"), 120), clean(mac.optString("host"), 255), port,
                        mac.optString("wake").split(",").filter { HARDWARE_ADDRESS.matches(it) }.take(8).joinToString(","),
                        clean(mac.optString("segment"), 24), chain,
                    ),
                )
            }
            if (macs.isEmpty()) throw BadBackup("This backup has no Macs in it.")
            return macs to recovery
        } catch (e: BadBackup) {
            throw e
        } catch (e: Exception) {
            throw BadBackup("The backup file is damaged.")
        }
    }

    private fun clean(text: String, limit: Int) = text.filter { !it.isISOControl() }.take(limit)

    /** A hand-over statement with exactly the expected fields, or null. */
    private fun statement(from: JSONObject?): JSONObject? {
        from ?: return null
        val out = JSONObject()
        for (name in listOf("keyId", "authKey", "deviceKey", "recoveryKey", "sig")) {
            val value = from.optString(name)
            if (value.isEmpty() || value.length > 400) return null
            out.put(name, value)
        }
        return out
    }

    /**
     * Makes this phone the holder of one backed-up Mac: new keys in this phone's Keystore, and a
     * statement signed with the backup's recovery key telling the Mac to switch to them. The Mac
     * itself is told the next time the phone reaches it (MacLink.finishRestore). Returns the slot.
     */
    fun restore(context: Context, mac: BackedUpMac, recoveryPkcs8: ByteArray): String {
        val slot = Macs.newSlot()
        try {
            val (auth, device) = Keys.generate(slot)
            val authB64 = Proto.b64(auth)
            val deviceB64 = Proto.b64(device)
            val newRecovery = Recovery.ensure(context)
            val message = Proto.restoreMessage(mac.macId, mac.keyId, authB64, deviceB64, newRecovery)
            val chain = JSONArray(mac.chain.toString()).put(
                JSONObject().put("keyId", mac.keyId).put("authKey", authB64).put("deviceKey", deviceB64)
                    .put("recoveryKey", newRecovery).put("sig", Proto.b64(SoftKey.sign(recoveryPkcs8, message))),
            )
            val saved = Prefs(context, slot).savePairing(
                Proto.keyId(auth, device), mac.macId, mac.macName, mac.serviceName, mac.host, mac.port,
                recoveryKey = newRecovery, chain = chain.toString(), wake = mac.wake, goodSegment = mac.segment,
            )
            if (!saved) throw IllegalStateException("Couldn't save the pairing")
            // A pairing with the same Mac already on this phone is replaced by the restored one.
            Macs.all(context).filter { it.macId == mac.macId && it.slot != slot }.forEach { Macs.forget(context, it.slot) }
            Macs.add(context, slot, openOnIt = false)
            return slot
        } catch (e: Exception) {
            try { Keys.delete(slot) } catch (ignored: Exception) { /* nothing was made */ }
            Prefs(context, slot).clearPairing()
            throw e
        }
    }
}
