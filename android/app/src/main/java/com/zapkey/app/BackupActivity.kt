package com.zapkey.app

import android.net.Uri
import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.text.InputType
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import java.io.ByteArrayOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Makes and restores the encrypted backup of the paired Macs (see Backup.kt for what is in it).
 * The file goes wherever the phone's file picker can save: this phone, Google Drive, or any other
 * storage app. ZapKey itself never talks to a cloud service and needs no account.
 */
class BackupActivity : AppCompatActivity() {

    private val work = Executors.newSingleThreadExecutor()
    private lateinit var included: TextView
    private lateinit var status: TextView
    private lateinit var createButton: MaterialButton
    private lateinit var restoreButton: MaterialButton

    /** The finished, encrypted backup, held only until the file picker returns. */
    private var sealed: ByteArray? = null
    private var sealedCount = 0

    private val saveFile = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = sealed
        sealed = null
        if (uri != null && bytes != null) write(uri, bytes) else say("No backup was saved.")
    }

    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) read(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Passwords are typed here: keep the screen out of screenshots and the recent-apps view.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_backup)
        findViewById<MaterialToolbar>(R.id.toolbar).apply {
            setNavigationIcon(androidx.appcompat.R.drawable.abc_ic_ab_back_material)
            setNavigationOnClickListener { finish() }
        }
        included = findViewById(R.id.included)
        status = findViewById(R.id.backupStatus)
        createButton = findViewById(R.id.createButton)
        restoreButton = findViewById(R.id.restoreButton)
        createButton.setOnClickListener { startBackup() }
        restoreButton.setOnClickListener { pickFile.launch(arrayOf("*/*")) }
        Macs.migrate(this)
        describeMacs()
    }

    override fun onDestroy() {
        super.onDestroy()
        sealed?.fill(0)
        work.shutdownNow()
    }

    private fun say(text: String) = runOnUiThread { if (!isFinishing && !isDestroyed) status.text = text }

    private fun setBusy(busy: Boolean) = runOnUiThread {
        createButton.isEnabled = !busy
        restoreButton.isEnabled = !busy
    }

    /** Says which Macs a backup made now would hold, and why any are left out. */
    private fun describeMacs() {
        val all = Macs.all(this)
        val ready = BackupData.eligible(this)
        val left = all.filter { mac -> ready.none { it.slot == mac.slot } }
        included.text = when {
            all.isEmpty() -> "No Macs are paired with this phone yet."
            else -> buildString {
                if (ready.isNotEmpty()) append("A backup made now will include:\n" + ready.joinToString("\n") { "  •  ${it.macName}" })
                if (left.isNotEmpty()) {
                    if (isNotEmpty()) append("\n\n")
                    append("Not included:\n" + left.joinToString("\n") { "  •  ${it.macName}" } +
                        "\n\nThese were paired before backups existed, were paired with restore switched off on the Mac, " +
                        "or the fingerprints on this phone changed since. To include one, update ZapKey on that Mac, " +
                        "then unpair it here and pair it again.")
                }
            }
        }
        createButton.isEnabled = ready.isNotEmpty()
    }

    // region Creating a backup

    private fun startBackup() {
        if (BackupData.eligible(this).isEmpty()) { describeMacs(); return }
        askNewPassword { password -> unlockRecoveryKey(password) }
    }

    /** The fingerprint step: the Keystore won't hand over the recovery key without it. */
    private fun unlockRecoveryKey(password: CharArray) {
        val cipher = try {
            Recovery.unwrapCipher()
        } catch (e: KeyPermanentlyInvalidatedException) {
            password.fill('\u0000')
            say("The fingerprints on this phone changed since your Macs were paired, so the key that protects backups was erased. " +
                "Restore your last backup, or unpair and pair your Macs again.")
            return
        } catch (e: Exception) {
            password.fill('\u0000')
            say("Couldn't use the phone's key: ${e.message}")
            return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val approved = result.cryptoObject?.cipher
                    if (approved == null) { password.fill('\u0000'); say("Couldn't use the phone's key."); return }
                    buildBackup(approved, password)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    password.fill('\u0000')
                    val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED
                    say(if (cancelled) "No backup was made." else errString.toString())
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Back up your paired Macs")
            .setSubtitle("Confirm it's you")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun buildBackup(approved: javax.crypto.Cipher, password: CharArray) {
        setBusy(true)
        say("Encrypting…")
        val settings = AppSettings(this)
        val macs = BackupData.eligible(this)
        work.execute {
            var recovery: ByteArray? = null
            var plain: ByteArray? = null
            try {
                recovery = Recovery.unwrap(approved, settings.recoveryWrapped)
                plain = BackupData.build(macs, recovery, settings.recoveryPublic)
                val bytes = BackupFile.seal(plain, password)
                // Read it back with the same password before offering to save it: a backup that
                // can't be opened is worse than none.
                BackupFile.open(bytes, password).fill(0)
                val name = "ZapKey-backup-" + SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date()) + "." + BackupFile.EXTENSION
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    sealed = bytes
                    sealedCount = macs.size
                    say("Choose where to save the backup.")
                    try { saveFile.launch(name) } catch (e: Exception) { sealed = null; say("No app on this phone can save a file.") }
                }
            } catch (e: Exception) {
                say("Couldn't make the backup: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                recovery?.fill(0)
                plain?.fill(0)
                password.fill('\u0000')
                setBusy(false)
            }
        }
    }

    private fun write(uri: Uri, bytes: ByteArray) {
        work.execute {
            try {
                (contentResolver.openOutputStream(uri, "wt") ?: throw IllegalStateException("the file couldn't be opened"))
                    .use { it.write(bytes) }
                say("Backup saved, with $sealedCount ${if (sealedCount == 1) "Mac" else "Macs"} in it.\n\n" +
                    "Keep the password somewhere safe: without it the file can't be opened, by you or anyone. " +
                    "Make a new backup after you pair another Mac, and after restoring one.")
            } catch (e: Exception) {
                say("The backup could not be written: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                bytes.fill(0)
            }
        }
    }

    // endregion

    // region Restoring a backup

    private fun read(uri: Uri) {
        setBusy(true)
        work.execute {
            try {
                val bytes = (contentResolver.openInputStream(uri) ?: throw IllegalStateException("the file couldn't be opened")).use { input ->
                    val out = ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        out.write(buffer, 0, count)
                        if (out.size() > BackupFile.MAX_BYTES) break
                    }
                    out.toByteArray()
                }
                if (!BackupFile.looksLikeBackup(bytes)) { say("That is not a ZapKey backup file."); return@execute }
                runOnUiThread { if (!isFinishing && !isDestroyed) askPassword(bytes) }
            } catch (e: Exception) {
                say("Couldn't read that file: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                setBusy(false)
            }
        }
    }

    private fun open(file: ByteArray, password: CharArray) {
        setBusy(true)
        say("Checking the password…")
        work.execute {
            try {
                val plain = BackupFile.open(file, password)
                val (macs, recovery) = try { BackupData.parse(plain) } finally { plain.fill(0) }
                say("")
                runOnUiThread { if (!isFinishing && !isDestroyed) confirmRestore(macs, recovery) else recovery.fill(0) }
            } catch (e: BadBackup) {
                say(e.message ?: "The backup file is damaged.")
            } catch (e: Exception) {
                say("Couldn't open the backup: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                password.fill('\u0000')
                setBusy(false)
            }
        }
    }

    private fun confirmRestore(macs: List<BackedUpMac>, recovery: ByteArray) {
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            recovery.fill(0)
            say("Set up a fingerprint on this phone first (Settings > Security), then restore.")
            return
        }
        val room = Macs.MAX - Macs.all(this).count { here -> macs.none { it.macId == here.macId } }
        if (macs.size > room) {
            recovery.fill(0)
            say("This backup has ${macs.size} Macs but this phone has room for $room more. Unpair some first.")
            return
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(if (macs.size == 1) "Move this Mac to this phone?" else "Move these ${macs.size} Macs to this phone?")
            .setMessage(macs.joinToString("\n") { "  •  ${it.macName}" } +
                "\n\nThe phone this backup came from will stop working with each Mac as soon as this phone reaches it. " +
                "Each Mac will show a notice that it was moved.")
            .setNegativeButton("Cancel") { _, _ -> recovery.fill(0); say("Nothing was restored.") }
            .setOnCancelListener { recovery.fill(0); say("Nothing was restored.") }
            .setPositiveButton("Continue") { _, _ -> confirmWithFingerprint(macs, recovery) }
            .show()
    }

    /** Restoring also takes a fingerprint on this phone, so the password alone on a phone left unlocked isn't enough. */
    private fun confirmWithFingerprint(macs: List<BackedUpMac>, recovery: ByteArray) {
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = restore(macs, recovery)

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    recovery.fill(0)
                    val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED
                    say(if (cancelled) "Nothing was restored." else errString.toString())
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Restore your paired Macs")
            .setSubtitle("Confirm it's you")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info)
    }

    private fun restore(macs: List<BackedUpMac>, recovery: ByteArray) {
        setBusy(true)
        say("Restoring…")
        work.execute {
            val done = ArrayList<String>()
            val failed = ArrayList<String>()
            try {
                for (mac in macs) {
                    try {
                        BackupData.restore(applicationContext, mac, recovery)
                        done.add(mac.macName)
                    } catch (e: Exception) {
                        failed.add(mac.macName)
                    }
                }
            } finally {
                recovery.fill(0)
                setBusy(false)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                describeMacs()
                status.text = buildString {
                    if (done.isNotEmpty()) {
                        append("Restored: ${done.joinToString(", ")}.\n\n" +
                            "Each Mac finishes the move the first time this phone reaches it on Wi-Fi: open ZapKey near each one. " +
                            "Until then the old phone still works with it.\n\n" +
                            "The backup file you just used stops working for a Mac once that Mac has moved, so make a new backup afterwards.")
                    }
                    if (failed.isNotEmpty()) {
                        if (isNotEmpty()) append("\n\n")
                        append("Couldn't restore: ${failed.joinToString(", ")}.")
                    }
                }
            }
        }
    }

    // endregion

    // region Password dialogs

    private fun passwordField(hint: String): Pair<TextInputLayout, TextInputEditText> {
        val layout = TextInputLayout(this).apply {
            this.hint = hint
            endIconMode = TextInputLayout.END_ICON_PASSWORD_TOGGLE
        }
        val field = TextInputEditText(layout.context).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSingleLine = true
        }
        layout.addView(field)
        return layout to field
    }

    private fun chars(field: TextInputEditText): CharArray {
        val text = field.text ?: return CharArray(0)
        return CharArray(text.length).also { text.getChars(0, text.length, it, 0) }
    }

    private fun column(vararg views: android.view.View): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        val pad = (24 * resources.displayMetrics.density).toInt()
        setPadding(pad, pad / 3, pad, 0)
        views.forEach { addView(it) }
    }

    /** Asks for a new backup password, twice, and won't accept a weak one. */
    private fun askNewPassword(then: (CharArray) -> Unit) {
        val (firstLayout, first) = passwordField("Backup password")
        val (secondLayout, second) = passwordField("Type it again")
        val note = TextView(this).apply {
            text = "At least ${BackupFile.MIN_PASSWORD} characters. Anyone with the file and this password can take over your Macs, " +
                "and a forgotten password can't be recovered. A long random one, kept in a password manager, is best."
            setPadding(0, (12 * resources.displayMetrics.density).toInt(), 0, 0)
        }
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle("Choose a backup password")
            .setView(column(firstLayout, secondLayout, note))
            .setNegativeButton("Cancel", null)
            .setNeutralButton("Suggest one", null)
            .setPositiveButton("Continue", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
                val suggestion = BackupFile.suggestPassword()
                first.setText(suggestion)
                second.setText(suggestion)
                // Shown in clear so it can be copied into a password manager or written down.
                first.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                firstLayout.error = null
                secondLayout.error = null
                note.text = "Save this password now, exactly as shown, before you continue. It can't be shown again or recovered."
            }
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val password = chars(first)
                val again = chars(second)
                val problem = BackupFile.passwordProblem(password)
                firstLayout.error = problem
                secondLayout.error = if (problem == null && !password.contentEquals(again)) "The two don't match." else null
                again.fill('\u0000')
                if (firstLayout.error != null || secondLayout.error != null) {
                    password.fill('\u0000')
                } else {
                    dialog.dismiss()
                    then(password)
                }
            }
        }
        dialog.show()
    }

    private fun askPassword(file: ByteArray) {
        val (layout, field) = passwordField("Backup password")
        MaterialAlertDialogBuilder(this)
            .setTitle("Enter the backup's password")
            .setView(column(layout))
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Open") { _, _ -> open(file, chars(field)) }
            .show()
    }

    // endregion
}
