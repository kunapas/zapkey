package com.zapkey.app

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.service.quicksettings.TileService

/**
 * How the tile tells MainActivity what to do. It stays inside the app: MainActivity has to be
 * launchable by other apps (it is the launcher icon), so it must not take orders from the launch
 * request itself, or any app could lock or wake the Mac, or raise the unlock prompt.
 */
object TileRequest {
    private const val GOOD_FOR_MS = 10_000L
    private var action: String? = null
    private var at = 0L

    @Synchronized
    fun set(value: String) { action = value; at = SystemClock.elapsedRealtime() }

    /** The tile's request if it was made in the last few seconds; it can be taken once. */
    @Synchronized
    fun take(): String? {
        val value = action
        action = null
        return if (value != null && SystemClock.elapsedRealtime() - at < GOOD_FOR_MS) value else null
    }
}

/** Quick Settings tile: opens ZapKey straight into the fingerprint prompt. */
class UnlockTileService : TileService() {
    override fun onClick() {
        TileRequest.set("unlock")
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                PendingIntent.getActivity(
                    this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        } else {
            @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(intent)
        }
    }
}
