package com.skywalker.vpn

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlin.concurrent.thread

/**
 * Brings the tunnel up without the UI: after a reboot ("Connect at startup") or
 * when Android starts the VPN itself (Settings > VPN > Always-on VPN).
 */
object AutoConnect {
    private const val TAG = "SkyWalkerAuto"

    /** Non-blocking. Does nothing without a saved profile or a still-valid VPN consent. */
    fun run(context: Context, why: String, onDone: () -> Unit = {}) {
        val app = context.applicationContext
        thread(name = "auto-connect") {
            try {
                if (VpnService.prepare(app) != null) {
                    Log.i(TAG, "$why: VPN consent missing, open the app once")
                    return@thread
                }
                val profile = ConfigStore(app).load() ?: run {
                    Log.i(TAG, "$why: no profile yet")
                    return@thread
                }
                val prefs = Prefs(app)
                // Retry a few times: right after boot the network may not be ready yet.
                for (attempt in 1..5) {
                    try {
                        Vpn.setState(app, Tunnel.State.UP, profile, prefs.stealth, prefs.network)
                        Log.i(TAG, "$why: connected")
                        return@thread
                    } catch (t: Throwable) {
                        Log.w(TAG, "$why: attempt $attempt failed: ${t.message}")
                        Thread.sleep(attempt * 3_000L) // stays under the 60 s receiver budget
                    }
                }
            } finally {
                onDone()
            }
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) return
        val prefs = Prefs(context)
        // After an app update, only reconnect if the tunnel was up before it.
        val wanted = if (intent.action == Intent.ACTION_BOOT_COMPLETED) prefs.connectOnBoot
        else prefs.connectOnBoot && prefs.wasConnected
        if (!wanted) return
        val pending = goAsync()
        AutoConnect.run(context, intent.action ?: "boot") { pending.finish() }
    }
}

class SkyWalkerApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Android's "Always-on VPN" starts GoBackend's service without us: connect then.
        GoBackend.setAlwaysOnCallback { AutoConnect.run(this, "always-on") }
    }
}
