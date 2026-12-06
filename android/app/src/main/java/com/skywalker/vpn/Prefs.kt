package com.skywalker.vpn

import android.content.Context
import android.content.SharedPreferences

/**
 * App-wide settings. App-scoped (not per-activity) so the boot receiver and the
 * always-on callback read the same values as the UI.
 */
class Prefs(context: Context) {

    private val sp: SharedPreferences =
        context.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)

    init {
        // One-time move of the stealth flag MainActivity used to keep in its own prefs.
        if (!sp.contains(KEY_STEALTH)) {
            val old = context.applicationContext
                .getSharedPreferences("MainActivity", Context.MODE_PRIVATE)
            if (old.contains(KEY_STEALTH)) {
                sp.edit().putBoolean(KEY_STEALTH, old.getBoolean(KEY_STEALTH, true)).apply()
            }
        }
    }

    var stealth: Boolean
        get() = sp.getBoolean(KEY_STEALTH, true)
        set(v) = sp.edit().putBoolean(KEY_STEALTH, v).apply()

    /** Which physical network carries the tunnel. */
    var network: NetworkChoice
        get() = NetworkChoice.fromKey(sp.getString(KEY_NETWORK, null))
        set(v) = sp.edit().putString(KEY_NETWORK, v.key).apply()

    /** Reconnect after the phone restarts (if VPN consent is still granted). */
    var connectOnBoot: Boolean
        get() = sp.getBoolean(KEY_BOOT, false)
        set(v) = sp.edit().putBoolean(KEY_BOOT, v).apply()

    /** Sharing over Sky Walker's own Wi-Fi (true) or the phone's Wi-Fi / hotspot (false). */
    var ownWifi: Boolean
        get() = sp.getBoolean(KEY_OWN_WIFI, false)
        set(v) = sp.edit().putBoolean(KEY_OWN_WIFI, v).apply()

    /** Whether the tunnel was up when the app last changed it (used at boot). */
    var wasConnected: Boolean
        get() = sp.getBoolean(KEY_WAS_UP, false)
        set(v) = sp.edit().putBoolean(KEY_WAS_UP, v).apply()

    private companion object {
        const val KEY_STEALTH = "stealth"
        const val KEY_NETWORK = "network"
        const val KEY_BOOT = "connect_on_boot"
        const val KEY_OWN_WIFI = "own_wifi"
        const val KEY_WAS_UP = "was_connected"
    }
}

enum class NetworkChoice(val key: String) {
    AUTO("auto"), WIFI("wifi"), MOBILE("mobile");

    companion object {
        fun fromKey(k: String?) = entries.firstOrNull { it.key == k } ?: AUTO
    }
}
