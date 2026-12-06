package com.skywalker.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Sky Walker's own sharing Wi-Fi: an Android "local-only hotspot". Unlike the
 * phone's normal hotspot it has no route to the Internet by itself, which is what
 * we want: devices on it can only go out through this phone's proxy or WireGuard
 * relay, i.e. through the VPN.
 *
 * Android picks the name and password; we show them (and a Wi-Fi QR code).
 * Needs Android 8+, location permission (Android 8-12) or Nearby devices (13+),
 * and on 8-12 location must be switched on.
 */
class OwnHotspot(context: Context) {

    sealed class State {
        data object Off : State()
        data object Starting : State()
        data class On(val ssid: String, val password: String) : State()
        data class Failed(val reason: String) : State()
    }

    private val app = context.applicationContext
    private val wifi = app.getSystemService(WifiManager::class.java)
    private var reservation: Any? = null // WifiManager.LocalOnlyHotspotReservation (API 26+)

    private val _state = MutableStateFlow<State>(State.Off)
    val state: StateFlow<State> = _state

    @SuppressLint("MissingPermission") // checked by the UI before sharing starts
    fun start() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            _state.value = State.Failed("Sky Walker Wi-Fi needs Android 8 or newer. Use \"My Wi-Fi / hotspot\".")
            return
        }
        if (_state.value is State.On || _state.value == State.Starting) return
        if (Build.VERSION.SDK_INT < 33 && !locationOn()) {
            _state.value = State.Failed("Android needs location switched on to create the Wi-Fi. Turn it on, then try again. Sky Walker does not locate you.")
            return
        }
        _state.value = State.Starting
        try {
            wifi.startLocalOnlyHotspot(object : WifiManager.LocalOnlyHotspotCallback() {
                override fun onStarted(r: WifiManager.LocalOnlyHotspotReservation) {
                    reservation = r
                    _state.value = describe(r)
                }

                override fun onStopped() {
                    reservation = null
                    _state.value = State.Off
                }

                override fun onFailed(reason: Int) {
                    reservation = null
                    _state.value = State.Failed(
                        when (reason) {
                            ERROR_INCOMPATIBLE_MODE ->
                                "This phone can't run Sky Walker Wi-Fi while its hotspot (or Wi-Fi in this mode) is on. Turn the hotspot off, or use \"My Wi-Fi / hotspot\"."
                            ERROR_TETHERING_DISALLOWED -> "Hotspots are disabled on this phone (device policy)."
                            ERROR_NO_CHANNEL -> "No free Wi-Fi channel. Try again in a moment."
                            else -> "The Wi-Fi network could not be created. Try again or use \"My Wi-Fi / hotspot\"."
                        }
                    )
                }
            }, Handler(Looper.getMainLooper()))
        } catch (e: SecurityException) {
            _state.value = State.Failed("Sky Walker is not allowed to create a Wi-Fi network: allow the permission it asks for.")
        } catch (e: IllegalStateException) {
            // A previous request is still active in the system.
            _state.value = State.Failed("The Wi-Fi network is already starting. Try again in a moment.")
        }
    }

    fun stop() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            (reservation as? WifiManager.LocalOnlyHotspotReservation)?.close()
        }
        reservation = null
        _state.value = State.Off
    }

    @Suppress("DEPRECATION")
    private fun describe(r: WifiManager.LocalOnlyHotspotReservation): State {
        if (Build.VERSION.SDK_INT >= 30) {
            val c = r.softApConfiguration
            val ssid = if (Build.VERSION.SDK_INT >= 33) c.wifiSsid?.toString()?.trim('"') else c.ssid
            return State.On(ssid.orEmpty(), c.passphrase.orEmpty())
        }
        val c = r.wifiConfiguration
        return State.On(c?.SSID?.trim('"').orEmpty(), c?.preSharedKey?.trim('"').orEmpty())
    }

    private fun locationOn(): Boolean {
        val lm = app.getSystemService(LocationManager::class.java) ?: return true
        return if (Build.VERSION.SDK_INT >= 28) lm.isLocationEnabled
        else @Suppress("DEPRECATION") lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
            lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
    }

    companion object {
        /** Text for a standard "join this Wi-Fi" QR code (Android camera / iPhone camera). */
        fun wifiQrText(ssid: String, password: String): String {
            fun e(s: String) = s.replace(Regex("""([\\;,:"])"""), """\\$1""")
            return if (password.isEmpty()) "WIFI:T:nopass;S:${e(ssid)};;"
            else "WIFI:T:WPA;S:${e(ssid)};P:${e(password)};;"
        }
    }
}
