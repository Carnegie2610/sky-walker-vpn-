package com.skywalker.vpn

import android.content.Context
import android.os.Build
import com.wireguard.android.backend.Tunnel
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * "Check my connection": a few quick probes through the tunnel, in plain words.
 * Also produces a support summary (no keys, no addresses of other people) that
 * the user can copy.
 *
 * Blocking: run off the main thread.
 */
object ConnectionCheck {

    class Result(val ok: Boolean, val headline: String, val lines: List<String>) {
        val summary: String get() = (listOf(headline) + lines).joinToString("\n")
    }

    fun run(context: Context): Result {
        val lines = mutableListOf<String>()
        val prefs = Prefs(context)
        lines += "App ${BuildConfig.VERSION_NAME}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
        lines += "Network setting: ${prefs.network.key}, stealth: ${if (prefs.stealth) "on" else "off"}"

        if (Vpn.state.value != Tunnel.State.UP) {
            return Result(false, "Not connected. Tap Connect first.", lines)
        }
        lines += "Tunnel: up via ${Vpn.via.value ?: "?"}" + (Vpn.stealth.value?.let { ", stealth link $it" } ?: "")

        val stats = Vpn.statistics(context)
        val hs = stats?.peers()?.maxOfOrNull { stats.peer(it)?.latestHandshakeEpochMillis() ?: 0L } ?: 0L
        val hsAge = if (hs > 0) (System.currentTimeMillis() - hs) / 1000 else -1
        lines += if (hsAge < 0) "Server handshake: none yet" else "Server handshake: ${hsAge}s ago"

        val dnsMs = timed { InetAddress.getByName("example.com") }
        lines += if (dnsMs >= 0) "Name lookup: OK (${dnsMs} ms)" else "Name lookup: FAILED"

        var httpMs = -1L
        var httpErr: String? = null
        try {
            httpMs = timed(rethrow = true) {
                val c = URL(PROBE_URL).openConnection() as HttpURLConnection
                try {
                    c.connectTimeout = 8_000
                    c.readTimeout = 8_000
                    c.instanceFollowRedirects = false
                    val code = c.responseCode
                    if (code != 204) error("unexpected answer HTTP $code (a captive portal or filter?)")
                } finally {
                    c.disconnect()
                }
            }
        } catch (e: Exception) {
            httpErr = e.message ?: e.javaClass.simpleName
        }
        lines += if (httpErr == null) "Secure web request: OK (${httpMs} ms)" else "Secure web request: FAILED ($httpErr)"

        val ok = httpErr == null && dnsMs >= 0
        val headline = when {
            ok -> "Internet access through Sky Walker works."
            hsAge < 0 || hsAge > 180 ->
                "The server does not answer. Check your network, try another network setting or stealth, then reconnect."
            dnsMs < 0 -> "Connected, but name lookups fail. Reconnect, or get a new profile."
            else -> "Connected, but the web test failed: $httpErr"
        }
        return Result(ok, headline, lines)
    }

    /** Milliseconds [block] took, or -1 if it threw (unless [rethrow]). */
    private inline fun timed(rethrow: Boolean = false, block: () -> Unit): Long {
        val t0 = System.nanoTime()
        try {
            block()
        } catch (e: Exception) {
            if (rethrow) throw e
            return -1
        }
        return (System.nanoTime() - t0) / 1_000_000
    }

    /** Android's own connectivity probe: tiny, HTTPS, answers 204. */
    private const val PROBE_URL = "https://www.gstatic.com/generate_204"
}
