package com.skywalker.vpn

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Talks to the Sky Walker backend (backend/server.py).
 * POST /provision -> {"ip": ..., "config": "<wg conf text>", "transport": {...}?, ...}
 *
 * Blocking: call from a background thread.
 */
object Provisioner {

    /** What the backend issued: WireGuard config text, plus the stealth transport if offered. */
    class Issued(val config: String, val transport: Transport?)

    fun provision(baseUrl: String, token: String = ""): Issued {
        val conn = URL(baseUrl.trimEnd('/') + "/provision").openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 5_000
            conn.readTimeout = 15_000
            conn.doOutput = true
            if (token.isNotBlank()) conn.setRequestProperty("Authorization", "Bearer $token")
            conn.setFixedLengthStreamingMode(0)

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            val json = try { JSONObject(body) } catch (e: Exception) { null }

            if (code !in 200..299) {
                val why = json?.optString("detail")?.takeIf { it.isNotBlank() }
                    ?: json?.optString("error")?.takeIf { it.isNotBlank() }
                    ?: "HTTP $code"
                throw IOException("server refused: $why")
            }
            val config = json?.optString("config")?.takeIf { it.isNotBlank() }
                ?: throw IOException("server sent no config")
            val transport = json.optJSONObject("transport")?.let {
                try {
                    Transport.fromJson(it)
                } catch (e: Exception) {
                    throw IOException("server sent a bad transport: ${e.message}")
                }
            }
            return Issued(config, transport)
        } finally {
            conn.disconnect()
        }
    }
}
