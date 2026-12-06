package com.skywalker.vpn

import org.json.JSONObject
import java.io.FileNotFoundException
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Talks to the Sky Walker backend (backend/server.py).
 * POST /provision -> {"ip": ..., "config": "<wg conf text>", "transport": {...}?, "relay_target": ...}
 * DELETE /peers/<ip>
 *
 * Blocking: call from a background thread.
 */
object Provisioner {

    /**
     * What the backend issued: WireGuard config text, the stealth transport if offered,
     * and where a sharing phone should forward device packets ("10.8.0.1:51820").
     */
    class Issued(val config: String, val transport: Transport?, val ip: String, val relayTarget: String?)

    /** [name]/[sharedBy] label a device this phone adds for sharing; empty for the phone itself. */
    fun provision(baseUrl: String, token: String = "", name: String = "", sharedBy: String = ""): Issued {
        val body = if (name.isEmpty() && sharedBy.isEmpty()) ByteArray(0)
        else JSONObject().put("name", name).put("shared_by", sharedBy).toString().toByteArray()
        val json = call(baseUrl, "/provision", "POST", token, body)
        val config = json?.optString("config")?.takeIf { it.isNotBlank() }
            ?: throw IOException("server sent no config")
        val transport = json.optJSONObject("transport")?.let {
            try {
                Transport.fromJson(it)
            } catch (e: Exception) {
                throw IOException("server sent a bad transport: ${e.message}")
            }
        }
        return Issued(
            config, transport,
            ip = json.optString("ip"),
            relayTarget = json.optString("relay_target").takeIf { it.isNotBlank() },
        )
    }

    /** Removes a peer from the server. A peer the server no longer knows counts as removed. */
    fun delete(baseUrl: String, token: String, ip: String) {
        try {
            call(baseUrl, "/peers/" + URLEncoder.encode(ip, "UTF-8"), "DELETE", token, null)
        } catch (e: NotFound) {
            // already gone
        }
    }

    private class NotFound : IOException("not found")

    private fun call(baseUrl: String, path: String, method: String, token: String, body: ByteArray?): JSONObject? {
        val conn = URL(baseUrl.trimEnd('/') + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 5_000
            conn.readTimeout = 15_000
            if (token.isNotBlank()) conn.setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                conn.doOutput = true
                if (body.isNotEmpty()) conn.setRequestProperty("Content-Type", "application/json")
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
            }

            val code = conn.responseCode
            val stream = try {
                if (code in 200..299) conn.inputStream else conn.errorStream
            } catch (e: FileNotFoundException) { null }
            val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            val json = try { JSONObject(text) } catch (e: Exception) { null }

            if (code == 404 && method == "DELETE") throw NotFound()
            if (code !in 200..299) {
                val why = json?.optString("detail")?.takeIf { it.isNotBlank() }
                    ?: json?.optString("error")?.takeIf { it.isNotBlank() }
                    ?: "HTTP $code"
                throw IOException("server refused: $why")
            }
            return json
        } finally {
            conn.disconnect()
        }
    }
}
