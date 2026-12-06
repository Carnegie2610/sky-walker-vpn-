package com.skywalker.vpn

import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.URI
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * How to reach the server's stealth bridge (bridge/main.go): WireGuard packets
 * ride inside a WebSocket over TLS instead of bare UDP, so DPI sees HTTPS.
 *
 * Handed out by the backend next to the WireGuard config (POST /provision ->
 * "transport"). A manually imported .conf has none and connects over plain UDP.
 *
 * @property url     wss://host[:port]/path of the bridge
 * @property sni     TLS server name to present; "" = the host from [url]. Can be
 *                   any name (e.g. an allowed site): the certificate is pinned, not
 *                   matched against it.
 * @property caPem   the bridge's certificate; the only one trusted for this link
 * @property prelude optional plain-text HTTP request sent before TLS starts; "" = none
 */
data class Transport(
    val url: String,
    val sni: String,
    val caPem: String,
    val prelude: String,
) {
    private val uri: URI = URI(url)

    init {
        require(uri.scheme.equals("wss", ignoreCase = true)) { "transport url must be wss://" }
        require(!uri.host.isNullOrBlank()) { "transport url has no host" }
        require(caPem.contains("BEGIN CERTIFICATE")) { "transport has no certificate" }
    }

    val host: String get() = uri.host.removePrefix("[").removeSuffix("]")
    val port: Int get() = if (uri.port > 0) uri.port else 443
    val path: String get() = (uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/") +
        (uri.rawQuery?.let { "?$it" } ?: "")

    /** Name used for SNI and the HTTP Host header. */
    val serverName: String get() = sni.ifBlank { host }

    /** TLS that trusts exactly [caPem] (pinning) and nothing else. */
    fun sslSocketFactory(): SSLSocketFactory {
        val certs = CertificateFactory.getInstance("X.509")
            .generateCertificates(ByteArrayInputStream(caPem.toByteArray()))
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            certs.forEachIndexed { i, c -> setCertificateEntry("skywalker-$i", c) }
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(ks)
        return SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }.socketFactory
    }

    fun toJson(): JSONObject = JSONObject()
        .put("url", url)
        .put("sni", sni)
        .put("ca_pem", caPem)
        .put("prelude", prelude)

    companion object {
        fun fromJson(o: JSONObject): Transport = Transport(
            url = o.getString("url"),
            sni = o.optString("sni"),
            caPem = o.getString("ca_pem"),
            prelude = o.optString("prelude"),
        )
    }
}
