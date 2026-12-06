package com.skywalker.vpn

/**
 * Small web pages the sharing phone serves on the proxy port, for devices on its
 * Wi-Fi / hotspot:
 *
 *   /              help page: how to connect (WireGuard or proxy)
 *   /proxy.pac     proxy auto-config ("Automatic" proxy setting)
 *   /wpad.dat      same PAC, for clients that look for WPAD
 *   /d/<id>.conf   one device's WireGuard config (link shown only in the app)
 *
 * Pure Kotlin so it can be unit-tested.
 */
class SharePages(
    private val proxyPort: Int,
    /** Sky Walker Wi-Fi name, if the phone runs its own network. */
    private val wifiName: () -> String?,
    /** Rendered config for a device id, or null. */
    private val deviceConfig: (id: String, phoneHost: String) -> Pair<String, String>?,
) {
    class Page(val status: Int, val contentType: String, val body: ByteArray, val fileName: String? = null)

    /** [host] is the phone address the client connected to. */
    fun get(path: String, host: String): Page {
        val p = path.substringBefore('?')
        return when {
            p == "/" || p == "/index.html" -> html(200, helpPage(host))
            p == "/proxy.pac" || p == "/wpad.dat" ->
                Page(200, "application/x-ns-proxy-autoconfig", pac(host, proxyPort).toByteArray())
            p.startsWith("/d/") && p.endsWith(".conf") -> {
                val id = p.removePrefix("/d/").removeSuffix(".conf")
                val found = if (ID.matches(id)) deviceConfig(id, host) else null
                if (found == null) html(404, page("Not found", "<p>This link is not valid any more. Ask for a new one on the sharing phone.</p>"))
                else Page(200, "application/octet-stream", found.second.toByteArray(), found.first + ".conf")
            }
            else -> html(404, page("Not found", "<p><a href=\"/\">Connection help</a></p>"))
        }
    }

    private fun html(status: Int, text: String) = Page(status, "text/html; charset=utf-8", text.toByteArray())

    private fun helpPage(host: String): String {
        val h = esc(host)
        val wifi = wifiName()?.let { "<li>Connect this device to the Wi-Fi <b>${esc(it)}</b>.</li>" }
            ?: "<li>Connect this device to the same Wi-Fi or hotspot as the sharing phone.</li>"
        return page("Connect through Sky Walker", """
<h1>Connect through Sky Walker</h1>
<ol>$wifi</ol>
<h2>Best: WireGuard (every app works: calls, games)</h2>
<ol>
<li>Install the free WireGuard app (Play Store, App Store or wireguard.com). With no other connection to download it, set the proxy below first.</li>
<li>On the sharing phone, open Sky Walker &gt; Devices &gt; Add a device.</li>
<li>In WireGuard tap +, then scan the QR code the phone shows, or open its download link on this device and import the file.</li>
<li>Turn the tunnel on in WireGuard.</li>
</ol>
<p class="note">WireGuard only imports files ending in <code>.conf</code>. If the hotspot is turned off and on, the phone's address can change: get the config again from the phone.</p>
<h2>Without an app: proxy</h2>
<p>In this Wi-Fi's settings, set the proxy to <b>Automatic</b> with the URL<br><code>http://$h:$proxyPort/proxy.pac</code></p>
<p>Or <b>Manual</b>: host <code>$h</code>, port <code>$proxyPort</code> (HTTP or SOCKS5).</p>
<p class="note">With a proxy, only apps that respect the proxy setting (browsers, most apps) go through the VPN.</p>
""")
    }

    private fun page(title: String, body: String) = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:1.5rem auto;padding:0 1rem;line-height:1.5}
code{background:#eee;padding:.1rem .3rem;border-radius:.2rem;word-break:break-all}.note{color:#555;font-size:.9rem}</style>
</head><body>$body</body></html>
"""

    companion object {
        private val ID = Regex("[0-9a-f]{24}")

        /**
         * Everything through the phone, except local names and private networks.
         * No "DIRECT" fallback: if the phone's VPN is off, traffic fails instead of leaking.
         */
        fun pac(host: String, port: Int): String = """function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || shExpMatch(host, "*.local") ||
      isInNet(host, "10.0.0.0", "255.0.0.0") || isInNet(host, "172.16.0.0", "255.240.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0") || isInNet(host, "127.0.0.0", "255.0.0.0"))
    return "DIRECT";
  return "PROXY $host:$port; SOCKS5 $host:$port";
}
"""

        fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
    }
}
