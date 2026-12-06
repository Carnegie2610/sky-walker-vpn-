package com.skywalker.vpn

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Local proxy that lets other devices use this phone's VPN (Milestone 4).
 *
 * One port speaks both protocols, picked by the first byte a client sends:
 *   0x05      -> SOCKS5 (no auth, CONNECT only)
 *   otherwise -> HTTP proxy (CONNECT tunnels for https, absolute-URI requests for http)
 * A normal web request ("GET /path", not a proxy request) is answered by [pages]:
 * the help page and the proxy auto-config file live on the same port.
 *
 * Outgoing connections are made by this app, and this app's traffic is routed
 * through the WireGuard tunnel, so everything a client sends exits via the VPN.
 * Only clients on private / link-local addresses (Wi-Fi, hotspot) are accepted.
 */
class ShareProxy(
    private val port: Int,
    private val onConnections: (Int) -> Unit = {},
    /** Local pages (help, PAC, device configs) for plain "GET /path" requests; null = none. */
    private val pages: SharePages? = null,
) {

    private var server: ServerSocket? = null
    private var pool: ExecutorService? = null
    private val open = ConcurrentHashMap.newKeySet<Socket>()
    private val active = AtomicInteger()

    @Synchronized
    fun start() {
        if (server != null) return
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(port))
        val exec = Executors.newCachedThreadPool()
        server = ss
        pool = exec
        exec.execute {
            while (!ss.isClosed) {
                val client = try { ss.accept() } catch (e: IOException) { break }
                if (!isLocal(client.inetAddress)) {
                    client.close()
                    continue
                }
                try {
                    exec.execute { serve(client) }
                } catch (e: Exception) {
                    client.close() // pool shut down while accepting
                }
            }
        }
    }

    @Synchronized
    fun stop() {
        server?.close()
        server = null
        open.forEach { closeQuietly(it) }
        open.clear()
        pool?.shutdownNow()
        pool = null
    }

    // ---- per connection -----------------------------------------------------

    private fun serve(client: Socket) {
        open += client
        onConnections(active.incrementAndGet())
        var upstream: Socket? = null
        try {
            client.soTimeout = HANDSHAKE_TIMEOUT_MS
            val input = BufferedInputStream(client.getInputStream())
            val out = client.getOutputStream()
            input.mark(1)
            val first = input.read()
            if (first < 0) return
            input.reset()
            upstream = if (first == 0x05) socks5(input, out) else http(input, out, client)
            if (upstream != null) {
                open += upstream
                client.soTimeout = 0
                relay(client, input, upstream)
            }
        } catch (e: Exception) {
            // client went away or sent garbage; nothing to do
        } finally {
            upstream?.let { open -= it; closeQuietly(it) }
            open -= client
            closeQuietly(client)
            onConnections(active.decrementAndGet())
        }
    }

    /** RFC 1928 handshake. Returns the connected upstream, or null after replying with an error. */
    private fun socks5(input: InputStream, out: OutputStream): Socket? {
        val d = DataInputStream(input)
        if (d.readUnsignedByte() != 5) return null
        val methods = ByteArray(d.readUnsignedByte()).also { d.readFully(it) }
        if (methods.none { it.toInt() == 0 }) {
            out.write(byteArrayOf(5, 0xFF.toByte())); out.flush(); return null
        }
        out.write(byteArrayOf(5, 0)); out.flush()

        if (d.readUnsignedByte() != 5) return null
        val cmd = d.readUnsignedByte()
        d.readUnsignedByte() // reserved
        val host = when (d.readUnsignedByte()) {
            1 -> InetAddress.getByAddress(ByteArray(4).also { d.readFully(it) }).hostAddress
            3 -> String(ByteArray(d.readUnsignedByte()).also { d.readFully(it) }, Charsets.US_ASCII)
            4 -> InetAddress.getByAddress(ByteArray(16).also { d.readFully(it) }).hostAddress
            else -> { socksReply(out, 8); return null } // address type not supported
        }
        val port = d.readUnsignedShort()
        if (cmd != 1) { socksReply(out, 7); return null } // only CONNECT

        val upstream = try { connect(host!!, port) } catch (e: IOException) {
            socksReply(out, 5); return null // connection refused / unreachable
        }
        socksReply(out, 0)
        return upstream
    }

    private fun socksReply(out: OutputStream, code: Int) {
        out.write(byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
    }

    /** HTTP proxy. Returns the connected upstream, or null after replying with an error. */
    private fun http(input: InputStream, out: OutputStream, client: Socket): Socket? {
        val head = readHead(input) ?: return null
        val lines = head.split("\r\n")
        val parts = lines.first().split(" ")
        if (parts.size != 3) { httpError(out, 400, "Bad Request"); return null }
        val (method, target, version) = parts

        if (method.equals("CONNECT", ignoreCase = true)) {
            val (host, port) = splitHostPort(target, 443) ?: run { httpError(out, 400, "Bad Request"); return null }
            val upstream = try { connect(host, port) } catch (e: IOException) {
                httpError(out, 502, "Bad Gateway"); return null
            }
            out.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray()); out.flush()
            return upstream
        }

        // Origin form ("GET /proxy.pac"): a request for this phone's own pages.
        if (target.startsWith("/")) {
            servePage(out, method, target, client)
            return null
        }

        // Plain http: "GET http://host[:port]/path HTTP/1.1" -> forward in origin form.
        val uri = try { URI(target) } catch (e: Exception) { null }
        if (uri == null || !uri.scheme.equals("http", true) || uri.host == null) {
            httpError(out, 400, "Bad Request"); return null
        }
        val upstream = try { connect(uri.host.trim('[', ']'), if (uri.port == -1) 80 else uri.port) } catch (e: IOException) {
            httpError(out, 502, "Bad Gateway"); return null
        }
        val path = (uri.rawPath?.ifEmpty { null } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
        val sb = StringBuilder("$method $path $version\r\n")
        for (line in lines.drop(1)) {
            if (line.isEmpty()) continue
            val name = line.substringBefore(':').trim().lowercase()
            if (name in HOP_HEADERS) continue
            sb.append(line).append("\r\n")
        }
        // One request per connection keeps this simple and correct across hosts.
        sb.append("Connection: close\r\n\r\n")
        upstream.getOutputStream().apply { write(sb.toString().toByteArray(Charsets.ISO_8859_1)); flush() }
        return upstream
    }

    private fun servePage(out: OutputStream, method: String, path: String, client: Socket) {
        val p = pages
        if (p == null || !(method.equals("GET", true) || method.equals("HEAD", true))) {
            httpError(out, if (p == null) 400 else 405, if (p == null) "Bad Request" else "Method Not Allowed")
            return
        }
        // The address the client reached us on, not its Host header (which it controls).
        val host = client.localAddress.hostAddress?.substringBefore('%') ?: "127.0.0.1"
        val page = p.get(path, if (host.contains(':')) "[$host]" else host)
        val head = StringBuilder()
            .append("HTTP/1.1 ${page.status} ${if (page.status == 200) "OK" else "Not Found"}\r\n")
            .append("Content-Type: ${page.contentType}\r\n")
            .append("Content-Length: ${page.body.size}\r\n")
            .append("Cache-Control: no-store\r\n")
            .append("Connection: close\r\n")
        page.fileName?.let { head.append("Content-Disposition: attachment; filename=\"$it\"\r\n") }
        head.append("\r\n")
        out.write(head.toString().toByteArray(Charsets.ISO_8859_1))
        if (!method.equals("HEAD", true)) out.write(page.body)
        out.flush()
    }

    private fun httpError(out: OutputStream, code: Int, reason: String) {
        out.write("HTTP/1.1 $code $reason\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
        out.flush()
    }

    /** Reads up to and including the blank line ending the request head. */
    private fun readHead(input: InputStream): String? {
        val buf = ByteArrayOutputStream()
        var match = 0
        while (buf.size() < MAX_HEAD) {
            val b = input.read()
            if (b < 0) return null
            buf.write(b)
            match = when {
                (match == 0 || match == 2) && b == '\r'.code -> match + 1
                (match == 1 || match == 3) && b == '\n'.code -> match + 1
                b == '\r'.code -> 1
                else -> 0
            }
            if (match == 4) return buf.toString("ISO-8859-1").removeSuffix("\r\n\r\n")
        }
        return null
    }

    private fun splitHostPort(s: String, defaultPort: Int): Pair<String, Int>? {
        if (s.startsWith("[")) { // [v6]:port
            val end = s.indexOf(']').takeIf { it > 0 } ?: return null
            val port = s.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            return s.substring(1, end) to port
        }
        val i = s.lastIndexOf(':')
        if (i < 0) return s to defaultPort
        return s.substring(0, i) to (s.substring(i + 1).toIntOrNull() ?: return null)
    }

    private fun connect(host: String, port: Int): Socket =
        Socket().apply {
            tcpNoDelay = true
            connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
        }

    /** Pumps bytes both ways until either side closes. */
    private fun relay(client: Socket, clientIn: InputStream, upstream: Socket) {
        val up = Thread {
            try { clientIn.copyTo(upstream.getOutputStream()) } catch (_: IOException) {}
            try { upstream.shutdownOutput() } catch (_: IOException) {}
        }
        up.isDaemon = true
        up.start()
        try { upstream.getInputStream().copyTo(client.getOutputStream()) } catch (_: IOException) {}
        try { client.shutdownOutput() } catch (_: IOException) {}
        // Server is done; give the client a moment to finish, then the caller closes
        // both sockets (which also unblocks the upload thread if the client idles).
        up.join(5_000)
    }

    private fun closeQuietly(s: Socket) = try { s.close() } catch (_: IOException) {}

    companion object {
        const val DEFAULT_PORT = 8899
        private const val HANDSHAKE_TIMEOUT_MS = 30_000
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val MAX_HEAD = 64 * 1024
        private val HOP_HEADERS = setOf("proxy-connection", "connection", "keep-alive", "proxy-authorization")

        /** Wi-Fi / hotspot / USB-tether clients only — never the open internet. */
        fun isLocal(a: InetAddress): Boolean =
            a.isSiteLocalAddress || a.isLinkLocalAddress || a.isLoopbackAddress ||
                (a is Inet6Address && (a.address[0].toInt() and 0xFE) == 0xFC) // fc00::/7
    }
}
