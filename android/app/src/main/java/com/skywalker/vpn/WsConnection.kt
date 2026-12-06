package com.skywalker.vpn

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Random
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket

/**
 * A minimal WebSocket client (RFC 6455) for the stealth bridge, written against a
 * raw socket so we control every byte before TLS: the optional plain-text
 * prelude, the SNI, then the upgrade. Binary messages only; no extensions.
 */
class WsConnection private constructor(
    private val socket: Socket,
    private val input: InputStream,
    private val output: OutputStream,
) : Closeable {

    private val rnd = Random(SecureRandom().nextLong())

    /** Sends one binary message. Thread-safe. */
    fun sendBinary(data: ByteArray, off: Int = 0, len: Int = data.size) = send(OP_BIN, data, off, len)

    fun sendPing() = send(OP_PING, EMPTY, 0, 0)

    /**
     * Blocks for the next binary message. Answers pings itself; returns null
     * when the server closes the connection.
     */
    fun receive(): ByteArray? {
        val msg = ByteArrayOutputStream()
        while (true) {
            val b0 = input.read()
            val b1 = input.read()
            if (b0 < 0 || b1 < 0) return null
            val fin = b0 and 0x80 != 0
            val op = b0 and 0x0F
            var len = (b1 and 0x7F).toLong()
            if (len == 126L) len = readBe(2)
            else if (len == 127L) len = readBe(8)
            if (len > MAX_MESSAGE) throw IOException("frame too large: $len")
            val mask = if (b1 and 0x80 != 0) readN(4) else null
            val payload = readN(len.toInt())
            if (mask != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()

            when (op) {
                OP_PING -> send(OP_PONG, payload, 0, payload.size)
                OP_PONG -> {}
                OP_CLOSE -> { runCatching { send(OP_CLOSE, EMPTY, 0, 0) }; return null }
                OP_BIN, OP_TEXT, OP_CONT -> {
                    if (op != OP_CONT) msg.reset()
                    if (msg.size() + payload.size > MAX_MESSAGE) throw IOException("message too large")
                    msg.write(payload)
                    if (fin && msg.size() > 0) return msg.toByteArray()
                }
                else -> throw IOException("unknown opcode $op")
            }
        }
    }

    /** Client frames are masked; header and payload go out in one write (one TLS record). */
    @Synchronized
    private fun send(op: Int, data: ByteArray, off: Int, len: Int) {
        val head = when {
            len < 126 -> 6
            len <= 0xFFFF -> 8
            else -> 14
        }
        val frame = ByteArray(head + len)
        frame[0] = (0x80 or op).toByte()
        var p = 1
        when {
            len < 126 -> frame[p++] = (0x80 or len).toByte()
            len <= 0xFFFF -> {
                frame[p++] = (0x80 or 126).toByte()
                frame[p++] = (len ushr 8).toByte(); frame[p++] = len.toByte()
            }
            else -> {
                frame[p++] = (0x80 or 127).toByte()
                for (s in 56 downTo 0 step 8) frame[p++] = (len.toLong() ushr s).toByte()
            }
        }
        val mask = rnd.nextInt()
        val m = byteArrayOf((mask ushr 24).toByte(), (mask ushr 16).toByte(), (mask ushr 8).toByte(), mask.toByte())
        System.arraycopy(m, 0, frame, p, 4); p += 4
        for (i in 0 until len) frame[p + i] = (data[off + i].toInt() xor m[i and 3].toInt()).toByte()
        output.write(frame)
        output.flush()
    }

    private fun readN(n: Int): ByteArray {
        val b = ByteArray(n)
        var got = 0
        while (got < n) {
            val r = input.read(b, got, n - got)
            if (r < 0) throw EOFException()
            got += r
        }
        return b
    }

    private fun readBe(n: Int): Long = readN(n).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }

    override fun close() { runCatching { socket.close() } }

    companion object {
        private const val OP_CONT = 0x0
        private const val OP_TEXT = 0x1
        private const val OP_BIN = 0x2
        private const val OP_CLOSE = 0x8
        private const val OP_PING = 0x9
        private const val OP_PONG = 0xA
        private const val MAX_MESSAGE = 1 shl 16
        private const val GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private val EMPTY = ByteArray(0)

        /**
         * Connects to the bridge: TCP to one of [addresses] -> optional prelude ->
         * TLS with [Transport.serverName] as SNI, pinned to [Transport.caPem] ->
         * WebSocket upgrade. [readTimeoutMs] applies to every later read.
         * With [network], the TCP socket is bound to that network.
         */
        fun open(
            t: Transport,
            addresses: List<InetAddress>,
            readTimeoutMs: Int,
            network: android.net.Network? = null,
        ): WsConnection {
            require(addresses.isNotEmpty()) { "no address for ${t.host}" }
            var raw: Socket? = null
            var lastError: IOException? = null
            for (addr in addresses) {
                val s = Socket()
                try {
                    network?.bindSocket(s) // user pinned the tunnel to Wi-Fi or mobile data
                    s.connect(InetSocketAddress(addr, t.port), 10_000)
                    raw = s
                    break
                } catch (e: IOException) {
                    s.close()
                    lastError = e
                }
            }
            if (raw == null) throw lastError ?: IOException("connect failed")

            try {
                raw.tcpNoDelay = true
                raw.soTimeout = 10_000 // handshake budget; relaxed after the upgrade

                if (t.prelude.isNotEmpty()) {
                    raw.getOutputStream().apply { write(t.prelude.toByteArray(Charsets.ISO_8859_1)); flush() }
                    // Unbuffered on purpose: must not swallow bytes that belong to TLS.
                    val status = readHead(raw.getInputStream()).substringBefore("\r\n")
                    val code = status.split(' ').getOrNull(1)?.toIntOrNull()
                    if (!status.startsWith("HTTP/") || code == null || code !in 100..299) {
                        throw IOException("prelude refused: $status")
                    }
                }

                val tls = t.sslSocketFactory().createSocket(raw, t.serverName, t.port, true) as SSLSocket
                val name = t.serverName
                tls.sslParameters = tls.sslParameters.apply {
                    // SNIHostName rejects IP literals; with an IP the hello simply has no SNI.
                    serverNames = if (isHostname(name)) listOf(SNIHostName(name)) else emptyList()
                }
                tls.startHandshake()

                val input = BufferedInputStream(tls.inputStream, 32 * 1024)
                val output = tls.outputStream
                val keyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val key = base64(keyBytes)
                val hostHeader = if (t.port == 443) name else "$name:${t.port}"
                val req = "GET ${t.path} HTTP/1.1\r\n" +
                    "Host: $hostHeader\r\n" +
                    "User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Key: $key\r\n" +
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                output.write(req.toByteArray(Charsets.ISO_8859_1))
                output.flush()

                val head = readHead(input)
                val status = head.substringBefore("\r\n")
                if (status.split(' ').getOrNull(1) != "101") throw IOException("upgrade refused: $status")
                val want = base64(MessageDigest.getInstance("SHA-1").digest((key + GUID).toByteArray()))
                val accept = head.lineSequence()
                    .firstOrNull { it.startsWith("sec-websocket-accept:", ignoreCase = true) }
                    ?.substringAfter(':')?.trim()
                if (accept != want) throw IOException("bad Sec-WebSocket-Accept")

                raw.soTimeout = readTimeoutMs
                return WsConnection(tls, input, output)
            } catch (e: Throwable) {
                raw.close()
                throw e
            }
        }

        /** Reads an HTTP response head up to the blank line (8 KiB cap). */
        private fun readHead(input: InputStream): String {
            val sb = StringBuilder()
            while (!sb.endsWith("\r\n\r\n")) {
                val c = input.read()
                if (c < 0) throw EOFException("connection closed during handshake")
                sb.append(c.toChar())
                if (sb.length > 8192) throw IOException("response head too large")
            }
            return sb.toString()
        }

        private fun isHostname(s: String) =
            s.isNotEmpty() && !s.contains(':') && !s.all { it.isDigit() || it == '.' }

        // java.util.Base64 needs API 26 (minSdk is 24); android.util.Base64 is
        // unavailable in JVM unit tests. It's 10 lines.
        private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        internal fun base64(b: ByteArray): String {
            val sb = StringBuilder()
            for (i in b.indices step 3) {
                val n = ((b[i].toInt() and 0xFF) shl 16) or
                    ((if (i + 1 < b.size) b[i + 1].toInt() and 0xFF else 0) shl 8) or
                    (if (i + 2 < b.size) b[i + 2].toInt() and 0xFF else 0)
                sb.append(B64[n shr 18 and 63]).append(B64[n shr 12 and 63])
                sb.append(if (i + 1 < b.size) B64[n shr 6 and 63] else '=')
                sb.append(if (i + 2 < b.size) B64[n and 63] else '=')
            }
            return sb.toString()
        }
    }
}
