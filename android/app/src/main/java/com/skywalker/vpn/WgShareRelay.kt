package com.skywalker.vpn

import android.util.Log
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.net.SocketException
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Lets shared devices reach the server through this phone's tunnel:
 *
 *   device --WireGuard/UDP--> phone:[port] --UDP inside the phone's tunnel--> server [target]
 *
 * Each device (LAN source address) gets its own upstream socket, so the server
 * sees a distinct, stable source port per device and replies find their way back.
 * The upstream sockets are ordinary app sockets, so they go through the phone's
 * VPN (and its stealth link, if on); when the tunnel is down they go nowhere.
 * Only private / link-local sources are served.
 */
class WgShareRelay(private val port: Int, private val target: InetSocketAddress) {

    private class Session(val upstream: DatagramSocket) {
        @Volatile var lastSeen = System.currentTimeMillis()
    }

    private var server: DatagramSocket? = null
    private val sessions = ConcurrentHashMap<SocketAddress, Session>()
    @Volatile private var running = false

    val deviceCount: Int get() = sessions.size

    /** The bound port (useful when started with port 0); -1 when stopped. */
    val localPort: Int get() = server?.localPort ?: -1

    @Synchronized
    fun start() {
        if (running) return
        val s = DatagramSocket(null as SocketAddress?).apply {
            reuseAddress = true
            bind(InetSocketAddress(this@WgShareRelay.port)) // plain `port` would be the socket's own
        }
        server = s
        running = true
        thread(name = "wg-share-in", isDaemon = true) { fromDevices(s) }
        thread(name = "wg-share-reaper", isDaemon = true) { reaper() }
    }

    @Synchronized
    fun stop() {
        running = false
        server?.close()
        server = null
        sessions.values.forEach { it.upstream.close() }
        sessions.clear()
    }

    private fun fromDevices(s: DatagramSocket) {
        val buf = ByteArray(65535)
        val pkt = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                pkt.setData(buf)
                s.receive(pkt)
                if (!ShareProxy.isLocal(pkt.address)) continue
                val from = pkt.socketAddress
                val session = sessions[from] ?: open(s, from) ?: continue
                session.lastSeen = System.currentTimeMillis()
                session.upstream.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, target))
            } catch (e: SocketException) {
                if (!running) return
                Log.w(TAG, "in: ${e.message}")
            } catch (e: IOException) {
                Log.w(TAG, "in: ${e.message}") // e.g. tunnel briefly down; WireGuard retries
            }
        }
    }

    private fun open(s: DatagramSocket, device: SocketAddress): Session? {
        if (sessions.size >= MAX_SESSIONS) return null
        val up = DatagramSocket()
        val session = Session(up)
        sessions[device] = session
        thread(name = "wg-share-out", isDaemon = true) {
            val buf = ByteArray(65535)
            val pkt = DatagramPacket(buf, buf.size)
            while (running && !up.isClosed) {
                try {
                    pkt.setData(buf)
                    up.receive(pkt)
                    if (pkt.socketAddress != target) continue
                    session.lastSeen = System.currentTimeMillis()
                    s.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, device))
                } catch (e: IOException) {
                    if (up.isClosed || !running) break
                }
            }
        }
        return session
    }

    /** Drops devices that went quiet (WireGuard keepalives are every 25 s). */
    private fun reaper() {
        while (running) {
            try { Thread.sleep(30_000) } catch (e: InterruptedException) { return }
            val cutoff = System.currentTimeMillis() - IDLE_MS
            sessions.entries.removeIf { (_, v) ->
                (v.lastSeen < cutoff).also { if (it) v.upstream.close() }
            }
        }
    }

    companion object {
        private const val TAG = "SkyWalkerWgShare"
        private const val MAX_SESSIONS = 64
        private const val IDLE_MS = 180_000L

        /** "10.8.0.1:51820" -> address; null if malformed. */
        fun parseTarget(s: String?): InetSocketAddress? {
            if (s.isNullOrBlank()) return null
            val i = s.lastIndexOf(':')
            if (i <= 0) return null
            val port = s.substring(i + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            return InetSocketAddress(s.substring(0, i).trim('[', ']'), port)
        }
    }
}
