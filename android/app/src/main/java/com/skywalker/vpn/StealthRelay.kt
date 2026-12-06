package com.skywalker.vpn

import android.util.Log
import com.wireguard.config.Config
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import com.wireguard.config.Peer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketAddress
import kotlin.concurrent.thread

/**
 * Loopback relay between the stock WireGuard backend and the stealth bridge.
 *
 *   wireguard-go --UDP--> 127.0.0.1:[localPort] --WebSocket/TLS--> bridge --UDP--> wg0
 *
 * The WireGuard config is rewritten (see [rewrite]) so its Endpoint is this relay,
 * and the bridge's own IP is carved out of AllowedIPs: the relay's TCP connection
 * then takes the normal network instead of looping back into the tunnel, without
 * needing VpnService.protect() from inside GoBackend.
 *
 * Loopback traffic is never routed into the VPN, so the WG<->relay leg is safe.
 * Reconnects by itself (network switch, server restart); WireGuard's own
 * handshakes recover the session on top.
 */
class StealthRelay private constructor(
    private val transport: Transport,
    /** Bridge addresses, resolved before the tunnel came up (DNS may need the tunnel later). */
    val serverAddresses: List<InetAddress>,
    /** Network the link is pinned to, or null for the system default. */
    private val network: android.net.Network?,
) {
    private val udp = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
    val localPort: Int = udp.localPort

    @Volatile private var running = true
    @Volatile private var ws: WsConnection? = null
    @Volatile private var wgPeer: SocketAddress? = null
    private val lock = Object()

    private val _status = MutableStateFlow("connecting")
    val status: StateFlow<String> = _status

    private fun start() {
        thread(name = "stealth-udp", isDaemon = true) { udpToWs() }
        thread(name = "stealth-ws", isDaemon = true) { wsToUdp() }
        thread(name = "stealth-ping", isDaemon = true) { pinger() }
    }

    fun stop() {
        running = false
        udp.close()
        ws?.close()
        synchronized(lock) { lock.notifyAll() }
        _status.value = "stopped"
    }

    /** WireGuard -> bridge. Packets are dropped while disconnected; WG retransmits. */
    private fun udpToWs() {
        val buf = ByteArray(65535)
        val pkt = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                pkt.setData(buf)
                udp.receive(pkt)
                wgPeer = pkt.socketAddress
                val conn = ws ?: continue
                try {
                    conn.sendBinary(pkt.data, pkt.offset, pkt.length)
                } catch (e: IOException) {
                    conn.close() // the reader notices and reconnects
                }
            } catch (e: IOException) {
                if (running) Log.w(TAG, "udp: ${e.message}")
            }
        }
    }

    /** Owns the connection: connect, pump bridge -> WireGuard, back off, repeat. */
    private fun wsToUdp() {
        var backoff = 1_000L
        while (running) {
            val started = System.currentTimeMillis()
            try {
                _status.value = "connecting"
                val conn = WsConnection.open(transport, serverAddresses, READ_TIMEOUT_MS, network)
                if (!running) { conn.close(); return }
                ws = conn
                _status.value = "connected"
                Log.i(TAG, "connected to ${transport.url} (sni=${transport.serverName})")
                while (running) {
                    val msg = conn.receive() ?: throw IOException("closed by server")
                    val to = wgPeer ?: continue
                    udp.send(DatagramPacket(msg, msg.size, to))
                }
            } catch (e: Exception) {
                if (!running) return
                Log.w(TAG, "link: ${e.javaClass.simpleName}: ${e.message}")
                _status.value = "reconnecting (${e.message ?: e.javaClass.simpleName})"
            } finally {
                ws?.close()
                ws = null
            }
            if (System.currentTimeMillis() - started > 30_000) backoff = 1_000L
            synchronized(lock) { if (running) lock.wait(backoff) }
            backoff = (backoff * 2).coerceAtMost(15_000L)
        }
    }

    /** Keeps middleboxes from idling us out and lets the read timeout catch dead links. */
    private fun pinger() {
        while (running) {
            synchronized(lock) { if (running) lock.wait(PING_MS) }
            val conn = ws ?: continue
            try { conn.sendPing() } catch (e: IOException) { conn.close() }
        }
    }

    companion object {
        private const val TAG = "SkyWalkerStealth"
        private const val PING_MS = 20_000L
        private const val READ_TIMEOUT_MS = 50_000 // > 2 pings without an answer = dead

        /** Blocking (DNS): call off the main thread, before the tunnel is up. */
        fun start(t: Transport, network: android.net.Network? = null): StealthRelay {
            val addrs = (network?.getAllByName(t.host) ?: InetAddress.getAllByName(t.host)).toList()
            return StealthRelay(t, addrs, network).also { it.start() }
        }

        /**
         * [cfg] with its single peer pointed at the relay on [localPort] and
         * [exclude] (the bridge) routed outside the tunnel.
         */
        fun rewrite(cfg: Config, localPort: Int, exclude: List<InetAddress>): Config {
            require(cfg.peers.size == 1) { "stealth mode supports profiles with exactly one peer" }
            val p = cfg.peers.single()
            val peer = Peer.Builder()
                .setPublicKey(p.publicKey)
                .addAllowedIps(excludeRoutes(p.allowedIps, exclude))
                .setEndpoint(InetEndpoint.parse("127.0.0.1:$localPort"))
            p.preSharedKey.ifPresent { peer.setPreSharedKey(it) }
            p.persistentKeepalive.ifPresent { peer.setPersistentKeepalive(it) }
            return Config.Builder().setInterface(cfg.`interface`).addPeer(peer.build()).build()
        }

        /**
         * Removes single addresses from a set of prefixes, splitting any prefix that
         * contains one (0.0.0.0/0 minus one /32 = 32 prefixes). Addresses of the
         * other family leave a prefix untouched.
         */
        fun excludeRoutes(allowed: Collection<InetNetwork>, exclude: Collection<InetAddress>): List<InetNetwork> {
            var nets = allowed.map { it.address.address to it.mask }
            for (x in exclude) {
                val xb = x.address
                nets = nets.flatMap { (addr, len) ->
                    if (addr.size != xb.size || !contains(addr, len, xb)) listOf(addr to len)
                    else {
                        // Walk from the prefix down to x; at each level keep the sibling half.
                        (len until xb.size * 8).map { i -> prefixOf(xb, i + 1).also { flipBit(it, i) } to i + 1 }
                    }
                }
            }
            return nets.map { (a, l) -> InetNetwork.parse("${InetAddress.getByAddress(a).hostAddress}/$l") }
        }

        private fun bit(b: ByteArray, i: Int) = (b[i / 8].toInt() shr (7 - i % 8)) and 1

        private fun contains(net: ByteArray, len: Int, x: ByteArray) = (0 until len).all { bit(net, it) == bit(x, it) }

        private fun prefixOf(x: ByteArray, len: Int): ByteArray {
            val out = x.copyOf()
            for (i in len until out.size * 8) out[i / 8] = (out[i / 8].toInt() and (0x80 ushr (i % 8)).inv()).toByte()
            return out
        }

        private fun flipBit(b: ByteArray, i: Int) {
            b[i / 8] = (b[i / 8].toInt() xor (0x80 ushr (i % 8))).toByte()
        }
    }
}
