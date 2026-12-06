package com.skywalker.vpn

import android.net.Network
import android.util.Log
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketAddress
import kotlin.concurrent.thread

/**
 * Plain-UDP counterpart of [StealthRelay], used when the user pinned the tunnel
 * to Wi-Fi or mobile data:
 *
 *   wireguard-go --UDP--> 127.0.0.1:[localPort] --UDP on [network]--> server
 *
 * wireguard-go creates its socket in Go, out of our reach, so it can't be bound
 * to a chosen network. Instead it talks to this relay over loopback, and the
 * relay's outer socket is bound with Network.bindSocket(). As with stealth, the
 * server's address is carved out of AllowedIPs (see [StealthRelay.rewrite]).
 */
class PinnedUdpRelay private constructor(
    private val server: InetSocketAddress,
    network: Network?,
) {
    private val local = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
    private val outer = DatagramSocket().also { network?.bindSocket(it) }
    val localPort: Int = local.localPort
    val serverAddress: InetAddress = server.address

    @Volatile private var running = true
    @Volatile private var wgPeer: SocketAddress? = null

    private fun start() {
        thread(name = "pinned-out", isDaemon = true) {
            pump(local, outer) { pkt -> wgPeer = pkt.socketAddress; server }
        }
        thread(name = "pinned-in", isDaemon = true) {
            pump(outer, local) { pkt -> if (pkt.socketAddress == server) wgPeer else null }
        }
    }

    private fun pump(from: DatagramSocket, to: DatagramSocket, dest: (DatagramPacket) -> SocketAddress?) {
        val buf = ByteArray(65535)
        val pkt = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                pkt.setData(buf)
                from.receive(pkt)
                val d = dest(pkt) ?: continue
                to.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, d))
            } catch (e: IOException) {
                if (running) Log.w(TAG, "relay: ${e.message}")
            }
        }
    }

    fun stop() {
        running = false
        local.close()
        outer.close()
    }

    companion object {
        private const val TAG = "SkyWalkerPinned"

        /** Blocking (DNS): call before the tunnel is up. */
        fun start(endpointHost: String, endpointPort: Int, network: Network?): PinnedUdpRelay {
            val addr = network?.getByName(endpointHost) ?: InetAddress.getByName(endpointHost)
            return PinnedUdpRelay(InetSocketAddress(addr, endpointPort), network).also { it.start() }
        }
    }
}
