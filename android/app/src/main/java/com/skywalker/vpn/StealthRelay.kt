package com.skywalker.vpn

import android.net.Network
import android.os.ParcelFileDescriptor
import com.skywalker.go.skywalkergo.Relay
import com.skywalker.go.skywalkergo.Skywalkergo
import com.skywalker.go.skywalkergo.SocketBinder
import com.skywalker.go.skywalkergo.StatusListener
import com.wireguard.config.Config
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import com.wireguard.config.Peer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.net.InetAddress

/**
 * Loopback relay between the stock WireGuard backend and the stealth bridge.
 *
 *   wireguard-go --UDP--> 127.0.0.1:[localPort] --WebSocket/TLS--> bridge --UDP--> wg0
 *
 * The relay itself is Go (go/stealth, shared with the bridge, loaded from
 * skywalker-go.aar built by android/golib/build.sh); this class is the Kotlin
 * handle around it.
 *
 * The WireGuard config is rewritten (see [rewrite]) so its Endpoint is this relay,
 * and the bridge's own IP is carved out of AllowedIPs: the relay's TCP connection
 * then takes the normal network instead of looping back into the tunnel, without
 * needing VpnService.protect() from inside GoBackend.
 *
 * Reconnects by itself (network switch, server restart); WireGuard's own
 * handshakes recover the session on top.
 */
class StealthRelay private constructor(
    /** Bridge addresses, resolved before the tunnel came up (DNS may need the tunnel later). */
    val serverAddresses: List<InetAddress>,
) {
    private val _status = MutableStateFlow("connecting")
    val status: StateFlow<String> = _status

    private lateinit var relay: Relay
    val localPort: Int get() = relay.localPort().toInt()

    fun stop() = relay.stop()

    companion object {
        /** Blocking (DNS): call off the main thread, before the tunnel is up. */
        fun start(t: Transport, network: Network? = null): StealthRelay {
            val addrs = (network?.getAllByName(t.host) ?: InetAddress.getAllByName(t.host)).toList()
            val r = StealthRelay(addrs)
            // Pinning the link to Wi-Fi / mobile data: Go hands us each socket before it connects.
            val binder = network?.let { n ->
                SocketBinder { fd ->
                    ParcelFileDescriptor.fromFd(fd.toInt()).use { n.bindSocket(it.fileDescriptor) }
                }
            }
            r.relay = Skywalkergo.startRelay(
                t.url, t.sni, t.caPem, t.prelude,
                addrs.mapNotNull { it.hostAddress }.joinToString(","),
                binder,
                StatusListener { r._status.value = it },
            )
            return r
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
