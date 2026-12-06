package com.skywalker.vpn

import android.content.Context
import android.net.Network
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * App-wide tunnel owner. Lives as long as the process (which the VPN service keeps
 * alive), so the UI shows the right state after being reopened and the sharing
 * service can react when the tunnel drops.
 *
 * Depending on settings, WireGuard does not talk to the server directly but to a
 * loopback relay that owns the outer connection:
 *  - stealth on  -> [StealthRelay] (WebSocket over TLS)
 *  - Wi-Fi / mobile data chosen -> [PinnedUdpRelay] (plain UDP bound to that network)
 * The relay lives exactly as long as the tunnel is up.
 */
object Vpn {

    /** Live counters for the home screen. Speeds are bytes per second. */
    data class Traffic(
        val rxPerSec: Long = 0,
        val txPerSec: Long = 0,
        val rxTotal: Long = 0,
        val txTotal: Long = 0,
        /** Seconds since the last WireGuard handshake, or -1 if none yet. */
        val handshakeAgeSec: Long = -1,
        val connectedSinceMs: Long = 0,
        /** Last [HISTORY] seconds of (rx, tx) speeds, oldest first. */
        val history: List<Pair<Long, Long>> = emptyList(),
    )

    private val _state = MutableStateFlow(Tunnel.State.DOWN)
    val state: StateFlow<Tunnel.State> = _state

    /** Stealth link status while it is in use ("connected", "reconnecting (…)"), else null. */
    private val _stealth = MutableStateFlow<String?>(null)
    val stealth: StateFlow<String?> = _stealth

    /** Which network carries the tunnel ("Wi-Fi", "mobile data", …) while up. */
    private val _via = MutableStateFlow<String?>(null)
    val via: StateFlow<String?> = _via

    private val _traffic = MutableStateFlow(Traffic())
    val traffic: StateFlow<Traffic> = _traffic

    private val tunnel = SkyTunnel("skywalker") { s ->
        _state.value = s
        if (s == Tunnel.State.DOWN) {
            // E.g. revoked by another VPN app. This can arrive on the main thread while
            // setState() holds the lock, so clean up asynchronously, and only this session.
            val r = relay
            scope.launch { onTunnelDown(r) }
        }
    }
    private var backend: GoBackend? = null
    private var picker: NetworkPicker? = null

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    @Volatile private var relay: Any? = null // StealthRelay or PinnedUdpRelay
    private var relayWatch: Job? = null
    private var statsJob: Job? = null

    @Synchronized
    private fun backend(context: Context): Backend =
        backend ?: GoBackend(context.applicationContext).also { backend = it }

    /**
     * Blocking: touches the network, call off the main thread.
     * With [stealth] and a profile that has a transport, traffic goes through the bridge.
     * [choice] pins the outer connection to Wi-Fi or mobile data.
     */
    @Synchronized
    fun setState(
        context: Context,
        target: Tunnel.State,
        profile: ConfigStore.Profile?,
        stealth: Boolean,
        choice: NetworkChoice = NetworkChoice.AUTO,
    ) {
        val app = context.applicationContext
        if (target != Tunnel.State.UP) {
            Prefs(app).wasConnected = false
            _state.value = backend(app).setState(tunnel, target, null)
            stopRelay()
            return
        }
        requireNotNull(profile) { "no profile" }
        if (_state.value == Tunnel.State.UP) return // GoBackend ignores UP->UP anyway

        val pick = picker ?: NetworkPicker(app).also { picker = it }
        val network: Network? = pick.acquire(choice)
        val transport = profile.transport?.takeIf { stealth }
        val config = try {
            when {
                transport != null -> {
                    val r = StealthRelay.start(transport, network)
                    startRelay(r, r.status)
                    StealthRelay.rewrite(profile.config, r.localPort, r.serverAddresses)
                }
                network != null -> {
                    val ep = profile.config.peers.singleOrNull()?.endpoint?.orElse(null)
                        ?: throw IllegalStateException("choosing a network needs a profile with one peer and an Endpoint")
                    val r = PinnedUdpRelay.start(ep.host, ep.port, network)
                    startRelay(r, null)
                    StealthRelay.rewrite(profile.config, r.localPort, listOf(r.serverAddress))
                }
                else -> profile.config
            }
        } catch (t: Throwable) {
            stopRelay()
            throw t
        }
        try {
            _state.value = backend(app).setState(tunnel, Tunnel.State.UP, config)
        } catch (t: Throwable) {
            stopRelay()
            throw t
        }
        Prefs(app).wasConnected = true
        _via.value = NetworkPicker.describe(app, network)
        startStats()
    }

    /** Statistics straight from wireguard-go, for the connection check. */
    fun statistics(context: Context) =
        if (_state.value == Tunnel.State.UP) runCatching { backend(context).getStatistics(tunnel) }.getOrNull() else null

    @Synchronized
    private fun startRelay(r: Any, status: StateFlow<String>?) {
        stopRelay()
        relay = r
        if (status != null) relayWatch = scope.launch { status.collect { _stealth.value = it } }
    }

    /** Tunnel went down without us asking: end that session unless a new one already started. */
    @Synchronized
    private fun onTunnelDown(r: Any?) {
        if (_state.value != Tunnel.State.DOWN) return
        if (r == null) stopRelay() else stopRelay(r)
    }

    /** Ends the current session's extras; with [only], just if that relay is still current. */
    @Synchronized
    private fun stopRelay(only: Any? = null) {
        if (only != null && relay !== only) return
        relayWatch?.cancel()
        relayWatch = null
        when (val r = relay) {
            is StealthRelay -> r.stop()
            is PinnedUdpRelay -> r.stop()
        }
        relay = null
        _stealth.value = null
        _via.value = null
        statsJob?.cancel()
        statsJob = null
        _traffic.value = Traffic()
        picker?.release()
    }

    private fun startStats() {
        statsJob?.cancel()
        val b = backend ?: return
        val since = System.currentTimeMillis()
        statsJob = scope.launch {
            var lastRx = -1L
            var lastTx = -1L
            val history = ArrayDeque<Pair<Long, Long>>()
            while (isActive && _state.value == Tunnel.State.UP) {
                val s = runCatching { b.getStatistics(tunnel) }.getOrNull()
                if (s != null) {
                    val rx = s.totalRx()
                    val tx = s.totalTx()
                    val dRx = if (lastRx < 0) 0 else (rx - lastRx).coerceAtLeast(0)
                    val dTx = if (lastTx < 0) 0 else (tx - lastTx).coerceAtLeast(0)
                    lastRx = rx; lastTx = tx
                    history.addLast(dRx to dTx)
                    while (history.size > HISTORY) history.removeFirst()
                    val hs = s.peers().maxOfOrNull { s.peer(it)?.latestHandshakeEpochMillis() ?: 0L } ?: 0L
                    _traffic.value = Traffic(
                        rxPerSec = dRx, txPerSec = dTx, rxTotal = rx, txTotal = tx,
                        handshakeAgeSec = if (hs > 0) (System.currentTimeMillis() - hs) / 1000 else -1,
                        connectedSinceMs = since,
                        history = history.toList(),
                    )
                }
                delay(1_000)
            }
        }
    }

    const val HISTORY = 60
}
