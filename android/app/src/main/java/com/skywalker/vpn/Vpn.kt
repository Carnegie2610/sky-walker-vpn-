package com.skywalker.vpn

import android.content.Context
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * App-wide tunnel owner. Lives as long as the process (which the VPN service keeps
 * alive), so the UI shows the right state after being reopened and the sharing
 * service can react when the tunnel drops.
 */
object Vpn {

    private val _state = MutableStateFlow(Tunnel.State.DOWN)
    val state: StateFlow<Tunnel.State> = _state

    private val tunnel = SkyTunnel("skywalker") { _state.value = it }
    private var backend: Backend? = null

    @Synchronized
    private fun backend(context: Context): Backend =
        backend ?: GoBackend(context.applicationContext).also { backend = it }

    /** Blocking: touches the network, call off the main thread. */
    fun setState(context: Context, target: Tunnel.State, config: Config?) {
        _state.value = backend(context).setState(tunnel, target, config)
    }
}
