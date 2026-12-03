package com.skywalker.vpn

import com.wireguard.android.backend.Tunnel

/**
 * Minimal WireGuard tunnel handle. The GoBackend calls onStateChange whenever
 * the tunnel goes UP or DOWN; we forward that to a listener so the UI can react.
 */
class SkyTunnel(
    private val tunnelName: String,
    private val onState: (Tunnel.State) -> Unit,
) : Tunnel {
    override fun getName(): String = tunnelName
    override fun onStateChange(newState: Tunnel.State) = onState(newState)
}
