package com.skywalker.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Finds the physical network the tunnel should ride on when the user picked
 * Wi-Fi or mobile data. requestNetwork() also brings mobile data up while Wi-Fi
 * is connected (the system keeps it up as long as the request is held), which is
 * what lets a phone tunnel over 4G while it shares its Wi-Fi.
 */
class NetworkPicker(context: Context) {

    private val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private var callback: ConnectivityManager.NetworkCallback? = null

    /** Blocking. Returns the network to bind to, or null for [NetworkChoice.AUTO]. */
    @Synchronized
    fun acquire(choice: NetworkChoice, timeoutMs: Long = 15_000): Network? {
        release()
        if (choice == NetworkChoice.AUTO) return null
        val transport = if (choice == NetworkChoice.WIFI)
            NetworkCapabilities.TRANSPORT_WIFI else NetworkCapabilities.TRANSPORT_CELLULAR
        val found = AtomicReference<Network?>()
        val latch = CountDownLatch(1)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                found.set(network)
                latch.countDown()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addTransportType(transport)
            .build()
        cm.requestNetwork(request, cb)
        callback = cb
        latch.await(timeoutMs, TimeUnit.MILLISECONDS)
        return found.get() ?: run {
            release()
            throw IOException(
                if (choice == NetworkChoice.WIFI) "Wi-Fi isn't available. Turn it on or choose Auto."
                else "Mobile data isn't available. Turn it on or choose Auto."
            )
        }
    }

    /** Stops holding the network (mobile data may then go back to sleep). */
    @Synchronized
    fun release() {
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
    }

    companion object {
        /** Human label of the default non-VPN network, e.g. "Wi-Fi", for status lines. */
        fun describe(context: Context, network: Network?): String {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val n = network ?: cm.allNetworks.firstOrNull { n ->
                cm.getNetworkCapabilities(n)?.let {
                    !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                } == true
            } ?: return "no network"
            val caps = cm.getNetworkCapabilities(n) ?: return "unknown network"
            return when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                else -> "other network"
            }
        }
    }
}
